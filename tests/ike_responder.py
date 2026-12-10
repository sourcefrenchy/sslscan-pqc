#!/usr/bin/env python3
"""A fake IKEv2 responder for tests: answers IKE_SA_INIT requests on UDP, then forgets them.

Usage: ike_responder.py <port> <mode>
Modes:
  pq          choose AES-GCM-16, HMAC-SHA2-384, the request's key exchange and ML-KEM-768 as ADDKE1
  classical   ask for ECP-256 (INVALID_KE_PAYLOAD), then choose AES-CBC with no additional key exchange
  cookie      ask for a COOKIE first, then answer as pq
  none        NO_PROPOSAL_CHOSEN
  garbage     a datagram that is not IKE, with the request's SPI
  partial     ask for ECP-256, then send an SA choosing ML-KEM-768 followed by a broken payload
  silent      never answer
Listens on 127.0.0.1 only and serves until it is killed.
"""
import os
import socket
import struct
import sys

SA, KE, NONCE, NOTIFY = 33, 34, 40, 41


def payloads(msg):
    """Yields (type, body) for each payload of an IKE message."""
    nxt, pos = msg[16], 28
    while nxt and pos + 4 <= len(msg):
        length = struct.unpack(">H", msg[pos + 2:pos + 4])[0]
        if length < 4:
            return
        yield nxt, msg[pos + 4:pos + length]
        nxt, pos = msg[pos], pos + length


def transform(ttype, tid, bits=0, last=False):
    attr = struct.pack(">HH", 0x800E, bits) if bits else b""
    return struct.pack(">BBHBBH", 0 if last else 3, 0, 8 + len(attr), ttype, 0, tid) + attr


def message(spi_i, chain):
    """Builds a response from [(type, body)]."""
    body = b""
    for i, (ptype, data) in enumerate(chain):
        nxt = chain[i + 1][0] if i + 1 < len(chain) else 0
        body += struct.pack(">BBH", nxt, 0, 4 + len(data)) + data
    header = spi_i + os.urandom(8) + struct.pack(">BBBBII", chain[0][0], 0x20, 34, 0x20, 0, 28 + len(body))
    return header + body


def notify(ntype, data=b""):
    return (NOTIFY, struct.pack(">BBH", 0, 0, ntype) + data)


def sa(transforms):
    proposal = struct.pack(">BBHBBBB", 0, 0, 8 + sum(len(t) for t in transforms), 1, 1, 0, len(transforms)) + b"".join(transforms)
    return (SA, proposal)


def answer(msg, mode):
    spi = msg[:8]
    found = dict()
    cookie = False
    for ptype, body in payloads(msg):
        if ptype == KE:
            found["ke"] = struct.unpack(">H", body[:2])[0]
        if ptype == NOTIFY and struct.unpack(">H", body[2:4])[0] == 16390:
            cookie = True
    ke = found.get("ke", 31)
    if mode == "none":
        return message(spi, [notify(14)])
    if mode == "garbage":
        return spi + b"\xff" * 20
    if mode == "cookie" and not cookie:
        return message(spi, [notify(16390, os.urandom(16))])
    if mode == "partial":
        if ke != 19:
            return message(spi, [notify(17, struct.pack(">H", 19))])
        chosen = [transform(1, 20, 256), transform(2, 6), transform(4, 19), transform(6, 36, last=True)]
        good = message(spi, [sa(chosen), notify(16438)])
        return good[:-6] + b"\xff\xff" + good[-4:]  # The last notify's length now runs past the message.
    if mode == "classical":
        if ke != 19:
            return message(spi, [notify(17, struct.pack(">H", 19))])
        chosen = [transform(1, 12, 256), transform(2, 5), transform(3, 12), transform(4, 19, last=True)]
        return message(spi, [sa(chosen), (KE, struct.pack(">HH", 19, 0) + os.urandom(64)), (NONCE, os.urandom(32))])
    chosen = [transform(1, 20, 256), transform(2, 6), transform(4, ke), transform(6, 36, last=True)]
    return message(spi, [sa(chosen), (KE, struct.pack(">HH", ke, 0) + os.urandom(32)), (NONCE, os.urandom(32)), notify(16438)])


def main():
    port, mode = int(sys.argv[1]), sys.argv[2]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", port))
    while True:
        msg, peer = sock.recvfrom(65536)
        if len(msg) < 28 or mode == "silent":
            continue
        sock.sendto(answer(msg, mode), peer)


if __name__ == "__main__":
    main()
