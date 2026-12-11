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
With real key exchanges and keys, for --ike-prove (needs the Python cryptography package with ML-KEM):
  prove-gcm      AES-GCM-16-256, HMAC-SHA2-384, Curve25519 then ML-KEM-768 in IKE_INTERMEDIATE; IKE_AUTH gets AUTHENTICATION_FAILED
  prove-cbc      the same with AES-CBC-256, HMAC-SHA2-256 and HMAC-SHA2-256-128
  prove-pure     ML-KEM-768 as the only key exchange, in IKE_SA_INIT
  prove-liar     as prove-gcm, but answers IKE_AUTH with the keys from before ML-KEM
  prove-silent   as prove-gcm, but never answers IKE_AUTH
  prove-refuse   as prove-gcm, but answers IKE_INTERMEDIATE with INVALID_SYNTAX
  prove-junk     as prove-gcm, but each protected response is first sent with a forged, unprotected copy before it
Listens on 127.0.0.1 only and serves until it is killed.
"""
import hashlib
import hmac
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


class Keys:
    """The keys of one direction pair of an IKE SA (RFC 7296 section 2.14)."""

    def __init__(self, suite, key, data, seed):
        self.suite = suite
        prf, _, enc_len, integ, _ = suite
        integ_len = integ().digest_size if integ else 0
        skeyseed = hmac.new(key, data, prf).digest()
        out, t, n = b"", b"", 1
        need = prf().digest_size + 2 * integ_len + 2 * enc_len
        while len(out) < need:
            t = hmac.new(skeyseed, t + seed + bytes([n]), prf).digest()
            out, n = out + t, n + 1
        d_len = prf().digest_size
        self.d = out[:d_len]
        out = out[d_len:]
        self.ai, self.ar, out = out[:integ_len], out[integ_len:2 * integ_len], out[2 * integ_len:]
        self.ei, self.er = out[:enc_len], out[enc_len:2 * enc_len]

    def seal(self, header, first, inner):
        """A response from the responder: the header (28 bytes, length set here), then SK."""
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        _, aead, _, integ, icv = self.suite
        if aead:
            iv, pt = os.urandom(8), inner + b"\x00"
            size = 28 + 4 + 8 + len(pt) + 16
            head = header[:24] + struct.pack(">I", size) + struct.pack(">BBH", first, 0, size - 28)
            return head + iv + AESGCM(self.er[:-4]).encrypt(self.er[-4:] + iv, pt, head)
        pad = (16 - (len(inner) + 1) % 16) % 16
        iv, pt = os.urandom(16), inner + b"\x00" * pad + bytes([pad])
        size = 28 + 4 + 16 + len(pt) + icv
        head = header[:24] + struct.pack(">I", size) + struct.pack(">BBH", first, 0, size - 28)
        enc = Cipher(algorithms.AES(self.er), modes.CBC(iv)).encryptor()
        body = head + iv + enc.update(pt) + enc.finalize()
        return body + hmac.new(self.ar, body, integ).digest()[:icv]

    def open(self, msg):
        """Decrypts a request from the initiator whose only payload is SK.  Returns (first payload, payloads) or None."""
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        _, aead, _, integ, icv = self.suite
        if msg[16] != 46:
            return None
        try:
            if aead:
                pt = AESGCM(self.ei[:-4]).decrypt(self.ei[-4:] + msg[32:40], msg[40:], msg[:32])
            else:
                if not hmac.compare_digest(hmac.new(self.ai, msg[:-icv], integ).digest()[:icv], msg[-icv:]):
                    return None
                dec = Cipher(algorithms.AES(self.ei), modes.CBC(msg[32:48])).decryptor()
                pt = dec.update(msg[48:-icv]) + dec.finalize()
        except Exception:
            return None
        return msg[28], pt[:len(pt) - 1 - pt[-1]]


def inner_payloads(first, data):
    nxt, pos = first, 0
    while nxt and pos + 4 <= len(data):
        length = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        yield nxt, data[pos + 4:pos + length]
        nxt, pos = data[pos], pos + length


def chain(items):
    out = b""
    for i, (ptype, data) in enumerate(items):
        nxt = items[i + 1][0] if i + 1 < len(items) else 0
        out += struct.pack(">BBH", nxt, 0, 4 + len(data)) + data
    return out


class Prover:
    """Runs IKE_SA_INIT, IKE_INTERMEDIATE and IKE_AUTH with real keys."""

    def __init__(self, mode):
        self.mode, self.sas = mode, {}
        if mode == "prove-cbc":
            self.suite = (hashlib.sha256, False, 32, hashlib.sha256, 16)
            self.transforms = [transform(1, 12, 256), transform(2, 5), transform(3, 12), transform(4, 31), transform(6, 36, last=True)]
        elif mode == "prove-pure":
            self.suite = (hashlib.sha512, True, 36, None, 0)
            self.transforms = [transform(1, 20, 256), transform(2, 7), transform(4, 36, last=True)]
        else:
            self.suite = (hashlib.sha384, True, 36, None, 0)
            self.transforms = [transform(1, 20, 256), transform(2, 6), transform(4, 31), transform(6, 36, last=True)]
        self.ke = 36 if mode == "prove-pure" else 31

    def answer(self, msg):
        from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
        spi_i, exchange, msg_id = msg[:8], msg[18], struct.unpack(">I", msg[20:24])[0]
        if exchange == 34:
            found = dict(payloads(msg))
            if KE not in found or struct.unpack(">H", found[KE][:2])[0] != self.ke:
                return message(spi_i, [notify(17, struct.pack(">H", self.ke))])
            theirs = found[KE][4:]
            if self.ke == 31:
                ours = x25519.X25519PrivateKey.generate()
                secret = ours.exchange(x25519.X25519PublicKey.from_public_bytes(theirs))
                value = ours.public_key().public_bytes_raw()
            else:
                secret, value = mlkem.MLKEM768PublicKey.from_public_bytes(theirs).encapsulate()
            spi_r, nr = os.urandom(8), os.urandom(32)
            reply = [sa(self.transforms), (KE, struct.pack(">HH", self.ke, 0) + value), (NONCE, nr)]
            if self.ke == 31:
                reply.append(notify(16438))
            body = chain(reply)
            ni = found[NONCE]
            seed = ni + nr + spi_i + spi_r
            keys = Keys(self.suite, ni + nr, secret, seed)
            self.sas[spi_i] = dict(spi_r=spi_r, ni=ni, nr=nr, seed=seed, keys=keys, before=keys)
            return spi_i + spi_r + struct.pack(">BBBBII", reply[0][0], 0x20, 34, 0x20, 0, 28 + len(body)) + body
        state = self.sas.get(spi_i)
        if state is None or msg[8:16] != state["spi_r"]:
            return None
        header = spi_i + state["spi_r"] + struct.pack(">BBBBI", 46, 0x20, exchange, 0x20, msg_id)
        opened = state["keys"].open(msg)
        if exchange == 43 and opened:
            if self.mode == "prove-refuse":
                return state["keys"].seal(header, NOTIFY, chain([notify(7)]))
            ke = dict(inner_payloads(*opened)).get(KE)
            if ke is None:
                return None
            secret, ct = mlkem.MLKEM768PublicKey.from_public_bytes(ke[4:]).encapsulate()
            reply = state["keys"].seal(header, KE, chain([(KE, struct.pack(">HH", 36, 0) + ct)]))
            state["keys"] = Keys(self.suite, state["keys"].d, secret + state["ni"] + state["nr"], state["seed"])
            return reply
        if exchange == 35:
            if self.mode == "prove-silent":
                return None
            if self.mode == "prove-liar":
                return state["before"].seal(header, NOTIFY, chain([notify(24)]))
            if opened:
                return state["keys"].seal(header, NOTIFY, chain([notify(24)]))
        return None


def main():
    port, mode = int(sys.argv[1]), sys.argv[2]
    prover = Prover(mode) if mode.startswith("prove") else None
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", port))
    while True:
        msg, peer = sock.recvfrom(65536)
        if len(msg) < 28 or mode == "silent":
            continue
        reply = prover.answer(msg) if prover else answer(msg, mode)
        if reply and mode == "prove-junk" and msg[18] != 34:
            # Same SPIs, exchange and message ID, but the Encrypted payload is random: the scanner must ignore it.
            sock.sendto(reply[:32] + os.urandom(len(reply) - 32), peer)
        if reply:
            sock.sendto(reply, peer)


if __name__ == "__main__":
    main()
