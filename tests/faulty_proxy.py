#!/usr/bin/env python3
"""A TCP proxy with the faults that real networks have, for test_pqc_scan.sh.

usage: faulty_proxy.py LISTEN_PORT SERVER_PORT FAULT [NUMBER]
  drop-big N   ignore connections whose first message is longer than N bytes
  limit N      close every connection after the first N
  silent N     stop answering after the first N connections
  drop-full N  close the first N connections that go past the ServerHello (0: all of them)
  wrong-cipher answer TLSv1.2 offers without AES-GCM with a suite that wasn't offered
  hang-up      close the connection where the server would send an alert
  bad-signature on TLSv1.2, damage the server's signature in ServerKeyExchange, after its certificate:
               like a server that sends someone else's certificate without having the key
  none         no fault
Prints the number of connections when it is terminated.
"""
import signal
import socket
import sys
import threading

listen_port, server_port, fault = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
number = int(sys.argv[4]) if len(sys.argv) > 4 else 0
count = full = 0


def stop(*_):
    print(count, flush=True)
    sys.exit(0)


def copy(src, dst):
    try:
        while data := src.recv(65536):
            dst.sendall(data)
    except OSError:
        pass
    try:
        dst.shutdown(socket.SHUT_RDWR)  # The test server handles one connection at a time, so free it.
    except OSError:
        pass


def wrong_server_hello():
    body = b"\x03\x03" + b"r" * 32 + b"\x00" + b"\xc0\x2f" + b"\x00"  # ECDHE-RSA-AES128-GCM-SHA256
    message = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message


def damage_signature(flight):
    """Flips the last byte of a ServerKeyExchange, which is the end of its signature."""
    out, pos = bytearray(flight), 0
    while pos + 5 <= len(out):
        length = int.from_bytes(out[pos + 3:pos + 5], "big")
        if out[pos] == 0x16:  # Handshake records; walk the messages inside.
            p, end = pos + 5, pos + 5 + length
            while p + 4 <= end:
                size = int.from_bytes(out[p + 1:p + 4], "big")
                if out[p] == 12 and p + 4 + size <= end:
                    out[p + 3 + size] ^= 0xFF
                p += 4 + size
        pos += 5 + length
    return bytes(out)


def handle(client, index):
    global full
    with client:
        if fault == "limit" and index > number:
            return
        first = b""
        try:
            while len(first) < 5 or len(first) < 5 + int.from_bytes(first[3:5], "big"):
                data = client.recv(65536)
                if not data:
                    return
                first += data
            if (fault == "drop-big" and len(first) > number) or (fault == "silent" and index > number):
                while client.recv(65536):
                    pass
                return
            if fault == "drop-full" and b"\x00\x16\x00\x00" in first:  # Only OpenSSL's hello has encrypt_then_mac.
                full += 1
                if number == 0 or full <= number:
                    return
            if fault == "wrong-cipher" and b"\xc0\x2f" not in first and b"\x00\x2b\x00" not in first:
                client.sendall(wrong_server_hello())
                return
            with socket.create_connection(("localhost", server_port)) as server:
                server.sendall(first)
                reply = server.recv(65536)
                if not reply or (fault == "hang-up" and reply[0] == 0x15):
                    return
                if fault == "bad-signature":
                    while b"\x0e\x00\x00\x00" not in reply:  # Up to ServerHelloDone.
                        more = server.recv(65536)
                        if not more:
                            break
                        reply += more
                    reply = damage_signature(reply)
                client.sendall(reply)
                thread = threading.Thread(target=copy, args=(client, server), daemon=True)
                thread.start()
                copy(server, client)
        except OSError:
            pass


signal.signal(signal.SIGTERM, stop)
listener = socket.create_server(("127.0.0.1", listen_port), backlog=64)
while True:
    connection, _ = listener.accept()
    count += 1
    threading.Thread(target=handle, args=(connection, count), daemon=True).start()
