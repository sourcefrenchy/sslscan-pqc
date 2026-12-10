#!/usr/bin/env python3
"""A TLS server that answers every ClientHello with a TLSv1.3 ServerHello for the
first group in its key_share, without checking the share.  It stands in for a
server that accepts malformed hybrid key shares, which sslscan --pqc must flag.

Usage: lax_tls_server.py <port>
"""
import os
import socket
import struct
import sys


def read_exact(conn, n):
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise ConnectionError
        data += chunk
    return data


def client_hello(conn):
    """Returns (session_id, first key share group, offered cipher suites) or None."""
    header = read_exact(conn, 5)
    if header[0] != 0x16:
        return None
    body = read_exact(conn, struct.unpack(">H", header[3:5])[0])
    if body[0] != 0x01:
        return None
    p = 4 + 2 + 32
    sid = body[p + 1:p + 1 + body[p]]
    p += 1 + body[p]
    n = struct.unpack(">H", body[p:p + 2])[0]
    suites = [struct.unpack(">H", body[p + 2 + i:p + 4 + i])[0] for i in range(0, n, 2)]
    p += 2 + n
    p += 1 + body[p]
    end = p + 2 + struct.unpack(">H", body[p:p + 2])[0]
    p += 2
    group = None
    while p + 4 <= end:
        ext, length = struct.unpack(">HH", body[p:p + 4])
        if ext == 51 and length >= 6:  # key_share: list length, then group
            group = struct.unpack(">H", body[p + 6:p + 8])[0]
        p += 4 + length
    return sid, group, suites


def server_hello(sid, group, suite):
    key = os.urandom(1120 if group == 0x11EC else 32)
    ext = struct.pack(">HHH", 43, 2, 0x0304)  # supported_versions: TLSv1.3
    ext += struct.pack(">HHHH", 51, 4 + len(key), group, len(key)) + key
    body = b"\x03\x03" + os.urandom(32) + bytes([len(sid)]) + sid + struct.pack(">HB", suite, 0)
    body += struct.pack(">H", len(ext)) + ext
    msg = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack(">H", len(msg)) + msg


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", int(sys.argv[1])))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        conn.settimeout(5)
        try:
            hello = client_hello(conn)
            if hello and hello[1] is not None and 0x1301 in hello[2]:
                conn.sendall(server_hello(hello[0], hello[1], 0x1301))
        except (ConnectionError, OSError, IndexError, struct.error):
            pass
        conn.close()


if __name__ == "__main__":
    main()
