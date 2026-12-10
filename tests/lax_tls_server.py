#!/usr/bin/env python3
"""A TLS server that answers every ClientHello with a TLSv1.3 ServerHello for the
first group in its key_share, without checking the share.  It stands in for a
server that accepts malformed hybrid key shares, which sslscan --pqc must flag.

Usage: lax_tls_server.py <port> [upstream port]
With an upstream port it only answers ClientHellos whose first key share is post-quantum, and passes every other
connection to a real server there: a server that claims post-quantum groups it can't complete.
"""
import os
import socket
import struct
import sys
import threading

PQ_GROUPS = {0x11EB, 0x11EC, 0x11ED, 0x0200, 0x0201, 0x0202}


def read_exact(conn, n):
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise ConnectionError
        data += chunk
    return data


def client_hello(conn, raw=None):
    """Returns (session_id, first key share group, offered cipher suites) or None.  Appends the bytes read to 'raw'."""
    header = read_exact(conn, 5)
    if raw is not None:
        raw.append(header)
    if header[0] != 0x16:
        return None
    body = read_exact(conn, struct.unpack(">H", header[3:5])[0])
    if raw is not None:
        raw.append(body)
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


def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    for sock in (src, dst):
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def serve(conn, upstream):
    conn.settimeout(5)
    raw = []
    try:
        hello = client_hello(conn, raw)
        if upstream and not (hello and hello[1] in PQ_GROUPS):
            up = socket.create_connection(("127.0.0.1", upstream), timeout=5)
            up.sendall(b"".join(raw))
            conn.settimeout(None)
            up.settimeout(None)
            threading.Thread(target=pipe, args=(up, conn), daemon=True).start()
            pipe(conn, up)
            up.close()
        elif hello and hello[1] is not None and 0x1301 in hello[2]:
            conn.sendall(server_hello(hello[0], hello[1], 0x1301))
    except (ConnectionError, OSError, IndexError, struct.error):
        pass
    conn.close()


def main():
    upstream = int(sys.argv[2]) if len(sys.argv) > 2 else None
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", int(sys.argv[1])))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=serve, args=(conn, upstream), daemon=True).start()


if __name__ == "__main__":
    main()
