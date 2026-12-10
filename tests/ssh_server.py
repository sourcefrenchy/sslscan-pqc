#!/usr/bin/env python3
"""A fake SSH server for tests: sends an identification line and a KEXINIT, then waits for the client to close.
It can't do key exchange, so it hangs up once the client sends a binary packet.

Usage: ssh_server.py <port> <banner> <kex list> <host key list> [mode]
Modes: normal (default), preamble (text lines before the banner), no-kexinit, huge-packet, ssh1.
Serves connections until it is killed.  Listens on 127.0.0.1 only.
"""
import os
import socket
import struct
import sys


def name_list(names):
    data = names.encode("ascii")
    return struct.pack(">I", len(data)) + data


def kexinit(kex, host_keys):
    payload = bytes([20]) + os.urandom(16)
    for names in (kex, host_keys, "aes256-gcm@openssh.com", "aes256-gcm@openssh.com",
                  "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""):
        payload += name_list(names)
    payload += b"\x00" + b"\x00\x00\x00\x00"
    padding = 8 - (len(payload) + 5) % 8
    if padding < 4:
        padding += 8
    packet = bytes([padding]) + payload + bytes(padding)
    return struct.pack(">I", len(packet)) + packet


def serve(conn, banner, kex, host_keys, mode):
    if mode == "preamble":
        conn.sendall(b"Welcome to the test server\r\nAuthorised use only\r\n")
    if mode == "ssh1":
        conn.sendall(b"SSH-1.5-OldServer\r\n")
        return
    conn.sendall(banner.encode("ascii") + b"\r\n")
    if mode == "no-kexinit":
        return
    if mode == "huge-packet":
        conn.sendall(struct.pack(">I", 1 << 30) + b"\x04")
        return
    conn.sendall(kexinit(kex, host_keys))
    conn.settimeout(5)
    received = b""
    try:
        while data := conn.recv(4096):
            received += data
            line_end = received.find(b"\n")
            if line_end >= 0 and len(received) > line_end + 1:  # A packet after the client's identification line.
                return
    except OSError:
        pass


def main():
    port, banner, kex, host_keys = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
    mode = sys.argv[5] if len(sys.argv) > 5 else "normal"
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(8)
    while True:
        conn, _ = listener.accept()
        with conn:
            try:
                serve(conn, banner, kex, host_keys, mode)
            except OSError:
                pass


if __name__ == "__main__":
    main()
