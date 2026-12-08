#!/usr/bin/env python3
"""Answers one HTTPS request per connection with a given Server header.  usage: http_server.py PORT CERT KEY HEADER [slow]"""
import socket
import ssl
import sys
import time

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[2], sys.argv[3])
context.set_alpn_protocols(["http/1.1"])
listener = socket.create_server(("127.0.0.1", int(sys.argv[1])), backlog=64)
while True:
    connection, _ = listener.accept()
    connection.settimeout(5)
    try:
        with context.wrap_socket(connection, server_side=True) as tls:
            if tls.recv(4096).startswith(b"HEAD / HTTP/1.1\r\n"):
                while len(sys.argv) > 5:  # Never finishes.
                    tls.sendall(b"x")
                    time.sleep(0.5)
                tls.sendall(b"HTTP/1.1 200 OK\r\nServer: " + sys.argv[4].encode() + b"\r\n\r\n")
    except OSError:
        pass
