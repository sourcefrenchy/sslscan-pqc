#!/usr/bin/env python3
"""A TCP proxy with the faults that real networks have, for test_pqc_scan.sh.

usage: faulty_proxy.py LISTEN_PORT SERVER_PORT FAULT [NUMBER]
  drop-big N   ignore connections whose first message is longer than N bytes
  limit N      close every connection after the first N
  silent N     stop answering after the first N connections
  hang-up      close the connection where the server would send an alert
  none         no fault
Prints the number of connections when it is terminated.
"""
import signal
import socket
import sys
import threading

listen_port, server_port, fault = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
number = int(sys.argv[4]) if len(sys.argv) > 4 else 0
count = 0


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


def handle(client, index):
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
            with socket.create_connection(("localhost", server_port)) as server:
                server.sendall(first)
                reply = server.recv(65536)
                if not reply or (fault == "hang-up" and reply[0] == 0x15):
                    return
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
