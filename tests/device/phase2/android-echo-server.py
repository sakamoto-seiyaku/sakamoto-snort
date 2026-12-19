#!/usr/bin/env python3
"""Host-side TCP/UDP echo server for Phase 2 Android L3; logs every received seq to a file."""
import socket
import struct
import sys
import threading
import time

LOG = open(sys.argv[2] if len(sys.argv) > 2 else "/tmp/p2-echo.log", "a", buffering=1)
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 9000


def log(proto, data, peer):
    seq = struct.unpack("!I", data[2:6])[0] if len(data) >= 6 and data[:2] == b"\xa5\x5a" else -1
    LOG.write(f"{time.time():.6f} {proto} {peer[0]}:{peer[1]} seq={seq} len={len(data)}\n")


def tcp():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)

    def handle(c, peer):
        LOG.write(f"{time.time():.6f} tcp-accept {peer[0]}:{peer[1]}\n")
        while True:
            d = c.recv(4096)
            if not d:
                LOG.write(f"{time.time():.6f} tcp-close {peer[0]}:{peer[1]}\n")
                return
            log("tcp", d, peer)
            c.sendall(d)

    while True:
        c, p = s.accept()
        threading.Thread(target=handle, args=(c, p), daemon=True).start()


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        d, p = s.recvfrom(4096)
        log("udp", d, p)
        s.sendto(d, p)


threading.Thread(target=tcp, daemon=True).start()
udp()
