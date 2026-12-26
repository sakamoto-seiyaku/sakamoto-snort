#!/usr/bin/env python3
"""Independent OpenSSL TLS peers verifying DoH HTTP/1.1 Keep-Alive & DoT pool reuse."""
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from product_dns_dot_io_test import bootstrap_reply, certificates


def dns_reply(query: bytes) -> bytes:
    reply = bytearray(query)
    reply[2:4] = b"\x81\x80"
    return bytes(reply)


def read_http_post(conn: ssl.SSLSocket) -> bytes:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            return b""
        buf.extend(chunk)
    head_end = buf.index(b"\r\n\r\n") + 4
    head = bytes(buf[:head_end]).decode("ascii")
    assert "connection: keep-alive" in head.lower(), f"missing keep-alive header: {head}"
    content_len = 0
    for line in head.split("\r\n"):
        if line.lower().startswith("content-length:"):
            content_len = int(line.split(":", 1)[1].strip())
    while len(buf) < head_end + content_len:
        chunk = conn.recv(4096)
        if not chunk:
            raise EOFError("truncated request body")
        buf.extend(chunk)
    return bytes(buf[head_end : head_end + content_len])


def read_dot_query(conn: ssl.SSLSocket) -> bytes:
    hdr = bytearray()
    while len(hdr) < 2:
        chunk = conn.recv(2 - len(hdr))
        if not chunk:
            return b""
        hdr.extend(chunk)
    length = struct.unpack("!H", hdr)[0]
    body = bytearray()
    while len(body) < length:
        chunk = conn.recv(length - len(body))
        if not chunk:
            raise EOFError("truncated DoT query")
        body.extend(chunk)
    return bytes(body)


def make_ctx(cert: Path, key: Path, alpn: list[str]) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    ctx.set_alpn_protocols(alpn)
    return ctx


def run_doh_keepalive(binary: str, ca: Path, cert: Path, key: Path) -> None:
    ctx = make_ctx(cert, key, ["http/1.1"])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    stats = {"accepts": 0, "requests": 0}

    def serve() -> None:
        raw, _ = srv.accept()
        stats["accepts"] += 1
        with ctx.wrap_socket(raw, server_side=True) as conn:
            for idx in range(3):
                q = read_http_post(conn)
                assert len(q) == 29
                stats["requests"] += 1
                ans = dns_reply(q)
                close_hdr = "Connection: close\r\n" if idx == 2 else ""
                resp = (
                    f"HTTP/1.1 200 OK\r\n"
                    f"Content-Type: application/dns-message\r\n"
                    f"{close_hdr}"
                    f"Content-Length: {len(ans)}\r\n\r\n"
                ).encode("ascii") + ans
                conn.sendall(resp)
        srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    subprocess.run([binary, "doh-keepalive", str(ca), str(port)], check=True, timeout=10)
    t.join(timeout=5)
    assert stats["accepts"] == 1 and stats["requests"] == 3, stats


def run_doh_stale_retry(binary: str, ca: Path, cert: Path, key: Path) -> None:
    ctx = make_ctx(cert, key, ["http/1.1"])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    stats = {"accepts": 0}

    def serve() -> None:
        raw1, _ = srv.accept()
        stats["accepts"] += 1
        with ctx.wrap_socket(raw1, server_side=True) as c1:
            q1 = read_http_post(c1)
            ans1 = dns_reply(q1)
            c1.sendall(
                f"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {len(ans1)}\r\n\r\n".encode("ascii")
                + ans1
            )
            _ = read_http_post(c1)
        raw2, _ = srv.accept()
        stats["accepts"] += 1
        with ctx.wrap_socket(raw2, server_side=True) as c2:
            q2 = read_http_post(c2)
            ans2 = dns_reply(q2)
            c2.sendall(
                f"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nConnection: close\r\nContent-Length: {len(ans2)}\r\n\r\n".encode("ascii")
                + ans2
            )
        srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    subprocess.run([binary, "doh-stale-retry", str(ca), str(port)], check=True, timeout=10)
    t.join(timeout=5)
    assert stats["accepts"] == 2, stats


def run_dot_keepalive_gen_drain(binary: str, ca: Path, cert: Path, key: Path) -> None:
    ctx = make_ctx(cert, key, ["dot"])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    stats = {"accepts": 0, "c1_reqs": 0, "c2_reqs": 0}

    def serve() -> None:
        raw1, _ = srv.accept()
        stats["accepts"] += 1
        with ctx.wrap_socket(raw1, server_side=True) as c1:
            for _ in range(2):
                q = read_dot_query(c1)
                assert len(q) == 29
                stats["c1_reqs"] += 1
                ans = dns_reply(q)
                c1.sendall(struct.pack("!H", len(ans)) + ans)
            raw2, _ = srv.accept()
            stats["accepts"] += 1
            with ctx.wrap_socket(raw2, server_side=True) as c2:
                q3 = read_dot_query(c2)
                assert len(q3) == 29
                stats["c2_reqs"] += 1
                ans3 = dns_reply(q3)
                c2.sendall(struct.pack("!H", len(ans3)) + ans3)
                c2.settimeout(3.0)
                try:
                    c2.recv(1)
                except OSError:
                    pass
        srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    subprocess.run([binary, "dot-keepalive-gen-drain", str(ca), str(port)], check=True, timeout=10)
    t.join(timeout=5)
    assert stats == {"accepts": 2, "c1_reqs": 2, "c2_reqs": 1}, stats


def run_doh_smuggle(binary: str, ca: Path, cert: Path, key: Path) -> None:
    ctx = make_ctx(cert, key, ["http/1.1"])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def serve() -> None:
        raw, _ = srv.accept()
        with ctx.wrap_socket(raw, server_side=True) as conn:
            q = read_http_post(conn)
            ans = dns_reply(q)
            conn.sendall(
                f"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {len(ans)}\r\n\r\n".encode("ascii")
                + ans
                + b"EXTRA_SMUGGLED_BYTES"
            )
        srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    subprocess.run([binary, "doh-smuggle-fail-closed", str(ca), str(port)], check=True, timeout=10)
    t.join(timeout=5)


def run_doh_peek_unsolicited(binary: str, ca: Path, cert: Path, key: Path) -> None:
    ctx = make_ctx(cert, key, ["http/1.1"])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    stats = {"accepts": 0}

    def serve() -> None:
        raw1, _ = srv.accept()
        stats["accepts"] += 1
        with ctx.wrap_socket(raw1, server_side=True) as c1:
            q1 = read_http_post(c1)
            ans1 = dns_reply(q1)
            c1.sendall(
                f"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {len(ans1)}\r\n\r\n".encode("ascii")
                + ans1
            )
            # Push unsolicited TLS application-data bytes while client connection is idle.
            c1.sendall(b"UNSOLICITED_TRAILING_FRAME")
            raw2, _ = srv.accept()
            stats["accepts"] += 1
            with ctx.wrap_socket(raw2, server_side=True) as c2:
                q2 = read_http_post(c2)
                ans2 = dns_reply(q2)
                c2.sendall(
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nConnection: close\r\nContent-Length: {len(ans2)}\r\n\r\n".encode("ascii")
                    + ans2
                )
        srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    subprocess.run([binary, "doh-peek-unsolicited", str(ca), str(port)], check=True, timeout=10)
    t.join(timeout=5)
    assert stats["accepts"] == 2, stats


def run_doh_max_requests_rotate(binary: str, ca: Path, cert: Path, key: Path) -> None:
    ctx = make_ctx(cert, key, ["http/1.1"])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    stats = {"accepts": 0, "requests": 0}

    def serve() -> None:
        raw1, _ = srv.accept()
        stats["accepts"] += 1
        with ctx.wrap_socket(raw1, server_side=True) as c1:
            for _ in range(64):
                q = read_http_post(c1)
                assert len(q) == 29
                stats["requests"] += 1
                ans = dns_reply(q)
                c1.sendall(
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {len(ans)}\r\n\r\n".encode("ascii")
                    + ans
                )
        raw2, _ = srv.accept()
        stats["accepts"] += 1
        with ctx.wrap_socket(raw2, server_side=True) as c2:
            q65 = read_http_post(c2)
            assert len(q65) == 29
            stats["requests"] += 1
            ans65 = dns_reply(q65)
            c2.sendall(
                f"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {len(ans65)}\r\n\r\n".encode("ascii")
                + ans65
            )
        srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    subprocess.run([binary, "doh-max-requests-rotate", str(ca), str(port)], check=True, timeout=15)
    t.join(timeout=5)
    assert stats == {"accepts": 2, "requests": 65}, stats


def run_udp_evicts_idle_tls(binary: str, ca: Path, cert: Path, key: Path) -> None:
    ctx = make_ctx(cert, key, ["http/1.1"])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    tls_port = srv.getsockname()[1]

    udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_srv.bind(("127.0.0.1", 0))
    udp_port = udp_srv.getsockname()[1]
    udp_sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sink.bind(("127.0.0.2", udp_port))
    stop = threading.Event()
    stats = {"tls_served": 0, "udp_served": 0}
    lock = threading.Lock()
    barrier = threading.Barrier(5)

    def handle_tls(raw: socket.socket, hold: bool) -> None:
        try:
            with ctx.wrap_socket(raw, server_side=True) as conn:
                q = read_http_post(conn)
                if not q:
                    return
                if hold:
                    stop.wait(timeout=5.0)
                    return
                # Hold all 5 until every connection has handed off its request so
                # the client opens 5 distinct TLS sockets rather than reusing 1.
                try:
                    barrier.wait(timeout=3.0)
                except threading.BrokenBarrierError:
                    pass
                ans = dns_reply(q)
                conn.sendall(
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {len(ans)}\r\n\r\n".encode("ascii")
                    + ans
                )
                with lock:
                    stats["tls_served"] += 1
                stop.wait(timeout=5.0)
        except OSError:
            pass

    def serve_tls() -> None:
        workers = []
        srv.settimeout(4.0)
        for idx in range(5):
            try:
                raw, _ = srv.accept()
            except OSError:
                break
            wt = threading.Thread(target=handle_tls, args=(raw, False), daemon=True)
            wt.start()
            workers.append(wt)
        stop.wait(timeout=5.0)
        for wt in workers:
            wt.join(timeout=1.0)
        srv.close()

    def serve_udp() -> None:
        udp_srv.settimeout(5.0)
        try:
            data, peer = udp_srv.recvfrom(4096)
            udp_srv.sendto(dns_reply(data), peer)
            with lock:
                stats["udp_served"] += 1
        except OSError:
            pass
        udp_srv.close()

    t1 = threading.Thread(target=serve_tls, daemon=True)
    t2 = threading.Thread(target=serve_udp, daemon=True)
    t1.start()
    t2.start()
    try:
        subprocess.run(
            [binary, "udp-evicts-idle-tls", str(ca), str(tls_port), str(udp_port)],
            check=True,
            timeout=15,
        )
    finally:
        stop.set()
        t1.join(timeout=5)
        t2.join(timeout=5)
        udp_sink.close()
    assert stats == {"tls_served": 5, "udp_served": 1}, stats


def run_doh_chunked_keepalive(binary: str, ca: Path, cert: Path, key: Path) -> None:
    ctx = make_ctx(cert, key, ["http/1.1"])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    stats = {"accepts": 0, "requests": 0}

    def serve() -> None:
        raw, _ = srv.accept()
        stats["accepts"] += 1
        with ctx.wrap_socket(raw, server_side=True) as conn:
            # Request 1: chunked response without Connection: close -> must park idle.
            q1 = read_http_post(conn)
            stats["requests"] += 1
            ans1 = dns_reply(q1)
            chunked = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/dns-message\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n"
                + f"{len(ans1):x}\r\n".encode("ascii")
                + ans1
                + b"\r\n0\r\n\r\n"
            )
            conn.sendall(chunked)
            # Request 2: arrives on SAME TLS connection!
            q2 = read_http_post(conn)
            stats["requests"] += 1
            ans2 = dns_reply(q2)
            conn.sendall(
                f"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nConnection: close\r\nContent-Length: {len(ans2)}\r\n\r\n".encode("ascii")
                + ans2
            )
        srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    subprocess.run([binary, "doh-chunked-keepalive", str(ca), str(port)], check=True, timeout=10)
    t.join(timeout=5)
    assert stats == {"accepts": 1, "requests": 2}, stats


def run_dot_stale_retry(binary: str, ca: Path, cert: Path, key: Path) -> None:
    ctx = make_ctx(cert, key, ["dot"])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    stats = {"accepts": 0}

    def serve() -> None:
        raw1, _ = srv.accept()
        stats["accepts"] += 1
        with ctx.wrap_socket(raw1, server_side=True) as c1:
            q1 = read_dot_query(c1)
            ans1 = dns_reply(q1)
            c1.sendall(struct.pack("!H", len(ans1)) + ans1)
            # Read query 2 on reused DoT socket then close before any response byte.
            _ = read_dot_query(c1)
        raw2, _ = srv.accept()
        stats["accepts"] += 1
        with ctx.wrap_socket(raw2, server_side=True) as c2:
            q2 = read_dot_query(c2)
            ans2 = dns_reply(q2)
            c2.sendall(struct.pack("!H", len(ans2)) + ans2)
        srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    subprocess.run([binary, "dot-stale-retry", str(ca), str(port)], check=True, timeout=10)
    t.join(timeout=5)
    assert stats["accepts"] == 2, stats


def run_doh_vpn_authorize_keepalive(binary: str, ca: Path, cert: Path, key: Path) -> None:
    ctx = make_ctx(cert, key, ["http/1.1"])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    stats = {"accepts": 0, "requests": 0}

    def serve() -> None:
        raw, _ = srv.accept()
        stats["accepts"] += 1
        with ctx.wrap_socket(raw, server_side=True) as conn:
            for idx in range(2):
                q = read_http_post(conn)
                stats["requests"] += 1
                ans = dns_reply(q)
                close_hdr = "Connection: close\r\n" if idx == 1 else ""
                conn.sendall(
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n{close_hdr}Content-Length: {len(ans)}\r\n\r\n".encode("ascii")
                    + ans
                )
        srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    subprocess.run([binary, "doh-vpn-authorize-keepalive", str(ca), str(port)], check=True, timeout=10)
    t.join(timeout=5)
    assert stats == {"accepts": 1, "requests": 2}, stats


def run_bootstrap_proxy_keepalive(
    binary: str, ca: Path, cert: Path, key: Path, mode: str, is_doh: bool
) -> None:
    ctx = make_ctx(cert, key, ["http/1.1"] if is_doh else ["dot"])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    tls_port = srv.getsockname()[1]

    udp_bs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_bs.bind(("127.0.0.1", 0))
    bs_port = udp_bs.getsockname()[1]
    stats = {"bootstrap_reqs": 0, "accepts": 0, "c1_reqs": 0, "c2_reqs": 0}
    stop = threading.Event()

    def serve_bootstrap() -> None:
        udp_bs.settimeout(0.05)
        while not stop.is_set():
            try:
                data, peer = udp_bs.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            stats["bootstrap_reqs"] += 1
            udp_bs.sendto(bootstrap_reply(data, 1), peer)
        udp_bs.close()

    def serve_tls() -> None:
        # Conn #1: serve query 1 + query 2 (Keep-Alive), then read query 3 and close before any byte!
        raw1, _ = srv.accept()
        stats["accepts"] += 1
        with ctx.wrap_socket(raw1, server_side=True) as c1:
            for _ in range(2):
                q = read_http_post(c1) if is_doh else read_dot_query(c1)
                assert len(q) >= 12
                stats["c1_reqs"] += 1
                ans = dns_reply(q)
                if is_doh:
                    c1.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {len(ans)}\r\n\r\n".encode("ascii")
                        + ans
                    )
                else:
                    c1.sendall(struct.pack("!H", len(ans)) + ans)
            _ = read_http_post(c1) if is_doh else read_dot_query(c1)

        # Conn #2: serve stale retry for query 3, then Keep-Alive reuse for query 4!
        raw2, _ = srv.accept()
        stats["accepts"] += 1
        with ctx.wrap_socket(raw2, server_side=True) as c2:
            for idx in range(2):
                q = read_http_post(c2) if is_doh else read_dot_query(c2)
                assert len(q) >= 12
                stats["c2_reqs"] += 1
                ans = dns_reply(q)
                if is_doh:
                    close_hdr = "Connection: close\r\n" if idx == 1 else ""
                    c2.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n{close_hdr}Content-Length: {len(ans)}\r\n\r\n".encode("ascii")
                        + ans
                    )
                else:
                    c2.sendall(struct.pack("!H", len(ans)) + ans)
        srv.close()

    t_bs = threading.Thread(target=serve_bootstrap, daemon=True)
    t_tls = threading.Thread(target=serve_tls, daemon=True)
    t_bs.start()
    t_tls.start()
    try:
        subprocess.run(
            [binary, mode, str(ca), str(tls_port), str(bs_port)],
            check=True,
            timeout=15,
        )
    finally:
        stop.set()
        t_tls.join(timeout=5)
        udp_bs.close()
        t_bs.join(timeout=5)
    assert stats == {"bootstrap_reqs": 1, "accepts": 2, "c1_reqs": 2, "c2_reqs": 2}, stats


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <binary>")
    binary = sys.argv[1]
    subprocess.run([binary], check=True, timeout=10)
    with tempfile.TemporaryDirectory(prefix="sakamoto-doh-ka-") as td:
        tmp = Path(td)
        trust = certificates(tmp)
        cert = tmp / "leaf.crt"
        key = tmp / "leaf.key"
        run_doh_keepalive(binary, trust, cert, key)
        run_doh_stale_retry(binary, trust, cert, key)
        run_dot_keepalive_gen_drain(binary, trust, cert, key)
        run_doh_smuggle(binary, trust, cert, key)
        run_doh_peek_unsolicited(binary, trust, cert, key)
        run_doh_max_requests_rotate(binary, trust, cert, key)
        run_udp_evicts_idle_tls(binary, trust, cert, key)
        run_doh_chunked_keepalive(binary, trust, cert, key)
        run_dot_stale_retry(binary, trust, cert, key)
        run_doh_vpn_authorize_keepalive(binary, trust, cert, key)
        run_bootstrap_proxy_keepalive(binary, trust, cert, key, "doh-bootstrap-proxy-keepalive", True)
        run_bootstrap_proxy_keepalive(binary, trust, cert, key, "dot-bootstrap-proxy-keepalive", False)
    print("product_dns_http_keepalive_test: PASS")


if __name__ == "__main__":
    main()
