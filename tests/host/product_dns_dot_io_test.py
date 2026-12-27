#!/usr/bin/env python3
"""Independent OpenSSL peers verify the real nonblocking Adapter IO boundary."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import select
import socket
import ssl
import struct
import subprocess
import tempfile
import time


def run(argv, **options):
    return subprocess.run(["rtk", "proxy", *map(str, argv)], check=True, **options)


def certificates(directory):
    directory.mkdir(exist_ok=True)
    base = ("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=dot.test\n[ext]\n"
            "subjectAltName={san}\nbasicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
    (directory / "leaf.conf").write_text(base.format(san="DNS:dot.test,IP:127.0.0.1,IP:::1"))
    with (directory / "certificate-commands.log").open("wb") as log:
        commands = [
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2",
             "-subj", "/CN=S322 isolated offline fixture CA", "-keyout", directory / "ca.key", "-out", directory / "ca.crt"],
            ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-config", directory / "leaf.conf",
             "-keyout", directory / "leaf.key", "-out", directory / "leaf.csr"],
        ]
        for command in commands: run(command, stdout=log, stderr=log)
        for kind, san in (("leaf", "DNS:dot.test,IP:127.0.0.1,IP:::1"),
                          ("numeric-dns", "DNS:127.0.0.1"), ("uri", "URI:https://dot.test")):
            config = directory / (kind + ".conf"); config.write_text(base.format(san=san))
            run(["openssl", "x509", "-req", "-in", directory / "leaf.csr", "-CA", directory / "ca.crt",
                 "-CAkey", directory / "ca.key", "-CAserial", directory / "ca.srl", "-CAcreateserial",
                 "-days", "2", "-sha256", "-extfile", config, "-extensions", "ext", "-out", directory / (kind + ".crt")], stdout=log, stderr=log)
        (directory / "database").write_text(""); (directory / "serial").write_text("1000\n")
        (directory / "issued").mkdir()
        ca_config = directory / "ca.conf"
        ca_config.write_text("[ca]\ndefault_ca=fixture\n[fixture]\ndatabase=" + str(directory / "database")
            + "\nnew_certs_dir=" + str(directory / "issued") + "\nserial=" + str(directory / "serial")
            + "\ncertificate=" + str(directory / "ca.crt") + "\nprivate_key=" + str(directory / "ca.key")
            + "\ndefault_md=sha256\npolicy=policy\nx509_extensions=ext\n[policy]\ncommonName=supplied\n[ext]\n"
              "subjectAltName=DNS:dot.test\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
        run(["openssl", "ca", "-batch", "-config", ca_config, "-in", directory / "leaf.csr", "-out", directory / "expired.crt",
             "-startdate", "20200101000000Z", "-enddate", "20210101000000Z"], stdout=log, stderr=log)
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2",
             "-subj", "/CN=S322 untrusted offline fixture CA", "-keyout", directory / "other.key", "-out", directory / "other.crt"], stdout=log, stderr=log)
    trust = directory / "trust"; trust.mkdir()
    (trust / "ca.crt").write_bytes((directory / "ca.crt").read_bytes())
    # C-P0-08: PEM CA bundle containing an unsupported Ed25519 cert before the valid RSA CA
    # must skip the unsupported cert and still succeed with >= 1 valid trust anchor.
    with (directory / "openssl.log").open("ab") as log:
        run(["openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "2",
             "-subj", "/CN=S322 unsupported Ed25519 CA",
             "-keyout", directory / "ed25519.key", "-out", directory / "ed25519.crt"],
            stdout=log, stderr=log)
        run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-nodes", "-days", "2", "-subj", "/CN=S322 small ECDSA CA",
             "-keyout", directory / "ecdsa.key", "-out", directory / "ecdsa.crt"],
            stdout=log, stderr=log)
    mixed_trust = directory / "mixed-trust"; mixed_trust.mkdir()
    (mixed_trust / "ca-bundle.crt").write_bytes(
        (directory / "ed25519.crt").read_bytes() + (directory / "ca.crt").read_bytes()
    )
    # M-P1-1: 1537 small ECDSA certs in a single PEM bundle MUST fail-closed on capacity
    # even when skip_unsupported_pem=1 (never silently swallowed as success).
    over_ecdsa = directory / "over-capacity-ecdsa"; over_ecdsa.mkdir()
    (over_ecdsa / "ca-bundle.crt").write_bytes((directory / "ecdsa.crt").read_bytes() * 1537)
    # R2-P1-3: Trust directory whose combined file sizes exceed 2 MiB (e.g. 1.5 MiB + 1.0 MiB)
    # MUST fail-closed (never silently skip the second file and succeed with a partial store).
    over_dir_bytes = directory / "over-dir-bytes"; over_dir_bytes.mkdir()
    ca_bytes = (directory / "ca.crt").read_bytes()
    (over_dir_bytes / "01-a.crt").write_bytes(ca_bytes + b"\n" + b"#" * (1500 * 1024 - len(ca_bytes) - 1))
    (over_dir_bytes / "02-b.crt").write_bytes(ca_bytes + b"\n" + b"#" * (1000 * 1024 - len(ca_bytes) - 1))
    # R2-P1-3: Single file of EXACTLY 2 MiB (2*1024*1024 bytes) MUST succeed (no off-by-one rejection).
    exact_2mib = directory / "exact-2mib"; exact_2mib.mkdir()
    (exact_2mib / "ca-exact.crt").write_bytes(ca_bytes + b"\n" + b"#" * (2 * 1024 * 1024 - len(ca_bytes) - 1))
    for kind in ("empty", "other", "over-capacity"):
        folder = directory / kind; folder.mkdir()
        if kind == "other": (folder / "ca.crt").write_bytes((directory / "other.crt").read_bytes())
        if kind == "over-capacity":
            for index in range(1537): (folder / str(index)).write_bytes((directory / "ca.crt").read_bytes())
    return trust


def read_exact(stream, size):
    result = bytearray()
    while len(result) < size:
        piece = stream.recv(size - len(result))
        if not piece: raise EOFError("closed during framed DNS")
        result.extend(piece)
    return result


def run_client(command, timeout, listener, rows, peer, bootstrap=None):
    """Keep accepting through client exit, including connections queued at exit."""
    def serve():
        listener.setblocking(False)
        while True:
            ready, _, _ = select.select([listener, finished], [], [])
            # Always check the queue, even when only the finish signal woke us.
            try:
                raw, _ = listener.accept()
            except BlockingIOError:
                if finished in ready:
                    return
                continue
            with raw:
                rows.append(dict(kind="connected", accepted_us=time.monotonic_ns() // 1000))
                raw.settimeout(3)
                peer(raw, finished)

    finished, signal = socket.socketpair()
    with listener, finished, signal, ThreadPoolExecutor(max_workers=2) as workers:
        resolving = workers.submit(bootstrap) if bootstrap else None
        serving = workers.submit(serve)
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
        finally:
            signal.shutdown(socket.SHUT_WR)
        serving.result()
        if resolving:
            resolving.result()
    terminal = dict(peer_terminal=serving.done())
    if resolving:
        terminal["bootstrap_terminal"] = resolving.done()
    return result, terminal


def bootstrap_reply(query, mode):
    assert query[12:-4] == b"\x03dot\x04test\x00" and query[-2:] == b"\x00\x01", query.hex()
    qtype = int.from_bytes(query[-4:-2], "big")
    assert qtype in (1, 28)
    records = b""
    if mode == 5 and qtype == 28:
        records = b"\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00\x3c\x00\x10" + socket.inet_pton(socket.AF_INET6, "::1")
    elif mode != 5 and qtype == 1:
        if mode == 7:
            alias = b"\x03alt\x04test\x00"
            records = b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x3c" + struct.pack("!H", len(alias)) + alias
            records += alias + b"\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x7f\x00\x00\x01"
        else:
            for address in (("127.0.0.2", "127.0.0.1") if mode == 10 else ("127.0.0.1",)):
                records += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(address)
    count = 2 if mode in (7, 10) and records else int(bool(records))
    return query[:2] + struct.pack("!5H", 0x8180, 1, count, 0, 0) + query[12:] + records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path); parser.add_argument("--output", type=Path)
    parser.add_argument("--case", choices=("all", "addresses"), default="all")
    args = parser.parse_args()
    output = (args.output or Path(tempfile.mkdtemp(prefix="s322-dot-io-"))).resolve()
    output.mkdir(exist_ok=True); certificates(output)
    cases = []
    scenarios = [(4,"dot.test",0,"leaf","trust"),(6,"dot.test",0,"leaf","trust"),
        (4,"wrong.test",1,"leaf","trust"),(6,"::1",0,"leaf","trust"),(4,"127.0.0.1",0,"leaf","trust"),
        (4,"dot.test",2,"leaf","trust"),(4,"dot.test",4,"leaf","trust"),
        (6,"dot.test",5,"leaf","trust"),(4,"dot.test",6,"leaf","trust"),
        (4,"dot.test",7,"leaf","trust"),(4,"dot.test",9,"leaf","trust"),
        (4,"dot.test",8,"leaf","trust"),(4,"dot.test",11,"leaf","trust"),(4,"dot.test",12,"leaf","trust"),
        (4,"127.0.0.1",1,"numeric-dns","trust"),(4,"dot.test",1,"uri","trust"),
        (4,"dot.test",1,"expired","trust"),(4,"dot.test",1,"leaf","other"),
        (4,"dot.test",3,"leaf","empty"),(4,"dot.test",3,"leaf","over-capacity"),
        (4,"dot.test",3,"leaf","over-capacity-ecdsa"),
        (4,"dot.test",3,"leaf","over-dir-bytes"),
        (4,"dot.test",0,"leaf","exact-2mib"),
        (4,"dot.test",13,"leaf","trust"),(4,"dot.test",14,"leaf","trust"),
        (4,"dot.test",15,"leaf","trust"),(4,"dot.test",16,"leaf","trust"),
        (4,"dot.test",17,"leaf","trust"),(4,"dot.test",0,"leaf","mixed-trust"),
        (4,"dot.test",10,"leaf","trust")]
    if args.case == "addresses": scenarios = [scenarios[-1]]

    def run_case(scenario):
        family, identity, mode, certificate, anchors = scenario
        rows, original_rows = [], []
        sni_observed = []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(output / (certificate + ".crt"), output / "leaf.key")
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        def on_sni(sock, server_name, ctx):
            sni_observed.append(server_name)
        context.sni_callback = on_sni
        listener = socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6)
        listener.bind(("127.0.0.1" if family == 4 else "::1", 0)); listener.listen(8)

        def peer(raw, finished):
            try:
                if mode == 8:
                    data = raw.recv(4096)
                    assert b"\x07example\x03com" not in data
                    rows.append(dict(kind="handshake-held", bytes=len(data)))
                    while raw.recv(4096): pass
                    return
                with context.wrap_socket(raw, server_side=True) as stream:
                    rows.append(dict(kind="authenticated", version=stream.version()))
                    size = int.from_bytes(read_exact(stream, 2), "big")
                    message = read_exact(stream, size)
                    rows.append(dict(kind="dns", wire=message.hex()))
                    message[2:4] = b"\x81\x80"; framed = struct.pack("!H", len(message)) + message
                    for offset in range(0, len(framed), 3): stream.sendall(framed[offset:offset+3])
            except (ConnectionError, ssl.SSLError, EOFError) as error:
                # Certificate rejection, cancellation and RNG failure can close TLS early.
                if mode not in (1, 8, 11, 12):
                    raise
                rows.append(dict(kind="closed", error=str(error)))

        # The UDP ephemeral port number must also be free for TCP; retry the pair
        # instead of failing when another process or TIME_WAIT holds the TCP side.
        for _ in range(50):
            original = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            original.bind(("127.0.0.1", 0)); original_port = original.getsockname()[1]
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                tcp.bind(("127.0.0.1", original_port)); break
            except OSError:
                tcp.close(); original.close()
        else:
            raise RuntimeError("no free UDP/TCP port pair")
        original.settimeout(3.5); tcp.listen(1); tcp.settimeout(3.5)

        def original_dns():
            try:
                query, client = original.recvfrom(512); original_rows.append(dict(transport="udp", wire=query.hex(),received_us=time.monotonic_ns()//1000))
                if mode == 16:
                    retry, again = original.recvfrom(512)
                    original_rows.append(dict(transport="udp",wire=retry.hex(),received_us=time.monotonic_ns()//1000))
                    assert retry == query and again == client
                    return
                if mode in (13,14,15):
                    reply = bytearray(bootstrap_reply(query,mode))
                    if mode==13:
                        reply[0]^=1;original.sendto(reply,client)
                    elif mode==14:
                        reply[13]=ord('x');original.sendto(reply,client);return
                    else:
                        reply=query[:2]+struct.pack("!5H",0x8180,1,1,0,0)+query[12:]+b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x02\xc0\x0c"
                        original.sendto(reply,client);return
                if mode == 6:
                    original.sendto(query[:2] + struct.pack("!5H", 0x8380, 1, 0, 0, 0) + query[12:], client)
                    stream, _ = tcp.accept()
                    with stream:
                        stream.settimeout(3)
                        full = read_exact(stream, int.from_bytes(read_exact(stream, 2), "big"))
                        assert full == query; original_rows.append(dict(transport="tcp", wire=full.hex()))
                        reply = bootstrap_reply(full, mode); framed = struct.pack("!H", len(reply)) + reply
                        for at in range(0, len(framed), 2): stream.sendall(framed[at:at+2])
                else:
                    original.sendto(bootstrap_reply(query, mode), client)
                    if mode == 5:
                        query, client = original.recvfrom(512)
                        original_rows.append(dict(transport="udp", wire=query.hex(),received_us=time.monotonic_ns()//1000))
                        assert query[-4:-2] == b"\x00\x1c"
                        original.sendto(bootstrap_reply(query, mode), client)
            finally: original.close(); tcp.close()

        bootstrap_mode = mode in (4,5,6,7,9,10,13,14,15,16)
        if not bootstrap_mode: original.close(); tcp.close()
        command = ["rtk", "proxy", str(args.binary.resolve()), str(family), str(listener.getsockname()[1]),
                   identity, str(output / anchors), str(mode)]
        if bootstrap_mode: command.append(str(original_port))
        result, terminal = run_client(command, 5, listener, rows, peer, original_dns if bootstrap_mode else None)
        accepted = sum(row["kind"] == "connected" for row in rows)
        case = dict(family=family,identity=identity,mode=mode,certificate=certificate,anchors=anchors,
            exit=result.returncode,stdout=result.stdout,stderr=result.stderr,peer=rows,accepted=accepted,
            sni=sni_observed,**terminal)
        if bootstrap_mode: case.update(original_dns=original_rows)
        return case

    # Mode 16 must wait out the real client deadline after the retry. Overlap
    # only that wait, using its own sockets; publish results in the original order.
    with ThreadPoolExecutor(max_workers=1) as pool:
        retry = {s: pool.submit(run_case, s) for s in scenarios if s[2] == 16}
        for scenario in scenarios:
            case = retry[scenario].result() if scenario in retry else run_case(scenario)
            cases.append(case)
            (output / "result.json").write_text(json.dumps(cases, indent=2) + "\n")
            print(json.dumps(case), flush=True)
            verify_case(case)


def verify_case(case):
    mode, rows, accepted = case["mode"], case["peer"], case["accepted"]
    assert case["exit"] == 0 and case["peer_terminal"], case
    # Two invalid trust stores, bad bootstrap question/alias, retry expiry,
    # and authorization expiry must not even reach the TLS listener.
    if mode in (3, 14, 15, 16, 17):
        assert accepted == 0 and not rows, case
    expected_dns = 0 if mode in (1, 3, 8, 11, 12, 14, 15, 16, 17) else 1
    assert sum(row["kind"] == "dns" for row in rows) == expected_dns, case
    # C-P1-06: RFC 6066 compliance — literal IPv4/IPv6 DoT endpoints must NOT emit SNI.
    if mode == 0 and case.get("sni"):
        if case["identity"] in ("127.0.0.1", "::1"):
            assert all(name is None for name in case["sni"]), case
        else:
            assert all(name == case["identity"] for name in case["sni"]), case
    if "original_dns" in case:
        assert case["bootstrap_terminal"] and not any("error" in row for row in case["original_dns"]), case
    if mode in (2, 9):
        grants = [int(line.partition("=")[2]) for line in case["stdout"].splitlines()
                  if line.startswith("authorization_grant_us=")]
        assert len(grants) == (2 if mode == 9 else 1), case
        assert next(row["accepted_us"] for row in rows if row["kind"] == "connected") >= grants[-1], case
        if mode == 9:
            assert case["original_dns"][0]["received_us"] >= grants[0], case


if __name__ == "__main__": main()
