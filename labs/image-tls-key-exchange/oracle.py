"""Start the server of every image and ask it, on the wire, which key exchange it accepts.

    python generate.py && python images.py
    python oracle.py              # checks the answers against manifest.json
    python oracle.py --record     # also writes what each reader found into manifest.json

Two readers have to agree with the manifest about the server. `tlswire` sends one ClientHello per group and reads the
answer from the bytes. The other is OpenSSL's own client, version 3.5, which offers the server nothing but hybrid groups.
A server that is broken would refuse these too, so OpenSSL first completes a handshake with classical groups, and the TLS
version it gets has to be the newest one of the case.

curl and Python are clients, so there the lab listens: each program of the image that has one calls this machine, and
`tlswire` reads the groups from its ClientHello.

No reader shares code with cdxgen, and none looks at a file of the image.
"""

from __future__ import annotations

import argparse
import json
import re
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import generate
import images
import tlswire

HERE = Path(__file__).resolve().parent
OPENSSL = generate.BASES["nginx:1.30-trixie"]        # Debian 13 with its own `openssl`, nothing changed
HYBRID_ONLY = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"
CLASSICAL_ONLY = "X25519:P-256"
PROGRAMS = {
    "curl": "curl -sk --max-time 8 https://lab.test:{port}/",
    "python3": "python3 -c 'import socket, ssl; "
               'ssl._create_unverified_context().wrap_socket(socket.create_connection(("lab.test", {port}), 8))\'',
}


@contextmanager
def running(name: str, *options: str) -> Iterator[tuple[str, int]]:
    """The container and the local port of a case's server, once it answers in TLS. `options` go to `docker run`."""
    container = images.docker("run", "-d", "-p", "127.0.0.1::8443", *options, images.tag(name)).strip()
    try:
        port = int(images.docker("port", container, "8443/tcp").split()[0].rsplit(":", 1)[1])
        for _ in range(60):
            try:
                tlswire.accepts(lambda: connect(port), 0x001D)
                break
            except (OSError, EOFError):
                time.sleep(1)
        else:
            log = subprocess.run(["docker", "logs", container], capture_output=True, text=True, check=False)
            raise SystemExit(f"{name} does not answer\n{(log.stdout + log.stderr)[-2000:]}")
        yield container, port
    finally:
        images.docker("rm", "-f", container)


def connect(port: int) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", port), 10)
    sock.settimeout(10)
    return sock


def with_tlswire(container: str, port: int) -> dict:
    groups = [name for code, name in tlswire.GROUPS.items() if tlswire.accepts(lambda: connect(port), code)]
    return {"keyExchange": tlswire.key_exchange(groups), "groups": groups}


def s_client(container: str, *options: str) -> str:
    done = subprocess.run(
        ["docker", "run", "--rm", "--network", f"container:{container}", "--entrypoint", "openssl", OPENSSL,
         "s_client", "-connect", "127.0.0.1:8443", "-servername", "lab.test", *options],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False, timeout=60)
    return done.stdout + done.stderr


def with_openssl(container: str, port: int) -> dict:
    text = s_client(container, "-groups", CLASSICAL_ONLY)
    works = re.search(r"^New, (TLSv1\.\d), Cipher is \w", text, re.M)
    if not works:
        raise SystemExit(f"openssl s_client gets no handshake with {CLASSICAL_ONLY}\n{text[-2000:]}")
    text = s_client(container, "-tls1_3", "-groups", HYBRID_ONLY)
    group = re.search(r"Negotiated TLS1\.3 group: (\w+)", text)     # `<NULL>` when the server refused
    alert = re.search(r"SSL alert number (\d+)", text)
    if group:
        return {"keyExchange": generate.HYBRID, "newest": works[1], "group": group[1]}
    if alert and int(alert[1]) in tlswire.REFUSALS:
        return {"keyExchange": generate.CLASSICAL, "newest": works[1], "alert": int(alert[1])}
    raise SystemExit(f"openssl s_client says neither a group nor a refusal\n{text[-2000:]}")


READERS = {"tlswire": with_tlswire, "openssl": with_openssl}


def offers(name: str, program: str, command: str = "") -> list[str] | None:
    """The groups that a program of the image offers: None when the image has no such program, and an empty list when its
    call does not arrive here, as behind a firewall between containers and this machine."""
    with socket.create_server(("0.0.0.0", 0)) as listener:
        listener.settimeout(1)
        port = listener.getsockname()[1]
        line = (command or PROGRAMS[program]).format(port=port)
        client = subprocess.Popen(
            ["docker", "run", "--rm", "--add-host", "lab.test:host-gateway", "--entrypoint", "sh", images.tag(name), "-c",
             f"command -v {program} >/dev/null || exit 99; {line}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            while True:
                try:
                    sock, _ = listener.accept()
                except TimeoutError:
                    if client.poll() is None:
                        continue
                    return None if client.returncode == 99 else []
                with sock:
                    sock.settimeout(10)
                    groups = tlswire.offered(sock)
                    sock.sendall(b"\x15\x03\x03\x00\x02\x02\x28")       # refuse: the hello is all the lab wants
                return groups
        finally:
            client.wait(timeout=60)


def check(cases: list[dict]) -> tuple[dict[str, dict], list[str], list[str]]:
    """What the readers found per case, every disagreement with the manifest, and every client that was not heard."""
    found, problems, unheard = {}, [], []
    for case in cases:
        name, newest = Path(case["file"]).parent.name, case["axes"]["newest TLS"]
        with running(name) as (container, port):
            answers = {reader: {"server": ask(container, port)} for reader, ask in READERS.items()}
        groups, openssl = answers["tlswire"]["server"]["groups"], answers["openssl"]["server"]
        if openssl["newest"] != f"TLSv{newest}" or bool(groups) != (newest == "1.3"):
            problems.append(f"{name}: the newest TLS version is not {newest}, {answers}")
        for program in PROGRAMS:
            groups = offers(name, program)
            if groups:
                answers["tlswire"][program] = {"keyExchange": tlswire.key_exchange(groups), "groups": groups}
            elif groups is not None:
                unheard.append(f"{name}: the call of {program} did not arrive")
        found[case["file"]] = answers
        for reader, about in answers.items():
            for who, answer in about.items():
                expected = case["expect"]["server" if who == "server" else "clients"]
                if answer["keyExchange"] != expected:
                    problems.append(f"{name}: {reader} says {answer['keyExchange']} about {who}, expected {expected}")
    return found, problems, unheard


def versions() -> list[dict]:
    openssl = images.docker("run", "--rm", "--network", "none", "--entrypoint", "openssl", OPENSSL, "version").strip()
    return [
        {"name": "tlswire", "description": "tlswire.py of this lab: one ClientHello per group for a server, the ClientHello of a client"},
        {"name": "openssl", "version": openssl,
         "description": f"openssl s_client -groups {CLASSICAL_ONLY}, then -tls1_3 -groups {HYBRID_ONLY}, run from {OPENSSL}"},
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--record", action="store_true", help="write what each reader found into manifest.json")
    args = parser.parse_args()
    path = HERE / "manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    found, problems, unheard = check(manifest["cases"])
    clients = 0
    for file, answers in found.items():
        wire, openssl = answers["tlswire"], answers["openssl"]["server"]
        second = openssl["group"] if "group" in openssl else f"alert {openssl['alert']}"
        print(Path(file).parent.name)
        print(f"    server accepts {', '.join(wire['server']['groups']) or 'no TLS 1.3 group'} | openssl: {openssl['newest']}, {second}")
        for program in [who for who in wire if who != "server"]:
            print(f"    {program} offers {', '.join(wire[program]['groups'])}")
            clients += 1
    print(*problems, *unheard, f"{len(found)} servers asked by {' and '.join(READERS)}, {clients} clients heard, "
          f"{len(problems)} disagreement(s), {len(unheard)} not heard", sep="\n")
    if args.record and not problems and not unheard:
        manifest["oracles"] = versions()
        for case in manifest["cases"]:
            case["oracle"] = found[case["file"]]
        path.write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return 1 if problems or unheard else 0


if __name__ == "__main__":
    sys.exit(main())
