"""Write the lab's inputs: a Dockerfile per image, its server configuration and a certificate.

    python generate.py            # writes out/<case>/ and manifest.json

Three things can decide the key exchange of a program that uses the system's OpenSSL, and the first one set wins: a group
list of the program's own, the group list in `openssl.cnf`, which the library loads (RHEL and its relatives put their
crypto policy there), and the default of the library. A server's own list can stand in another file than the server. A list
in `openssl.cnf` with a name that OpenSSL does not know is no list: the library drops all of it, unless the name has a `?`
in front. Below TLS 1.3 there is no post-quantum group. `server_answer` and `client_answer` are this rule in code. The
manifest holds their answers, and the oracle proves every one on the wire.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import textwrap
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

SEED = "planted/image-tls-key-exchange/1"
HERE = Path(__file__).resolve().parent
OUT = HERE / "out"
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
CLASSICAL, HYBRID = "classical", "hybrid-pq"

# The images as their publishers' registries gave them on 25 December 2026.
BASES = json.loads((HERE / "bases.json").read_text(encoding="utf-8"))

# A group list in the words of each configuration language.
LISTS = {
    "nginx": {CLASSICAL: "ssl_ecdh_curve X25519:prime256v1;", HYBRID: "ssl_ecdh_curve X25519MLKEM768:X25519;"},
    "httpd": {CLASSICAL: "SSLOpenSSLConfCmd Groups X25519:P-256", HYBRID: "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519"},
    "haproxy": {CLASSICAL: "ssl-default-bind-curves X25519:P-256", HYBRID: "ssl-default-bind-curves X25519MLKEM768:X25519"},
}
VERSIONS = {
    "nginx": {"1.3": "ssl_protocols TLSv1.2 TLSv1.3;", "1.2": "ssl_protocols TLSv1.2;"},
    "httpd": {"1.3": "SSLProtocol -all +TLSv1.2 +TLSv1.3", "1.2": "SSLProtocol -all +TLSv1.2"},
    "haproxy": {"1.3": "ssl-default-bind-options ssl-min-ver TLSv1.2", "1.2": "ssl-default-bind-options ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.2"},
}
NGINX_SERVER = """\
server {{
    listen 8443 ssl;
    server_name lab.test;
    ssl_certificate /etc/lab/server.pem;
    ssl_certificate_key /etc/lab/server.pem;
    {versions}
    {groups}
}}
"""
NGINX = """\
pid /tmp/nginx.pid;
events {{}}
http {{
%s}}
"""
SERVERS = {
    "nginx": ("/etc/nginx/nginx.conf", NGINX % textwrap.indent(NGINX_SERVER, "    "), 'ENTRYPOINT ["nginx", "-g", "daemon off;"]'),
    "httpd": ("/etc/httpd/conf.d/ssl.conf", """\
Listen 8443
<VirtualHost *:8443>
    ServerName lab.test
    SSLEngine on
    SSLCertificateFile /etc/lab/server.pem
    SSLCertificateKeyFile /etc/lab/server.pem
    {versions}
    {groups}
</VirtualHost>
""", 'ENTRYPOINT ["sh", "-c", "mkdir -p /run/httpd && exec httpd -DFOREGROUND"]'),
    "haproxy": ("/etc/haproxy/haproxy.cfg", """\
global
    maxconn 100
    {versions}
    {groups}
defaults
    mode http
    timeout connect 5s
    timeout client 5s
    timeout server 5s
frontend lab
    bind :8443 ssl crt /etc/lab/server.pem
    http-request return status 200
""", 'ENTRYPOINT ["haproxy", "-f", "/etc/haproxy/haproxy.cfg"]'),
}
# The list in another file than the server: in the `http` block of nginx, whose server moves to a file of its own, and
# server-wide for Apache.
NGINX_SITE = "/etc/nginx/conf.d/lab.conf"
ELSEWHERE = {
    "nginx": {"/etc/nginx/nginx.conf": NGINX % f"    {{groups}}\n    include {NGINX_SITE};\n", NGINX_SITE: NGINX_SERVER},
    "httpd": {"/etc/httpd/conf.d/groups.conf": "{groups}\n"},
}
OPENSSL_CNF = """\
openssl_conf = default_conf
[default_conf]
ssl_conf = ssl_sect
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
Groups = {groups}
"""


@dataclass(frozen=True)
class Case:
    name: str
    base: str
    server: str
    library: str                  # the OpenSSL line the image's distribution ships: 3.0 or 3.5
    own: str = ""                 # the list in the server's configuration
    elsewhere: bool = False       # this list stands in another file, and the server takes it over
    system: str = ""              # the list in the OpenSSL configuration file
    system_from: str = ""         # who wrote that list
    versions: str = "1.3"         # the newest TLS version the server's configuration allows
    install: str = ""             # what `RUN` adds; this is the step that needs a package repository
    published: str = ""           # the image's own server is used, and this command starts it
    files: tuple[tuple[str, str], ...] = ()
    control: bool = False         # the same server where the other answer is true, or where something else decides


APT = "apt-get -qq update && apt-get -qq -y install --no-install-recommends haproxy"
DEFAULT_POLICY = "crypto policy DEFAULT"
WITHOUT_PQ = {"library": "3.5", "system": CLASSICAL, "system_from": DEFAULT_POLICY}     # RHEL 9 and Amazon Linux 2023
WITH_PQ = {"library": "3.5", "system": HYBRID, "system_from": DEFAULT_POLICY}           # RHEL 10
CASES = [
    # Red Hat's Apache images, exactly as published: they come with a TLS server.
    Case("ubi9-httpd", "ubi9/httpd-24", "httpd", **WITHOUT_PQ, published="run-httpd"),
    Case("ubi10-httpd", "ubi10/httpd-24", "httpd", **WITH_PQ, published="run-httpd", control=True),
    # A TLS server without a group list: the distribution's policy or the library decides.
    Case("ubi9-nginx", "ubi9/nginx-126", "nginx", **WITHOUT_PQ),
    Case("ubi10-nginx", "ubi10/nginx-126", "nginx", **WITH_PQ, control=True),
    Case("al2023-nginx", "amazonlinux:2023", "nginx", **WITHOUT_PQ, install="dnf -y -q install nginx"),
    Case("al2023-httpd", "amazonlinux:2023", "httpd", **WITHOUT_PQ, install="dnf -y -q install httpd mod_ssl"),
    Case("debian13-nginx", "nginx:1.30-trixie", "nginx", "3.5", control=True),
    Case("debian12-nginx", "nginx:1.28.0-bookworm", "nginx", "3.0", control=True),
    Case("alpine-nginx", "nginx:1.30-alpine", "nginx", "3.5", control=True),
    # The same with one thing changed.
    Case("ubi9-nginx-policy-pq", "ubi9/nginx-126", "nginx", "3.5", system=HYBRID, system_from="crypto policy DEFAULT:PQ",
         install="dnf -y -q install crypto-policies-scripts && update-crypto-policies --set DEFAULT:PQ", control=True),
    Case("ubi9-nginx-own-hybrid", "ubi9/nginx-126", "nginx", **WITHOUT_PQ, own=HYBRID, control=True),
    Case("ubi9-httpd-own-hybrid", "ubi9/httpd-24", "httpd", **WITHOUT_PQ, own=HYBRID, control=True),
    Case("debian13-nginx-own-classical", "nginx:1.30-trixie", "nginx", "3.5", own=CLASSICAL, control=True),
    Case("debian13-nginx-openssl-cnf", "nginx:1.30-trixie", "nginx", "3.5", system=CLASSICAL, system_from="written by this lab",
         files=(("/etc/ssl/openssl.cnf", OPENSSL_CNF.format(groups="X25519:P-256")),)),
    # The same file with a typing error: OpenSSL knows P-256 and not P256, and drops the list.
    Case("debian13-nginx-cnf-typo", "nginx:1.30-trixie", "nginx", "3.5",
         files=(("/etc/ssl/openssl.cnf", OPENSSL_CNF.format(groups="X25519:P256")),), control=True),
    Case("debian13-nginx-tls12", "nginx:1.30-trixie", "nginx", "3.5", versions="1.2", control=True),
    # The server's list stands in another file.
    Case("debian13-nginx-http-classical", "nginx:1.30-trixie", "nginx", "3.5", own=CLASSICAL, elsewhere=True),
    Case("ubi9-nginx-http-hybrid", "ubi9/nginx-126", "nginx", **WITHOUT_PQ, own=HYBRID, elsewhere=True, control=True),
    Case("ubi10-httpd-file-classical", "ubi10/httpd-24", "httpd", **WITH_PQ, own=CLASSICAL, elsewhere=True, published="run-httpd"),
    Case("ubi9-httpd-file-hybrid", "ubi9/httpd-24", "httpd", **WITHOUT_PQ, own=HYBRID, elsewhere=True, published="run-httpd",
         control=True),
    # HAProxy from the distributions' own packages.
    Case("debian12-haproxy", "debian:12", "haproxy", "3.0", install=APT, control=True),
    Case("debian13-haproxy", "debian:13", "haproxy", "3.5", install=APT),
    Case("ubuntu2604-haproxy", "ubuntu:26.04", "haproxy", "3.5", install=APT),
    Case("alpine-haproxy", "alpine:3.24", "haproxy", "3.5", install="apk add -q haproxy"),
    Case("almalinux10-haproxy", "almalinux:10", "haproxy", **WITH_PQ, install="dnf -y -q install haproxy"),
    Case("almalinux9-haproxy", "almalinux:9", "haproxy", **WITHOUT_PQ, install="dnf -y -q install haproxy", control=True),
]


def client_answer(case: Case) -> str:
    """The key exchange of a program without settings of its own, such as curl or Python."""
    return case.system or (HYBRID if case.library == "3.5" else CLASSICAL)


def server_answer(case: Case) -> tuple[str, str]:
    """The key exchange of the server, and what decides it."""
    if case.versions == "1.2":
        return CLASSICAL, "no TLS 1.3"
    if case.own:
        return case.own, "another file of the server's configuration" if case.elsewhere else "the server's configuration"
    return client_answer(case), f"openssl.cnf, {case.system_from}" if case.system else f"the default of OpenSSL {case.library}"


def server_pem() -> bytes:
    """A self-signed certificate and its key. The key comes from SEED, so every run writes the same bytes."""
    def number(what: str) -> int:
        return int.from_bytes(hashlib.sha256(f"{SEED}|{what}".encode()).digest(), "big")

    key = ec.derive_private_key(number("key") % (P256_ORDER - 1) + 1, ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab.test")])
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(number("serial") >> 100)
        .not_valid_before(datetime(2026, 1, 1, tzinfo=timezone.utc)).not_valid_after(datetime(2036, 1, 1, tzinfo=timezone.utc))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("lab.test")]), critical=False)
        .sign(key, hashes.SHA256(), ecdsa_deterministic=True)
    )
    return certificate.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def filled(template: str, server: str, versions: str = "1.3", own: str = "") -> str:
    text = template.format(versions=VERSIONS[server][versions], groups=LISTS[server].get(own, ""))
    return "".join(line for line in text.splitlines(keepends=True) if line.strip())


def configuration(server: str, versions: str = "1.3", own: str = "") -> str:
    return filled(SERVERS[server][1], server, versions, own)


def files_of(case: Case) -> dict[str, str]:
    """What the image gets on top of its base: path and text."""
    if case.elsewhere:
        own = {path: filled(text, case.server, case.versions, "" if path == NGINX_SITE else case.own)
               for path, text in ELSEWHERE[case.server].items()}
    else:
        own = {} if case.published else {SERVERS[case.server][0]: configuration(case.server, case.versions, case.own)}
    return {**own, **dict(case.files)}


def write(case: Case) -> dict:
    """Write one build context and return the case's entry for the manifest."""
    directory = OUT / case.name
    directory.mkdir(parents=True)
    path, _, entrypoint = SERVERS[case.server]
    lines = [f"FROM {BASES[case.base]}"]
    if not case.published:
        lines += ["USER 0", *([f"RUN {case.install}"] if case.install else []), "COPY server.pem /etc/lab/server.pem"]
        (directory / "server.pem").write_bytes(server_pem())
    for target, text in files_of(case).items():
        name = Path(target).name
        (directory / name).write_text(text, encoding="utf-8")
        lines.append(f"COPY {name} {target}")
    lines += [f'CMD ["{case.published}"]'] if case.published else [entrypoint, "CMD []"]
    (directory / "Dockerfile").write_text("\n".join(lines) + "\n", encoding="utf-8")

    server, decides = server_answer(case)
    # cdxgen states a server's key exchange on the component of its configuration file. For the lab's HAProxy it states
    # only the default of the package, so that counts as long as haproxy.cfg states nothing.
    if case.elsewhere and case.server == "nginx":
        path = NGINX_SITE
    where, name = ("haproxy", "defaultKeyExchange") if case.server == "haproxy" else (path, "effectiveKeyExchange")
    return {
        "file": f"out/{case.name}/image.tar",
        "axes": {
            "image": case.base,
            "server": case.server,
            "OpenSSL": case.library,
            "server's list": f"{case.own or 'none'}{', in another file' if case.elsewhere else ''}",
            "openssl.cnf": case.system or "none",
            "newest TLS": case.versions,
        },
        **({"control": True} if case.control else {}),
        "decides": decides,
        "expect": {
            "server": server,
            "statedOn": where,
            "clients": client_answer(case),
            "mustNot": [f"cdx:crypto:tls:{name}={HYBRID if server == CLASSICAL else CLASSICAL} on {where}"
                        + (", unless haproxy.cfg states an effectiveKeyExchange" if where == "haproxy" else "")],
        },
    }


def generate() -> dict:
    shutil.rmtree(OUT, ignore_errors=True)
    cases = [write(case) for case in CASES]
    return {
        "about": "Does the BOM of a container image state the key exchange that its TLS server uses? Each case is an image with one "
                 "server. expect.server is what the server accepts on the wire: hybrid-pq when it accepts at least one group that "
                 "joins ML-KEM with an elliptic curve, classical when it accepts none. expect.statedOn names the component that "
                 "states it in the BOM: the server's configuration file, or the haproxy package as long as haproxy.cfg states "
                 "nothing. expect.clients is what curl and Python offer, where the image has them, for information.",
        "authors": [{"name": "Anastasia Bobeleva", "github": "bobeleva"}],
        "license": "Apache-2.0",
        "seed": SEED,
        "generator": {"command": "python generate.py"},
        "axes": {key: sorted({case["axes"][key] for case in cases}) for key in cases[0]["axes"]},
        "cases": cases,
    }


def main() -> None:
    path = HERE / "manifest.json"
    manifest = generate()
    if path.exists():                                   # keep what the oracle recorded
        before = json.loads(path.read_text(encoding="utf-8"))
        recorded = {case["file"]: case for case in before["cases"]}
        manifest = {**manifest, **({"oracles": before["oracles"]} if "oracles" in before else {})}
        for case in manifest["cases"]:
            old = recorded.get(case["file"], {})
            case.update({key: old[key] for key in ("oracle", "status", "issue") if key in old})
    path.write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(manifest['cases'])} cases in {OUT}")


if __name__ == "__main__":
    main()
