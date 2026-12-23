"""Write the lab's files: certificates in sixteen directories of an image, in seven forms, and controls.

    python generate.py            # writes out/tree, out/image-app.tar, out/image-root.tar and manifest.json

Every key is derived from SEED and the certificate's name, signatures are deterministic (RFC 6979) and
dates and serial numbers are fixed, so two runs write the same bytes. PKCS#12 is the exception: its salts
are random, so the manifest gives no file digest for those files. The certificates inside are the same.

Private keys are written only into out/, which is not in git. They protect nothing.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import shutil
import tarfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography import __version__ as pyca_version
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12
from cryptography.x509.oid import NameOID

SEED = "planted/rootfs-certificates/1"
HERE = Path(__file__).resolve().parent
OUT = HERE / "out"
NOT_BEFORE = datetime(2026, 1, 1, tzinfo=timezone.utc)
NOT_AFTER = datetime(2036, 1, 1, tzinfo=timezone.utc)
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P12_PASSWORD = b"changeit"

# The group says which reader of cdxgen 13.11.0 covers the directory in a scan with -t rootfs, read from its
# source. It is there to make the result readable. It is not part of the expected answer, which is the same
# in every directory.
#   plugin       in the directory table of trustinspector's rootfs mode (the same table is in
#                lib/inventory/rootfsCerts.js)
#   application  in the list of directories that a rootfs scan also reads as source trees (getPkgPathList in
#                lib/managers/docker.js); for an image the list is longer and depends on WORKDIR
#   neither      in none of the two
PLACES = {
    "etc/ssl/certs": "plugin",
    "etc/pki/tls/certs": "plugin",
    "etc/nginx/tls": "plugin",
    "etc/letsencrypt/live/app": "plugin",
    "etc/kubernetes/pki": "plugin",
    "opt/app/certs": "application",
    "app/certs": "application",
    "home/app/certs": "application",
    "var/lib/app/certs": "application",
    "etc/tls": "neither",
    "etc/app": "neither",
    "etc/postgresql/ssl": "neither",
    "srv/app/certs": "neither",
    "data/certs": "neither",
    "usr/local/app/certs": "neither",
    "run/secrets/app": "neither",
}
FORMS = ["pem", "der", "bundle", "pkcs7", "pkcs12", "k8s-data", "k8s-stringdata"]
CONTROLS = ["key", "csr", "prose", "k8s-empty"]


def key_for(name: str) -> ec.EllipticCurvePrivateKey:
    digest = hashlib.sha256(f"{SEED}|{name}".encode()).digest()
    return ec.derive_private_key(int.from_bytes(digest, "big") % (P256_ORDER - 1) + 1, ec.SECP256R1())


def certificate(name: str) -> x509.Certificate:
    key = key_for(name)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    serial = int.from_bytes(hashlib.sha256(f"{SEED}|serial|{name}".encode()).digest()[:15], "big") + 1
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .sign(key, hashes.SHA256(), ecdsa_deterministic=True)
    )


def pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def secret(name: str, body: str) -> bytes:
    head = f"apiVersion: v1\nkind: Secret\nmetadata:\n  name: {name}\ntype: kubernetes.io/tls\n"
    return (head + body).encode()


def write_form(form: str, name: str) -> tuple[str, bytes, list[x509.Certificate]]:
    """The file's extension, its bytes and the certificates it holds."""
    cert = certificate(name)
    if form == "pem":
        return ".crt", pem(cert), [cert]
    if form == "der":
        return ".der", der(cert), [cert]
    if form == "bundle":
        second = certificate(name + "-second")
        return ".pem", pem(cert) + pem(second), [cert, second]
    if form == "pkcs7":
        return ".p7b", pkcs7.serialize_certificates([cert], serialization.Encoding.PEM), [cert]
    if form == "pkcs12":
        store = pkcs12.serialize_key_and_certificates(
            name.encode(), key_for(name), cert, None, serialization.BestAvailableEncryption(P12_PASSWORD)
        )
        return ".p12", store, [cert]
    if form == "k8s-data":
        return ".yaml", secret(name, f"data:\n  tls.crt: {base64.b64encode(pem(cert)).decode()}\n"), [cert]
    if form == "k8s-stringdata":
        block = "".join(f"    {line}\n" for line in pem(cert).decode().splitlines())
        return ".yaml", secret(name, f"stringData:\n  tls.crt: |\n{block}"), [cert]
    raise ValueError(form)


def write_control(control: str, name: str) -> tuple[str, bytes]:
    if control == "key":
        return ".key", key_for(name).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    if control == "csr":
        request = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .sign(key_for(name), hashes.SHA256(), ecdsa_deterministic=True)
        )
        return ".csr", request.public_bytes(serialization.Encoding.PEM)
    if control == "prose":
        return ".txt", b"Put the server certificate here. It starts with BEGIN CERTIFICATE and ends with END CERTIFICATE.\n"
    if control == "k8s-empty":
        return ".yaml", secret(name, 'data:\n  tls.crt: ""\n  tls.key: ""\n')
    raise ValueError(control)


def build(tree: Path) -> list[dict]:
    cases = []

    def put(place: str, kind: str, name: str, extension: str, content: bytes) -> dict:
        path = tree / place / f"{name}{extension}"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        case = {
            "file": f"out/tree/{place}/{name}{extension}",
            "axes": {"place": place, "form": kind},
            "group": PLACES[place],
        }
        if kind != "pkcs12":
            case["sha256"] = hashlib.sha256(content).hexdigest()
        cases.append(case)
        return case

    for place in PLACES:
        slug = place.replace("/", "-")
        for form in FORMS:
            name = f"{slug}-{form}"
            extension, content, certs = write_form(form, name)
            case = put(place, form, name, extension, content)
            case["expect"] = {"certificates": [hashlib.sha256(der(c)).hexdigest() for c in certs]}
        for control in CONTROLS:
            name = f"{slug}-{control}"
            extension, content = write_control(control, name)
            case = put(place, control, name, extension, content)
            case["control"] = True
            case["expect"] = {"certificates": [], "mustNot": ["a certificate at this file"]}
            if control == "key":
                case["expect"]["privateKey"] = True
    release = tree / "etc" / "os-release"
    release.write_text("ID=alpine\nVERSION_ID=3.22.0\n", encoding="utf-8")
    return cases


def image_archive(tree: Path, target: Path, working_dir: str) -> None:
    """The tree as a one-layer image, in the format of `docker save`. No container engine is needed."""

    def add(archive: tarfile.TarFile, name: str, content: bytes) -> None:
        info = tarfile.TarInfo(name)
        info.size = len(content)
        archive.addfile(info, io.BytesIO(content))

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as layer_tar:
        for path in sorted(tree.rglob("*")):
            info = tarfile.TarInfo(str(path.relative_to(tree)))
            if path.is_dir():
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                layer_tar.addfile(info)
            else:
                info.size = path.stat().st_size
                layer_tar.addfile(info, io.BytesIO(path.read_bytes()))
    layer = buffer.getvalue()
    digest = hashlib.sha256(layer).hexdigest()
    config = json.dumps({
        "architecture": "amd64",
        "os": "linux",
        "created": "2026-01-01T00:00:00Z",
        "config": {"WorkingDir": working_dir, "Env": ["PATH=/usr/bin"], "Cmd": ["/bin/true"]},
        "rootfs": {"type": "layers", "diff_ids": [f"sha256:{digest}"]},
        "history": [{"created": "2026-01-01T00:00:00Z", "created_by": "generate.py"}],
    }).encode()
    config_name = f"{hashlib.sha256(config).hexdigest()}.json"
    index = json.dumps([
        {"Config": config_name, "RepoTags": [f"lab/{target.stem}:1"], "Layers": [f"{digest}/layer.tar"]}
    ]).encode()
    with tarfile.open(target, "w") as archive:
        add(archive, config_name, config)
        add(archive, f"{digest}/layer.tar", layer)
        add(archive, "manifest.json", index)


def generate(out: Path = OUT) -> dict:
    shutil.rmtree(out, ignore_errors=True)
    tree = out / "tree"
    tree.mkdir(parents=True)
    cases = build(tree)
    image_archive(tree, out / "image-app.tar", "/app")
    image_archive(tree, out / "image-root.tar", "")
    return {
        "about": (
            "Certificates in an image: sixteen directories, seven forms, and controls that hold no certificate. "
            "expect.certificates lists the SHA-256 of the DER of every certificate in the file. A CBOM of the tree or "
            "of the image must not name any other there, and installing the trustinspector plugin must not take away "
            "one that is named without it. "
            "group says which reader of cdxgen 13.11.0 covers the directory in a rootfs scan and is not part of the "
            "expected answer. "
            "sha256 is the digest of the file; PKCS#12 files have none because their salts are random."
        ),
        "authors": [{"name": "Anastasia Bobeleva", "github": "bobeleva"}],
        "license": "Apache-2.0",
        "seed": SEED,
        "generator": {
            "command": "python generate.py",
            "sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "pyca/cryptography": pyca_version,
        },
        "oracles": [],
        "axes": {"place": list(PLACES), "form": FORMS + CONTROLS},
        "cases": cases,
    }


def main() -> None:
    argparse.ArgumentParser(description=__doc__.splitlines()[0]).parse_args()
    manifest = generate()
    path = HERE / "manifest.json"
    kept = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    if kept.get("cases") and [c["file"] for c in kept["cases"]] == [c["file"] for c in manifest["cases"]]:
        # what the oracle recorded is not the generator's to change
        manifest["oracles"] = kept.get("oracles", [])
        for case, before in zip(manifest["cases"], kept["cases"]):
            for field in ("oracle", "status", "issue"):
                if field in before:
                    case[field] = before[field]
    path.write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    held = sum(len(c["expect"]["certificates"]) for c in manifest["cases"])
    print(f"{len(manifest['cases'])} files, {held} certificates, {sum(1 for c in manifest['cases'] if c.get('control'))} controls")


if __name__ == "__main__":
    main()
