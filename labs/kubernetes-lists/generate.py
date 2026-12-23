"""Write the lab's files: kubernetes.io/tls Secrets, on their own and inside lists, and controls.

    python generate.py            # writes out/tree and manifest.json

Every key is derived from SEED and the Secret's name, signatures are deterministic (RFC 6979), and dates and
serial numbers are fixed, so two runs write the same bytes. The YAML is written by the function below and not
by a YAML library, because the oracle reads the files with one.

Private keys are written only into out/, which is not in git. They protect nothing.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

from cryptography import __version__ as pyca_version
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

SEED = "planted/kubernetes-lists/1"
HERE = Path(__file__).resolve().parent
OUT = HERE / "out"
# a directory where both a directory scan and a rootfs scan of cdxgen read Kubernetes manifests
PLACE = "srv/manifests"
NOT_BEFORE = datetime(2026, 1, 1, tzinfo=timezone.utc)
NOT_AFTER = datetime(2036, 1, 1, tzinfo=timezone.utc)
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

# how the Secrets are put into the file: the number of Secrets, and what it is
WRAPPERS = {
    "document": (1, "one Secret, nothing around it"),
    "documents": (2, "two Secrets, separated by `---`"),
    "list-one": (1, "`kind: List` with one Secret"),
    "list-mixed": (2, "`kind: List` with a ConfigMap, a Secret, an Opaque Secret and a second Secret"),
    "documents-list": (2, "a ConfigMap, then `---`, then a `kind: List` with two Secrets"),
    "secretlist": (2, "`kind: SecretList`, each item with its own kind"),
    "secretlist-bare": (2, "`kind: SecretList`, items without kind, as the API server returns them"),
}
PLAIN = ("document", "documents")
ENTRIES = {
    "data": "`tls.crt` in `data`",
    "stringdata": "`tls.crt` in `stringData`",
    "ca": "`tls.crt` and `ca.crt` in `data`",
    "applied": "`tls.crt` in `data`, and the whole Secret again in the annotation that `kubectl apply` leaves",
}
CONTROLS = {
    "empty": "a TLS Secret with an empty `tls.crt`",
    "request": "a TLS Secret with a certificate request in `tls.crt`",
    "prose": "a ConfigMap with a text that mentions the Secret type and a certificate",
    "no-items": "a list whose `items` is null",
}
SYNTAXES = ("block", "json")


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


def pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def key_pem(name: str) -> str:
    return key_for(name).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


def request_pem(name: str) -> str:
    request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .sign(key_for(name), hashes.SHA256(), ecdsa_deterministic=True)
    )
    return request.public_bytes(serialization.Encoding.PEM).decode()


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


# --- the objects -------------------------------------------------------------------------------------------


def meta(name: str) -> dict:
    return {"name": name, "namespace": "default"}


def secret(name: str, body: dict) -> dict:
    return {"apiVersion": "v1", "kind": "Secret", "metadata": meta(name), "type": "kubernetes.io/tls", **body}


def config_map(name: str, text: str) -> dict:
    return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta(name), "data": {"notes": text}}


def tls_secret(entry: str, name: str) -> tuple[dict, list[dict]]:
    """A Secret and the certificates it holds."""
    leaf = certificate(name)
    held = [(leaf, "data.tls.crt")]
    body = {"data": {"tls.crt": b64(pem(leaf)), "tls.key": b64(key_pem(name))}}
    if entry == "stringdata":
        held = [(leaf, "stringData.tls.crt")]
        body = {"stringData": {"tls.crt": pem(leaf), "tls.key": key_pem(name)}}
    elif entry == "ca":
        root = certificate(f"{name}-ca")
        held.append((root, "data.ca.crt"))
        body["data"] = {"ca.crt": b64(pem(root)), **body["data"]}
    made = secret(name, body)
    if entry == "applied":
        copy = json.dumps(made, separators=(",", ":")) + "\n"
        made["metadata"] = {"annotations": {"kubectl.kubernetes.io/last-applied-configuration": copy}, **meta(name)}
    return made, [
        {"sha256": hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest(), "secret": name, "entry": at}
        for c, at in held
    ]


def control_object(control: str, name: str) -> dict:
    if control == "empty":
        return secret(name, {"data": {"tls.crt": "", "tls.key": ""}})
    if control == "request":
        return secret(name, {"data": {"tls.crt": b64(request_pem(name)), "tls.key": b64(key_pem(name))}})
    return config_map(name, "A kubernetes.io/tls Secret goes here. Its tls.crt starts with -----BEGIN CERTIFICATE-----.")


def listed(kind: str, items: list[dict] | None) -> dict:
    return {"apiVersion": "v1", "items": items, "kind": kind, "metadata": {"resourceVersion": ""}}


def wrap(wrapper: str, name: str, objects: list[dict]) -> list[dict]:
    """The YAML documents of one file."""
    if wrapper in PLAIN:
        return objects
    if wrapper == "list-one":
        return [listed("List", objects)]
    if wrapper == "list-mixed":
        opaque = {"apiVersion": "v1", "kind": "Secret", "metadata": meta(f"{name}-opaque"), "type": "Opaque",
                  "data": {"password": b64("not a certificate")}}
        return [listed("List", [config_map(f"{name}-notes", "no certificate here"), objects[0], opaque, *objects[1:]])]
    if wrapper == "documents-list":
        return [config_map(f"{name}-notes", "no certificate here"), listed("List", objects)]
    if wrapper == "secretlist":
        return [listed("SecretList", objects)]
    if wrapper == "secretlist-bare":
        return [listed("SecretList", [{k: v for k, v in o.items() if k not in ("apiVersion", "kind")} for o in objects])]
    raise ValueError(wrapper)


# --- the text ----------------------------------------------------------------------------------------------


def block(value: dict, indent: str = "") -> str:
    """Block YAML as kubectl prints it: list items are not indented, long texts are `|` blocks."""
    lines = []
    for key, item in value.items():
        if isinstance(item, dict):
            lines += [f"{indent}{key}:\n", block(item, indent + "  ")]
        elif isinstance(item, list):
            lines.append(f"{indent}{key}:\n")
            for entry in item:
                text = block(entry, indent + "  ")
                lines.append(f"{indent}- {text[len(indent) + 2:]}")
        elif item is None:
            lines.append(f"{indent}{key}: null\n")
        elif "\n" in item:
            lines += [f"{indent}{key}: |\n", *(f"{indent}  {line}\n" for line in item.splitlines())]
        else:
            plain = item and ": " not in item and item[0] not in "{[-\"'"
            lines.append(f"{indent}{key}: {item if plain else json.dumps(item)}\n")
    return "".join(lines)


def text_of(documents: list[dict], syntax: str) -> bytes:
    if syntax == "json":
        return "---\n".join(json.dumps(d, indent=4) + "\n" for d in documents).encode()
    return "---\n".join(block(d) for d in documents).encode()


def build(tree: Path) -> list[dict]:
    cases = []
    folder = tree / PLACE
    folder.mkdir(parents=True)

    def put(wrapper: str, entry: str, syntax: str, documents: list[dict]) -> dict:
        name = f"{wrapper}-{entry}-{syntax}.yaml"
        content = text_of(documents, syntax)
        (folder / name).write_bytes(content)
        case = {
            "file": f"out/tree/{PLACE}/{name}",
            "axes": {"wrapper": wrapper, "entry": entry, "syntax": syntax},
            "sha256": hashlib.sha256(content).hexdigest(),
        }
        cases.append(case)
        return case

    for syntax in SYNTAXES:
        for wrapper, (count, _) in WRAPPERS.items():
            for entry in ENTRIES:
                name = f"{wrapper}-{entry}-{syntax}"
                made = [tls_secret(entry, f"{name}-{number}") for number in range(1, count + 1)]
                case = put(wrapper, entry, syntax, wrap(wrapper, name, [m[0] for m in made]))
                case["expect"] = {"certificates": [c for m in made for c in m[1]]}
        for control in CONTROLS:
            for wrapper in ("document", "list-one"):
                name = f"{wrapper}-{control}-{syntax}"
                if control != "no-items":
                    documents = wrap(wrapper, name, [control_object(control, name)])
                elif wrapper == "list-one":
                    documents = [{**listed("List", None), "note": "kubernetes.io/tls"}]
                else:
                    continue
                case = put(wrapper, control, syntax, documents)
                case["control"] = True
                case["expect"] = {"certificates": [], "mustNot": ["a certificate at this file"]}
    return cases


def generate(out: Path = OUT) -> dict:
    shutil.rmtree(out, ignore_errors=True)
    tree = out / "tree"
    tree.mkdir(parents=True)
    cases = build(tree)
    (tree / "etc").mkdir()
    (tree / "etc" / "os-release").write_text("ID=alpine\nVERSION_ID=3.22.0\n", encoding="utf-8")
    return {
        "about": (
            "kubernetes.io/tls Secrets in YAML files: on their own, and inside the lists that kubectl and the API "
            "server write. expect.certificates lists each certificate of the file by the SHA-256 of its DER, with the "
            "Secret and the entry that hold it. A CBOM must name each of them once at that file, with that Secret "
            "and that entry, and no other, however the Secret is wrapped. sha256 is the digest of the file."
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
        "axes": {"wrapper": list(WRAPPERS), "entry": [*ENTRIES, *CONTROLS], "syntax": list(SYNTAXES)},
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
