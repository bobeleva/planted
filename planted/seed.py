"""Plant known assets into a copy of a system and measure what share a tool finds there.

    python -m planted.seed plant --root rootfs --count 24 --rng 7 --manifest seeds.json
    python -m planted.seed score seeds.json findings.json

A case says what a tool misses on a system built for the bench. Seeding says
what it misses on a system nobody wrote a truth for: plant keys and
certificates of known algorithms at known places, run the tool, and count the
seeds it reports. This is fault seeding (Mills, 1972) applied to an inventory
instead of a test suite.

Half of the seeds go beside files of the same kind that the system already
holds, half go to directories that hold none. The two rates are reported
apart, because a tool that looks only in the usual places finds the first
half and not the second.

What the rate does not say: anything about forms of asset that were not
seeded. The forms are listed in FORMS; a store format or an encoding that is
not there is not measured. The JKS and JCEKS stores are made with `keytool`
and are left out where there is no Java; the manifest says which forms were
planted.

The rates are also given by directory. A tool that reads certificates only in
the directories on a list of its own finds every seed inside them and none
outside, and the rate over all seeds then measures where the seeds fell, not
the tool.

`plant` writes into the directory it is given. Give it a copy.
"""

from __future__ import annotations

import argparse
import base64
import json
import math
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

from .normalize import normalize
from .score import _same_place, score

#: what is planted, in turn: (family, parameter)
ALGORITHMS = [("RSA", "2048"), ("EC", "P-256"), ("Ed25519", None), ("EC", "P-384"), ("RSA", "3072")]

#: form -> (kind of asset, file names to use)
FORMS = {
    "pem-key": ("key", ["tls.key", "service.key", "private.pem"]),
    "pem-cert": ("certificate", ["tls.crt", "service.crt", "ca.pem"]),
    "der-cert": ("certificate", ["ca.cer", "service.der"]),
    "der-key": ("key", ["private.der", "service-key.der"]),
    "pkcs12": ("key", ["keystore.p12", "client.pfx"]),
    "jks": ("key", ["keystore.jks", "identity.jks"]),
    "jceks": ("key", ["keystore.jceks", "identity.jceks"]),
    "base64-yaml": ("key", ["tls-secret.yaml", "signing-secret.yml"]),
    "indented-pem": ("certificate", ["ca-configmap.yaml", "trust-bundle.yml"]),
    "pem-json": ("key", ["service-account.json", "credentials.json"]),
}

#: forms that are stores with a password
_STORES = {"pkcs12": "PKCS12", "jks": "JKS", "jceks": "JCEKS"}
#: forms made with keytool
_NEED_KEYTOOL = ("jks", "jceks")

STORE_PASSWORD = "changeit"
#: a directory that holds a file with one of these endings already holds material of this kind
_KEY_LIKE = (".pem", ".crt", ".cer", ".der", ".key", ".p12", ".pfx", ".jks", ".jceks")
_SKIP_TOP = {"proc", "sys", "dev", "run", "tmp"}
_MAX_DEPTH = 8
_CURVES = {"P-256": "P-256", "P-384": "P-384"}


def _openssl(*args: str, data: bytes | None = None) -> bytes:
    if shutil.which("openssl") is None:
        raise RuntimeError("seeding needs the openssl command")
    return subprocess.run(["openssl", *args], input=data, check=True, capture_output=True).stdout


def _keytool(*args: str) -> bytes:
    return subprocess.run(["keytool", *args], check=True, capture_output=True).stdout


def available_forms() -> list[str]:
    """The forms this machine can plant: all of them, less the Java stores where there is no keytool."""
    have_keytool = shutil.which("keytool") is not None
    return sorted(form for form in FORMS if have_keytool or form not in _NEED_KEYTOOL)


def _key_pem(family: str, parameter: str | None) -> bytes:
    if family == "RSA":
        return _openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{parameter}")
    if family == "EC":
        return _openssl("genpkey", "-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{_CURVES[parameter or '']}")
    if family == "Ed25519":
        return _openssl("genpkey", "-algorithm", "ED25519")
    raise ValueError(f"no generator for {family}")


def _cert_pem(key: bytes, name: str) -> bytes:
    with tempfile.NamedTemporaryFile(suffix=".pem") as handle:
        handle.write(key)
        handle.flush()
        return _openssl("req", "-x509", "-key", handle.name, "-days", "3650", "-subj", f"/CN={name}")


def _content(form: str, family: str, parameter: str | None, name: str) -> bytes:
    key = _key_pem(family, parameter)
    if form == "pem-key":
        return key
    if form == "der-key":
        return _openssl("pkey", "-outform", "DER", data=key)
    if form == "pem-json":
        # the shape of a cloud service-account file: the key is one JSON string, its line breaks escaped
        document = {"type": "service_account", "client_email": f"{name}@example.invalid",
                    "private_key": key.decode("ascii")}
        return (json.dumps(document, indent=2) + "\n").encode("ascii")
    cert = _cert_pem(key, name)
    if form == "pem-cert":
        return cert
    if form == "der-cert":
        return _openssl("x509", "-outform", "DER", data=cert)
    if form in _STORES:
        with tempfile.TemporaryDirectory() as tmp:
            key_file, cert_file, store = Path(tmp, "k.pem"), Path(tmp, "c.pem"), Path(tmp, "store.p12")
            key_file.write_bytes(key)
            cert_file.write_bytes(cert)
            store.write_bytes(_openssl("pkcs12", "-export", "-inkey", str(key_file), "-in", str(cert_file),
                                       "-name", name, "-passout", f"pass:{STORE_PASSWORD}"))
            if form == "pkcs12":
                return store.read_bytes()
            converted = Path(tmp, "store." + form)
            _keytool("-importkeystore", "-noprompt",
                     "-srckeystore", str(store), "-srcstoretype", "PKCS12", "-srcstorepass", STORE_PASSWORD,
                     "-destkeystore", str(converted), "-deststoretype", _STORES[form],
                     "-deststorepass", STORE_PASSWORD, "-destkeypass", STORE_PASSWORD)
            return converted.read_bytes()
    if form == "base64-yaml":
        value = base64.b64encode(key).decode("ascii")
        return (f"apiVersion: v1\nkind: Secret\nmetadata:\n  name: {name}\ntype: Opaque\n"
                f"data:\n  signing.key: {value}\n").encode("ascii")
    if form == "indented-pem":
        body = "".join("    " + line + "\n" for line in cert.decode("ascii").splitlines())
        return (f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {name}\n"
                f"data:\n  ca.crt: |\n{body}").encode("ascii")
    raise ValueError(f"no such form: {form}")


def _directories(root: Path) -> tuple[list[Path], list[Path]]:
    """Directories of the tree, split into those that already hold key material and the rest."""
    beside, apart = [], []
    for current, dirnames, filenames in os.walk(root):
        here = Path(current)
        relative = here.relative_to(root)
        dirnames[:] = sorted(
            d for d in dirnames
            if not (here / d).is_symlink() and not (relative == Path(".") and d in _SKIP_TOP)
        )
        if len(relative.parts) >= _MAX_DEPTH:
            dirnames[:] = []
        if relative == Path("."):
            continue
        if any(name.lower().endswith(_KEY_LIKE) for name in filenames):
            beside.append(here)
        else:
            apart.append(here)
    return sorted(beside), sorted(apart)


def _free_name(directory: Path, name: str) -> Path:
    stem, dot, ending = name.rpartition(".")
    candidate, number = directory / name, 1
    while candidate.exists() or candidate.is_symlink():
        number += 1
        candidate = directory / f"{stem}-{number}{dot}{ending}"
    return candidate


def plant(root: Path, count: int, rng: int = 0) -> dict:
    """Plant `count` seeds under `root`; return their truth in the shape of a case manifest.

    Nothing that exists is overwritten. The same `rng` on the same tree gives
    the same places, forms and algorithms; the keys themselves differ.
    """
    root = root.resolve()
    beside, apart = _directories(root)
    if not beside and not apart:
        raise ValueError(f"{root} has no directory to plant in")
    chooser = random.Random(rng)
    forms = available_forms()
    assets = []
    for index in range(count):
        # the stratum and the algorithm shift by one every round of forms, so each form
        # is planted in both strata and with more than one algorithm
        turn = index // len(forms) + index
        stratum = "beside" if turn % 2 == 0 else "apart"
        if stratum == "beside" and not beside:
            stratum = "apart"
        elif stratum == "apart" and not apart:
            stratum = "beside"
        directory = chooser.choice(beside if stratum == "beside" else apart)
        form = forms[index % len(forms)]
        family, parameter = ALGORITHMS[turn % len(ALGORITHMS)]
        kind, names = FORMS[form]
        path = _free_name(directory, chooser.choice(names))
        path.write_bytes(_content(form, family, parameter, f"seed-{index + 1:03d}"))
        path.chmod(0o644)
        sighting = {"vantage": "filesystem", "locator": "/" + path.relative_to(root).as_posix()}
        if form in _STORES:
            sighting["needs"] = f"store password: {STORE_PASSWORD}"
        asset = {
            "id": f"seed-{index + 1:03d}",
            "kind": kind,
            "algorithm": family,
            "quantum_vulnerable": True,
            "form": form,
            "stratum": stratum,
            "seen_from": [sighting],
        }
        if parameter:
            asset["parameter"] = parameter
        assets.append(asset)
    return {
        "id": "seeded",
        "title": "Seeds planted into an existing system",
        "summary": f"{count} seeds, rng {rng}; half beside existing key material, half apart from it. "
                   f"Forms: {', '.join(forms)}.",
        "targets": [{"vantage": "filesystem", "ref": "image"}],
        "assets": assets,
    }


def _read_algorithm(text: str) -> tuple[str | None, str | None]:
    if "ED25519" in text:
        return "Ed25519", None
    curve = re.search(r"ASN1 OID: (\S+)", text)
    if curve:
        return normalize("EC", curve.group(1))
    bits = re.search(r"(?:Public|Private)-Key: \((\d+) bit", text)
    if bits:
        return "RSA", bits.group(1)
    return None, None


def _what_is_there(path: Path, form: str) -> tuple[str | None, str | None]:
    data = path.read_bytes()
    if form == "pem-key":
        return _read_algorithm(_openssl("pkey", "-noout", "-text", data=data).decode())
    if form == "pem-cert":
        return _read_algorithm(_openssl("x509", "-noout", "-text", data=data).decode())
    if form == "der-cert":
        return _read_algorithm(_openssl("x509", "-inform", "DER", "-noout", "-text", data=data).decode())
    if form == "der-key":
        return _read_algorithm(_openssl("pkey", "-inform", "DER", "-noout", "-text", data=data).decode())
    if form == "pem-json":
        key = json.loads(data)["private_key"].encode("ascii")
        return _read_algorithm(_openssl("pkey", "-noout", "-text", data=key).decode())
    if form == "pkcs12":
        cert = _openssl("pkcs12", "-in", str(path), "-passin", f"pass:{STORE_PASSWORD}", "-nokeys")
        return _read_algorithm(_openssl("x509", "-noout", "-text", data=cert).decode())
    if form in _NEED_KEYTOOL:
        listing = _keytool("-list", "-rfc", "-keystore", str(path), "-storetype", _STORES[form],
                           "-storepass", STORE_PASSWORD).decode()
        if "PrivateKeyEntry" not in listing:
            return None, None
        cert = listing[listing.index("-----BEGIN CERTIFICATE-----"):].encode("ascii")
        return _read_algorithm(_openssl("x509", "-noout", "-text", data=cert).decode())
    document = yaml.safe_load(data)
    if form == "base64-yaml":
        key = base64.b64decode(document["data"]["signing.key"])
        return _read_algorithm(_openssl("pkey", "-noout", "-text", data=key).decode())
    if form == "indented-pem":
        return _read_algorithm(_openssl("x509", "-noout", "-text", data=document["data"]["ca.crt"].encode()).decode())
    return None, None


def verify(root: Path, manifest: dict) -> list[str]:
    """Read every seed back; return what does not agree with the manifest."""
    problems = []
    for asset in manifest["assets"]:
        path = root / asset["seen_from"][0]["locator"].lstrip("/")
        if not path.is_file():
            problems.append(f"{asset['id']}: {path} is not there")
            continue
        there = _what_is_there(path, asset["form"])
        wanted = (asset["algorithm"], asset.get("parameter"))
        if there != wanted:
            problems.append(f"{asset['id']}: {path} holds {there}, the manifest says {wanted}")
    return problems


def wilson(seen: int, planted: int, z: float = 1.96) -> list[float] | None:
    """The 95% Wilson interval for a share; None when nothing was planted."""
    if planted == 0:
        return None
    share = seen / planted
    centre = share + z * z / (2 * planted)
    spread = z * math.sqrt(share * (1 - share) / planted + z * z / (4 * planted * planted))
    scale = 1 + z * z / planted
    return [round(max(0.0, (centre - spread) / scale), 3), round(min(1.0, (centre + spread) / scale), 3)]


def _rate(ids: list[str], seen: set[str], exact: set[str], noticed: set[str]) -> dict:
    hit = [i for i in ids if i in seen]
    return {
        "planted": len(ids),
        "seen": len(hit),
        "exact": sum(1 for i in ids if i in exact),
        "noticed": sum(1 for i in ids if i in noticed),
        "rate": round(len(hit) / len(ids), 3) if ids else None,
        "interval": wilson(len(hit), len(ids)),
    }


def directory_of(locator: str) -> str:
    """The first two levels of the directory a seed lies in: /etc/ssl for /etc/ssl/certs/tls.crt."""
    parts = locator.strip("/").split("/")[:-1]
    return "/" + "/".join(parts[:2])


def recall(manifest: dict, findings_doc: dict) -> dict:
    """The share of the seeds a tool reported, overall, by form and by stratum.

    A seed counts as seen when the tool reported its family at its place, with
    or without the parameter. It is noticed when the tool listed its file and
    named no algorithm of its family, and missed when the tool wrote nothing
    at its place. `outcomes` has one line for each seed, so that a rule a
    tool follows (a form it cannot read, a directory it does not enter) can
    be read from the run's log. `if_native_found_at_seed_rate` is Mills'
    estimate of how many places with cryptography the system itself holds: the
    places the tool reported outside the seeds, divided by the seed rate. It
    holds only if the system's own assets are as easy to find as the seeds.
    """
    result = score(manifest, findings_doc)
    exact = set(result["exact"])
    seen = exact | set(result["found"])
    noticed = set(result["noticed"])
    assets = manifest["assets"]
    ids = [a["id"] for a in assets]
    place = {a["id"]: a["seen_from"][0]["locator"] for a in assets}

    def group(key) -> dict:
        value_of = key if callable(key) else (lambda a: a[key])
        values = sorted({value_of(a) for a in assets})
        return {
            value: _rate([a["id"] for a in assets if value_of(a) == value], seen, exact, noticed)
            for value in values
        }

    def outcome(asset_id: str) -> str:
        if asset_id in exact:
            return "exact"
        if asset_id in seen:
            return "found"
        return "noticed" if asset_id in noticed else "missed"

    overall = _rate(ids, seen, exact, noticed)
    seeded_places = list(place.values())
    native_places = {
        re.sub(r":\d+$", "", f["locator"].strip())
        for f in findings_doc["findings"]
        if f.get("locator")
        and normalize(f["algorithm"], f.get("parameter"))[0] is not None
        and not any(_same_place(f["locator"], place) for place in seeded_places)
    }
    estimate = None
    if overall["rate"]:
        low, high = overall["interval"]
        estimate = {
            "native_places_reported": len(native_places),
            "total": round(len(native_places) / overall["rate"], 1),
            "interval": [round(len(native_places) / high, 1), round(len(native_places) / low, 1) if low else None],
        }
    return {
        "tool": findings_doc["tool"],
        "version": findings_doc["version"],
        "overall": overall,
        "by_stratum": group("stratum"),
        "by_form": group("form"),
        "by_directory": group(lambda a: directory_of(place[a["id"]])),
        "outcomes": [
            {"id": a["id"], "form": a["form"], "stratum": a["stratum"], "place": place[a["id"]],
             "outcome": outcome(a["id"])}
            for a in assets
        ],
        "noticed": sorted(noticed),
        "missed": sorted(set(ids) - seen - noticed),
        "if_native_found_at_seed_rate": estimate,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Plant seeds into a copy of a system, or score a tool on them.")
    commands = parser.add_subparsers(dest="command", required=True)
    planting = commands.add_parser("plant", help="plant seeds under a directory; writes into it")
    planting.add_argument("--root", type=Path, required=True)
    planting.add_argument("--count", type=int, default=24)
    planting.add_argument("--rng", type=int, default=0)
    planting.add_argument("--manifest", type=Path, required=True)
    scoring = commands.add_parser("score", help="the share of the seeds a tool reported")
    scoring.add_argument("manifest", type=Path)
    scoring.add_argument("findings", type=Path)
    args = parser.parse_args(argv)

    if args.command == "plant":
        manifest = plant(args.root, args.count, args.rng)
        problems = verify(args.root.resolve(), manifest)
        args.manifest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        for problem in problems:
            print(f"FAIL {problem}", file=sys.stderr)
        print(f"{len(manifest['assets'])} seeds planted under {args.root}, {len(problems)} not as planted")
        return 1 if problems else 0

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    findings = json.loads(args.findings.read_text(encoding="utf-8"))
    print(json.dumps(recall(manifest, findings), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
