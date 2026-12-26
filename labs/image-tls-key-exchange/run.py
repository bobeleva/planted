"""Run the whole lab against one cdxgen: write the inputs, build the images, prove the answers, scan, compare.

    python run.py --image ghcr.io/cdxgen/cdxgen:13.12.0                # a container image
    python run.py --cdxgen cdxgen                                      # what is on PATH
    python run.py --cdxgen "node /path/to/checkout/bin/cdxgen.js"      # a checkout
    python run.py --image ... --only ubi9-httpd,debian13-haproxy       # some of the images

The BOM is right about a server when the component that describes it states the key exchange which the server uses on the
wire, wrong when it states the opposite, and silent when it states none. Exit status 0: it is right about every server, or
the image is marked open in the manifest.

curl and Python are compared as well, for information. For them the BOM has `defaultKeyExchange`, which is documented as
the default of their TLS library. So a difference there is no error by the documentation, but it is one for a reader who
wants to know what the program does.
"""

from __future__ import annotations

import argparse
import json
import platform
import shlex
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

import generate
import images
import oracle

HERE = Path(__file__).resolve().parent
TLS = "cdx:crypto:tls:"


def scan(args: argparse.Namespace, archive: Path) -> dict:
    with tempfile.TemporaryDirectory() as directory:
        bom_dir = Path(directory)
        bom_dir.chmod(0o777)
        if args.image:
            line = ["docker", "run", "--rm", "--network", "none", "--entrypoint", "cdxgen", "-v", f"{archive.parent}:/lab:ro",
                    "-v", f"{bom_dir}:/bom", args.image, "--include-crypto", "-t", "docker", "-o", "/bom/bom.json", "/lab/image.tar"]
        else:
            line = [*shlex.split(args.cdxgen), "--include-crypto", "-t", "docker", "-o", str(bom_dir / "bom.json"), str(archive)]
        done = subprocess.run(line, capture_output=True, text=True, check=False)
        bom = bom_dir / "bom.json"
        if not bom.is_file():
            raise SystemExit(f"no BOM (exit {done.returncode})\n{(done.stdout + done.stderr)[-2000:]}")
        return json.loads(bom.read_text(encoding="utf-8"))


def tls_facts(bom: dict) -> list[dict]:
    """Every component that states something about TLS, with nothing but its identity and these statements."""
    facts = []
    for component in bom.get("components", []):
        stated = {p["name"].removeprefix(TLS): p.get("value") for p in component.get("properties", []) if p["name"].startswith(TLS)}
        if stated:
            facts.append({"bom-ref": component.get("bom-ref"), "type": component["type"], "name": component["name"],
                          "purl": component.get("purl", ""), "tls": stated})
    return facts


def about_server(facts: list[dict], where: str) -> list[tuple[str, str]]:
    """Every key exchange that the BOM states for the server, each with its ground.

    For HAProxy that is what haproxy.cfg states, and the default of the package only when the file states nothing.
    """
    ref = f"crypto/protocol/tls-config/{quote(where, safe='')}"
    in_file = [(fact["tls"].get("effectiveKeyExchange", ""), fact["tls"].get("effectiveSource", "")) for fact in facts
               if fact["bom-ref"] == ref or fact["tls"].get("configSource") == f"infra:{where}"]
    in_package = [default_of(fact) for fact in facts
                  if fact["type"] == "library" and fact["purl"].split("@")[0].endswith(f"/{where}")]
    return given(in_file) or given(in_package)


def about_client(facts: list[dict], program: str) -> list[tuple[str, str]]:
    """The default that the BOM states for the files of a client program: `/usr/bin/curl`, `/usr/bin/python3.9`."""
    return given([default_of(fact) for fact in facts if fact["type"] == "file" and fact["name"].startswith(program)])


def given(stated: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """The statements that say something, each once."""
    return [(value, ground) for value, ground in dict.fromkeys(stated) if value]


def default_of(fact: dict) -> tuple[str, str]:
    ground = fact["tls"].get("defaultOverride") or fact["tls"].get("defaultSource", "").split("?")[0]
    return fact["tls"].get("defaultKeyExchange", ""), ground


def words(stated: list[tuple[str, str]]) -> str:
    return ", ".join(f"{value} ({ground})" for value, ground in stated) or "nothing"


def verdict(stated: list[tuple[str, str]], wire: str, is_open: bool = False) -> str:
    values = {value for value, _ in stated}
    state = "silent" if not values else "right" if values == {wire} else "wrong"
    if is_open:
        return "fixed" if state == "right" else "still open"
    return state


def counts(rows: list[list], always: tuple[str, ...]) -> str:
    states = Counter(row[-1] for row in rows)
    return ", ".join(f"{states[state]} {state}" for state in (*always, *(s for s in states if s not in always)))


def table(header: list[str], rows: list[list]) -> str:
    lines = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    return "\n".join(lines + ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]) + "\n"


def output_of(*command: str) -> str:
    return subprocess.run(command, capture_output=True, text=True, check=False).stdout.strip() or "unknown"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--cdxgen", help="the command that starts cdxgen")
    which.add_argument("--image", help="a container image to run with docker")
    parser.add_argument("--only", help="names of cases, separated by commas")
    parser.add_argument("--save", type=Path, help="directory for the report and the TLS facts of the BOMs")
    args = parser.parse_args()

    generate.main()
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    cases = {Path(case["file"]).parent.name: case for case in manifest["cases"]}
    if args.only:
        cases = {name: cases[name] for name in args.only.split(",")}
    for name in cases:
        print("building", name, file=sys.stderr, flush=True)
        images.build(name)
    found, problems, unheard = oracle.check(list(cases.values()))
    if problems:
        raise SystemExit("the oracle does not agree with the manifest:\n" + "\n".join(problems))
    print(f"{len(cases)} images built, asked by {' and '.join(oracle.READERS)}: as in the manifest", file=sys.stderr)

    servers, clients, saved, tools = [], [], {}, {}
    for name, case in cases.items():
        archive = images.save(name)
        bom = scan(args, archive)
        archive.unlink()
        facts = tls_facts(bom)
        used = ((bom.get("metadata") or {}).get("tools") or {}).get("components") or []
        tools |= {tool["name"]: tool["version"] for tool in used if tool.get("version")}
        expect, is_open = case["expect"], case.get("status") == "open"
        stated = about_server(facts, expect["statedOn"])
        servers.append([name, case["decides"], expect["server"], words(stated), verdict(stated, expect["server"], is_open)])
        for program in [who for who in found[case["file"]]["tlswire"] if who != "server"]:
            stated = about_client(facts, program)
            clients.append([name, program, expect["clients"], words(stated),
                            {"right": "the same", "wrong": "the opposite"}.get(verdict(stated, expect["clients"]), "nothing")])
        saved[name] = {"packages": images.versions(name), "facts": facts}
        print(name, servers[-1][-1], file=sys.stderr, flush=True)

    if args.image:
        digests = output_of("docker", "image", "inspect", "--format", "{{join .RepoDigests \", \"}}", args.image)
        node = output_of("docker", "run", "--rm", "--network", "none", "--entrypoint", "node", args.image, "--version")
        how = f"Image `{args.image}` ({digests}), Node.js {node}."
    else:
        how = f"Command `{args.cdxgen}`." if len(args.cdxgen) < 40 else "A checkout."
    text = "\n".join([
        f"# cdxgen {tools.pop('cdxgen', 'unknown')}\n",
        f"{datetime.now(timezone.utc):%Y-%m-%d}, {platform.system()} {platform.machine()}. {how} Tools the BOMs name besides "
        f"cdxgen: {', '.join(f'{name} {number}' for name, number in sorted(tools.items())) or 'none'}. The servers were asked and "
        "the clients heard before the scans.\n",
        table(["Image", "What decides", "The server accepts", "The BOM says", "Verdict"], servers),
        f"Servers: {counts(servers, ('right', 'wrong', 'silent'))}.\n",
        "For information, the programs that call:\n",
        table(["Image", "Client", "It offers", "The BOM says about its library", "That is"], clients),
        f"Clients: {counts(clients, ('the same', 'the opposite', 'nothing'))}.\n",
        *(f"Not heard: {line}.\n" for line in unheard),
    ])
    print(text)
    if args.save:
        args.save.mkdir(parents=True, exist_ok=True)
        (args.save / "README.md").write_text(text, encoding="utf-8")
        (args.save / "facts.json").write_text(json.dumps(saved, indent=1) + "\n", encoding="utf-8")
    return 1 if any(row[-1] in ("wrong", "silent") for row in servers) else 0


if __name__ == "__main__":
    sys.exit(main())
