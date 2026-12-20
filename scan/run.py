"""Run a tool's own container image against the cases and score what it reports.

    python -m scan.run --tool cbomkit-theia --out out
    python -m scan.run --tool cdxgen --case keystore-java --out out
    python -m scan.run --tool cbomkit-theia --seeds 40 --out out-seeded
    python -m scan.run --tool testssl --out out

For each case the tool is given what `case.yaml` lists as a target and the tool
can take: a source directory, the file system of the built image, exported to a
directory, or the port the running case listens on. The image is run by digest,
and the exact command is written into the findings file, so a run can be
repeated.

A tool that takes a port is run on a docker network of its own with the case:
the network has no way out, so the tool reaches the case and nothing else.

With --seeds, known keys and certificates are planted into the exported file
system before the tool runs (planted/seed.py), and the share of them the tool
reports is given next to the score of the case.

Needs docker. Nothing here is specific to CI.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zlib
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from planted.adapters import sslyze as sslyze_output
from planted.adapters import testssl as testssl_output
from planted.adapters.cyclonedx import cbom_to_findings
from planted.cases import CASES_DIR, case_dirs, load_case
from planted.score import score
from planted.seed import plant, recall, verify, wilson


@dataclass(frozen=True)
class Tool:
    name: str
    image: str
    #: the vantage points this tool can be given
    takes: frozenset[str]
    #: where the documented command comes from
    documented_at: str
    #: the name the tool writes into its own output, when it is not `name`
    product: str = ""
    #: said under the tool's name in the summary: what is particular about this way of running it
    note: str = ""

    def command(self, image: str, target: Path, out_dir: Path, given: list[str]) -> tuple[list[str], Path | None]:
        """The docker command, and the file the tool writes (None: it writes to stdout).

        `given` is what the target is: ["source"], or the vantages served by an exported image.
        """
        raise NotImplementedError

    def prepare(self, work: Path) -> None:
        """Fetch what the tool needs besides its image. Called once, before the first case."""

    def declines(self, case_dir: Path, given: list[str]) -> str:
        """Why the tool is not for this case, by its own documentation; empty when it is."""
        return ""

    def findings(self, output: dict | list, place: str) -> list[dict]:
        """What the tool's output says, in the findings format. `place` is the port, for a tool given one."""
        return cbom_to_findings(output)

    def version(self, output: dict | list) -> str | None:
        """The version the tool wrote into its own output, if it did."""
        return tool_version_from_cbom(output, self.product or self.name)


class NetworkTool(Tool):
    """A tool that is given a listening port and writes one JSON file."""

    def scan(self, address: str) -> tuple[list[str], str]:
        """The arguments to the tool's image for `host:port`, and the file it writes under /out."""
        raise NotImplementedError

    def command(self, image: str, target: str, out_dir: Path, given: list[str],
                network: str = "") -> tuple[list[str], Path | None]:
        arguments, written = self.scan(target)
        return (
            ["docker", "run", "--rm", "--network", network, "-v", f"{out_dir}:/out:rw", image, *arguments],
            out_dir / written,
        )


class Testssl(NetworkTool):
    """testssl.sh, a default run with the JSON written to a file.

    Dockerfile.md gives `docker run --rm -it ghcr.io/testssl/testssl.sh:3.2 <options> <host>`
    and a mounted directory for output files. A run with no check selected is
    the default run, which includes forward secrecy (curves, KEMs) and server
    defaults (the certificate). `--warnings batch` is the documented way to run
    without a terminal.
    """

    def scan(self, address: str) -> tuple[list[str], str]:
        return (
            ["--quiet", "--color", "0", "--warnings", "batch", "--jsonfile-pretty", "/out/testssl.json", address],
            "testssl.json",
        )

    def findings(self, output: dict | list, place: str) -> list[dict]:
        return testssl_output.testssl_to_findings(output, place)

    def version(self, output: dict | list) -> str | None:
        return testssl_output.version(output)


class Sslyze(NetworkTool):
    """SSLyze, a default run with the JSON written to a file.

    The README gives `docker run --rm -it nablac0d3/sslyze:<version> <host>`. A
    run with no check selected runs them all; from 7.0.1 that includes
    `supported_groups`.
    """

    def scan(self, address: str) -> tuple[list[str], str]:
        return ["--json_out", "/out/sslyze.json", address], "sslyze.json"

    def findings(self, output: dict | list, place: str) -> list[dict]:
        return sslyze_output.sslyze_to_findings(output, place)

    def version(self, output: dict | list) -> str | None:
        return sslyze_output.version(output)


class CbomkitTheia(Tool):
    def command(self, image: str, target: Path, out_dir: Path, given: list[str]) -> tuple[list[str], Path | None]:
        return (
            ["docker", "run", "--rm", "--network", "none",
             "--mount", f"type=bind,source={target},target=/scan,readonly",
             image, "dir", "/scan"],
            None,
        )


@dataclass(frozen=True)
class CbomkitCli(Tool):
    """The `cbomkit` command of CBOMkit 3.x, which is published as an archive and not as an image.

    The archive is checked against the digest written here and mounted into a
    plain Ubuntu image, so that the tool runs as the others do: in a container
    with no network and the target read-only. It writes its report readable by
    its own user only, so it runs as the user who reads the report here.

    The image sets no locale, and in the POSIX locale 3.0.0-beta.3 stops at the
    first file whose name is not ASCII (repro/cbomkit-cli/certificate-file-name.sh).
    It is given C.UTF-8, so that a case measures what it finds.
    """

    archive: str = ""
    sha256: str = ""
    #: its report names CBOMkit and no version, so the version is the one of the archive
    release: str = ""
    #: the languages `scan code` reads: file suffix -> name of the language
    languages: tuple[tuple[str, str], ...] = ((".java", "java"), (".py", "python"), (".cs", "csharp"))

    def prepare(self, work: Path) -> None:
        packed = work / "cbomkit.tar.gz"
        urllib.request.urlretrieve(self.archive, packed)
        digest = hashlib.sha256(packed.read_bytes()).hexdigest()
        if digest != self.sha256:
            raise RuntimeError(f"{self.archive}: sha256 is {digest}, expected {self.sha256}")
        with tarfile.open(packed) as tar:
            tar.extractall(work / "bundle", filter="data")
        subprocess.run(["chmod", "-R", "go+rX", str(work)], check=True)
        object.__setattr__(self, "bundle", work / "bundle" / "cbomkit")

    def version(self, output: dict | list) -> str | None:
        return self.release

    def declines(self, case_dir: Path, given: list[str]) -> str:
        if "source" not in given:
            return ""
        suffixes = {path.suffix for path in (case_dir / "src").rglob("*") if path.is_file()}
        if suffixes & {suffix for suffix, _ in self.languages}:
            return ""
        return "not applicable: `scan code` reads " + ", ".join(name for _, name in self.languages)

    def command(self, image: str, target: Path, out_dir: Path, given: list[str]) -> tuple[list[str], Path | None]:
        kind = "code" if given == ["source"] else "dir"
        return (
            ["docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
             "--env", "LC_ALL=C.UTF-8",
             "--mount", f"type=bind,source={getattr(self, 'bundle', 'cbomkit')},target=/opt/cbomkit,readonly",
             "--mount", f"type=bind,source={target},target=/scan,readonly",
             "-v", f"{out_dir}:/out:rw",
             image, "/opt/cbomkit/bin/cbomkit", "scan", kind, "/scan", "-o", "/out/bom.json"],
            out_dir / "bom.json",
        )


@dataclass(frozen=True)
class Cdxgen(Tool):
    """cdxgen's `cbom` command, as docs/PQC_MIGRATION.md gives it:

        cbom -o cbom.json .               # source tree: code, config, keys
        cbom -t rootfs -o rootfs.json .   # unpacked rootfs / image contents

    The rootfs command reads certificates in the locations its documentation
    lists (CA stores, server configuration, Java truststores, language
    bundles) and in the directories where packages live. A key in /srv or in
    /etc/tls is in none of them. With `rootfs=False` the first command is
    given the exported file system as if it were a source tree, so that the
    two can be read side by side.
    """

    rootfs: bool = True

    def command(self, image: str, target: Path, out_dir: Path, given: list[str]) -> tuple[list[str], Path | None]:
        kind = [] if given == ["source"] or not self.rootfs else ["-t", "rootfs"]
        return (
            ["docker", "run", "--rm", "--entrypoint", "cbom",
             "-v", f"{target}:/app:rw", "-v", f"{out_dir}:/out:rw",
             image, *kind, "-o", "/out/bom.json", "/app"],
            out_dir / "bom.json",
        )


TOOLS: dict[str, Tool] = {
    "cbomkit-theia": CbomkitTheia(
        name="cbomkit-theia",
        image="ghcr.io/cbomkit/cbomkit-theia:latest",
        # a directory scan reads keys, certificates and configuration files
        takes=frozenset({"filesystem", "config"}),
        documented_at="https://github.com/cbomkit/cbomkit-theia#readme",
    ),
    "cbomkit-cli": CbomkitCli(
        name="cbomkit-cli",
        product="cbomkit",
        image="ubuntu:24.04",
        takes=frozenset({"filesystem", "config", "source"}),
        documented_at="https://github.com/cbomkit/cbomkit/blob/3.0.0-beta.3/docs/scanning.md",
        release="3.0.0-beta.3",
        archive="https://github.com/cbomkit/cbomkit/releases/download/3.0.0-beta.3/cbomkit-linux-x64.tar.gz",
        sha256="58c5f8ab0a378e29f52463acdcb2e64d30acf26e969af4d8f4ec772cb6ff1b21",
        note="The command-line tool of CBOMkit 3.x, a beta, run from its release archive in the image below.",
    ),
    "cdxgen": Cdxgen(
        name="cdxgen",
        # The project moved from CycloneDX/cdxgen to cdxgen/cdxgen. The old image
        # path still answers, with a 13.0.0 build; releases are published here.
        image="ghcr.io/cdxgen/cdxgen:13.9.0",
        takes=frozenset({"filesystem", "source"}),
        documented_at="https://github.com/cdxgen/cdxgen/blob/master/docs/PQC_MIGRATION.md",
    ),
    "cdxgen-plain": Cdxgen(
        name="cdxgen-plain",
        product="cdxgen",
        image="ghcr.io/cdxgen/cdxgen:13.9.0",
        takes=frozenset({"filesystem"}),
        documented_at="https://github.com/cdxgen/cdxgen/blob/master/docs/PQC_MIGRATION.md",
        rootfs=False,
        note="`cbom` without `-t rootfs` on the exported file system. The documentation gives this command "
             "for a source tree and `cbom -t rootfs` for an unpacked image; the row `cdxgen` is that one.",
    ),
    "testssl": Testssl(
        name="testssl",
        image="ghcr.io/testssl/testssl.sh:3.2",
        takes=frozenset({"network"}),
        documented_at="https://github.com/testssl/testssl.sh/blob/3.2/Dockerfile.md",
    ),
    "sslyze": Sslyze(
        name="sslyze",
        image="nablac0d3/sslyze:7.0.1",
        takes=frozenset({"network"}),
        documented_at="https://github.com/nabla-c0d3/sslyze#readme",
    ),
}

#: the name the running case answers to on the network it shares with the tool
CASE_HOST = "planted.test"

#: vantage points that are served by the exported file system of the built image
IN_IMAGE = {"filesystem", "config"}


def sh(args: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(args, check=True, text=True, capture_output=True, **kwargs)


def resolve_image(image: str) -> tuple[str, str]:
    """Pull the image; return it by digest, and a version to file results under."""
    sh(["docker", "pull", "--quiet", image])
    inspect = json.loads(sh(["docker", "image", "inspect", image]).stdout)[0]
    digests = inspect.get("RepoDigests") or []
    by_digest = digests[0] if digests else image
    labels = (inspect.get("Config") or {}).get("Labels") or {}
    version = labels.get("org.opencontainers.image.version") or ""
    if not version or version in {"latest", "master", "main"}:
        version = by_digest.rsplit("@", 1)[-1].replace("sha256:", "sha256-")[:19]
    return by_digest, version


def tool_version_from_cbom(cbom: dict, tool: str) -> str | None:
    """The version the tool wrote into its own output, if it did."""
    tools = (cbom.get("metadata") or {}).get("tools") or {}
    entries = tools if isinstance(tools, list) else (tools.get("components") or [])
    for entry in entries:
        if tool.replace("-", "") in str(entry.get("name", "")).replace("-", "").lower() and entry.get("version"):
            return str(entry["version"])
    return None


def port_of(ref: str) -> int:
    """`tcp/8443`, as a case writes a port, to 8443."""
    match = re.fullmatch(r"tcp/(\d+)", ref.strip())
    if not match:
        raise RuntimeError(f"not a port a tool can be given: {ref!r}")
    return int(match.group(1))


@contextmanager
def served(case_dir: Path, port: int, tries: int = 30) -> Iterator[str]:
    """Run the case on a docker network with no way out; give the name of that network.

    The case answers to CASE_HOST there. The port is waited for from inside the
    case's own container, so nothing but the tool has spoken to the server when
    the tool starts.
    """
    tag = f"planted/{case_dir.name}"
    sh(["docker", "build", "--quiet", "-t", tag, str(case_dir)])
    name = f"planted-{case_dir.name}-{os.getpid()}"
    sh(["docker", "network", "create", "--internal", name])
    try:
        sh(["docker", "run", "--detach", "--name", name, "--network", name, "--network-alias", CASE_HOST, tag])
        for _ in range(tries):
            probe = subprocess.run(
                ["docker", "exec", name, "nc", "-z", "127.0.0.1", str(port)], capture_output=True,
            )
            if probe.returncode == 0:
                break
            time.sleep(1)
        else:
            logs = subprocess.run(["docker", "logs", "--tail", "20", name], text=True, capture_output=True)
            raise RuntimeError(f"the case does not listen on {port}: {(logs.stdout + logs.stderr)[-300:]}")
        yield name
    finally:
        subprocess.run(["docker", "rm", "--force", name], capture_output=True)
        subprocess.run(["docker", "network", "rm", name], capture_output=True)


def export_rootfs(case_dir: Path, into: Path) -> None:
    """Build the case image and unpack its file system, readable by any user."""
    tag = f"planted/{case_dir.name}"
    sh(["docker", "build", "--quiet", "-t", tag, str(case_dir)])
    container = sh(["docker", "create", tag]).stdout.strip()
    try:
        export = subprocess.Popen(["docker", "export", container], stdout=subprocess.PIPE)
        subprocess.run(
            ["tar", "-x", "-C", str(into), "--exclude=dev", "--exclude=proc", "--exclude=sys"],
            stdin=export.stdout, check=True,
        )
        if export.wait() != 0:
            raise RuntimeError("docker export failed")
    finally:
        sh(["docker", "rm", container])
    # The scanner's container runs as another user; private keys are 0600 in the image.
    subprocess.run(["chmod", "-R", "u+rwX,go+rX", str(into)], check=True)
    relink_absolute_symlinks(into)


def relink_absolute_symlinks(root: Path) -> int:
    """Make absolute symlinks point inside the unpacked tree, as they did inside the image.

    `/etc/ssl/certs/x.pem -> /usr/share/ca-certificates/x.crt` is valid in the image and
    dangling once the tree is mounted somewhere else.
    """
    changed = 0
    for directory, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            path = Path(directory) / name
            if not path.is_symlink():
                continue
            link = os.readlink(path)
            if not link.startswith("/"):
                continue
            inside = root / link.lstrip("/")
            path.unlink()
            path.symlink_to(os.path.relpath(inside, start=path.parent))
            changed += 1
    return changed


def run_case(tool: Tool, image: str, image_version: str, case_dir: Path, out: Path,
             seeds: int = 0, rng: int = 0) -> dict:
    manifest = load_case(case_dir.name, case_dir.parent)
    targets = {t["vantage"]: t for t in manifest["targets"]}
    given = sorted(v for v in targets if v in tool.takes)
    row: dict = {"tool": tool.name, "case": case_dir.name, "given": given}
    if not given:
        row["status"] = "not applicable"
        return row
    declined = tool.declines(case_dir, given)
    if declined:
        row["status"] = declined
        return row

    work = Path(tempfile.mkdtemp(prefix=f"planted-{case_dir.name}-"))
    try:
        target = work / "target"
        tool_out = work / "out"
        tool_out.mkdir()
        tool_out.chmod(0o777)
        if isinstance(tool, NetworkTool):
            given = ["network"]
            place = targets["network"]["ref"]
            port = port_of(place)
            with served(case_dir, port) as network:
                command, written = tool.command(image, f"{CASE_HOST}:{port}", tool_out, given, network=network)
                shown = " ".join(command).replace(str(tool_out), "<out>").replace(network, "<network>")
                row["command"] = shown
                proc = subprocess.run(command, text=True, capture_output=True, timeout=1500)
            return record(tool, image_version, case_dir, manifest, given, proc, written, shown, out, row, place=place)
        if "source" in given:
            shutil.copytree(case_dir / targets["source"]["ref"], target)
            given = ["source"]
        else:
            target.mkdir()
            export_rootfs(case_dir, target)
            given = sorted(v for v in given if v in IN_IMAGE)
        seeded = None
        if seeds and "filesystem" in given:
            # a different draw for each case, the same draw for each tool
            seeded = plant(target, seeds, rng + zlib.crc32(case_dir.name.encode()))
            problems = verify(target, seeded)
            if problems:
                raise RuntimeError("seeds are not as planted: " + "; ".join(problems[:3]))
        target.chmod(0o777)

        command, written = tool.command(image, target, tool_out, given)
        shown = " ".join(command).replace(str(target), "<target>").replace(str(tool_out), "<out>")
        row["command"] = shown
        proc = subprocess.run(command, text=True, capture_output=True, timeout=1500)
        return record(tool, image_version, case_dir, manifest, given, proc, written, shown, out, row, seeded=seeded)
    finally:
        subprocess.run(["chmod", "-R", "u+rwX", str(work)], check=False)
        shutil.rmtree(work, ignore_errors=True)


def record(tool: Tool, image_version: str, case_dir: Path, manifest: dict, given: list[str],
           proc: subprocess.CompletedProcess, written: Path | None, shown: str, out: Path, row: dict,
           place: str = "", seeded: dict | None = None) -> dict:
    """Read what the tool wrote, keep it, score it and fill in the row of the summary."""
    raw = written.read_text(encoding="utf-8") if written and written.is_file() else proc.stdout
    try:
        output = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        row["status"] = f"no output to read (exit {proc.returncode})"
        row["stderr_tail"] = (proc.stderr or proc.stdout or "")[-2000:]
        return row

    version = tool.version(output) or image_version
    findings = {
        "tool": tool.name,
        "version": version,
        "case": case_dir.name,
        "vantages": given,
        "findings": tool.findings(output, place),
        "command": shown,
    }
    dest = out / tool.name
    dest.mkdir(parents=True, exist_ok=True)
    kept = "output" if place else "cbom"
    (dest / f"{case_dir.name}.{kept}.json").write_text(json.dumps(output, indent=1), encoding="utf-8")
    (dest / f"{case_dir.name}.json").write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")
    result = score(manifest, findings)
    if place:
        print(describe_port(findings["findings"]), file=sys.stderr, flush=True)
    else:
        print(describe(output, findings["findings"]), file=sys.stderr, flush=True)
        if proc.stderr:
            print("  the tool said on stderr:\n" + proc.stderr[-3000:], file=sys.stderr, flush=True)
        print(raw_at_planted(output, manifest, given), file=sys.stderr, flush=True)
    (dest / f"{case_dir.name}.score.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if seeded:
        seed_result = recall(seeded, findings)
        (dest / f"{case_dir.name}.seeds.json").write_text(json.dumps(seeded, indent=2) + "\n", encoding="utf-8")
        (dest / f"{case_dir.name}.seed-recall.json").write_text(
            json.dumps(seed_result, indent=2) + "\n", encoding="utf-8")
        row["seeds"] = {
            key: seed_result[key] for key in ("overall", "by_stratum", "by_form", "by_directory")
        }
        print(seed_lines(seed_result), file=sys.stderr, flush=True)
    row.update(status="scored", version=version, given=given, **{
        k: result[k]
        for k in ("in_view", "exact", "found", "noticed", "missed", "missed_quantum_vulnerable", "extra",
                  "elsewhere", "unrecognised")
    })
    return row


def describe_port(findings: list[dict]) -> str:
    """What the tool said about the port, for the log: every finding, as the tool spelled it."""
    lines = [f"  findings at the port: {len(findings)}"]
    for finding in findings:
        lines.append(f"    {finding['algorithm']!r} {finding.get('parameter', '')!r} at {finding.get('locator', '')}")
    return "\n".join(lines)


def describe(cbom: dict, findings: list[dict], limit: int = 40) -> str:
    """What the tool's output held, for the log: asset types and the distinct findings."""
    types = Counter(
        (c.get("cryptoProperties") or {}).get("assetType", "?")
        for c in cbom.get("components", [])
        if c.get("type") == "cryptographic-asset"
    )
    distinct = Counter(
        (f["algorithm"], f.get("parameter", ""), re.sub(r"^.*/(?=[^/]+/[^/]+$)", ".../", f.get("locator", "")))
        for f in findings
    )
    lines = [f"  crypto components by type: {dict(types)}; findings: {len(findings)}, distinct: {len(distinct)}"]
    for (algorithm, parameter, locator), count in distinct.most_common(limit):
        lines.append(f"  {count:4d} x {algorithm!r} {parameter!r} at {locator or '(no place)'}")
    return "\n".join(lines)


def raw_at_planted(cbom: dict, manifest: dict, given: list[str], per_asset: int = 3, width: int = 1200) -> str:
    """What the tool's output says at each planted place, as the tool wrote it.

    A score says found or missed. This shows the entry itself, so that a file the
    tool listed without an algorithm can be told from a file it never read.
    """
    components = [json.dumps(c, sort_keys=True) for c in cbom.get("components", [])]
    places: dict[str, list[str]] = {}
    for asset in manifest["assets"]:
        for seen in asset["seen_from"]:
            if seen["vantage"] in given:
                places.setdefault(seen["locator"], []).append(asset["id"])
    lines = ["  raw output at the planted places:"]
    for locator, assets in places.items():
        name = locator.rsplit("/", 1)[-1]
        hits = [c for c in components if name in c]
        lines.append(f"  -- {locator} ({', '.join(assets)}): {len(hits)} component(s) name {name!r}")
        for hit in hits[:max(per_asset, len(assets))]:
            lines.append("     " + (hit if len(hit) <= width else hit[:width] + " ...[cut]"))
    return "\n".join(lines)


def seed_lines(seed_result: dict) -> str:
    """One line for each seed, for the log: what the tool did with it and where it lay."""
    lines = ["  seeds, one by one:"]
    for entry in seed_result["outcomes"]:
        lines.append(
            f"    {entry['id']} {entry['outcome']:<7} {entry['form']:<12} {entry['stratum']:<6} {entry['place']}"
        )
    return "\n".join(lines)


def summary(rows: list[dict], image: str) -> str:
    lines = [
        f"Image: `{image}`",
        "",
        "Noticed: the tool listed the file and named no algorithm of the planted family.",
        "",
        "| Case | Given | In view | Exact | Found | Noticed | Missed | Extra | Note |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in rows:
        if row["status"] == "scored":
            noticed = ", ".join(row.get("noticed", [])) or "none"
            missed = ", ".join(row["missed"]) or "none"
            lines.append(
                f"| {row['case']} | {', '.join(row['given'])} | {row['in_view']} | {len(row['exact'])} "
                f"| {len(row['found'])} | {noticed} | {missed} | {row['extra']} | |"
            )
        else:
            lines.append(f"| {row['case']} | {', '.join(row['given']) or 'nothing'} | | | | | | | {row['status']} |")
    return "\n".join(lines) + "\n"


def _pooled(rows: list[dict], group: str | None = None) -> dict[str, dict]:
    """Seeds planted, seen and exact over all cases, overall or by stratum or form."""
    totals: dict[str, dict] = {}
    for row in rows:
        seeds = row.get("seeds")
        if not seeds:
            continue
        parts = seeds.get(group, {}) if group else {"all": seeds["overall"]}
        for name, part in parts.items():
            total = totals.setdefault(name, {"planted": 0, "seen": 0, "exact": 0, "noticed": 0})
            for key in total:
                total[key] += part.get(key, 0)
    return totals


def _share(part: dict) -> str:
    if not part["planted"]:
        return "none planted"
    low, high = wilson(part["seen"], part["planted"])
    return f"{part['seen']} of {part['planted']} ({low:.2f} to {high:.2f})"


def seed_summary(rows: list[dict]) -> str:
    """The share of the planted seeds the tool reported: per case, then pooled by stratum and form."""
    if not any(row.get("seeds") for row in rows):
        return ""
    lines = [
        "Seeds: known keys and certificates planted into each exported file system before the scan.",
        "Seen is the family reported at the seed's place; the bracket is the 95% Wilson interval.",
        "Noticed is a seed whose file the tool listed without naming an algorithm of its family.",
        "",
        "| Case | Seen | Exact | Noticed | Beside existing key material | Apart from it |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in rows:
        seeds = row.get("seeds")
        if not seeds:
            continue
        strata = seeds["by_stratum"]
        empty = {"planted": 0, "seen": 0}
        lines.append(
            f"| {row['case']} | {_share(seeds['overall'])} | {seeds['overall']['exact']} "
            f"| {seeds['overall'].get('noticed', 0)} "
            f"| {_share(strata.get('beside', empty))} | {_share(strata.get('apart', empty))} |"
        )
    everything = _pooled(rows)["all"]
    strata = _pooled(rows, "by_stratum")
    empty = {"planted": 0, "seen": 0}
    lines.append(
        f"| **all cases** | {_share(everything)} | {everything['exact']} | {everything['noticed']} "
        f"| {_share(strata.get('beside', empty))} | {_share(strata.get('apart', empty))} |"
    )
    lines += ["", "| Form of seed | Seen | Exact | Noticed |", "| --- | --- | --- | --- |"]
    for form, part in sorted(_pooled(rows, "by_form").items()):
        lines.append(f"| {form} | {_share(part)} | {part['exact']} | {part['noticed']} |")
    directories = _pooled(rows, "by_directory")
    if directories:
        lines += [
            "",
            "By directory, over all cases. A tool that reads only the directories on a list of its own",
            "finds the seeds inside them and none outside.",
            "",
            "| Directory | Seen | Noticed |",
            "| --- | --- | --- |",
        ]
        for directory, part in sorted(directories.items()):
            lines.append(f"| `{directory}` | {_share(part)} | {part['noticed']} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a tool's image against the cases and score it.")
    parser.add_argument("--tool", required=True, choices=sorted(TOOLS))
    parser.add_argument("--case", action="append", help="case id; repeat for several (default: all)")
    parser.add_argument("--out", type=Path, default=Path("out"))
    parser.add_argument("--seeds", type=int, default=0,
                        help="plant this many known assets into each exported file system before the scan")
    parser.add_argument("--rng", type=int, default=0, help="which draw of places for the seeds")
    args = parser.parse_args(argv)

    tool = TOOLS[args.tool]
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    image, image_version = resolve_image(tool.image)
    prepared = Path(tempfile.mkdtemp(prefix="planted-tool-"))
    tool.prepare(prepared)

    wanted = set(args.case or [])
    rows = []
    for case_dir in case_dirs(CASES_DIR):
        if wanted and case_dir.name not in wanted:
            continue
        print(f"== {tool.name} on {case_dir.name}", file=sys.stderr, flush=True)
        try:
            row = run_case(tool, image, image_version, case_dir, out, seeds=args.seeds, rng=args.rng)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError) as error:
            detail = getattr(error, "stderr", "") or str(error)
            row = {"tool": tool.name, "case": case_dir.name, "given": [], "status": f"run failed: {str(detail)[-300:]}"}
        print(json.dumps(row), file=sys.stderr, flush=True)
        rows.append(row)

    text = f"## {tool.name}\n\n" + (tool.note + "\n\n" if tool.note else "") + summary(rows, image)
    seeded_text = seed_summary(rows)
    if seeded_text:
        text += "\n" + seeded_text
    (out / f"{tool.name}.summary.md").write_text(text, encoding="utf-8")
    (out / f"{tool.name}.rows.json").write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as handle:
            handle.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
