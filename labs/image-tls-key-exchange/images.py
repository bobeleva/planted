"""Build the images. This is the step that needs the network.

    python images.py                       # all of them
    python images.py ubi9-httpd            # some of them
    python images.py --save ubi9-httpd     # and write out/ubi9-httpd/image.tar, the archive that cdxgen reads

The base images are pinned by digest. Nine images also install a package from their distribution's repository; those get
the version of the day, and `versions` says which.
"""

from __future__ import annotations

import argparse
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "out"
PACKAGES = "openssl-libs libssl3 libssl3t64 nginx httpd haproxy"
# Prints one package with its version per line, whatever the package manager is, and then the group list of the crypto policy.
ASK = f"""
if command -v rpm >/dev/null; then rpm -q --qf '%{{NAME}} %{{VERSION}}-%{{RELEASE}}\\n' {PACKAGES} | grep -v 'not installed'
elif command -v dpkg-query >/dev/null; then dpkg-query -W -f '${{Package}} ${{Version}}\\n' {PACKAGES} 2>/dev/null | grep ' .'
else for p in {PACKAGES}; do apk list -I "$p" 2>/dev/null | cut -d' ' -f1; done; fi
grep -h '^Groups' /etc/crypto-policies/back-ends/opensslcnf.config 2>/dev/null
true
"""


def docker(*line: str) -> str:
    done = subprocess.run(["docker", *line], capture_output=True, text=True, check=False)
    if done.returncode:
        raise SystemExit(f"docker {' '.join(line)}\n{(done.stdout + done.stderr)[-3000:]}")
    return done.stdout


def tag(name: str) -> str:
    return f"planted-lab/{name}"


def versions(name: str) -> list[str]:
    """The packages that matter here, and the group list of the image's crypto policy if it has one."""
    return docker("run", "--rm", "--network", "none", "--entrypoint", "sh", tag(name), "-c", ASK).split("\n")[:-1]


def build(name: str) -> None:
    docker("build", "-q", "-t", tag(name), str(OUT / name))


def save(name: str) -> Path:
    """The image as an archive, which is what cdxgen reads. A few hundred megabytes."""
    archive = OUT / name / "image.tar"
    docker("save", "-o", str(archive), tag(name))
    archive.chmod(0o644)
    return archive


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("names", nargs="*", help="cases, all of them by default")
    parser.add_argument("--save", action="store_true", help="also write each image as an archive")
    args = parser.parse_args()
    for name in args.names or sorted(p.parent.name for p in OUT.glob("*/Dockerfile")):
        build(name)
        print(name, *versions(name), sep="\n    ", flush=True)
        if args.save:
            print(f"    {save(name).relative_to(HERE)}")


if __name__ == "__main__":
    main()
