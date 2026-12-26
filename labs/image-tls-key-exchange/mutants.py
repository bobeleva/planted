"""Change servers on purpose and check that the oracle notices every one.

    python generate.py && python images.py
    python mutants.py

Each mutant starts an unchanged image with one thing changed: another configuration file is mounted over the server's own,
or OPENSSL_CONF points the library away from the system's `openssl.cnf`. The two readers must then give the other answer.
Where only OPENSSL_CONF is changed, this also proves the cause: it is that file that keeps the server classical. The last
mutant changes a client, for the reader of client offers.
"""

from __future__ import annotations

import sys
from dataclasses import replace

import generate
import oracle
import tlswire
from generate import CLASSICAL, HYBRID

CASES = {case.name: case for case in generate.CASES}
# case, and what is changed in the terms of `generate.Case`
MUTANTS = [
    ("ubi9-httpd", {"system": ""}),
    ("al2023-nginx", {"system": ""}),
    ("ubi9-httpd-own-hybrid", {"own": ""}),
    ("ubi9-nginx", {"own": HYBRID}),
    ("ubi10-nginx", {"own": CLASSICAL}),
    ("debian13-nginx", {"own": CLASSICAL}),
    ("debian13-haproxy", {"own": CLASSICAL}),
    ("debian13-haproxy", {"versions": "1.2"}),
]


def options(name: str, change: dict[str, str]) -> list[str]:
    """What `docker run` needs to start the case's image with this change."""
    if "system" in change:
        return ["-e", "OPENSSL_CONF=/dev/null"]
    mutant = replace(CASES[name], **change)
    path = generate.OUT / "mutants" / f"{name}.conf"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(generate.configuration(mutant.server, mutant.versions, mutant.own), encoding="utf-8")
    path.chmod(0o644)
    return ["-v", f"{path}:{generate.SERVERS[mutant.server][0]}:ro"]


def main() -> int:
    missed = 0
    for name, change in MUTANTS:
        before, now = (generate.server_answer(case)[0] for case in (CASES[name], replace(CASES[name], **change)))
        assert before != now, name
        for line, wanted in (([], before), (options(name, change), now)):
            with oracle.running(name, *line) as (container, port):
                said = {reader: ask(container, port)["keyExchange"] for reader, ask in oracle.READERS.items()}
            good = set(said.values()) == {wanted}
            missed += not good
            what = " ".join(f"{key}={value or 'none'}" for key, value in change.items()) if line else "unchanged"
            print(f"{'ok    ' if good else 'MISSED'} {name}, {what}: {said}")

    plain = oracle.offers("debian13-nginx", "curl")
    limited = oracle.offers("debian13-nginx", "curl", "curl -sk --max-time 8 --curves X25519 https://lab.test:{port}/")
    good = tlswire.key_exchange(plain) == HYBRID and limited == ["x25519"]
    missed += not good
    print(f"{'ok    ' if good else 'MISSED'} curl in debian13-nginx offers {plain}, with --curves X25519 {limited}")
    print(f"{len(MUTANTS) + 1} mutants, {missed} missed")
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
