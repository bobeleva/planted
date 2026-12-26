# The algorithms of a Python program that uses cryptography

A lab for [cdxgen](https://github.com/cdxgen/cdxgen), in the format of its [labs guide](https://github.com/cdxgen/.github/blob/main/labs/README.md).

It asks one question: does the CBOM name the algorithm that a Python program uses through the library
[cryptography](https://cryptography.io)? There are 34 uses of the library, and each is imported in six ways.

| Of the 204 programs, the CBOM | 13.12.0 | [#5232](https://github.com/cdxgen/cdxgen/pull/5232) at 0b54aaa |
| --- | --- | --- |
| names the algorithm | 53 | 147 |
| names only something else that is true, such as the hash inside a signature | 25 | 4 |
| names an algorithm that the program does not use | 9 | 4 |
| names no algorithm | 117 | 49 |

Neither names an algorithm at the 13 controls, and #5232 keeps every right name of 13.12.0. [What is left](#what-is-left) says
what atom, the analyzer that cdxgen starts, has about the other 57 programs.

## Run it

```sh
pip install -r requirements.txt
python run.py --image ghcr.io/cdxgen/cdxgen:13.12.0              # a container image, needs docker
python run.py --cdxgen cdxgen                                    # the cdxgen on PATH
python run.py --cdxgen "node /path/to/checkout/bin/cdxgen.js"    # a checkout
```

One command writes the programs, runs each of them, proves which algorithm it used, scans them all at once and prints the
comparison. It takes less than a minute, without the time to pull the image, and needs Python 3.10 or later. The scan has the
options of `cbom -t python` and `--no-install-deps`. It needs no network; `--image` runs it with `--network none`.

Exit status 0 means that every program is right or is marked open in the manifest. The 57 programs that #5232 leaves are
marked open with [issue 1047](https://github.com/cdxgen/cdxgen/issues/1047), so #5232 gives 0. The last line counts how many are
right, wrong, still open and fixed.

## What is in it

| File | What it is |
| --- | --- |
| `uses.py` | The 34 uses: the lines of each one, and which names in a CBOM count. |
| `controls.py` | 13 programs that use no algorithm, although they look as if they did. |
| `generate.py` | Writes the 217 programs into `out/app`. The same bytes on every run. |
| `manifest.json` | One entry per program: how it is made, the algorithm it uses, what the oracle found, and whether it is open. Follows `case-manifest.schema.json`. |
| `oracle.py` | Runs every program and recognises the algorithm from what it returns. |
| `mutants.py` | Changes 17 programs on purpose and checks that the oracle notices each change. |
| `run.py` | The one command. |
| `results/` | Our two runs: the report with one row per use, the CBOM as cdxgen wrote it, and what the oracle and the mutants printed. |

A program is a function of two to four lines, such as `out/app/sha256/alias.py`:

```python
"""Hashes a message."""

from cryptography.hazmat.primitives.hashes import SHA256 as Algorithm, Hash as Digest


def run(message: bytes) -> dict:
    digest = Digest(Algorithm())
    digest.update(message)
    return {"digest": digest.finalize()}
```

The six ways differ only in how the program gets the name from the library:

| Way | For example | 13.12.0 names | #5232 names |
| --- | --- | --- | --- |
| `name` | `from … import SHA256` | 13 of 34 | 31 of 34 |
| `module` | `from … import hashes`, then `hashes.SHA256` | 14 | 31 |
| `full` | `import ….hashes`, then `….hashes.SHA256` | 13 | 31 |
| `module_alias` | `import ….hashes as library`, then `library.SHA256` | 13 | 31 |
| `alias` | `from … import SHA256 as Algorithm` | 0 | 23 |
| `assigned` | `from … import SHA256`, then `Algorithm = SHA256` | 0 | 0 |

A control must stay without an algorithm. Names stand only in comments, in strings or in an annotation. A class is imported,
gets another name, stands in a table or in `isinstance`, and is never used. A class or a module is the program's own. Four
controls use a part of the library that is no algorithm: an exception, the comparison in constant time, the padding to whole
blocks, a certificate name.

## How the answer is known

Each of the 204 programs runs, and returns its keys and its result. The oracle does not read its code. It takes the result to other
implementations and tries those of its 42 algorithms that give a result of this kind: it verifies the signature, opens the
sealed message, or computes the shared secret, the digest, the tag or the derived key again. In all 204 programs exactly one
succeeds, and it is the one in the manifest.

The other implementations are [PyCryptodome](https://www.pycryptodome.org) for most algorithms, kyber-py and dilithium-py for
ML-KEM and ML-DSA, and argon2-cffi for Argon2. Poly1305, finite-field DH and the check of a Fernet token are a few lines in
`oracle.py`. None of them shares code with cdxgen or with cryptography.

A control returns nothing. While it runs, Python's profiler notes which parts of the library it calls, and none has an
algorithm.

`mutants.py` changes 17 programs: X448 for X25519, another curve, a shorter key, another signature scheme, one iteration more
in PBKDF2, a control that makes a key and keeps quiet about it, and others. The oracle notices all of them.

## What is left

| Programs | The algorithm | Why #5232 does not name it |
| --- | --- | --- |
| 13 | Poly1305; with `alias` also Triple DES, SHA-256, SHA3-256, SHA-1, MD5, HMAC, PBKDF2 and scrypt | The call is in a data flow, with the library's name as its `fullName`. `classUsages` in `lib/inventory/pythonCrypto.js` has no line for these classes, so the text of the call is read: it has the alias, and `Poly1305(key)` gives no name. |
| 10 | ECDH P-256, ML-KEM-768 | The call is in no data flow. The flow of ECDH has only the key and its curve, which become `ECDSA-P256`, a signature, or nothing with `alias`. |
| 34 | every algorithm with `assigned` | The call is in no data flow, or only under the name of the variable. |

The names are in another output of the same run. atom's `usages` slice, which cdxgen reads too, ties the calls of all 204
programs to the library's own names, and has no call of an algorithm at the 13 controls. From `sha256/assigned.py`, shortened:

```json
{"targetObj": {"typeFullName": "cryptography.hazmat.primitives.hashes.SHA256"}, "argToCalls": [{"callName": "Algorithm", "lineNumber": 10, "position": -1}]}
```

It has no values of arguments and no flow, so it gives the class and the line, but not the size of a key.

## Limits

- One library, version 51.0.1, and Python 3.12. Other libraries are another question.
- The programs are written for this lab. Each has one use, and none has a framework or user input.
- Only the names of algorithms are compared, not key sizes, curves, modes, object identifiers or lines. A wrong size or curve
  in the name counts as wrong. The occurrences of the library's own component are not read.
- The oracle proves which algorithm made a result. That a program uses no other one can be seen in its few lines.
- Not in the grid: an object that a program keeps on `self` or as an attribute of a class, and names that only appear when
  the program runs, such as `getattr(hashes, name)`.
- Run on Linux x86_64 only.

## Safety and licence

The programs make their keys when they run and keep them in memory. The lab uses MD5, SHA-1, Triple DES and DSA because an
inventory has to find them, not because anyone should use them. Apache-2.0, like the rest of this repository.

An AI agent wrote this lab and asked a person for decisions and approval along the way.
