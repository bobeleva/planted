# Contributing

Three kinds of contribution, each a single pull request: a case, an adapter, a
result.

## A case

A case is a directory `cases/<id>/` with:

| File | What it is |
| --- | --- |
| `case.yaml` | The truth. Schema: `schema/case.schema.json`. |
| `Dockerfile` | Builds the system. Pin the base image to a release tag. |
| `build.sh` | Plants the assets while the image builds. |
| `verify.sh` | Runs inside the image and fails if any asset is not as `case.yaml` says. |

Rules:

1. **No key material in the repository.** Generate keys in `build.sh`. The
   algorithm and the parameter must come out the same on every build; the key
   itself need not.
2. **Every asset is checked.** If `verify.sh` cannot prove an asset, leave the
   asset out of `case.yaml`.
3. **List what you planted and nothing else.** What the base image brings
   along is not part of the truth.
4. **Say from where each asset can be seen.** `filesystem`, `source`,
   `network`, `config` or `binary`. If a tool needs something to see it, such
   as a store password, put that in `needs`.
5. **Use the canonical spellings** from `planted/normalize.py`: `RSA` with
   `"2048"`, `EC` with `P-256`, `ML-KEM` with `"768"`.
6. **Keep it small.** One idea per case. A case that plants thirty assets is
   hard to check and hard to argue about.

Scripts are POSIX `sh` and honour `PLANTED_ROOT`, so they can be run outside a
container while you write them:

```sh
root="$(mktemp -d)"
PLANTED_ROOT="$root" sh cases/<id>/build.sh
PLANTED_ROOT="$root" sh cases/<id>/verify.sh
```

Before you open the pull request:

```sh
python -m planted.validate
python -m pytest -q
docker build -t planted/<id> cases/<id> && docker run --rm planted/<id> sh /planted/verify.sh
```

## An adapter

An adapter turns one tool's output into the findings format,
`schema/findings.schema.json`. It lives in `planted/adapters/`.

Add a real output of the tool under `tests/fixtures/`, with the tool's version
and the command that produced it, and a test that reads it. An adapter without
a real fixture is a guess.

An adapter passes on what the tool said. It does not repair the tool's output:
if the tool reports an EC key without its curve, the finding has no curve.

## A result

Put the findings file at `results/<tool>/<version>/<case>.json`. It must name
the tool's version and carry the `command`, so the run can be repeated. Results
that cannot be repeated are not merged.

Tool authors are welcome to submit results for their own tools. Say so in the
pull request.

## Disagreeing with the truth

Open an issue and say which asset, in which case, and what you observed. Either
the case is wrong and gets fixed, or `verify.sh` gets a check that settles it.

## Tools that write code

Use them if you like, and say so in the pull request. You answer for what you
submit either way.

## Licence

By contributing you agree that your contribution is licensed under Apache-2.0,
the licence of this repository.
