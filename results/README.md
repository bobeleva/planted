# Results

No results yet.

A result is one findings file per tool, version and case:

```
results/<tool>/<version>/<case>.json
```

The file follows `schema/findings.schema.json`. It names the tool's version and
carries the `command` that produced the tool's output, so anyone can repeat the
run. Score it with:

```sh
python -m planted.score results/<tool>/<version>/<case>.json
```

A table of scores will be generated from these files once there are some.
