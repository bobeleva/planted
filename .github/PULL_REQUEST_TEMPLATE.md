What this adds or changes, in a sentence or two.

**A new or changed case**

- [ ] `case.yaml` lists every asset I planted, and nothing I did not
- [ ] `verify.sh` checks each asset inside the built image, and fails when the asset is wrong
- [ ] keys are generated while the image builds; no key material is in the diff
- [ ] `python -m planted.validate` and `python -m pytest -q` pass

**A new or changed adapter**

- [ ] a real output of the tool is added under `tests/fixtures/`, with the tool's version and the command that produced it
- [ ] a test reads that output

**Results**

- [ ] the findings file names the tool's version and the command, so the run can be repeated

If a tool that writes code helped with this, say so here. You answer for what you submit either way.
