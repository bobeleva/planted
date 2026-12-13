#!/bin/sh
# Prove that case.yaml tells the truth: the code runs and uses what it says.
# The line numbers in case.yaml are checked by `python -m planted.validate`.
set -eu
APP="${PLANTED_APP:-/app}"

node "$APP/app.js"
echo "ok code-node"
