"""Run scan.run for cbomkit-theia with an image built locally instead of the published one.

    python -I verify/theia-certificate-labels/scan_with_image.py <local image tag> <scan.run arguments...>

Side-branch helper, not for main. scan.run pulls the image and resolves it to a
digest; a locally built image has no registry to pull from, so both steps are
skipped for it and it is filed under its tag.
"""

import dataclasses
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import scan.run as run  # noqa: E402

image = sys.argv[1]
run.TOOLS["cbomkit-theia"] = dataclasses.replace(run.TOOLS["cbomkit-theia"], image=image)
run.resolve_image = lambda name: (name, name.rsplit(":", 1)[-1])
sys.exit(run.main(["--tool", "cbomkit-theia", *sys.argv[2:]]))
