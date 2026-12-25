"""Turn the action's `path` input into a safe semgrep target.

Quoting stops shell expansion but not a value such as `--config=...` being read
as an option, nor `../` or a symlink leaving the checkout. The result stays
relative and starts with `./`: an absolute target puts absolute file URIs in the
SARIF report, which code scanning cannot map back to the repository.
"""

import os
import sys
from pathlib import Path

workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve()
supplied = os.environ["SCAN_PATH"]
target = Path(supplied).resolve()
if not supplied or not target.is_relative_to(workspace) or not target.exists():
    sys.exit("scan path must exist inside GITHUB_WORKSPACE")
sys.stdout.write("./" + Path(os.path.relpath(target)).as_posix())
