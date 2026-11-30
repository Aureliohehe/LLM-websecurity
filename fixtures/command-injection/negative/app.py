"""Course specimen for source analysis. This branch is inert at runtime."""

import subprocess
from typing import TYPE_CHECKING

from flask import request

if TYPE_CHECKING:
    subprocess.run(["printf", "%s", request.args.get("label", "")], shell=False)
