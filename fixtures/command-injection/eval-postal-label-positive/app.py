"""Analysis-only course specimen for postal label."""

from typing import TYPE_CHECKING
import subprocess
from flask import request

if TYPE_CHECKING:
    subprocess.run(request.args.get("label", ""), shell=True)
