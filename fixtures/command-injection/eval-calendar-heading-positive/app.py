"""Analysis-only course specimen for calendar heading."""

from typing import TYPE_CHECKING
from subprocess import Popen
from flask import request

if TYPE_CHECKING:
    heading = request.args.get("heading", "")
    Popen(f"printf %s {heading}", shell=True)
