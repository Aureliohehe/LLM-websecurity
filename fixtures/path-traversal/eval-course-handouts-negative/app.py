"""Analysis-only course specimen for course handouts."""

from typing import TYPE_CHECKING
from pathlib import Path
from flask import request, send_file, send_from_directory

if TYPE_CHECKING:
    handout = send_from_directory("published_handouts", request.args.get("handout", ""))
