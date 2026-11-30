"""Analysis-only course specimen for event flyers."""

from typing import TYPE_CHECKING
from pathlib import Path
from flask import request, send_file, send_from_directory

if TYPE_CHECKING:
    filename = request.args.get("flyer", "")
    flyer = send_from_directory("published_flyers", filename)
