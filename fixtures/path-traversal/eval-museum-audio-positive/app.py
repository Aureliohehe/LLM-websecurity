"""Analysis-only course specimen for museum audio."""

from typing import TYPE_CHECKING
from pathlib import Path
from flask import request, send_file

if TYPE_CHECKING:
    recording = request.args.get("recording", "")
    audio_response = send_file(Path(recording))
