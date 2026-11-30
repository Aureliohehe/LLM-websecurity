"""Analysis-only course specimen for museum audio."""

from typing import TYPE_CHECKING
from pathlib import Path
from flask import request, send_file

if TYPE_CHECKING:
    recordings = {"welcome": Path("published_audio/welcome.ogg")}
    recording = request.args.get("recording", "welcome")
    if recording in recordings:
        audio_response = send_file(recordings[recording])
