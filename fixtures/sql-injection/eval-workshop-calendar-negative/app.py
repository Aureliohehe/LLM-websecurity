"""Analysis-only course specimen for workshop calendar."""

from typing import TYPE_CHECKING
from sqlite3 import Cursor
from flask import request

if TYPE_CHECKING:
    cursor: Cursor
    track = request.args.get("track", "")
    cursor.execute("SELECT starts_at FROM sessions WHERE track = :track", {"track": track})
