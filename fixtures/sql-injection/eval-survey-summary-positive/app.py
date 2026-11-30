"""Analysis-only course specimen for survey summary."""

from typing import TYPE_CHECKING
from sqlite3 import Cursor
from flask import request

if TYPE_CHECKING:
    cursor: Cursor
    region = request.args.get("region", "")
    query = "SELECT COUNT(*) FROM survey WHERE region = '" + region + "'"
    cursor.execute(query)
