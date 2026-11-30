"""Analysis-only course specimen for library search."""

from typing import TYPE_CHECKING
from sqlite3 import Cursor
from flask import request

if TYPE_CHECKING:
    cursor: Cursor
    shelf = request.args.get("shelf", "")
    cursor.execute("SELECT title FROM books WHERE shelf = ?", (shelf,))
