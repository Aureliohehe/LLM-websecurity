"""Analysis-only course specimen for community announcement."""

from typing import TYPE_CHECKING
from flask import Response, request
from markupsafe import escape

if TYPE_CHECKING:
    announcement = request.args.get("announcement", "")
    html_response = Response(f"<section>{escape(announcement)}</section>", mimetype="text/html")
