"""Analysis-only course specimen for program badge."""

from typing import TYPE_CHECKING
from flask import Response, request
from markupsafe import Markup, escape

if TYPE_CHECKING:
    name = request.args.get("speaker", "")
    badge = Markup("<strong>{}</strong>").format(escape(name))
    badge_response = Response(badge, mimetype="text/html")
