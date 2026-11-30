"""Analysis-only course specimen for gallery label."""

from typing import TYPE_CHECKING
from flask import Response, request
from markupsafe import Markup, escape

if TYPE_CHECKING:
    label = Markup(escape(request.args.get("label", "")))
    label_response = Response(label, mimetype="text/html")
