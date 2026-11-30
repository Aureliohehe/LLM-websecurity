"""Course specimen for source analysis. This branch is inert at runtime."""

from typing import TYPE_CHECKING

from flask import request
from markupsafe import Markup

if TYPE_CHECKING:
    caption = Markup(request.args.get("caption", ""))
