"""Analysis-only course specimen for ticket summary."""

from typing import TYPE_CHECKING
import os
from flask import request

if TYPE_CHECKING:
    tag = request.args.get("tag", "")
    os.system("printf %s " + tag)
