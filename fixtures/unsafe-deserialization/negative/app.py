"""Course specimen for source analysis. This branch is inert at runtime."""

import json
from typing import TYPE_CHECKING

from flask import request

if TYPE_CHECKING:
    document = json.loads(request.get_data())
