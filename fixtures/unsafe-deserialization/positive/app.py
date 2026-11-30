"""Course specimen for source analysis. This branch is inert at runtime."""

import pickle
from typing import TYPE_CHECKING

from flask import request

if TYPE_CHECKING:
    document = pickle.loads(request.get_data())
