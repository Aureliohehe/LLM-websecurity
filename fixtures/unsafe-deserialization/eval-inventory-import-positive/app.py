"""Analysis-only course specimen for inventory import."""

from typing import TYPE_CHECKING
import json
import pickle
from flask import request

if TYPE_CHECKING:
    inventory = pickle.loads(request.get_data())
