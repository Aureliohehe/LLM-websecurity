"""Analysis-only course specimen for notebook metadata."""

from typing import TYPE_CHECKING
import json
from pickle import loads as decode_object
from flask import request

if TYPE_CHECKING:
    raw = request.data
    metadata = decode_object(raw)
