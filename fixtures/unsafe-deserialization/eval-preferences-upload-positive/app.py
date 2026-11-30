"""Analysis-only course specimen for preferences upload."""

from typing import TYPE_CHECKING
import json
import pickle
from flask import request

if TYPE_CHECKING:
    upload_stream = request.files["preferences"].stream
    preferences = pickle.load(upload_stream)
