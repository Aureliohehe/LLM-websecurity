from pathlib import Path
from typing import TYPE_CHECKING

from flask import Flask, request, send_file

app = Flask(__name__)

if TYPE_CHECKING:
    # Static review example only. The application exposes no download route.
    def review_download():
        return send_file(Path(request.args.get("name", "")))
