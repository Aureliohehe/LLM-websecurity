from typing import TYPE_CHECKING

from flask import Flask, request, send_from_directory

app = Flask(__name__)

if TYPE_CHECKING:
    def review_download():
        return send_from_directory("reports", request.args.get("name", ""))
