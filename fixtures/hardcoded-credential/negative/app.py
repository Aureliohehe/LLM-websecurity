import os

from flask import Flask

app = Flask(__name__)
api_token = os.environ.get("APP_API_TOKEN")


@app.get("/health")
def health():
    return {"status": "ok"}
