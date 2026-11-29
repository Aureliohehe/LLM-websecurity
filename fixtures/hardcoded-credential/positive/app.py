from flask import Flask

app = Flask(__name__)
api_token = "course-fixture-placeholder"


@app.get("/health")
def health():
    return {"status": "ok"}
