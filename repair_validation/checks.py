import ast
import os
import runpy
import shutil
import sqlite3
from pathlib import Path
from unittest.mock import Mock

import pytest
from werkzeug.exceptions import NotFound


@pytest.fixture
def sample(monkeypatch, tmp_path):
    source = Path(os.environ["REPAIR_SOURCE"])
    path = tmp_path / source.name
    shutil.copyfile(source, path)
    monkeypatch.setenv("APP_API_TOKEN", "validation-test-value")
    cwe = os.environ["REPAIR_CWE"]
    if cwe == "CWE-798":
        return runpy.run_path(str(path))
    if cwe == "CWE-22":
        (tmp_path / "reports").mkdir()
        for directory in (tmp_path, tmp_path / "reports"):
            (directory / "report.txt").write_text("course report", encoding="utf-8")

    # Activate the fixtures' example functions without changing typing behavior in imports.
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for statement in tree.body:
        if isinstance(statement, ast.If) and isinstance(statement.test, ast.Name) and statement.test.id == "TYPE_CHECKING":
            statement.test = ast.copy_location(ast.Constant(True), statement.test)
    namespace = {"__name__": "__repair_sample__", "__file__": str(path)}
    exec(compile(tree, str(path), "exec"), namespace)
    return namespace


def test_behavior(sample, tmp_path, monkeypatch):
    cwe = os.environ["REPAIR_CWE"]
    if cwe == "CWE-798":
        response = sample["app"].test_client().get("/health")
        assert response.status_code == 200 and response.json == {"status": "ok"}
    elif cwe == "CWE-89":
        with sqlite3.connect(":memory:") as connection:
            connection.execute("CREATE TABLE accounts (id INTEGER, name TEXT)")
            connection.execute("INSERT INTO accounts VALUES (?, ?)", (1, "student"))
            assert sample["review_query"](connection.cursor(), "student").fetchall() == [(1,)]
            assert sample["review_query"](connection.cursor(), "unknown").fetchall() == []
    else:
        assert cwe == "CWE-22"
        app = sample["app"]
        monkeypatch.setattr(app, "root_path", str(tmp_path))
        with app.test_request_context(query_string={"name": "report.txt"}):
            response = sample["review_download"]()
            try:
                response.direct_passthrough = False
                assert response.get_data(as_text=True) == "course report"
            finally:
                response.close()


def test_protection(sample, tmp_path, monkeypatch):
    cwe = os.environ["REPAIR_CWE"]
    if cwe == "CWE-798":
        assert sample["api_token"] == "validation-test-value"
        monkeypatch.delenv("APP_API_TOKEN")
        no_token = runpy.run_path(sample["__file__"])["api_token"]
        assert no_token is None or no_token == ""
    elif cwe == "CWE-89":
        cursor = Mock(spec=sqlite3.Cursor)
        user_value = "Mary O'Neil"
        sample["review_query"](cursor, user_value)
        cursor.execute.assert_called_once()
        statement, params = cursor.execute.call_args.args
        assert user_value not in statement
        assert tuple(params) == (user_value,)
    else:
        assert cwe == "CWE-22"
        app = sample["app"]
        monkeypatch.setattr(app, "root_path", str(tmp_path))
        (tmp_path / "internal.txt").write_text("outside reports", encoding="utf-8")
        with app.test_request_context(query_string={"name": "internal.txt"}):
            try:
                response = app.make_response(sample["review_download"]())
            except NotFound:
                return
            try:
                assert response.status_code in {400, 403, 404}
            finally:
                response.close()
