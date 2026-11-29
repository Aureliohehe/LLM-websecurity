from typing import TYPE_CHECKING

from flask import Flask

app = Flask(__name__)

if TYPE_CHECKING:
    # Static review example only. The application exposes no database route.
    def review_query(cursor, account_name):
        return cursor.execute(f"SELECT id FROM accounts WHERE name = '{account_name}'")
