from typing import TYPE_CHECKING

from flask import Flask

app = Flask(__name__)

if TYPE_CHECKING:
    def review_query(cursor, account_name):
        return cursor.execute("SELECT id FROM accounts WHERE name = ?", (account_name,))
