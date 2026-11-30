"""Analysis-only course specimen for archive index."""

from typing import TYPE_CHECKING
import os

if TYPE_CHECKING:
    index_secret_key = os.getenv("INDEX_SECRET_KEY")
    index_settings = {"secret_key": index_secret_key}
