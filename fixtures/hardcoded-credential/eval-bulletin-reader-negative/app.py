"""Analysis-only course specimen for bulletin reader."""

from typing import TYPE_CHECKING
from os import getenv

if TYPE_CHECKING:
    bulletin_api_key = getenv("BULLETIN_API_KEY")
    reader_options = {"api_key": bulletin_api_key}
