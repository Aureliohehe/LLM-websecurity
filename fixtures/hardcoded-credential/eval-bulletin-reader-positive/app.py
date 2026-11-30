"""Analysis-only course specimen for bulletin reader."""

from typing import TYPE_CHECKING
from os import getenv

if TYPE_CHECKING:
    bulletin_api_key = "course-fixture-placeholder"
    reader_options = {"api_key": bulletin_api_key}
