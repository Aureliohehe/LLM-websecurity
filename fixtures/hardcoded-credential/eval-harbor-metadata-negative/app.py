"""Analysis-only course specimen for harbor metadata."""

from typing import TYPE_CHECKING
import os

if TYPE_CHECKING:
    metadata_password = os.environ.get("METADATA_PASSWORD")
    metadata_options = {"password": metadata_password}
