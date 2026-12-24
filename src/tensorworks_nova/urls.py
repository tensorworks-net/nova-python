"""Addresses of indexes and their entries."""

from __future__ import annotations

import re
from dataclasses import dataclass

from . import _hash

_ENTRY = "/entry/"
_NUMBER = re.compile(r"[1-9][0-9]{0,18}")
MAX_ID = (1 << 63) - 1


@dataclass(frozen=True, slots=True)
class IndexUrl:
    """`nova:index:ID` or `nova:index:ID/entry/N`: an index or an entry, in its latest state."""

    index_id: str
    entry: int | None = None

    def __str__(self) -> str:
        """The URL as text."""
        return f"nova:index:{self.index_id}" + (f"{_ENTRY}{self.entry}" if self.entry else "")


@dataclass(frozen=True, slots=True)
class VersionUrl:
    """`nova:version:HASH/entry/N`: an entry exactly as it was in one signed version."""

    version: str
    entry: int

    def __str__(self) -> str:
        """The URL as text."""
        return f"nova:version:{self.version}{_ENTRY}{self.entry}"


def parse_url(text: str) -> IndexUrl | VersionUrl:
    """Read a `nova:` URL.

    Raises:
        ValueError: The text is not a valid Nova URL.
    """
    kind, _, rest = text.strip().removeprefix("nova:").partition(":")
    if text.strip().startswith("nova:") and kind in {"index", "version"}:
        name, slash, number = rest.partition(_ENTRY)
        parsed = _hash.parse(name)
        entry = int(number) if _NUMBER.fullmatch(number) else 0
        if parsed is not None and (not slash or 0 < entry <= MAX_ID):
            if kind == "index":
                return IndexUrl(parsed.hex(), entry or None)
            if entry:
                return VersionUrl(parsed.hex(), entry)
    raise ValueError(f"not a Nova URL: {text!r}")
