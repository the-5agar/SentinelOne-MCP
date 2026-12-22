"""Validation of query parameters, shared by every API area.

Each area declares the parameters it accepts in a ``FilterSpec``. Anything else
is rejected before a request is made.
"""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from functools import cached_property
from typing import Any

MAX_LIMIT = 1000  # documented range for ``limit`` is 1-1000
MAX_SKIP = 1000  # documented range for ``skip`` is 0-1000

_DIGITS = re.compile(r"\d+")
_IDENTIFIER = re.compile(r"[A-Za-z_]+")


@dataclass(frozen=True)
class FilterSpec:
    """The parameters one endpoint accepts, grouped by the kind of value they take."""

    hint: str  # where the model can look up the supported names
    ids: frozenset[str] = frozenset()  # comma-separated numeric IDs
    multi: frozenset[str] = frozenset()  # one value or a comma-separated list
    text: frozenset[str] = frozenset()
    bools: frozenset[str] = frozenset()
    times: frozenset[str] = frozenset()
    json: frozenset[str] = frozenset()  # {"key": ["value", ...]}

    @cached_property
    def canonical(self) -> dict[str, str]:
        """Lower-cased name -> the API's spelling (the API is case-sensitive)."""
        names = self.ids | self.multi | self.text | self.bools | self.times | self.json
        return {name.lower(): name for name in names}


class FilterError(ValueError):
    """Raised when a tool argument is not valid for the Threats API."""


def validate_id(value: Any, label: str = "id") -> str:
    """Return ``value`` as a numeric ID string (also guards URL path segments)."""
    text = str(value).strip()
    if not _DIGITS.fullmatch(text):
        raise FilterError(f"{label} must be a numeric ID, got {value!r}")
    return text


def _multi(name: str, value: Any, *, numeric: bool) -> str:
    items = [value] if isinstance(value, str | int) else value
    if isinstance(value, bool) or not isinstance(items, list | tuple):
        raise FilterError(f"Filter '{name}' needs a string or a list of strings")
    parts = [str(item).strip() for item in items if not isinstance(item, bool)]
    if not parts or not all(parts) or len(parts) != len(items):
        raise FilterError(f"Filter '{name}' has an empty or invalid value")
    if numeric:
        parts = [validate_id(part, name) for part in ",".join(parts).split(",")]
    return ",".join(parts)


def _bool(name: str, value: Any) -> str:
    if not isinstance(value, bool):
        raise FilterError(f"Filter '{name}' must be true or false")
    return "true" if value else "false"


def _time(name: str, value: Any) -> str:
    try:
        datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise FilterError(
            f"Filter '{name}' must be ISO 8601, e.g. 2018-02-27T04:49:26.257525Z"
        ) from exc
    return str(value)


def _json_tags(name: str, value: Any) -> str:
    if not isinstance(value, dict) or not all(isinstance(v, list) for v in value.values()):
        raise FilterError(f"Filter '{name}' must be an object mapping tag keys to lists")
    return json.dumps(value, separators=(",", ":"))


def _text(name: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise FilterError(f"Filter '{name}' must be a non-empty string")
    return value.strip()


def build_filters(spec: FilterSpec, filters: Mapping[str, Any] | None) -> dict[str, str]:
    """Validate ``filters`` against ``spec`` and return them as query-string values.

    ``None`` values are ignored. Unknown names raise ``FilterError`` so a
    misspelt filter can never silently return unfiltered results. Names are
    matched in any casing and sent with the API's own spelling (e.g. ``incidentStatuses``).
    """
    query: dict[str, str] = {}
    for raw_name, value in (filters or {}).items():
        if value is None:
            continue
        name = spec.canonical.get(raw_name.lower())
        if name is None:
            raise FilterError(f"Unknown filter '{raw_name}'. {spec.hint}")
        if name in spec.ids or name in spec.multi:
            query[name] = _multi(name, value, numeric=name in spec.ids)
        elif name in spec.bools:
            query[name] = _bool(name, value)
        elif name in spec.times:
            query[name] = _time(name, value)
        elif name in spec.json:
            query[name] = _json_tags(name, value)
        else:
            query[name] = _text(name, value)
    return query


def build_paging(
    limit: int,
    skip: int | None = None,
    cursor: str | None = None,
    sort_by: str | None = None,
    sort_order: str | None = None,
) -> dict[str, str | int]:
    """Validate the pagination and sorting arguments shared by list endpoints."""
    if isinstance(limit, bool) or not 1 <= limit <= MAX_LIMIT:
        raise FilterError(f"limit must be between 1 and {MAX_LIMIT}")
    paging: dict[str, str | int] = {"limit": limit}
    if skip is not None:
        if isinstance(skip, bool) or not 0 <= skip <= MAX_SKIP:
            raise FilterError(f"skip must be between 0 and {MAX_SKIP}; use cursor beyond that")
        paging["skip"] = skip
    if cursor is not None:
        if not cursor.strip():
            raise FilterError("cursor must be the nextCursor value of a previous response")
        paging["cursor"] = cursor.strip()
    for name, value in (("sortBy", sort_by), ("sortOrder", sort_order)):
        if value is not None:
            if not _IDENTIFIER.fullmatch(value):
                raise FilterError(f"{name} must contain only letters and underscores")
            paging[name] = value
    return paging
