"""A validated GET request and the shaping of its response, free of I/O."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from sentinelone_mcp.core.threats.cleaning import remove_empty
from sentinelone_mcp.core.threats.normalize import norm_time, trim

JsonDict = dict[str, Any]
Cleaner = Callable[[list[JsonDict]], list[JsonDict]]

TIME_FIELDS = ("createdAt", "updatedAt")


@dataclass(frozen=True)
class Query:
    """A validated GET request and the function that turns its body into the result.

    Building one does no I/O, which keeps validation, parameters and cleaning
    apart from the HTTP client.
    """

    path: str
    params: JsonDict
    parse: Callable[[JsonDict], JsonDict]


def compact(record: Mapping[str, Any], fields: tuple[str, ...]) -> JsonDict:
    """Keep only ``fields``, trim long text, normalize times and drop empties."""
    row = {name: trim(record.get(name)) for name in fields}
    for name in fields:
        if (name in TIME_FIELDS or name.endswith(("Date", "Time", "At"))) and row[name]:
            row[name] = norm_time(row[name])
    cleaned: JsonDict = remove_empty(row)
    return cleaned


def project(fields: tuple[str, ...]) -> Cleaner:
    """Build a cleaner that applies ``compact`` to every record."""
    return lambda records: [compact(record, fields) for record in records]


def page(body: Mapping[str, Any], clean: Cleaner) -> JsonDict:
    """The ``{total, nextCursor, items}`` result of a paged endpoint."""
    pagination = body.get("pagination") or {}
    return {
        "total": pagination.get("totalItems"),
        "nextCursor": pagination.get("nextCursor"),
        "items": clean(body.get("data") or []),
    }
