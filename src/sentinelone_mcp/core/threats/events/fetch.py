"""Download the events of a threat, bounded by a safety cap."""

from dataclasses import dataclass
from typing import Any

from sentinelone_mcp.api.transport import AsyncS1Client
from sentinelone_mcp.core.threats.events.common import Event
from sentinelone_mcp.core.threats.filters import FilterError, validate_id

PAGE_SIZE = 1000  # API maximum per call
MAX_EVENTS = 20_000  # safety cap so one huge threat cannot run away


@dataclass(frozen=True)
class EventFetch:
    """Events fetched for one threat and whether the cap cut them short."""

    threat_id: str
    total: int | None
    events: list[Event]
    truncated: bool


def _validate(threat_id: str, max_events: int) -> str:
    threat_id = validate_id(threat_id, "threat_id")
    if isinstance(max_events, bool) or not 1 <= max_events <= MAX_EVENTS:
        raise FilterError(f"max_events must be between 1 and {MAX_EVENTS}")
    return threat_id


def _events_path(threat_id: str) -> str:
    return f"/threats/{threat_id}/explore/events"


def _build(threat_id: str, count_body: dict[str, Any], events: list[Event]) -> EventFetch:
    total = (count_body.get("pagination") or {}).get("totalItems")
    return EventFetch(threat_id, total, events, truncated=(total or 0) > len(events))


async def fetch_events_async(
    client: AsyncS1Client, threat_id: str, max_events: int = MAX_EVENTS
) -> EventFetch:
    """Page through ``/threats/{id}/explore/events`` with the cursor.

    ``skipCount`` avoids recomputing the total on every page; the exact total
    comes from a single ``countOnly`` request.
    """
    threat_id = _validate(threat_id, max_events)
    path = _events_path(threat_id)
    events = [
        event
        async for event in client.paginate(
            path, max_items=max_events, page_size=PAGE_SIZE, skipCount="true"
        )
    ]
    return _build(threat_id, await client.get(path, countOnly="true"), events)
