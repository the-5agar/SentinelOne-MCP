"""Read-only Threats API requests and result shaping, free of I/O.

``async_service`` sends these requests and returns the cleaned, JSON-serializable results.

Endpoints used (SentinelOne API 2.1):
  GET /threats                              list / filter / count / details (``ids``)
  GET /threats/{threat_id}/timeline         activity timeline
  GET /threats/{threat_id}/explore/events   events of the threat (paged, or summarized)
  GET /threats/{threat_id}/notes            analyst notes
  GET /threats/{threat_id}/quarantined-files
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from sentinelone_mcp.api.errors import S1Error
from sentinelone_mcp.core.threats.cleaning import remove_empty
from sentinelone_mcp.core.threats.events import (
    EventFetch,
    render_report,
    summarize_events,
)
from sentinelone_mcp.core.threats.filters import build_filters, build_paging, validate_id
from sentinelone_mcp.core.threats.normalize import norm_time
from sentinelone_mcp.core.threats.slim import slim_all

JsonDict = dict[str, Any]
Cleaner = Callable[[list[JsonDict]], list[JsonDict]]

# Response fields kept per sub-resource (all documented in the API reference).
TIMELINE_FIELDS = (
    "id",
    "createdAt",
    "activityType",
    "primaryDescription",
    "secondaryDescription",
    "hash",
    "agentId",
    "userId",
    "data",
)
EVENT_FIELDS = (
    "id",
    "createdAt",
    "eventType",
    "objectType",
    "processName",
    "processCmd",
    "processUserName",
    "parentProcessName",
    "pid",
    "srcIp",
    "srcPort",
    "dstIp",
    "dstPort",
    "direction",
    "protocol",
    "networkUrl",
    "dnsRequest",
    "fileFullName",
    "sha1",
    "sha256",
    "registryPath",
    "publisher",
    "signedStatus",
    "storyline",
    "relatedToThreat",
)
NOTE_FIELDS = ("id", "creator", "text", "createdAt", "edited")
QUARANTINED_FILE_FIELDS = ("fileName", "filePath", "fileSize")
TIME_FIELDS = ("createdAt", "updatedAt")


def _project(fields: tuple[str, ...]) -> Cleaner:
    """Build a cleaner that keeps only ``fields``, normalizes times, drops empties."""

    def clean(records: list[JsonDict]) -> list[JsonDict]:
        rows = []
        for record in records:
            row = {name: record.get(name) for name in fields}
            for name in TIME_FIELDS:
                if row.get(name):
                    row[name] = norm_time(row[name])
            rows.append(remove_empty(row))
        return rows

    return clean


def _page(body: Mapping[str, Any], clean: Cleaner) -> JsonDict:
    pagination = body.get("pagination") or {}
    items = clean(body.get("data") or [])
    return {
        "total": pagination.get("totalItems"),
        "nextCursor": pagination.get("nextCursor"),
        "items": items,
    }


@dataclass(frozen=True)
class Query:
    """A validated GET request and the function that turns its body into the result.

    Building one does no I/O, which keeps validation, parameters and cleaning
    apart from the HTTP client in ``async_service``.
    """

    path: str
    params: JsonDict
    parse: Callable[[JsonDict], JsonDict]


def list_threats_query(
    filters: Mapping[str, Any] | None,
    *,
    limit: int,
    skip: int | None,
    cursor: str | None,
    sort_by: str | None,
    sort_order: str | None,
) -> Query:
    params = build_filters(filters) | build_paging(limit, skip, cursor, sort_by, sort_order)
    return Query("/threats", params, lambda body: _page(body, slim_all))


def count_threats_query(filters: Mapping[str, Any] | None) -> Query:
    def parse(body: JsonDict) -> JsonDict:
        return {"total": (body.get("pagination") or {}).get("totalItems")}

    return Query("/threats", {"countOnly": "true", **build_filters(filters)}, parse)


def get_threat_query(threat_id: str) -> Query:
    """The API has no per-ID endpoint, so filter by ``ids``."""
    threat_id = validate_id(threat_id, "threat_id")

    def parse(body: JsonDict) -> JsonDict:
        data = body.get("data") or []
        if not data:
            raise S1Error(f"Threat {threat_id} not found", 404)
        return slim_all(data)[0]

    return Query("/threats", {"ids": threat_id, "limit": 1}, parse)


def _related_query(threat_id: str, suffix: str, fields: tuple[str, ...], params: JsonDict) -> Query:
    path = f"/threats/{validate_id(threat_id, 'threat_id')}/{suffix}"
    return Query(path, params, lambda body: _page(body, _project(fields)))


def get_threat_timeline_query(
    threat_id: str,
    *,
    query: str | None,
    activity_types: list[int] | None,
    limit: int,
    cursor: str | None,
    sort_order: str | None,
) -> Query:
    params = build_paging(limit, None, cursor, None, sort_order)
    if query:
        params["query"] = query
    if activity_types:
        params["activityTypes"] = ",".join(str(code) for code in activity_types)
    return _related_query(threat_id, "timeline", TIMELINE_FIELDS, params)


def get_threat_events_query(
    threat_id: str,
    *,
    event_types: str | None,
    process_name: str | None,
    limit: int,
    cursor: str | None,
) -> Query:
    params = build_paging(limit, None, cursor)
    for name, value in (
        ("eventTypes", event_types),
        ("processName__like", process_name),
    ):
        if value:
            params[name] = value
    return _related_query(threat_id, "explore/events", EVENT_FIELDS, params)


def get_threat_notes_query(threat_id: str, *, limit: int, cursor: str | None) -> Query:
    return _related_query(threat_id, "notes", NOTE_FIELDS, build_paging(limit, None, cursor))


def get_quarantined_files_query(threat_id: str, *, limit: int, cursor: str | None) -> Query:
    return _related_query(
        threat_id,
        "quarantined-files",
        QUARANTINED_FILE_FIELDS,
        build_paging(limit, None, cursor),
    )


def events_report(fetched: EventFetch) -> JsonDict:
    """The compact text report for already-fetched events."""
    summary = summarize_events(fetched.events)
    return {
        "threatId": fetched.threat_id,
        "total": fetched.total,
        "analysed": len(fetched.events),
        "truncated": fetched.truncated,
        "report": render_report(summary, fetched),
    }
