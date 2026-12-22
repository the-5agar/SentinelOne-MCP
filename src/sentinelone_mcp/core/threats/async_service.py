"""Threats API calls: build a validated query, await the request, return the cleaned result."""

from collections.abc import Mapping
from typing import Any

from sentinelone_mcp.api.transport import AsyncS1Client
from sentinelone_mcp.core.query import JsonDict, Query
from sentinelone_mcp.core.threats import service
from sentinelone_mcp.core.threats.events import MAX_EVENTS, fetch_events_async


async def _run(client: AsyncS1Client, query: Query) -> JsonDict:
    return query.parse(await client.get(query.path, **query.params))


async def list_threats(
    client: AsyncS1Client,
    filters: Mapping[str, Any] | None = None,
    *,
    limit: int = 25,
    skip: int | None = None,
    cursor: str | None = None,
    sort_by: str | None = None,
    sort_order: str | None = None,
) -> JsonDict:
    """Return one page of threats, cleaned with ``slim_all``."""
    query = service.list_threats_query(
        filters, limit=limit, skip=skip, cursor=cursor, sort_by=sort_by, sort_order=sort_order
    )
    return await _run(client, query)


async def count_threats(
    client: AsyncS1Client, filters: Mapping[str, Any] | None = None
) -> JsonDict:
    """Return only the number of threats matching ``filters``."""
    return await _run(client, service.count_threats_query(filters))


async def get_threat(client: AsyncS1Client, threat_id: str) -> JsonDict:
    """Return one cleaned threat."""
    return await _run(client, service.get_threat_query(threat_id))


async def get_threat_timeline(
    client: AsyncS1Client,
    threat_id: str,
    *,
    query: str | None = None,
    activity_types: list[int] | None = None,
    limit: int = 25,
    cursor: str | None = None,
    sort_order: str | None = None,
) -> JsonDict:
    """Return activity-timeline entries of a threat."""
    request = service.get_threat_timeline_query(
        threat_id,
        query=query,
        activity_types=activity_types,
        limit=limit,
        cursor=cursor,
        sort_order=sort_order,
    )
    return await _run(client, request)


async def get_threat_events(
    client: AsyncS1Client,
    threat_id: str,
    *,
    event_types: str | None = None,
    process_name: str | None = None,
    limit: int = 25,
    cursor: str | None = None,
) -> JsonDict:
    """Return Deep Visibility events (processes, network, files, ...) of a threat."""
    request = service.get_threat_events_query(
        threat_id,
        event_types=event_types,
        process_name=process_name,
        limit=limit,
        cursor=cursor,
    )
    return await _run(client, request)


async def get_threat_notes(
    client: AsyncS1Client, threat_id: str, *, limit: int = 25, cursor: str | None = None
) -> JsonDict:
    """Return analyst notes attached to a threat."""
    return await _run(client, service.get_threat_notes_query(threat_id, limit=limit, cursor=cursor))


async def get_quarantined_files(
    client: AsyncS1Client, threat_id: str, *, limit: int = 25, cursor: str | None = None
) -> JsonDict:
    """Return files quarantined for a threat."""
    request = service.get_quarantined_files_query(threat_id, limit=limit, cursor=cursor)
    return await _run(client, request)


async def summarize_threat_events(
    client: AsyncS1Client, threat_id: str, *, max_events: int = MAX_EVENTS
) -> JsonDict:
    """Fetch the events of a threat and return a compact text report."""
    return service.events_report(await fetch_events_async(client, threat_id, max_events))


async def get_exclusion_options(client: AsyncS1Client, threat_id: str) -> JsonDict:
    """Return the exclusion types that could be created from a threat."""
    return await _run(client, service.get_exclusion_options_query(threat_id))
