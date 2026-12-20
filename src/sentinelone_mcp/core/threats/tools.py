"""FastMCP tools exposing the read-only Threats API."""

from collections.abc import Callable, Generator
from contextlib import contextmanager
from functools import cache
from typing import Annotated, Any

from fastmcp import FastMCP
from fastmcp.dependencies import CurrentContext
from fastmcp.exceptions import ToolError
from fastmcp.server.context import Context
from pydantic import Field

from sentinelone_mcp.api.errors import S1Error
from sentinelone_mcp.api.transport import AsyncS1Client
from sentinelone_mcp.core.threats import async_service
from sentinelone_mcp.core.threats.events import MAX_EVENTS
from sentinelone_mcp.core.threats.filters import FilterError

ClientFactory = Callable[[], AsyncS1Client]

READ_ONLY = {"readOnlyHint": True, "idempotentHint": True, "openWorldHint": True}
BROAD_RESULT_TOTAL = 1000  # above this a listing is too broad to be useful
MAX_PAGE_SIZE = 100  # per call; the API allows 1000, which would flood the model's context

Filters = Annotated[
    dict[str, Any] | None,
    Field(description="Documented Threats API filters, e.g. {'confidenceLevels': 'malicious'}."),
]
ThreatId = Annotated[str, Field(description="Numeric threat ID (the 'id' of a listed threat).")]
Limit = Annotated[
    int,
    Field(ge=1, le=MAX_PAGE_SIZE, description=f"Items per page, 1-{MAX_PAGE_SIZE}. Keep it small."),
]
Cursor = Annotated[str | None, Field(description="'nextCursor' from the previous response.")]


@cache
def default_client() -> AsyncS1Client:
    """Create the API client once; credentials come from S1_BASE_URL / S1_API_TOKEN."""
    return AsyncS1Client()


async def close_default_client() -> None:
    """Close the shared client if one was created; safe to call when none exists."""
    if default_client.cache_info().currsize:
        client = default_client()
        default_client.cache_clear()
        await client.aclose()


@contextmanager
def _tool_errors() -> Generator[None]:
    """Turn expected failures into ToolErrors that are safe to show the model."""
    try:
        yield
    except FilterError as exc:
        raise ToolError(f"Invalid input: {exc}") from exc
    except S1Error as exc:
        raise ToolError(f"SentinelOne API error: {exc}") from exc
    except ValueError as exc:  # AsyncS1Client raises this when credentials are missing
        raise ToolError(str(exc)) from exc


async def _warn_if_broad(ctx: Context, result: dict[str, Any]) -> None:
    total = result.get("total") or 0
    if total > BROAD_RESULT_TOTAL:
        await ctx.warning(f"{total} threats match; add filters to narrow the result.")


async def _warn_if_truncated(ctx: Context, result: dict[str, Any]) -> None:
    if result.get("truncated"):
        await ctx.warning(
            f"Analysed {result.get('analysed')} of {result.get('total')} events; "
            "the report is partial."
        )


def register_threat_tools(mcp: FastMCP, client_factory: ClientFactory = default_client) -> None:
    """Register the threat tools on ``mcp``."""

    @mcp.tool(annotations=READ_ONLY)
    async def list_threats(
        filters: Filters = None,
        limit: Limit = 25,
        skip: Annotated[int | None, Field(description="Items to skip, 0-1000.")] = None,
        cursor: Cursor = None,
        sort_by: Annotated[str | None, Field(description="Column to sort by, e.g. 'id'.")] = None,
        sort_order: Annotated[str | None, Field(description="Sort direction, e.g. 'asc'.")] = None,
        ctx: Context = CurrentContext(),
    ) -> dict[str, Any]:
        """List threats matching the filters as compact records.

        Returns {total, nextCursor, items}. Pass nextCursor back as cursor for the next page.
        """
        with _tool_errors():
            result = await async_service.list_threats(
                client_factory(),
                filters,
                limit=limit,
                skip=skip,
                cursor=cursor,
                sort_by=sort_by,
                sort_order=sort_order,
            )
        await _warn_if_broad(ctx, result)
        return result

    @mcp.tool(annotations=READ_ONLY)
    async def count_threats(filters: Filters = None) -> dict[str, Any]:
        """Count threats matching the filters without returning them. Returns {total}."""
        with _tool_errors():
            return await async_service.count_threats(client_factory(), filters)

    @mcp.tool(annotations=READ_ONLY)
    async def get_threat(threat_id: ThreatId) -> dict[str, Any]:
        """Get one threat as a compact record (file, process, host, status, mitigation)."""
        with _tool_errors():
            return await async_service.get_threat(client_factory(), threat_id)

    @mcp.tool(annotations=READ_ONLY)
    async def get_threat_timeline(
        threat_id: ThreatId,
        query: Annotated[str | None, Field(description="Full-text search in the timeline.")] = None,
        activity_types: Annotated[
            list[int] | None, Field(description="Only these activity codes, e.g. [52, 53].")
        ] = None,
        limit: Limit = 25,
        cursor: Cursor = None,
        sort_order: Annotated[str | None, Field(description="Sort direction, e.g. 'asc'.")] = None,
    ) -> dict[str, Any]:
        """Get the activity timeline of a threat."""
        with _tool_errors():
            return await async_service.get_threat_timeline(
                client_factory(),
                threat_id,
                query=query,
                activity_types=activity_types,
                limit=limit,
                cursor=cursor,
                sort_order=sort_order,
            )

    @mcp.tool(annotations=READ_ONLY)
    async def get_threat_events(
        threat_id: ThreatId,
        event_types: Annotated[str | None, Field(description="Event type filter.")] = None,
        process_name: Annotated[str | None, Field(description="Process name substring.")] = None,
        limit: Limit = 25,
        cursor: Cursor = None,
    ) -> dict[str, Any]:
        """Get the process, network, file and registry events recorded for a threat."""
        with _tool_errors():
            return await async_service.get_threat_events(
                client_factory(),
                threat_id,
                event_types=event_types,
                process_name=process_name,
                limit=limit,
                cursor=cursor,
            )

    @mcp.tool(annotations=READ_ONLY)
    async def summarize_threat_events(
        threat_id: ThreatId,
        max_events: Annotated[
            int, Field(description=f"Most events to analyse, 1-{MAX_EVENTS}.")
        ] = MAX_EVENTS,
        ctx: Context = CurrentContext(),
    ) -> dict[str, Any]:
        """Summarize ALL events of a threat as a text report.

        Covers the process tree, behavioral indicators, network and DNS activity,
        registry run keys, file activity and hashes. Prefer this to paging
        get_threat_events when you want the overall picture.
        """
        await ctx.info(f"Fetching up to {max_events} events; large threats take a while.")
        with _tool_errors():
            result = await async_service.summarize_threat_events(
                client_factory(), threat_id, max_events=max_events
            )
        await _warn_if_truncated(ctx, result)
        return result

    @mcp.tool(annotations=READ_ONLY)
    async def get_threat_notes(
        threat_id: ThreatId, limit: Limit = 25, cursor: Cursor = None
    ) -> dict[str, Any]:
        """Get the analyst notes attached to a threat."""
        with _tool_errors():
            return await async_service.get_threat_notes(
                client_factory(), threat_id, limit=limit, cursor=cursor
            )

    @mcp.tool(annotations=READ_ONLY)
    async def get_quarantined_files(
        threat_id: ThreatId, limit: Limit = 25, cursor: Cursor = None
    ) -> dict[str, Any]:
        """Get the files quarantined for a threat."""
        with _tool_errors():
            return await async_service.get_quarantined_files(
                client_factory(), threat_id, limit=limit, cursor=cursor
            )
