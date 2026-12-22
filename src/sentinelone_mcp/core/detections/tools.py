"""FastMCP tools for judging and hunting: exclusions, blocklist, alerts and IOCs."""

from typing import Annotated, Any

from fastmcp import FastMCP
from pydantic import Field

from sentinelone_mcp.core.detections import service
from sentinelone_mcp.core.tooling import (
    READ_ONLY,
    ClientFactory,
    Cursor,
    Limit,
    default_client,
    execute,
)

Filters = Annotated[
    dict[str, Any] | None,
    Field(description="Filters listed in the detections skill."),
]


def register_detection_tools(mcp: FastMCP, client_factory: ClientFactory = default_client) -> None:
    """Register the exclusion, blocklist, alert and IOC tools on ``mcp``."""

    @mcp.tool(annotations=READ_ONLY)
    async def list_exclusions(
        filters: Filters = None, limit: Limit = 25, cursor: Cursor = None
    ) -> dict[str, Any]:
        """List exclusions (what the agents are told to ignore)."""
        return await execute(
            client_factory,
            lambda: service.list_exclusions_query(filters, limit=limit, cursor=cursor),
        )

    @mcp.tool(annotations=READ_ONLY)
    async def list_blocklist(
        filters: Filters = None, limit: Limit = 25, cursor: Cursor = None
    ) -> dict[str, Any]:
        """List blocklisted hashes."""
        return await execute(
            client_factory,
            lambda: service.list_blocklist_query(filters, limit=limit, cursor=cursor),
        )

    @mcp.tool(annotations=READ_ONLY)
    async def list_alerts(
        filters: Filters = None, limit: Limit = 25, cursor: Cursor = None
    ) -> dict[str, Any]:
        """List custom detection (STAR) rule alerts. They are separate from threats."""
        return await execute(
            client_factory,
            lambda: service.list_alerts_query(filters, limit=limit, cursor=cursor),
        )

    @mcp.tool(annotations=READ_ONLY)
    async def list_iocs(
        filters: Filters = None, limit: Limit = 25, cursor: Cursor = None
    ) -> dict[str, Any]:
        """List threat intelligence indicators (IOCs)."""
        return await execute(
            client_factory,
            lambda: service.list_iocs_query(filters, limit=limit, cursor=cursor),
        )
