"""FastMCP tool that gives the model the organisation's layout."""

from typing import Any

from fastmcp import FastMCP

from sentinelone_mcp.core.org import service
from sentinelone_mcp.core.tooling import (
    READ_ONLY,
    ClientFactory,
    default_client,
    tool_errors,
)


def register_org_tools(mcp: FastMCP, client_factory: ClientFactory = default_client) -> None:
    """Register the organisation overview tool on ``mcp``."""

    @mcp.tool(annotations=READ_ONLY)
    async def get_org_overview() -> dict[str, Any]:
        """List the sites and their groups with IDs and agent counts. Call once for context."""
        with tool_errors():
            return await service.get_org_overview(client_factory())
