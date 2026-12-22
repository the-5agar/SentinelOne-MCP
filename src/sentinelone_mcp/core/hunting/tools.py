"""FastMCP tool for PowerQuery hunting."""

from typing import Annotated, Any

from fastmcp import FastMCP
from pydantic import Field

from sentinelone_mcp.core.hunting import service
from sentinelone_mcp.core.tooling import (
    READ_ONLY,
    ClientFactory,
    Limit,
    default_client,
    tool_errors,
)


def register_hunting_tools(mcp: FastMCP, client_factory: ClientFactory = default_client) -> None:
    """Register the PowerQuery tool on ``mcp``."""

    @mcp.tool(annotations=READ_ONLY)
    async def run_power_query(
        query: Annotated[str, Field(description="PowerQuery text (see the hunting skill).")],
        hours: Annotated[
            int, Field(ge=1, le=service.MAX_HOURS, description="Look-back window.")
        ] = 24,
        end_time: Annotated[str | None, Field(description="ISO 8601 end; default now.")] = None,
        account_ids: Annotated[list[str] | None, Field(description="Only these accounts.")] = None,
        limit: Limit = 50,
    ) -> dict[str, Any]:
        """Search endpoint telemetry with PowerQuery. Returns {total, truncated, rows}."""
        with tool_errors():
            body = service.build_query_body(
                query, hours=hours, end_time=end_time, account_ids=account_ids
            )
            return await service.run_power_query(client_factory(), body, limit=limit)
