"""FastMCP tools for host context: agents, their applications and activities."""

from typing import Annotated, Any

from fastmcp import FastMCP
from pydantic import Field

from sentinelone_mcp.core.hosts import service
from sentinelone_mcp.core.tooling import (
    MAX_PAGE_SIZE,
    READ_ONLY,
    ClientFactory,
    Cursor,
    Limit,
    default_client,
    execute,
)

AgentFilters = Annotated[
    dict[str, Any] | None,
    Field(description="Agent filters (see hosts skill), e.g. {'computerName__contains': 'PC1'}."),
]


def register_host_tools(mcp: FastMCP, client_factory: ClientFactory = default_client) -> None:
    """Register the agent and activity tools on ``mcp``."""

    @mcp.tool(annotations=READ_ONLY)
    async def list_agents(
        filters: AgentFilters = None, limit: Limit = 25, cursor: Cursor = None
    ) -> dict[str, Any]:
        """List agents (hosts): state, OS, IPs, last user, infection and isolation."""
        return await execute(
            client_factory,
            lambda: service.list_agents_query(filters, limit=limit, cursor=cursor),
        )

    @mcp.tool(annotations=READ_ONLY)
    async def count_agents(filters: AgentFilters = None) -> dict[str, Any]:
        """Count agents matching the filters. Returns {total}."""
        return await execute(client_factory, lambda: service.count_agents_query(filters))

    @mcp.tool(annotations=READ_ONLY)
    async def get_agent_applications(
        agent_id: Annotated[str, Field(description="Numeric agent ID from list_agents.")],
        name_contains: Annotated[str | None, Field(description="Name substring.")] = None,
        limit: Limit = 50,
        skip: Annotated[int, Field(ge=0, description="Items to skip.")] = 0,
    ) -> dict[str, Any]:
        """List the applications installed on one agent, sorted by name."""
        return await execute(
            client_factory,
            lambda: service.agent_applications_query(
                agent_id, name_contains=name_contains, limit=limit, skip=skip
            ),
        )

    @mcp.tool(annotations=READ_ONLY)
    async def list_activities(
        filters: Annotated[
            dict[str, Any] | None,
            Field(description="Activity filters (see hosts skill), e.g. {'agentIds': '123'}."),
        ] = None,
        limit: Limit = 25,
        cursor: Cursor = None,
        sort_order: Annotated[str | None, Field(description="By time: 'asc' or 'desc'.")] = None,
    ) -> dict[str, Any]:
        """List activity log entries (agent, user and threat actions)."""
        return await execute(
            client_factory,
            lambda: service.list_activities_query(
                filters, limit=limit, cursor=cursor, sort_order=sort_order
            ),
        )

    @mcp.tool(annotations=READ_ONLY)
    async def list_activity_types(
        search: Annotated[str | None, Field(description="Substring of the action.")] = None,
        limit: Limit = MAX_PAGE_SIZE,
    ) -> dict[str, Any]:
        """List activity type codes, for the 'activityTypes' filter."""
        return await execute(
            client_factory, lambda: service.activity_types_query(search, limit=limit)
        )
