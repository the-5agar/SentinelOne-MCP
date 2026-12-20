"""Filter threats through the MCP server, in-process.

Requires S1_BASE_URL and S1_API_TOKEN in the environment (a .env file is not read here).
Run: uv run python examples/filter_threats.py
"""

import asyncio
import json

from fastmcp import Client

from sentinelone_mcp.server import mcp

FILTERS = {
    "confidenceLevels": "malicious",
    "incidentStatuses": "unresolved",
    "createdAt__gte": "2026-03-01T00:00:00Z",
}


async def main() -> None:
    async with Client(mcp) as client:
        count = await client.call_tool("count_threats", {"filters": FILTERS})
        print("matching threats:", count.data["total"])

        page = await client.call_tool("list_threats", {"filters": FILTERS, "limit": 5})
        print(json.dumps(page.data, indent=2))
        if page.data["nextCursor"]:
            print("more available: pass nextCursor as cursor")


if __name__ == "__main__":
    asyncio.run(main())
