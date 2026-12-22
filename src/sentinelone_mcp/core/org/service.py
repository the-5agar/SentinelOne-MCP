"""One overview of the organisation from GET /sites and GET /groups.

Only allowlisted fields are kept: both records can carry a ``registrationToken``,
which must never reach the model.
"""

from collections.abc import Callable
from typing import Any

from sentinelone_mcp.api.transport import AsyncS1Client
from sentinelone_mcp.core.query import JsonDict, compact

PAGE_SIZE = 200
MAX_SITES = 200
MAX_GROUPS = 500

SITE_FIELDS = ("id", "name", "accountName", "state", "siteType", "description", "activeLicenses")
GROUP_FIELDS = ("id", "name", "type", "isDefault", "totalAgents")


async def _fetch_all(
    client: AsyncS1Client, path: str, records: Callable[[Any], list[JsonDict]], maximum: int
) -> tuple[list[JsonDict], bool]:
    """Follow cursors up to ``maximum`` records; also say whether more were left."""
    found: list[JsonDict] = []
    params: JsonDict = {"limit": PAGE_SIZE}
    while True:
        body = await client.get(path, **params)
        found += records(body.get("data") or [])
        cursor = (body.get("pagination") or {}).get("nextCursor")
        if not cursor or len(found) >= maximum:
            return found[:maximum], bool(cursor) or len(found) > maximum
        params["cursor"] = cursor


async def get_org_overview(client: AsyncS1Client) -> JsonDict:
    """Return every site with its groups."""
    # /sites nests its list: {"data": {"allSites": ..., "sites": [...]}}
    sites, more_sites = await _fetch_all(
        client, "/sites", lambda data: data.get("sites", []) if data else [], MAX_SITES
    )
    groups, more_groups = await _fetch_all(client, "/groups", list, MAX_GROUPS)

    by_site: dict[Any, list[JsonDict]] = {}
    for group in groups:
        by_site.setdefault(group.get("siteId"), []).append(compact(group, GROUP_FIELDS))

    return {
        "sites": [
            compact(site, SITE_FIELDS) | {"groups": by_site.get(site.get("id"), [])}
            for site in sites
        ],
        "truncated": more_sites or more_groups,
    }
