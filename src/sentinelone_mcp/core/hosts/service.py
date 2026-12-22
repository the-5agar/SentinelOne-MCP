"""Requests and result shaping for agents and activities (SentinelOne API 2.1).

GET /agents                  list agents (hosts)
GET /agents/count            count agents
GET /agents/applications     applications installed on one agent
GET /activities              activity log
GET /activities/types        activity codes
"""

from collections.abc import Mapping
from typing import Any

from sentinelone_mcp.core.filtering import FilterSpec, build_filters, build_paging, validate_id
from sentinelone_mcp.core.query import JsonDict, Query, compact, page
from sentinelone_mcp.core.threats.cleaning import remove_empty

_HINT = "See the hosts skill for the supported filters."
_TIMES = ("__gt", "__gte", "__lt", "__lte")

AGENT_FILTERS = FilterSpec(
    hint=_HINT,
    ids=frozenset({"ids", "accountIds", "siteIds", "groupIds"}),
    multi=frozenset(
        {
            "agentVersions",
            "computerName__contains",
            "domains",
            "externalIp__contains",
            "lastLoggedInUserName__contains",
            "machineTypes",
            "networkInterfaceInet__contains",
            "networkStatuses",
            "osTypes",
            "osVersion__contains",
            "scanStatuses",
            "serialNumber__contains",
            "uuid__contains",
            "uuids",
        }
    ),
    text=frozenset({"computerName", "query", "threatContentHash"}),
    bools=frozenset({"infected", "isActive", "isDecommissioned", "isUninstalled", "isUpToDate"}),
    times=frozenset(
        f"{field}{suffix}"
        for field in ("createdAt", "lastActiveDate", "registeredAt", "updatedAt")
        for suffix in _TIMES
    ),
)

ACTIVITY_FILTERS = FilterSpec(
    hint=_HINT,
    ids=frozenset({"ids", "accountIds", "siteIds", "groupIds", "agentIds", "threatIds", "userIds"}),
    multi=frozenset({"activityTypes", "userEmails"}),
    bools=frozenset({"includeHidden"}),
    times=frozenset(f"createdAt{suffix}" for suffix in _TIMES),
)

AGENT_FIELDS = (
    "id",
    "uuid",
    "computerName",
    "domain",
    "siteName",
    "siteId",
    "groupName",
    "machineType",
    "modelName",
    "serialNumber",
    "osName",
    "osRevision",
    "agentVersion",
    "isUpToDate",
    "isActive",
    "lastActiveDate",
    "registeredAt",
    "isDecommissioned",
    "isUninstalled",
    "infected",
    "activeThreats",
    "networkStatus",
    "operationalState",
    "mitigationMode",
    "mitigationModeSuspicious",
    "scanStatus",
    "lastSuccessfulScanDate",
    "lastLoggedInUserName",
    "externalIp",
    "lastIpToMgmt",
    "threatRebootRequired",
    "userActionsNeeded",
    "appsVulnerabilityStatus",
)
ACTIVITY_FIELDS = (
    "id",
    "createdAt",
    "activityType",
    "primaryDescription",
    "secondaryDescription",
    "description",
    "agentId",
    "threatId",
    "siteName",
    "userId",
    "hash",
)
APPLICATION_FIELDS = ("name", "version", "publisher", "installedDate")


def _slim_agent(record: Mapping[str, Any]) -> JsonDict:
    interfaces = record.get("networkInterfaces") or []
    ips = [ip for nic in interfaces for ip in nic.get("inet") or []]
    row = compact(record, AGENT_FIELDS) | {"ips": list(dict.fromkeys(ips))}
    cleaned: JsonDict = remove_empty(row)
    return cleaned


def list_agents_query(
    filters: Mapping[str, Any] | None, *, limit: int, cursor: str | None
) -> Query:
    params = build_filters(AGENT_FILTERS, filters) | build_paging(limit, None, cursor)
    return Query(
        "/agents",
        params,
        lambda body: page(body, lambda records: [_slim_agent(r) for r in records]),
    )


def count_agents_query(filters: Mapping[str, Any] | None) -> Query:
    return Query(
        "/agents/count",
        dict(build_filters(AGENT_FILTERS, filters)),
        lambda body: {"total": (body.get("data") or {}).get("total")},
    )


def agent_applications_query(
    agent_id: str, *, name_contains: str | None, limit: int, skip: int
) -> Query:
    """The endpoint returns every application at once, so filter and slice here."""
    params: JsonDict = {"ids": validate_id(agent_id, "agent_id")}
    needle = (name_contains or "").casefold()

    def parse(body: JsonDict) -> JsonDict:
        matches = sorted(
            (a for a in body.get("data") or [] if needle in str(a.get("name", "")).casefold()),
            key=lambda a: str(a.get("name", "")).casefold(),
        )
        items = [compact(a, APPLICATION_FIELDS) for a in matches[skip : skip + limit]]
        return {"total": len(matches), "items": items}

    return Query("/agents/applications", params, parse)


def list_activities_query(
    filters: Mapping[str, Any] | None,
    *,
    limit: int,
    cursor: str | None,
    sort_order: str | None,
) -> Query:
    sort_by = "createdAt" if sort_order else None
    params = build_filters(ACTIVITY_FILTERS, filters) | build_paging(
        limit, None, cursor, sort_by, sort_order
    )
    return Query(
        "/activities",
        params,
        lambda body: page(body, lambda records: [compact(r, ACTIVITY_FIELDS) for r in records]),
    )


def activity_types_query(search: str | None, *, limit: int) -> Query:
    """The endpoint returns hundreds of codes, so search and cap them here."""
    needle = (search or "").casefold()

    def parse(body: JsonDict) -> JsonDict:
        matches = [
            {"id": t.get("id"), "action": t.get("action")}
            for t in body.get("data") or []
            if needle in str(t.get("action", "")).casefold()
        ]
        return {"total": len(matches), "items": matches[:limit]}

    return Query("/activities/types", {}, parse)
