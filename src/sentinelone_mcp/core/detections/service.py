"""Requests and result shaping for judging and hunting (SentinelOne API 2.1).

GET /exclusions                  exclusions
GET /restrictions                blocklist
GET /cloud-detection/alerts      custom detection (STAR) rule alerts
GET /threat-intelligence/iocs    threat intelligence indicators
"""

from collections.abc import Mapping
from typing import Any

from sentinelone_mcp.core.filtering import FilterSpec, build_filters, build_paging
from sentinelone_mcp.core.query import JsonDict, Query, compact, page, project
from sentinelone_mcp.core.threats.cleaning import remove_empty

_HINT = "See the detections skill for the supported filters."
_TIMES = ("__gt", "__gte", "__lt", "__lte")


def _times(*fields: str) -> frozenset[str]:
    return frozenset(f"{field}{suffix}" for field in fields for suffix in _TIMES)


_SCOPE_IDS = frozenset({"ids", "accountIds", "siteIds", "groupIds"})

# Exclusions and blocklist share most of their parameters.
_ITEM_MULTI = frozenset({"osTypes", "types", "source"})
_ITEM_TEXT = frozenset(
    {"type", "value", "value__contains", "query", "description__contains", "user__contains"}
)
_ITEM_BOOLS = frozenset({"tenant", "includeChildren", "includeParents", "unified"})

BLOCKLIST_FILTERS = FilterSpec(
    hint=_HINT,
    ids=_SCOPE_IDS,
    multi=_ITEM_MULTI,
    text=_ITEM_TEXT,
    bools=_ITEM_BOOLS,
    times=_times("createdAt", "updatedAt"),
)
EXCLUSION_FILTERS = FilterSpec(
    hint=_HINT,
    ids=_SCOPE_IDS,
    multi=_ITEM_MULTI | {"applicationName__contains"},
    text=_ITEM_TEXT,
    bools=_ITEM_BOOLS,
    times=_times("createdAt", "updatedAt"),
)
ALERT_FILTERS = FilterSpec(
    hint=_HINT,
    ids=_SCOPE_IDS,
    multi=frozenset(
        {
            "origAgentName__contains",
            "origAgentUuid__contains",
            "ruleName__contains",
            "sourceProcessFileHashSha1__contains",
            "sourceProcessFileHashSha256__contains",
            "sourceProcessName__contains",
            "sourceProcessStoryline__contains",
        }
    ),
    text=frozenset({"analystVerdict", "incidentStatus", "severity", "query"}),
    bools=frozenset({"tenant"}),
    times=_times("createdAt", "reportedAt"),
)
IOC_FILTERS = FilterSpec(
    hint=_HINT,
    ids=frozenset({"accountIds", "siteIds"}),
    multi=frozenset(
        {
            "uuids",
            "source",
            "name__contains",
            "description__contains",
            "category__in",
            "malwareNames__in",
            "campaignNames__in",
            "threatActors__in",
        }
    ),
    text=frozenset({"type", "value", "externalId"}),
    bools=frozenset({"tenant"}),
    times=_times("uploadTime", "updatedAt"),
)

_ITEM_FIELDS = (
    "id",
    "type",
    "osType",
    "value",
    "description",
    "source",
    "scopeName",
    "scopePath",
    "userName",
    "createdAt",
    "updatedAt",
)
EXCLUSION_FIELDS = (*_ITEM_FIELDS, "mode", "pathExclusionType", "applicationName")
BLOCKLIST_FIELDS = (*_ITEM_FIELDS, "sha256Value")
IOC_FIELDS = (
    "uuid",
    "type",
    "value",
    "name",
    "source",
    "severity",
    "description",
    "category",
    "malwareNames",
    "threatActors",
    "labels",
    "uploadTime",
    "updatedAt",
    "validUntil",
)

# Result key -> (block of the alert record, fields kept from it).
ALERT_BLOCKS: dict[str, tuple[str, tuple[str, ...]]] = {
    "alert": (
        "alertInfo",
        (
            "alertId",
            "createdAt",
            "reportedAt",
            "eventType",
            "analystVerdict",
            "incidentStatus",
            "hitType",
            "srcIp",
            "dstIp",
            "dstPort",
            "dnsRequest",
            "registryPath",
            "indicatorName",
            "loginsUserName",
            "tiIndicatorValue",
        ),
    ),
    "rule": ("ruleInfo", ("name", "severity", "description", "s1ql", "treatAsThreat")),
    "host": ("agentDetectionInfo", ("name", "uuid", "osName")),
    "process": (
        "sourceProcessInfo",
        ("name", "commandline", "filePath", "user", "fileHashSha1", "fileHashSha256", "storyline"),
    ),
    "parentProcess": ("sourceParentProcessInfo", ("name", "commandline")),
    "target": (
        "targetProcessInfo",
        ("tgtFilePath", "tgtFileHashSha1", "tgtProcName", "tgtProcCmdLine"),
    ),
}


def _slim_alert(record: Mapping[str, Any]) -> JsonDict:
    row = {
        key: compact(record.get(block) or {}, fields)
        for key, (block, fields) in ALERT_BLOCKS.items()
    }
    cleaned: JsonDict = remove_empty(row)
    return cleaned


def _list_query(
    path: str,
    spec: FilterSpec,
    fields: tuple[str, ...],
    filters: Mapping[str, Any] | None,
    limit: int,
    cursor: str | None,
) -> Query:
    params = build_filters(spec, filters) | build_paging(limit, None, cursor)
    return Query(path, params, lambda body: page(body, project(fields)))


def list_exclusions_query(
    filters: Mapping[str, Any] | None, *, limit: int, cursor: str | None
) -> Query:
    return _list_query("/exclusions", EXCLUSION_FILTERS, EXCLUSION_FIELDS, filters, limit, cursor)


def list_blocklist_query(
    filters: Mapping[str, Any] | None, *, limit: int, cursor: str | None
) -> Query:
    return _list_query("/restrictions", BLOCKLIST_FILTERS, BLOCKLIST_FIELDS, filters, limit, cursor)


def list_iocs_query(filters: Mapping[str, Any] | None, *, limit: int, cursor: str | None) -> Query:
    return _list_query("/threat-intelligence/iocs", IOC_FILTERS, IOC_FIELDS, filters, limit, cursor)


def list_alerts_query(
    filters: Mapping[str, Any] | None, *, limit: int, cursor: str | None
) -> Query:
    params = build_filters(ALERT_FILTERS, filters) | build_paging(limit, None, cursor)
    return Query(
        "/cloud-detection/alerts",
        params,
        lambda body: page(body, lambda records: [_slim_alert(r) for r in records]),
    )
