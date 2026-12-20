"""Validation of Threats API query parameters.

Every name below comes from the ``GET /web/api/v2.1/threats`` parameter table
of the SentinelOne API 2.1 documentation. Anything else is rejected before a
request is made.
"""

import json
import re
from collections.abc import Mapping
from datetime import datetime
from typing import Any

MAX_LIMIT = 1000  # documented range for ``limit`` is 1-1000
MAX_SKIP = 1000  # documented range for ``skip`` is 0-1000

# Filters whose values are comma-separated lists of IDs (digits only in the docs).
ID_FILTERS = frozenset({"ids", "accountIds", "siteIds", "groupIds", "agentIds", "collectionIds"})

# Filters that take a comma-separated list or free text (``*__contains`` accept several values).
MULTI_FILTERS = ID_FILTERS | frozenset(
    {
        "agentMachineTypes",
        "agentMachineTypesNin",
        "agentVersions",
        "agentVersionsNin",
        "analystVerdicts",
        "analystVerdictsNin",
        "awsRole__contains",
        "awsSecurityGroups__contains",
        "awsSubnetIds__contains",
        "azureResourceGroup__contains",
        "classifications",
        "classificationsNin",
        "classificationSources",
        "classificationSourcesNin",
        "cloudAccount__contains",
        "cloudImage__contains",
        "cloudInstanceId__contains",
        "cloudInstanceSize__contains",
        "cloudLocation__contains",
        "cloudNetwork__contains",
        "cloudProvider",
        "cloudProviderNin",
        "commandLineArguments__contains",
        "computerName__contains",
        "confidenceLevels",
        "confidenceLevelsNin",
        "containerImageName__contains",
        "containerLabels__contains",
        "containerName__contains",
        "contentHash__contains",
        "contentHashes",
        "detectionAgentDomain__contains",
        "detectionAgentVersion__contains",
        "detectionEngines",
        "detectionEnginesNin",
        "engines",
        "enginesNin",
        "externalTicketId__contains",
        "externalTicketIds",
        "filePath__contains",
        "gcpServiceAccount__contains",
        "incidentStatuses",
        "incidentStatusesNin",
        "initiatedBy",
        "initiatedByNin",
        "initiatedByUsername__contains",
        "k8sClusterName__contains",
        "k8sControllerLabels__contains",
        "k8sControllerName__contains",
        "k8sNamespaceLabels__contains",
        "k8sNamespaceName__contains",
        "k8sNodeLabels__contains",
        "k8sNodeName__contains",
        "k8sPodLabels__contains",
        "k8sPodName__contains",
        "mitigationStatuses",
        "mitigationStatusesNin",
        "originatedProcess__contains",
        "osArchs",
        "osNames",
        "osNamesNin",
        "osTypes",
        "osTypesNin",
        "publisherName__contains",
        "realtimeAgentVersion__contains",
        "signerIdentity__contains",
        "storyline__contains",
        "storylines",
        "threatDetails__contains",
        "uuid__contains",
    }
)

# Single free-text values.
TEXT_FILTERS = frozenset({"displayName", "query"})

BOOL_FILTERS = frozenset(
    {
        "agentIsActive",
        "externalTicketExists",
        "failedActions",
        "hasAgentTags",
        "mitigatedPreemptively",
        "noteExists",
        "pendingActions",
        "rebootRequired",
        "resolved",
    }
)

TIME_FILTERS = frozenset(
    {
        "createdAt__gt",
        "createdAt__gte",
        "createdAt__lt",
        "createdAt__lte",
        "updatedAt__gt",
        "updatedAt__gte",
        "updatedAt__lt",
        "updatedAt__lte",
    }
)

JSON_FILTERS = frozenset({"agentTagsData"})  # {"key": ["value", ...]}

ALL_FILTERS = MULTI_FILTERS | TEXT_FILTERS | BOOL_FILTERS | TIME_FILTERS | JSON_FILTERS

# The API matches parameter names case-sensitively; callers may use any casing.
_CANONICAL = {name.lower(): name for name in ALL_FILTERS}

_DIGITS = re.compile(r"\d+")
_IDENTIFIER = re.compile(r"[A-Za-z_]+")


class FilterError(ValueError):
    """Raised when a tool argument is not valid for the Threats API."""


def validate_id(value: Any, label: str = "id") -> str:
    """Return ``value`` as a numeric ID string (also guards URL path segments)."""
    text = str(value).strip()
    if not _DIGITS.fullmatch(text):
        raise FilterError(f"{label} must be a numeric ID, got {value!r}")
    return text


def _multi(name: str, value: Any) -> str:
    items = [value] if isinstance(value, str | int) else value
    if isinstance(value, bool) or not isinstance(items, list | tuple):
        raise FilterError(f"Filter '{name}' needs a string or a list of strings")
    parts = [str(item).strip() for item in items if not isinstance(item, bool)]
    if not parts or not all(parts) or len(parts) != len(items):
        raise FilterError(f"Filter '{name}' has an empty or invalid value")
    if name in ID_FILTERS:
        parts = [validate_id(part, name) for part in ",".join(parts).split(",")]
    return ",".join(parts)


def _bool(name: str, value: Any) -> str:
    if not isinstance(value, bool):
        raise FilterError(f"Filter '{name}' must be true or false")
    return "true" if value else "false"


def _time(name: str, value: Any) -> str:
    try:
        datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise FilterError(
            f"Filter '{name}' must be ISO 8601, e.g. 2018-02-27T04:49:26.257525Z"
        ) from exc
    return str(value)


def _json_tags(name: str, value: Any) -> str:
    if not isinstance(value, dict) or not all(isinstance(v, list) for v in value.values()):
        raise FilterError(f"Filter '{name}' must be an object mapping tag keys to lists")
    return json.dumps(value, separators=(",", ":"))


def _text(name: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise FilterError(f"Filter '{name}' must be a non-empty string")
    return value.strip()


def build_filters(filters: Mapping[str, Any] | None) -> dict[str, str]:
    """Validate ``filters`` and return them as query-string values.

    ``None`` values are ignored. Unknown names raise ``FilterError`` so a
    misspelt filter can never silently return unfiltered results. Names are
    matched in any casing and sent with the API's own spelling (e.g. ``incidentStatuses``).
    """
    query: dict[str, str] = {}
    for raw_name, value in (filters or {}).items():
        if value is None:
            continue
        name = _CANONICAL.get(raw_name.lower())
        if name is None:
            raise FilterError(
                f"Unknown filter '{raw_name}'. See references/filtering.md in the "
                "threats skill for the supported filters."
            )
        if name in MULTI_FILTERS:
            query[name] = _multi(name, value)
        elif name in BOOL_FILTERS:
            query[name] = _bool(name, value)
        elif name in TIME_FILTERS:
            query[name] = _time(name, value)
        elif name in JSON_FILTERS:
            query[name] = _json_tags(name, value)
        else:
            query[name] = _text(name, value)
    return query


def build_paging(
    limit: int,
    skip: int | None = None,
    cursor: str | None = None,
    sort_by: str | None = None,
    sort_order: str | None = None,
) -> dict[str, str | int]:
    """Validate the pagination and sorting arguments shared by list endpoints."""
    if isinstance(limit, bool) or not 1 <= limit <= MAX_LIMIT:
        raise FilterError(f"limit must be between 1 and {MAX_LIMIT}")
    paging: dict[str, str | int] = {"limit": limit}
    if skip is not None:
        if isinstance(skip, bool) or not 0 <= skip <= MAX_SKIP:
            raise FilterError(f"skip must be between 0 and {MAX_SKIP}; use cursor beyond that")
        paging["skip"] = skip
    if cursor is not None:
        if not cursor.strip():
            raise FilterError("cursor must be the nextCursor value of a previous response")
        paging["cursor"] = cursor.strip()
    for name, value in (("sortBy", sort_by), ("sortOrder", sort_order)):
        if value is not None:
            if not _IDENTIFIER.fullmatch(value):
                raise FilterError(f"{name} must contain only letters and underscores")
            paging[name] = value
    return paging
