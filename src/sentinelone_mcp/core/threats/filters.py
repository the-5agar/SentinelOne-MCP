"""The query parameters of the Threats API.

Every name below comes from the ``GET /web/api/v2.1/threats`` parameter table
of the SentinelOne API 2.1 documentation.
"""

from collections.abc import Mapping
from typing import Any

from sentinelone_mcp.core import filtering
from sentinelone_mcp.core.filtering import (
    MAX_LIMIT,
    MAX_SKIP,
    FilterError,
    build_paging,
    validate_id,
)

__all__ = [
    "MAX_LIMIT",
    "MAX_SKIP",
    "THREAT_FILTERS",
    "FilterError",
    "build_filters",
    "build_paging",
    "validate_id",
]

# Filters whose values are comma-separated lists of IDs (digits only in the docs).
ID_FILTERS = frozenset({"ids", "accountIds", "siteIds", "groupIds", "agentIds", "collectionIds"})

# Filters that take a comma-separated list or free text (``*__contains`` accept several values).
MULTI_FILTERS = frozenset(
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

THREAT_FILTERS = filtering.FilterSpec(
    hint="See references/filtering.md in the threats skill for the supported filters.",
    ids=ID_FILTERS,
    multi=MULTI_FILTERS,
    text=TEXT_FILTERS,
    bools=BOOL_FILTERS,
    times=TIME_FILTERS,
    json=JSON_FILTERS,
)


def build_filters(filters: Mapping[str, Any] | None) -> dict[str, str]:
    """Validate Threats API filters and return them as query-string values."""
    return filtering.build_filters(THREAT_FILTERS, filters)
