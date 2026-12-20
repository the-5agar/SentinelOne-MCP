"""Reduce a raw SentinelOne threat record to the fields an LLM needs for triage.

Pipeline per record:
  1. allowlist    - build a new, flat dict from only the useful fields
  2. dedupe       - shared host/site fields are taken from one block only
  3. normalize    - consistent timestamps, IPs, mitigation summary, trimmed text
  4. remove_empty - drop whatever is still null/empty
"""

from collections.abc import Iterable
from typing import Any

from sentinelone_mcp.core.threats.cleaning import remove_empty
from sentinelone_mcp.core.threats.normalize import norm_ips, norm_time, summarize_mitigation, trim

JsonDict = dict[str, Any]

# Boolean flags are listed only when True: False adds no information.
FLAG_NAMES = (
    "isFileless",
    "rebootRequired",
    "failedActions",
    "pendingActions",
    "mitigatedPreemptively",
    "externalTicketExists",
    "reachedEventsLimit",
)


def slim_threat(record: JsonDict) -> JsonDict:
    """Return a compact, flat version of one threat record."""
    det = record.get("agentDetectionInfo") or {}  # site / user / network
    rt = record.get("agentRealtimeInfo") or {}  # host / state
    ti = record.get("threatInfo") or {}

    slim = {
        "id": record.get("id") or ti.get("threatId"),
        "threat": {
            "name": ti.get("threatName"),
            "classification": ti.get("classification"),
            "confidence": ti.get("confidenceLevel"),
            "detectionType": ti.get("detectionType"),
            "engines": ti.get("engines"),
            "initiatedBy": ti.get("initiatedByDescription") or ti.get("initiatedBy"),
            "identifiedAt": norm_time(ti.get("identifiedAt")),
            "flags": [name for name in FLAG_NAMES if ti.get(name) is True],
        },
        "file": {
            "path": trim(ti.get("filePath")),
            "extension": ti.get("fileExtension"),
            "type": ti.get("fileExtensionType"),
            "size": ti.get("fileSize"),
            "sha256": ti.get("sha256"),
            "sha1": ti.get("sha1"),
            "signature": ti.get("fileVerificationType"),
            "validCertificate": ti.get("isValidCertificate"),
            "publisher": ti.get("publisherName"),
        },
        "process": {
            "originator": ti.get("originatorProcess"),
            "user": ti.get("processUser"),
            "rootUser": ti.get("rootProcessUpn"),
            "arguments": trim(ti.get("maliciousProcessArguments")),
        },
        "host": {
            "name": rt.get("agentComputerName"),
            "os": rt.get("agentOsName") or det.get("agentOsName"),
            "type": rt.get("agentMachineType"),
            "domain": rt.get("agentDomain") or det.get("agentDomain"),
            "site": rt.get("siteName") or det.get("siteName"),
            "loggedInUser": det.get("agentLastLoggedInUserName"),
            "email": det.get("agentLastLoggedInUserMail") or det.get("agentLastLoggedInUpn"),
            "ip": norm_ips(det.get("agentIpV4")),
            "externalIp": det.get("externalIp"),
            "agentVersion": rt.get("agentVersion") or det.get("agentVersion"),
            "agentInfected": rt.get("agentInfected"),
            "activeThreats": rt.get("activeThreats"),
            "network": rt.get("agentNetworkStatus"),
            "mitigationMode": rt.get("agentMitigationMode") or det.get("agentMitigationMode"),
        },
        "status": {
            "incident": ti.get("incidentStatusDescription") or ti.get("incidentStatus"),
            "mitigation": ti.get("mitigationStatusDescription") or ti.get("mitigationStatus"),
            "analystVerdict": ti.get("analystVerdictDescription") or ti.get("analystVerdict"),
            "updatedAt": norm_time(ti.get("updatedAt")),
        },
        "mitigationActions": summarize_mitigation(record.get("mitigationStatus")),
    }
    cleaned: JsonDict = remove_empty(slim)
    return cleaned


def slim_all(records: Iterable[JsonDict]) -> list[JsonDict]:
    """Slim every record, preserving order."""
    return [slim_threat(record) for record in records]
