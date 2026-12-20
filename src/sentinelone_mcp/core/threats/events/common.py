"""Shared types and constants for threat-event analysis."""

from typing import Any

Event = dict[str, Any]
EventSummary = dict[str, Any]

# eventType values as reported by the explore/events endpoint.
INDICATOR_EVENT = "Behavioral Indicators"
PROCESS_CREATION = "Process Creation"
FILE_DELETION = "File Deletion"


def process_name(event: Event) -> str | None:
    """Name of the process an event belongs to."""
    name: str | None = event.get("processName") or event.get("processDisplayName")
    return name
