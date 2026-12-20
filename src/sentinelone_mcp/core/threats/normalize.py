"""Field-level normalizers for raw SentinelOne threat values."""

from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

MAX_TEXT = 300  # max characters kept for paths and command lines


def norm_time(value: str | None) -> str | None:
    """'2026-03-17T08:30:52.619000Z' -> '2026-03-17 08:30Z' (UTC, to the minute).

    Unparseable values are returned unchanged so no information is lost.
    """
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError, AttributeError:
        return value
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).strftime("%Y-%m-%d %H:%MZ")


def norm_ips(value: str | None) -> list[str] | None:
    """'10.20.9.135,10.20.9.135' -> ['10.20.9.135'] (split, strip, dedupe, keep order)."""
    if not value:
        return None
    ips = (ip.strip() for ip in str(value).split(","))
    return list(dict.fromkeys(ip for ip in ips if ip))


def trim(value: Any, limit: int = MAX_TEXT) -> Any:
    """Cut long strings to ``limit`` characters and note how much was dropped."""
    if isinstance(value, str) and len(value) > limit:
        return f"{value[:limit]}...[+{len(value) - limit} chars]"
    return value


def summarize_mitigation(actions: Iterable[Mapping[str, Any]] | None) -> list[str]:
    """[{'action': 'quarantine', 'status': 'success', 'actionsCounters': {...}}]
    -> ['quarantine: success (2/2)']
    """
    summary = []
    for item in actions or []:
        text = f"{item.get('action')}: {item.get('status')}"
        counters = item.get("actionsCounters") or {}
        if counters.get("total"):
            text += f" ({counters.get('success', 0)}/{counters['total']})"
        summary.append(text)
    return summary
