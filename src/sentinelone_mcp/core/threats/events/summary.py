"""Boil a threat's events down to what a triage analyst (or an LLM) needs."""

from collections import Counter, defaultdict

from sentinelone_mcp.core.threats.events.common import (
    FILE_DELETION,
    Event,
    EventSummary,
    process_name,
)
from sentinelone_mcp.core.threats.events.tree import build_process_tree
from sentinelone_mcp.core.threats.normalize import norm_time, trim

EXEC_EXT = (".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".scr", ".msi", ".hta")
RISKY_DIRS = (
    "\\temp\\",
    "\\appdata\\roaming\\",
    "\\startup\\",
    "\\downloads\\",
    "\\programdata\\",
    "\\users\\public\\",
    "/tmp/",  # noqa: S108 (detection pattern, not a file access)
    "/dev/shm/",  # noqa: S108
)
RUN_KEYS = ("\\currentversion\\run", "\\currentversion\\runonce", "\\services\\")

TOP_COMMANDS = 10
TOP_INDICATORS = 15
TOP_NETWORK = 15
TOP_DNS = 15
TOP_URLS = 10
TOP_LOGINS = 10
TOP_RUN_KEYS = 10
TOP_FOLDERS = 8
TOP_NOTABLE_FILES = 10
TOP_HASHES = 10
CMD_WIDTH = 200
PATH_WIDTH = 200


def _folder(path: str) -> str:
    cut = max(path.rfind("\\"), path.rfind("/"))
    return path[:cut] if cut > 0 else path


def _command_lines(events: list[Event]) -> list[dict[str, object]]:
    """First-seen command lines, which keeps them in execution order."""
    counts = Counter(
        (process_name(e), trim(e["processCmd"], CMD_WIDTH)) for e in events if e.get("processCmd")
    )
    return [
        {"process": proc, "cmd": cmd, "count": n}
        for (proc, cmd), n in list(counts.items())[:TOP_COMMANDS]
    ]


def _indicators(events: list[Event]) -> list[dict[str, object]]:
    counts = Counter(
        (e["indicatorName"], e.get("indicatorCategory"), process_name(e))
        for e in events
        if e.get("indicatorName")
    )
    return [
        {"name": name, "category": category, "process": proc, "count": n}
        for (name, category, proc), n in counts.most_common(TOP_INDICATORS)
    ]


def _network(events: list[Event]) -> list[dict[str, object]]:
    counts = Counter(
        (e["dstIp"], e.get("dstPort"), e.get("protocol"), e.get("direction"), process_name(e))
        for e in events
        if e.get("dstIp")
    )
    return [
        {
            "ip": ip,
            "port": port,
            "proto": proto,
            "direction": direction,
            "process": proc,
            "count": n,
        }
        for (ip, port, proto, direction, proc), n in counts.most_common(TOP_NETWORK)
    ]


def _counted(events: list[Event], field: str, key: str, top: int) -> list[dict[str, object]]:
    counts = Counter(e[field] for e in events if e.get(field))
    return [{key: value, "count": n} for value, n in counts.most_common(top)]


def _logins(events: list[Event]) -> list[dict[str, object]]:
    counts = Counter(
        (e["loginsUserName"], e.get("loginsBaseType")) for e in events if e.get("loginsUserName")
    )
    return [
        {"user": user, "type": kind, "count": n}
        for (user, kind), n in counts.most_common(TOP_LOGINS)
    ]


def _file_activity(events: list[Event]) -> list[dict[str, object]]:
    by_folder: dict[str, Counter[str | None]] = defaultdict(Counter)
    for e in events:
        if e.get("fileFullName"):
            by_folder[_folder(e["fileFullName"])][e.get("eventType")] += 1
    busiest = sorted(by_folder.items(), key=lambda item: -sum(item[1].values()))[:TOP_FOLDERS]
    return [
        {"folder": folder, "ops": dict(ops), "total": sum(ops.values())} for folder, ops in busiest
    ]


def _is_notable(path: str) -> bool:
    low = path.lower()
    return low.endswith(EXEC_EXT) or any(part in low for part in RISKY_DIRS)


def _notable_files(events: list[Event]) -> list[dict[str, object]]:
    """Executables and files in risky folders, ignoring deletions."""
    return [
        {
            "event": e.get("eventType"),
            "path": trim(e["fileFullName"], PATH_WIDTH),
            "sha1": e.get("sha1"),
        }
        for e in events
        if e.get("fileFullName")
        and e.get("eventType") != FILE_DELETION
        and _is_notable(e["fileFullName"])
    ][:TOP_NOTABLE_FILES]


def _unique_hashes(events: list[Event]) -> list[dict[str, object]]:
    """First name seen for each real SHA1 (all-zero hashes are placeholders)."""
    names: dict[str, str | None] = {}
    for e in events:
        sha = e.get("sha1")
        if sha and set(sha) != {"0"}:
            names.setdefault(sha, process_name(e) or e.get("fileFullName"))
    return [{"sha1": sha, "name": name} for sha, name in list(names.items())[:TOP_HASHES]]


def _run_keys(registry_paths: list[str]) -> list[str]:
    return [path for path in registry_paths if any(key in path.lower() for key in RUN_KEYS)]


def summarize_events(events: list[Event]) -> EventSummary:
    """Aggregate ``events`` into counts, a process tree and the top findings."""
    times = sorted(e["createdAt"] for e in events if e.get("createdAt"))
    registry = list(dict.fromkeys(e["registryPath"] for e in events if e.get("registryPath")))
    return {
        "total_events": len(events),
        "first_seen": norm_time(times[0]) if times else None,
        "last_seen": norm_time(times[-1]) if times else None,
        "event_types": dict(Counter(e.get("eventType") for e in events).most_common()),
        "process_tree": build_process_tree(events),
        "command_lines": _command_lines(events),
        "indicators": _indicators(events),
        "network": _network(events),
        "dns": _counted(events, "dnsRequest", "domain", TOP_DNS),
        "urls": _counted(events, "networkUrl", "url", TOP_URLS),
        "logins": _logins(events),
        "registry_run_keys": _run_keys(registry)[:TOP_RUN_KEYS],
        "registry_total": len(registry),
        "file_activity_by_folder": _file_activity(events),
        "notable_files": _notable_files(events),
        "unique_hashes": _unique_hashes(events),
    }
