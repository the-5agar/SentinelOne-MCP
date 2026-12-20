"""Render an event summary as compact text for an LLM prompt."""

from typing import Any

from sentinelone_mcp.core.threats.events.common import EventSummary
from sentinelone_mcp.core.threats.events.fetch import EventFetch

TREE_LINE_LIMIT = 25


def _tree_lines(roots: list[dict[str, Any]], process_count: int) -> list[str]:
    lines: list[str] = []

    def walk(node: dict[str, Any], depth: int) -> None:
        if len(lines) >= TREE_LINE_LIMIT:
            return
        stats = [f"{node['events']} ev"] + [
            f"{node[key]} {label}"
            for key, label in (("indicators", "ind"), ("network", "net"), ("files", "files"))
            if node[key]
        ]
        repeat = f" x{node['instances']}" if node["instances"] > 1 else ""
        cmd = f"  cmd: {node['cmd']}" if node.get("cmd") else ""
        name = node["name"] or "?"
        lines.append(f"{'  ' * (depth + 1)}- {name}{repeat} [{', '.join(stats)}]{cmd}")
        for child in node["children"]:
            walk(child, depth + 1)

    for root in roots:
        walk(root, 0)
    if len(lines) >= TREE_LINE_LIMIT:
        lines.append(f"  ... tree truncated at {TREE_LINE_LIMIT} lines ({process_count} processes)")
    return lines


def _join(items: list[str], empty: str = "none") -> str:
    return "; ".join(items) or empty


def render_report(summary: EventSummary, fetch: EventFetch | None = None) -> str:
    """Return a multi-line text report of ``summary``."""
    s = summary
    tree = s["process_tree"]
    lines = []
    if fetch:
        note = f" (TRUNCATED: {fetch.total} exist)" if fetch.truncated else ""
        lines.append(
            f"Threat {fetch.threat_id}: analysed {s['total_events']} of {fetch.total} events{note}."
        )
    lines += [
        f"Window: {s['first_seen']} to {s['last_seen']}.",
        "Event types: " + ", ".join(f"{k}={v}" for k, v in s["event_types"].items()),
        f"Process tree ({tree['process_count']} processes, {tree['root_count']} roots; "
        "ev=events, ind=indicators, net=network, files=file ops):",
        *_tree_lines(tree["roots"], tree["process_count"]),
        "Behavioral indicators: "
        + _join([f"{x['name']} by {x['process']} x{x['count']}" for x in s["indicators"]]),
        "Network: "
        + _join(
            [
                f"{x['ip']}:{x['port']} {x['proto'] or ''} {x['direction'] or ''} "
                f"by {x['process']} x{x['count']}"
                for x in s["network"][:8]
            ],
            "no connections",
        ),
    ]
    if s["dns"]:
        lines.append("DNS: " + ", ".join(x["domain"] for x in s["dns"][:10]))
    if s["urls"]:
        lines.append("URLs: " + ", ".join(x["url"] for x in s["urls"][:5]))
    if s["logins"]:
        lines.append("Logins: " + ", ".join(f"{x['user']} ({x['type']})" for x in s["logins"]))
    run_keys = ", ".join(s["registry_run_keys"][:3]) or "none"
    lines += [
        f"Registry: {s['registry_total']} paths touched; run/service keys: {run_keys}",
        "File activity by folder: "
        + _join(
            [
                f"{x['folder']} ({x['total']}: "
                + ", ".join(f"{k} {v}" for k, v in x["ops"].items())
                + ")"
                for x in s["file_activity_by_folder"][:5]
            ]
        ),
        "Notable files (executables / risky folders): "
        + _join([f"{x['event']} {x['path']}" for x in s["notable_files"][:6]]),
        "Hashes: "
        + (", ".join(f"{x['sha1']} ({x['name']})" for x in s["unique_hashes"][:5]) or "none"),
    ]
    return "\n".join(lines)
