"""Rebuild a compact process tree from threat events.

Every event carries ``processUniqueKey``; process-creation and indicator events
also carry the parent's key, which is what links the nodes together.
"""

from collections import defaultdict
from dataclasses import asdict, dataclass
from typing import Any

from sentinelone_mcp.core.threats.events.common import (
    INDICATOR_EVENT,
    PROCESS_CREATION,
    Event,
    process_name,
)
from sentinelone_mcp.core.threats.normalize import trim

MAX_ROOTS = 10
MAX_DEPTH = 8
CMD_WIDTH = 100
_COUNTERS = ("events", "indicators", "network", "files")

Node = dict[str, Any]


@dataclass
class _Process:
    name: str | None
    cmd: str | None = None
    events: int = 0
    indicators: int = 0
    network: int = 0
    files: int = 0

    def record(self, event: Event) -> None:
        """Count one event against this process."""
        self.events += 1
        kind = event.get("eventType")
        if kind == INDICATOR_EVENT:
            self.indicators += 1
        elif event.get("dstIp") or event.get("dnsRequest"):
            self.network += 1
        elif event.get("fileFullName"):
            self.files += 1
        if kind == PROCESS_CREATION and event.get("processCmd") and not self.cmd:
            self.cmd = trim(event["processCmd"], CMD_WIDTH)


def _collect(events: list[Event]) -> tuple[dict[str, _Process], dict[str, str]]:
    """Return ``(processes by key, parent key by child key)``."""
    processes: dict[str, _Process] = {}
    parents: dict[str, str] = {}

    def get(key: str, name: str | None) -> _Process:
        proc = processes.setdefault(key, _Process(name))
        proc.name = proc.name or name
        return proc

    for event in events:
        key = event.get("processUniqueKey")
        if not key:
            continue
        get(key, process_name(event)).record(event)
        parent = event.get("parentProcessUniqueKey")
        if parent and parent != key:
            get(parent, event.get("parentProcessName"))
            parents.setdefault(key, parent)
    return processes, parents


def _closes_loop(parents: dict[str, str], child: str, parent: str) -> bool:
    """True if linking ``child`` under ``parent`` would create a cycle."""
    seen: set[str] = set()
    current: str | None = parent
    while current is not None:
        if current == child or current in seen:
            return True
        seen.add(current)
        current = parents.get(current)
    return False


def _children_by_parent(parents: dict[str, str]) -> dict[str, list[str]]:
    """Invert ``parents`` after dropping links that would form a cycle."""
    for child, parent in list(parents.items()):
        if _closes_loop(parents, child, parent):
            del parents[child]
    children: dict[str, list[str]] = defaultdict(list)
    for child, parent in parents.items():
        children[parent].append(child)
    return children


def _collapse(nodes: list[Node]) -> list[Node]:
    """Keep branches as they are; merge leaves with the same name into one node.

    Command lines differ by GUID, so leaves are matched on name only.
    """
    branches = [node for node in nodes if node["children"]]
    merged: dict[str | None, Node] = {}
    for leaf in (node for node in nodes if not node["children"]):
        first = merged.setdefault(leaf["name"], leaf)
        if first is not leaf:
            first["instances"] += 1
            for counter in _COUNTERS:
                first[counter] += leaf[counter]
    return branches + list(merged.values())


def _nest(
    key: str,
    depth: int,
    processes: dict[str, _Process],
    children: dict[str, list[str]],
    seen: set[str],
) -> Node:
    seen.add(key)
    node: Node = {**asdict(processes[key]), "instances": 1, "children": []}
    if depth < MAX_DEPTH:
        built = [
            _nest(child, depth + 1, processes, children, seen)
            for child in children.get(key, [])
            if child not in seen
        ]
        node["children"] = _collapse(built)
    node["subtree_events"] = node["events"] + sum(c["subtree_events"] for c in node["children"])
    node["children"].sort(key=lambda child: -child["subtree_events"])
    return node


def build_process_tree(events: list[Event]) -> dict[str, Any]:
    """Return the busiest process trees: ``{process_count, root_count, roots}``."""
    processes, parents = _collect(events)
    children = _children_by_parent(parents)
    roots = [key for key in processes if key not in parents]
    trees = sorted(
        (_nest(root, 0, processes, children, set()) for root in roots),
        key=lambda tree: -tree["subtree_events"],
    )
    return {"process_count": len(processes), "root_count": len(trees), "roots": trees[:MAX_ROOTS]}
