"""Shared fixtures."""

from collections.abc import AsyncIterator
from typing import Any

import pytest


class FakeAsyncS1Client:
    """Stands in for AsyncS1Client: records calls and returns canned bodies per path."""

    def __init__(self, responses: dict[str, dict[str, Any]] | None = None):
        self.responses = responses or {}
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def get(self, path: str, **params: Any) -> dict[str, Any]:
        self.calls.append((path, params))
        return self.responses.get(path, {"data": [], "pagination": {"totalItems": 0}})

    async def paginate(
        self, path: str, max_items: int = 100, page_size: int = 100, **params: Any
    ) -> AsyncIterator[dict[str, Any]]:
        self.calls.append((path, {"max_items": max_items, "page_size": page_size, **params}))
        for item in self.responses.get(path, {}).get("data", [])[:max_items]:
            yield item


@pytest.fixture
def raw_threat() -> dict[str, Any]:
    return {
        "id": "225494730938493804",
        "agentRealtimeInfo": {"agentComputerName": "HOST1", "agentInfected": False},
        "agentDetectionInfo": {"accountName": "dropped", "agentIpV4": "10.0.0.1,10.0.0.1"},
        "threatInfo": {
            "threatName": "evil.exe",
            "confidenceLevel": "malicious",
            "identifiedAt": "2026-03-17T08:30:52.619000Z",
            "storyline": "dropped",
        },
        "mitigationStatus": [{"action": "kill", "status": "success"}],
    }


def make_event(**fields: Any) -> dict[str, Any]:
    """An event with just the fields a test cares about."""
    return {"createdAt": "2026-03-31T08:04:46.000000Z", **fields}


@pytest.fixture
def attack_events() -> list[dict[str, Any]]:
    """explorer -> dropper.exe -> 3x conhost.exe, plus network, registry and file activity."""
    return [
        make_event(
            eventType="Process Creation",
            processUniqueKey="dropper",
            processName="dropper.exe",
            processCmd="dropper.exe --go",
            parentProcessUniqueKey="explorer",
            parentProcessName="explorer.exe",
        ),
        *[
            make_event(
                eventType="Process Creation",
                processUniqueKey=f"conhost{i}",
                processName="conhost.exe",
                parentProcessUniqueKey="dropper",
                parentProcessName="dropper.exe",
            )
            for i in range(3)
        ],
        make_event(
            eventType="Behavioral Indicators",
            processUniqueKey="dropper",
            processName="dropper.exe",
            indicatorName="Remote Memory Free",
            indicatorCategory="Evasion",
        ),
        make_event(
            eventType="IP Connect",
            processUniqueKey="dropper",
            processName="dropper.exe",
            dstIp="203.0.113.7",
            dstPort=443,
            protocol="TCP",
            direction="OUTGOING",
        ),
        make_event(eventType="DNS Resolved", processName="dropper.exe", dnsRequest="evil.example"),
        make_event(
            eventType="Registry Value Modified",
            processName="dropper.exe",
            registryPath="\\REGISTRY\\USER\\X\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\evil",
        ),
        make_event(
            eventType="File Creation",
            processName="dropper.exe",
            fileFullName="C:\\Users\\bob\\AppData\\Roaming\\evil.exe",
            sha1="a" * 40,
        ),
        make_event(
            eventType="File Deletion",
            processName="dropper.exe",
            fileFullName="C:\\Users\\bob\\Downloads\\dropper.exe",
            sha1="0" * 40,
        ),
    ]
