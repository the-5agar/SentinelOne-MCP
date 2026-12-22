"""Agent, activity, exclusion, blocklist, alert and IOC tools."""

import asyncio
from typing import Any

import pytest
from fastmcp import Client

from conftest import FakeAsyncS1Client
from sentinelone_mcp.server import create_server


def _call(fake: FakeAsyncS1Client, tool: str, args: dict[str, Any]):
    async def go():
        async with Client(create_server(lambda: fake)) as client:
            return await client.call_tool(tool, args, raise_on_error=False)

    return asyncio.run(go())


def _paged(path: str, *records: dict[str, Any]) -> FakeAsyncS1Client:
    body = {"data": list(records), "pagination": {"totalItems": len(records)}}
    return FakeAsyncS1Client({path: body})


@pytest.mark.parametrize(
    ("tool", "path"),
    [
        ("list_agents", "/agents"),
        ("list_activities", "/activities"),
        ("list_exclusions", "/exclusions"),
        ("list_blocklist", "/restrictions"),
        ("list_alerts", "/cloud-detection/alerts"),
        ("list_iocs", "/threat-intelligence/iocs"),
    ],
)
def test_list_tools_page_their_endpoint(tool, path):
    fake = FakeAsyncS1Client()
    result = _call(fake, tool, {"limit": 5, "cursor": "abc"})
    assert result.data == {"total": 0, "nextCursor": None, "items": []}
    assert fake.calls == [(path, {"limit": 5, "cursor": "abc"})]


@pytest.mark.parametrize(
    "tool",
    ["list_agents", "count_agents", "list_activities", "list_exclusions", "list_blocklist",
     "list_alerts", "list_iocs"],
)  # fmt: skip
def test_unknown_filter_is_rejected_without_calling_the_api(tool):
    fake = FakeAsyncS1Client()
    result = _call(fake, tool, {"filters": {"nope": "x"}})
    assert result.is_error
    assert "Unknown filter" in result.content[0].text
    assert fake.calls == []


def test_agent_record_is_slimmed_and_ips_are_collected():
    record = {
        "id": "1",
        "computerName": "HOST1",
        "infected": False,
        "licenseKey": "dropped",
        "lastActiveDate": "2026-03-17T08:30:52.619000Z",
        "networkInterfaces": [{"inet": ["10.0.0.1"]}, {"inet": ["10.0.0.1", "10.0.0.2"]}],
    }
    result = _call(_paged("/agents", record), "list_agents", {})
    assert result.data["items"] == [
        {
            "id": "1",
            "computerName": "HOST1",
            "infected": False,
            "lastActiveDate": "2026-03-17 08:30Z",
            "ips": ["10.0.0.1", "10.0.0.2"],
        }
    ]


def test_count_agents():
    fake = FakeAsyncS1Client({"/agents/count": {"data": {"total": 7}}})
    result = _call(fake, "count_agents", {"filters": {"INFECTED": True, "siteids": ["1", "2"]}})
    assert result.data == {"total": 7}
    assert fake.calls == [("/agents/count", {"infected": "true", "siteIds": "1,2"})]


def test_applications_are_searched_sorted_and_sliced():
    apps = [{"name": name, "size": 1} for name in ("Zoom", "Chrome", "chromium", "7-Zip")]
    fake = FakeAsyncS1Client({"/agents/applications": {"data": apps}})
    args = {"agent_id": "9", "name_contains": "CHROM", "limit": 1, "skip": 1}
    result = _call(fake, "get_agent_applications", args)
    assert result.data == {"total": 2, "items": [{"name": "chromium"}]}
    assert fake.calls == [("/agents/applications", {"ids": "9"})]


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("get_agent_applications", {"agent_id": "1,2"}),
        ("get_exclusion_options", {"threat_id": "../users"}),
    ],
)
def test_bad_ids_are_rejected_without_calling_the_api(tool, args):
    fake = FakeAsyncS1Client()
    assert _call(fake, tool, args).is_error
    assert fake.calls == []


def test_activities_sort_by_time_only_when_a_direction_is_given():
    fake = FakeAsyncS1Client()
    _call(fake, "list_activities", {"sort_order": "desc"})
    assert fake.calls == [
        ("/activities", {"limit": 25, "sortBy": "createdAt", "sortOrder": "desc"})
    ]


def test_activity_types_are_searched_and_capped():
    types = [
        {"id": 1, "action": "Threat killed"},
        {"id": 2, "action": "User login"},
        {"id": 3, "action": "Threat quarantined"},
    ]
    fake = FakeAsyncS1Client({"/activities/types": {"data": types}})
    result = _call(fake, "list_activity_types", {"search": "threat", "limit": 1})
    assert result.data == {"total": 2, "items": [{"id": 1, "action": "Threat killed"}]}


def test_exclusion_options():
    option = {"threatPolicy": "detect", "whiteningOptions": ["path", "file_hash"], "x": 1}
    fake = FakeAsyncS1Client({"/threats/5/whitening-options": {"data": [option]}})
    result = _call(fake, "get_exclusion_options", {"threat_id": "5"})
    assert result.data == {
        "items": [{"threatPolicy": "detect", "whiteningOptions": ["path", "file_hash"]}]
    }


def test_alert_blocks_are_flattened_and_long_text_trimmed():
    record = {
        "alertInfo": {"alertId": "3", "createdAt": "2026-03-17T08:30:52Z"},
        "ruleInfo": {"name": "rule"},
        "sourceProcessInfo": {"commandline": "x" * 1000},
        "containerInfo": {"name": "dropped"},
    }
    result = _call(_paged("/cloud-detection/alerts", record), "list_alerts", {})
    (item,) = result.data["items"]
    assert item["alert"] == {"alertId": "3", "createdAt": "2026-03-17 08:30Z"}
    assert item["rule"] == {"name": "rule"}
    assert item["process"]["commandline"].endswith("[+700 chars]")
    assert set(item) == {"alert", "rule", "process"}


def test_blocklist_keeps_hashes():
    record = {"id": "1", "value": "a" * 40, "sha256Value": "b" * 64, "userId": "dropped"}
    result = _call(_paged("/restrictions", record), "list_blocklist", {})
    assert result.data["items"] == [{"id": "1", "value": "a" * 40, "sha256Value": "b" * 64}]
