"""Threat service functions against a fake API client."""

import asyncio
import json

import pytest

from conftest import FakeAsyncS1Client
from sentinelone_mcp.api.errors import S1Error
from sentinelone_mcp.core.threats import async_service
from sentinelone_mcp.core.threats.filters import FilterError


def call(name, *args, **kwargs):
    """Run the async service function ``name`` to completion."""
    return asyncio.run(getattr(async_service, name)(*args, **kwargs))


def test_list_threats_cleans_records_and_sends_validated_params(raw_threat):
    client = FakeAsyncS1Client(
        {
            "/threats": {
                "data": [raw_threat],
                "pagination": {"totalItems": 7, "nextCursor": "abc"},
            }
        }
    )
    out = call("list_threats", client, {"confidenceLevels": "malicious"}, limit=5, cursor="c1")

    assert client.calls == [
        ("/threats", {"confidenceLevels": "malicious", "limit": 5, "cursor": "c1"})
    ]
    assert out["total"] == 7
    assert out["nextCursor"] == "abc"
    assert out["items"][0]["threat"]["name"] == "evil.exe"
    assert out["items"][0]["host"]["ip"] == ["10.0.0.1"]
    assert "dropped" not in json.dumps(out)
    json.dumps(out)  # JSON-serializable


def test_list_threats_empty_page():
    out = call("list_threats", FakeAsyncS1Client(), None)
    assert out == {"total": 0, "nextCursor": None, "items": []}


def test_list_threats_invalid_filter_makes_no_request():
    client = FakeAsyncS1Client()
    with pytest.raises(FilterError):
        call("list_threats", client, {"bogus": 1})
    assert client.calls == []


def test_count_threats_requests_count_only():
    client = FakeAsyncS1Client({"/threats": {"pagination": {"totalItems": 42}}})
    assert call("count_threats", client, {"failedActions": True}) == {"total": 42}
    assert client.calls == [("/threats", {"countOnly": "true", "failedActions": "true"})]


def test_get_threat_uses_ids_filter(raw_threat):
    client = FakeAsyncS1Client({"/threats": {"data": [raw_threat]}})
    out = call("get_threat", client, "225494730938493804")
    assert out["id"] == "225494730938493804"
    assert client.calls == [("/threats", {"ids": "225494730938493804", "limit": 1})]


def test_get_threat_not_found():
    with pytest.raises(S1Error, match="not found") as err:
        call("get_threat", FakeAsyncS1Client(), "1")
    assert err.value.status == 404


@pytest.mark.parametrize("threat_id", ["../etc", "1/notes", "abc", ""])
def test_threat_id_is_validated_before_any_request(threat_id):
    client = FakeAsyncS1Client()
    with pytest.raises(FilterError):
        call("get_threat_notes", client, threat_id)
    assert client.calls == []


def test_timeline_projection_and_params():
    row = {
        "id": "9",
        "createdAt": "2026-03-17T08:30:52.619000Z",
        "primaryDescription": "Threat detected",
        "secondaryDescription": "",
        "activityType": 4,
        "siteId": "not-kept",
    }
    client = FakeAsyncS1Client(
        {"/threats/5/timeline": {"data": [row], "pagination": {"totalItems": 1}}}
    )
    out = call("get_threat_timeline", client, "5", query="kill", activity_types=[52, 53], limit=3)

    assert client.calls == [
        ("/threats/5/timeline", {"limit": 3, "query": "kill", "activityTypes": "52,53"})
    ]
    assert out["items"] == [
        {
            "id": "9",
            "createdAt": "2026-03-17 08:30Z",
            "activityType": 4,
            "primaryDescription": "Threat detected",
        }
    ]


def test_events_params_and_projection():
    row = {"id": "1", "processName": "a.exe", "dstPort": 443, "agentName": "not-kept", "pid": "7"}
    client = FakeAsyncS1Client({"/threats/5/explore/events": {"data": [row]}})
    out = call("get_threat_events", client, "5", event_types="x", process_name="a", limit=2)

    assert client.calls[0] == (
        "/threats/5/explore/events",
        {"limit": 2, "eventTypes": "x", "processName__like": "a"},
    )
    assert out["items"] == [{"id": "1", "processName": "a.exe", "pid": "7", "dstPort": 443}]


def test_notes_and_quarantined_files():
    client = FakeAsyncS1Client(
        {
            "/threats/5/notes": {"data": [{"id": "1", "text": "ok", "creator": "me", "x": 1}]},
            "/threats/5/quarantined-files": {"data": [{"fileName": "a", "fileSize": 0}]},
        }
    )
    assert call("get_threat_notes", client, "5")["items"] == [
        {"id": "1", "creator": "me", "text": "ok"}
    ]
    assert call("get_quarantined_files", client, "5")["items"] == [{"fileName": "a", "fileSize": 0}]


def test_parameter_names_use_the_apis_case_sensitive_spelling():
    """Regression: the API answered 'Unknown field' for lowercase ``countonly``."""
    client = FakeAsyncS1Client({"/threats": {"pagination": {"totalItems": 1}}})
    call("count_threats", client, {"incidentStatuses": "unresolved"})
    call("list_threats", client, None, sort_by="id", sort_order="asc")

    count_params, list_params = (params for _, params in client.calls)
    assert set(count_params) == {"countOnly", "incidentStatuses"}
    assert {"sortBy", "sortOrder"} <= set(list_params)
