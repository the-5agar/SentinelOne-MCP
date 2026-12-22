"""Organisation overview and PowerQuery hunting."""

import asyncio
import json
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from fastmcp import Client

from conftest import FakeAsyncS1Client
from sentinelone_mcp.api.errors import S1Error
from sentinelone_mcp.api.transport import FORWARD_TAG, AsyncS1Client
from sentinelone_mcp.core.filtering import FilterError
from sentinelone_mcp.core.hunting import service
from sentinelone_mcp.server import create_server

TABLE = {"columns": [{"name": "host"}, {"name": "n"}], "values": [["A", 2], ["B", None]]}


def _call(client_factory, tool: str, args: dict[str, Any]):
    async def go():
        async with Client(create_server(client_factory)) as client:
            return await client.call_tool(tool, args, raise_on_error=False)

    return asyncio.run(go())


def test_org_overview_nests_groups_and_never_returns_tokens():
    site = {"id": "1", "name": "HQ", "registrationToken": "secret"}
    group = {"id": "9", "siteId": "1", "name": "Servers", "registrationToken": "secret"}
    fake = FakeAsyncS1Client(
        {
            "/sites": {"data": {"sites": [site]}, "pagination": {}},
            "/groups": {"data": [group], "pagination": {}},
        }
    )
    result = _call(lambda: fake, "get_org_overview", {})
    assert result.data == {
        "sites": [{"id": "1", "name": "HQ", "groups": [{"id": "9", "name": "Servers"}]}],
        "truncated": False,
    }
    assert "secret" not in result.content[0].text


def test_query_body_covers_the_requested_window():
    now = datetime(2026, 3, 2, tzinfo=UTC)
    body = service.build_query_body("x", hours=24, end_time=None, account_ids=None, now=now)
    assert int(body["endTime"]) - int(body["startTime"]) == 86_400
    assert body["tenant"] is True
    scoped = service.build_query_body(
        "x", hours=1, end_time="2026-03-01T00:00:00Z", account_ids=["5"]
    )
    assert (scoped["tenant"], scoped["accountIds"]) == (False, ["5"])


@pytest.mark.parametrize(
    "changes",
    [{"query": " "}, {"hours": 0}, {"end_time": "yesterday"}, {"account_ids": ["a"]}],
)
def test_query_body_rejects_bad_input(changes):
    args = {"query": "x", "hours": 1, "end_time": None, "account_ids": None} | changes
    with pytest.raises(FilterError):
        service.build_query_body(args.pop("query"), **args)


def test_table_rows_are_named_and_capped():
    assert service.shape_table(TABLE, 1) == {
        "total": 2,
        "truncated": True,
        "rows": [{"host": "A", "n": 2}],
    }
    with pytest.raises(S1Error, match="Unrecognised"):
        service.shape_table({"other": 1}, 1)


def _client(handler) -> AsyncS1Client:
    """A real client whose HTTP traffic goes to ``handler``."""
    client = AsyncS1Client("https://s1.example", "tok", max_retries=0)
    client._http = httpx.AsyncClient(
        base_url=client._http.base_url, transport=httpx.MockTransport(handler)
    )
    return client


def test_query_is_launched_polled_and_deleted(monkeypatch):
    monkeypatch.setattr(service, "POLL_SECONDS", 0)
    seen: list[httpx.Request] = []

    def handler(request):
        seen.append(request)
        if request.method == "POST":
            first = {"id": "q/1", "data": None, "stepsCompleted": 0, "stepsTotal": 2}
            return httpx.Response(200, json=first, headers={FORWARD_TAG: "node7"})
        if request.method == "GET":
            done = {"id": "q/1", "data": TABLE, "stepsCompleted": 2, "stepsTotal": 2}
            return httpx.Response(200, json=done)
        return httpx.Response(204)

    result = _call(lambda: _client(handler), "run_power_query", {"query": "x"})
    assert result.data["rows"][0] == {"host": "A", "n": 2}
    assert [r.method for r in seen] == ["POST", "GET", "DELETE"]
    assert seen[0].url.path == "/sdl/v2/api/queries"
    assert seen[1].url.raw_path == b"/sdl/v2/api/queries/q%2F1?lastStepSeen=0"
    assert all(r.headers["Authorization"] == "Bearer tok" for r in seen)
    assert [r.headers.get(FORWARD_TAG) for r in seen] == [None, "node7", "node7"]
    assert json.loads(seen[0].content)["pq"] == {"query": "x", "resultType": "TABLE"}


@pytest.mark.parametrize(
    "launch",
    [
        {"id": "q", "error": {"message": "bad field"}},
        {"id": "q", "data": None, "stepsCompleted": 0, "stepsTotal": 1},
    ],
)
def test_failed_or_slow_query_is_still_deleted(monkeypatch, launch):
    monkeypatch.setattr(service, "TIMEOUT_SECONDS", -1)
    methods: list[str] = []

    def handler(request):
        methods.append(request.method)
        return httpx.Response(200, json=launch) if request.method == "POST" else httpx.Response(204)

    result = _call(lambda: _client(handler), "run_power_query", {"query": "x"})
    assert result.is_error
    assert methods == ["POST", "DELETE"]


def test_rejected_query_reports_the_api_message():
    def handler(request):
        return httpx.Response(400, json={"message": "Unknown field"})

    result = _call(lambda: _client(handler), "run_power_query", {"query": "x"})
    assert "Unknown field" in result.content[0].text
