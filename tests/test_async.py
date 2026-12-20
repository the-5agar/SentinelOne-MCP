"""Async client and event fetching."""

import asyncio

import httpx
import pytest

from conftest import FakeAsyncS1Client
from sentinelone_mcp.api.errors import AuthError, NotFound, S1Error
from sentinelone_mcp.api.transport import AsyncS1Client
from sentinelone_mcp.core.threats.events import EventFetch, fetch_events_async
from sentinelone_mcp.core.threats.filters import FilterError

EVENTS_PATH = "/threats/5/explore/events"


def _client(handler, max_retries: int = 0) -> AsyncS1Client:
    client = AsyncS1Client("https://example.test", "token", max_retries=max_retries)
    client._http = httpx.AsyncClient(
        base_url=client._http.base_url,
        headers=client._http.headers,
        transport=httpx.MockTransport(handler),
    )
    return client


@pytest.fixture
def sleeps(monkeypatch) -> list[float]:
    """Record backoff delays instead of waiting for them."""
    delays: list[float] = []

    async def fake_sleep(delay: float) -> None:
        delays.append(delay)

    monkeypatch.setattr("sentinelone_mcp.api.transport.asyncio.sleep", fake_sleep)
    return delays


class TestAsyncClient:
    def test_missing_credentials(self, monkeypatch):
        monkeypatch.delenv("S1_BASE_URL", raising=False)
        monkeypatch.delenv("S1_API_TOKEN", raising=False)
        with pytest.raises(ValueError, match="S1_API_TOKEN"):
            AsyncS1Client()

    def test_get_returns_json_and_sends_params(self):
        seen = []

        def handler(request):
            seen.append(request)
            return httpx.Response(200, json={"data": [1]})

        async def go():
            async with _client(handler) as client:
                return await client.get("/threats", limit=5)

        assert asyncio.run(go()) == {"data": [1]}
        assert seen[0].url.params["limit"] == "5"
        assert seen[0].headers["Authorization"] == "ApiToken token"

    def test_empty_success_body_is_empty_dict(self):
        client = _client(lambda request: httpx.Response(204))
        assert asyncio.run(client.get("/threats")) == {}

    def test_typed_error_with_detail(self):
        body = {"errors": [{"title": "Unauthorized", "detail": "bad token"}]}
        client = _client(lambda request: httpx.Response(401, json=body))
        with pytest.raises(AuthError, match="Unauthorized: bad token") as err:
            asyncio.run(client.get("/threats"))
        assert isinstance(err.value, S1Error)

    def test_non_json_error_body_is_tolerated(self):
        client = _client(lambda request: httpx.Response(404, text="<html>nope</html>"))
        with pytest.raises(NotFound, match="no detail"):
            asyncio.run(client.get("/threats"))

    def test_retries_transient_status_honouring_retry_after(self, sleeps):
        replies = [
            httpx.Response(429, headers={"Retry-After": "7"}),
            httpx.Response(503),
            httpx.Response(200, json={"ok": True}),
        ]
        client = _client(lambda request: replies.pop(0), max_retries=3)

        assert asyncio.run(client.get("/threats")) == {"ok": True}
        assert len(sleeps) == 2
        assert sleeps[0] == 7.0
        assert 2.0 <= sleeps[1] <= 4.0  # attempt 2 without Retry-After: 2**2s with 50-100% jitter

    def test_gives_up_after_max_retries(self, sleeps):
        calls = []

        def handler(request):
            calls.append(request)
            return httpx.Response(503, json={"errors": [{"title": "Down"}]})

        client = _client(handler, max_retries=2)
        with pytest.raises(S1Error, match="Down"):
            asyncio.run(client.get("/threats"))
        assert len(calls) == 3
        assert len(sleeps) == 2

    def test_non_retryable_status_is_not_retried(self, sleeps):
        calls = []

        def handler(request):
            calls.append(request)
            return httpx.Response(400)

        with pytest.raises(S1Error):
            asyncio.run(_client(handler, max_retries=3).get("/threats"))
        assert len(calls) == 1
        assert sleeps == []

    def test_network_error_is_retried_then_reported_without_details(self, sleeps):
        def handler(request):
            raise httpx.ConnectError("secret-host.internal refused")

        client = _client(handler, max_retries=1)
        with pytest.raises(S1Error, match="Network error: ConnectError") as err:
            asyncio.run(client.get("/threats"))
        assert "secret-host" not in str(err.value)
        assert len(sleeps) == 1

    def test_paginate_follows_cursor_and_stops_at_max_items(self):
        pages = {
            None: {"data": [{"id": 1}, {"id": 2}], "pagination": {"nextCursor": "c1"}},
            "c1": {"data": [{"id": 3}, {"id": 4}], "pagination": {"nextCursor": "c2"}},
            "c2": {"data": [{"id": 5}], "pagination": {}},
        }
        limits = []

        def handler(request):
            limits.append(request.url.params["limit"])
            return httpx.Response(200, json=pages[request.url.params.get("cursor")])

        async def collect(max_items):
            client = _client(handler)
            return [i["id"] async for i in client.paginate("/x", max_items=max_items, page_size=2)]

        assert asyncio.run(collect(100)) == [1, 2, 3, 4, 5]
        assert limits == ["2", "2", "2"]
        assert asyncio.run(collect(3)) == [1, 2, 3]


# ---- async event fetching ---------------------------------------------------------------------


class TestFetchEventsAsync:
    def test_fetches_with_cursor_paging_and_exact_total(self):
        client = FakeAsyncS1Client(
            {EVENTS_PATH: {"data": [{"id": "1"}, {"id": "2"}], "pagination": {"totalItems": 2}}}
        )
        result = asyncio.run(fetch_events_async(client, "5"))

        assert result == EventFetch("5", 2, [{"id": "1"}, {"id": "2"}], truncated=False)
        assert client.calls[0] == (
            EVENTS_PATH,
            {"max_items": 20_000, "page_size": 1000, "skipCount": "true"},
        )
        assert client.calls[1] == (EVENTS_PATH, {"countOnly": "true"})

    def test_truncated_when_cap_hides_events(self):
        data = [{"id": str(i)} for i in range(5)]
        client = FakeAsyncS1Client({EVENTS_PATH: {"data": data, "pagination": {"totalItems": 8}}})
        result = asyncio.run(fetch_events_async(client, "5", max_events=3))
        assert len(result.events) == 3
        assert result.truncated

    @pytest.mark.parametrize("max_events", [0, -1, 20_001, True])
    def test_max_events_range(self, max_events):
        with pytest.raises(FilterError, match="max_events"):
            asyncio.run(fetch_events_async(FakeAsyncS1Client(), "5", max_events=max_events))

    def test_threat_id_validated_before_any_request(self):
        client = FakeAsyncS1Client()
        with pytest.raises(FilterError):
            asyncio.run(fetch_events_async(client, "../5"))
        assert client.calls == []
