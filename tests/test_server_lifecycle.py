"""Server identity, client-visible context messages, and graceful shutdown."""

import asyncio
import base64
import logging

import pytest
from fastmcp import Client

from conftest import FakeAsyncS1Client, make_event
from sentinelone_mcp.core.threats.tools import close_default_client, default_client
from sentinelone_mcp.metadata import INSTRUCTIONS, LOGO_PATH
from sentinelone_mcp.server import DEFAULT_SHUTDOWN_TIMEOUT, create_server, shutdown_timeout


def _run(client_factory, action, **client_kwargs):
    async def go():
        async with Client(create_server(client_factory), **client_kwargs) as c:
            return await action(c)

    return asyncio.run(go())


class TestServerIdentity:
    def test_icons_description_and_instructions_are_advertised(self):
        async def action(client):
            return client.server_info, client.instructions

        info, instructions = _run(FakeAsyncS1Client, action)
        assert info.name == "SentinelOne MCP Server"
        assert info.description
        (icon,) = info.icons
        prefix = "data:image/png;base64,"
        assert icon.src.startswith(prefix)
        assert base64.b64decode(icon.src.removeprefix(prefix)) == LOGO_PATH.read_bytes()
        assert icon.mime_type == "image/png"
        assert instructions == INSTRUCTIONS

    def test_instructions_point_to_the_entry_skill(self):
        assert "'sentinelone' skill" in INSTRUCTIONS

    def test_context_is_not_exposed_as_a_tool_argument(self):
        async def action(client):
            return await client.list_tools()

        by_name = {t.name: t for t in _run(FakeAsyncS1Client, action)}
        for name in ("list_threats", "summarize_threat_events"):
            assert "ctx" not in by_name[name].input_schema["properties"]


class TestContextMessages:
    @staticmethod
    def _call(fake, tool, args):
        messages: list[tuple[str, str]] = []

        async def handler(message):
            messages.append((message.level, message.data["msg"]))

        async def action(client):
            return await client.call_tool(tool, args)

        _run(lambda: fake, action, log_handler=handler)
        return messages

    def test_truncated_summary_warns_the_client(self):
        events = [make_event(eventType="File Creation", processName="a.exe")] * 2
        fake = FakeAsyncS1Client(
            {"/threats/1/explore/events": {"data": events, "pagination": {"totalItems": 50}}}
        )
        messages = self._call(fake, "summarize_threat_events", {"threat_id": "1"})
        levels = {level for level, _ in messages}
        assert {"info", "warning"} <= levels
        assert any("partial" in text for _, text in messages)

    def test_complete_summary_sends_no_warning(self):
        events = [make_event(eventType="File Creation", processName="a.exe")]
        fake = FakeAsyncS1Client(
            {"/threats/1/explore/events": {"data": events, "pagination": {"totalItems": 1}}}
        )
        messages = self._call(fake, "summarize_threat_events", {"threat_id": "1"})
        assert "warning" not in {level for level, _ in messages}

    def test_broad_listing_warns_to_add_filters(self):
        fake = FakeAsyncS1Client({"/threats": {"data": [], "pagination": {"totalItems": 5000}}})
        messages = self._call(fake, "list_threats", {})
        assert [text for level, text in messages if level == "warning"] == [
            "5000 threats match; add filters to narrow the result."
        ]

    def test_narrow_listing_is_silent(self):
        fake = FakeAsyncS1Client({"/threats": {"data": [], "pagination": {"totalItems": 3}}})
        assert self._call(fake, "list_threats", {"filters": {"failedActions": True}}) == []


class TestGracefulShutdown:
    @pytest.fixture(autouse=True)
    def _clean_client_cache(self):
        default_client.cache_clear()
        yield
        default_client.cache_clear()

    @pytest.fixture
    def credentials(self, monkeypatch):
        monkeypatch.setenv("S1_BASE_URL", "https://s1.example.test")
        monkeypatch.setenv("S1_API_TOKEN", "test-token")

    def test_close_default_client_closes_and_forgets_it(self, credentials):
        async def go():
            client = default_client()
            await close_default_client()
            return client

        client = asyncio.run(go())
        assert client._http.is_closed
        assert default_client.cache_info().currsize == 0

    def test_close_default_client_without_a_client_is_a_noop(self):
        asyncio.run(close_default_client())
        assert default_client.cache_info().currsize == 0

    def test_server_exit_closes_the_shared_client(self, credentials, caplog):
        caplog.set_level(logging.INFO, "sentinelone_mcp.server")
        holder = {}

        async def action(client):
            holder["client"] = default_client()

        _run(default_client, action)
        assert holder["client"]._http.is_closed
        assert default_client.cache_info().currsize == 0
        texts = [r.getMessage() for r in caplog.records if r.name == "sentinelone_mcp.server"]
        assert "Server starting" in texts[0]
        assert "Server stopped" in texts[-1]

    def test_shutdown_timeout_default_and_override(self, monkeypatch):
        monkeypatch.delenv("SHUTDOWN_TIMEOUT_SECONDS", raising=False)
        assert shutdown_timeout() == DEFAULT_SHUTDOWN_TIMEOUT
        monkeypatch.setenv("SHUTDOWN_TIMEOUT_SECONDS", "30")
        assert shutdown_timeout() == 30

    @pytest.mark.parametrize("bad", ["soon", "-5", ""])
    def test_invalid_shutdown_timeout_falls_back_with_a_warning(self, monkeypatch, caplog, bad):
        monkeypatch.setenv("SHUTDOWN_TIMEOUT_SECONDS", bad)
        with caplog.at_level(logging.WARNING, "sentinelone_mcp.server"):
            assert shutdown_timeout() == DEFAULT_SHUTDOWN_TIMEOUT
        assert "Invalid SHUTDOWN_TIMEOUT_SECONDS" in caplog.text
