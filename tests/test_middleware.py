"""ToolCallLoggingMiddleware: one metadata-only log line per tool call."""

import asyncio
import logging
import sys

import pytest
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError

from conftest import FakeAsyncS1Client
from sentinelone_mcp.api.errors import ValidationFailed
from sentinelone_mcp.middleware import ToolCallLoggingMiddleware
from sentinelone_mcp.server import configure_logging, create_server

LOGGER = "sentinelone_mcp.mcp"


def _call(mcp: FastMCP, name: str, args: dict) -> None:
    async def go():
        async with Client(mcp) as client:
            await client.call_tool(name, args, raise_on_error=False)

    asyncio.run(go())


@pytest.fixture
def demo() -> FastMCP:
    mcp = FastMCP("demo")
    mcp.add_middleware(ToolCallLoggingMiddleware())

    @mcp.tool
    def ok(secret_filter: str) -> dict:
        return {"value": "x" * 40}

    @mcp.tool
    def rejected() -> str:
        raise ToolError("host SECRET-HOST not allowed")

    @mcp.tool
    def crashes() -> str:
        raise RuntimeError("password=hunter2")

    return mcp


def test_success_is_logged_at_info_with_metadata_only(demo, caplog):
    caplog.set_level(logging.INFO, LOGGER)
    _call(demo, "ok", {"secret_filter": "SECRET-HOST"})

    (record,) = [r for r in caplog.records if r.name == LOGGER]
    line = record.getMessage()
    assert record.levelno == logging.INFO
    assert "tool=ok" in line
    assert "args=secret_filter" in line
    assert "status=ok" in line
    assert "duration_ms=" in line
    assert "response_chars=" in line
    assert "SECRET-HOST" not in line  # argument values are never logged


def test_tool_error_is_logged_as_warning_without_message(demo, caplog):
    caplog.set_level(logging.INFO, LOGGER)
    _call(demo, "rejected", {})

    (record,) = [r for r in caplog.records if r.name == LOGGER]
    line = record.getMessage()
    assert record.levelno == logging.WARNING
    assert "status=error" in line
    assert "error=ToolError" in line
    assert "SECRET-HOST" not in line


def test_unexpected_exception_logs_type_not_message(demo, caplog):
    caplog.set_level(logging.INFO, LOGGER)
    _call(demo, "crashes", {})

    line = next(r.getMessage() for r in caplog.records if r.name == LOGGER)
    assert "status=error" in line
    assert "cause=RuntimeError" in line
    assert "hunter2" not in line


def test_invalid_arguments_do_not_echo_values(demo, caplog):
    caplog.set_level(logging.INFO, LOGGER)
    _call(demo, "ok", {"secret_filter": ["SECRET-HOST"]})

    line = next(r.getMessage() for r in caplog.records if r.name == LOGGER)
    assert "error=ValidationError" in line
    assert "SECRET-HOST" not in line


def test_client_supplied_names_cannot_forge_log_lines(demo, caplog):
    caplog.set_level(logging.INFO, LOGGER)
    _call(demo, "ok\nstatus=ok FORGED", {})

    for record in caplog.records:
        if record.name == LOGGER:
            assert "\n" not in record.getMessage()


def test_real_server_logs_threat_tool_calls(caplog):
    caplog.set_level(logging.INFO, LOGGER)
    fake = FakeAsyncS1Client({"/threats": {"data": [], "pagination": {"totalItems": 0}}})
    _call(create_server(lambda: fake), "count_threats", {"filters": {"failedActions": True}})

    line = next(r.getMessage() for r in caplog.records if r.name == LOGGER)
    assert "tool=count_threats" in line
    assert "args=filters" in line
    assert "status=ok" in line


class TestConfigureLogging:
    @pytest.fixture(autouse=True)
    def _restore(self):
        package = logging.getLogger("sentinelone_mcp")
        before = (package.level, list(package.handlers), package.propagate)
        package.handlers.clear()
        yield
        package.setLevel(before[0])
        package.handlers[:] = before[1]
        package.propagate = before[2]

    def test_level_from_environment_and_stderr_handler(self, monkeypatch):
        monkeypatch.setenv("LOG_LEVEL", "debug")
        configure_logging()
        package = logging.getLogger("sentinelone_mcp")
        assert package.level == logging.DEBUG
        assert len(package.handlers) == 1
        assert package.handlers[0].stream is sys.stderr  # never stdout

    def test_invalid_level_falls_back_to_info_and_is_idempotent(self, monkeypatch):
        monkeypatch.setenv("LOG_LEVEL", "loud")
        configure_logging()
        configure_logging()
        package = logging.getLogger("sentinelone_mcp")
        assert package.level == logging.INFO
        assert len(package.handlers) == 1


def test_api_failure_logs_http_status_but_not_detail(caplog):
    class Rejecting(FakeAsyncS1Client):
        async def get(self, path, **params):
            raise ValidationFailed("HTTP 400 - Bad: host SECRET-HOST invalid", 400)

    caplog.set_level(logging.INFO, LOGGER)
    _call(create_server(Rejecting), "count_threats", {})

    line = next(r.getMessage() for r in caplog.records if r.name == LOGGER)
    assert "cause=ValidationFailed" in line
    assert "http_status=400" in line
    assert "SECRET-HOST" not in line
