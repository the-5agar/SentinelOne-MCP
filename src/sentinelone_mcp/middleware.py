"""Logging middleware: one line per tool call.

Only metadata is logged (tool, argument names, outcome, duration, response size).
Argument values, results and exception messages are never logged, because they
can hold hostnames, usernames and hashes from threat data.
"""

import logging
import re
import time

from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools import ToolResult
from mcp import types as mt

logger = logging.getLogger("sentinelone_mcp.mcp")

_MAX_FIELD = 100


def _safe(value: object) -> str:
    """Make client-supplied text safe for a single log line (no whitespace, bounded)."""
    return re.sub(r"\s+", "_", str(value))[:_MAX_FIELD]


def _request_id(context: MiddlewareContext[mt.CallToolRequestParams]) -> str | None:
    ctx = context.fastmcp_context
    if ctx is not None and ctx.request_context:  # no MCP session during initialization
        return str(ctx.request_id)
    return None


def _response_chars(result: ToolResult) -> int:
    return sum(len(getattr(block, "text", "")) for block in result.content)


def _format(**fields: object) -> str:
    return " ".join(f"{key}={value}" for key, value in fields.items() if value is not None)


class ToolCallLoggingMiddleware(Middleware):
    """Log every tool call as ``tool=... status=ok|error duration_ms=...``."""

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        started = time.perf_counter()
        call = {
            "tool": _safe(context.message.name),
            "request_id": _request_id(context),
            "args": ",".join(_safe(name) for name in sorted(context.message.arguments or {}))
            or "-",
        }
        try:
            result = await call_next(context)
        except Exception as exc:
            cause = exc.__cause__
            logger.warning(
                _format(
                    **call,
                    status="error",
                    duration_ms=self._elapsed_ms(started),
                    error=type(exc).__name__,
                    cause=type(cause).__name__ if cause else None,
                    http_status=getattr(cause, "status", None),
                )
            )
            raise

        failed = result.is_error
        logger.log(
            logging.WARNING if failed else logging.INFO,
            _format(
                **call,
                status="error" if failed else "ok",
                duration_ms=self._elapsed_ms(started),
                response_chars=_response_chars(result),
            ),
        )
        return result

    @staticmethod
    def _elapsed_ms(started: float) -> float:
        return round((time.perf_counter() - started) * 1000, 1)
