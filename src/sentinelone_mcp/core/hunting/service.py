"""PowerQuery searches through the query API (``/sdl/v2/api/queries``).

A query is launched, polled until it finishes and then deleted, as the API asks.
"""

import asyncio
import logging
import time
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from sentinelone_mcp.api.errors import S1Error
from sentinelone_mcp.api.transport import AsyncS1Client
from sentinelone_mcp.core.filtering import FilterError, validate_id
from sentinelone_mcp.core.query import JsonDict
from sentinelone_mcp.core.threats.normalize import trim

MAX_HOURS = 24 * 30
MAX_QUERY_CHARS = 4000
POLL_SECONDS = 1.0
TIMEOUT_SECONDS = 60.0

logger = logging.getLogger("sentinelone_mcp.hunting")


def build_query_body(
    query: str,
    *,
    hours: int,
    end_time: str | None,
    account_ids: Sequence[str] | None,
    now: datetime | None = None,
) -> JsonDict:
    """Validate the arguments and return the body of a PowerQuery launch."""
    if not query.strip() or len(query) > MAX_QUERY_CHARS:
        raise FilterError(f"query must be 1-{MAX_QUERY_CHARS} characters")
    if not 1 <= hours <= MAX_HOURS:
        raise FilterError(f"hours must be between 1 and {MAX_HOURS}")
    end = now or datetime.now(UTC)
    if end_time:
        try:
            end = datetime.fromisoformat(end_time.replace("Z", "+00:00"))
        except ValueError as exc:
            raise FilterError("end_time must be ISO 8601, e.g. 2026-03-17T08:00:00Z") from exc
        if end.tzinfo is None:
            end = end.replace(tzinfo=UTC)
    body: JsonDict = {
        "queryType": "PQ",
        "startTime": str(int((end - timedelta(hours=hours)).timestamp())),
        "endTime": str(int(end.timestamp())),
        "queryPriority": "LOW",
        "pq": {"query": query.strip(), "resultType": "TABLE"},
        "tenant": not account_ids,  # everything the token can see, unless narrowed
    }
    if account_ids:
        body["accountIds"] = [validate_id(i, "account_ids") for i in account_ids]
    return body


def _finished(result: JsonDict) -> bool:
    if error := result.get("error"):
        message = error.get("message") if isinstance(error, dict) else error
        raise S1Error(f"Query failed: {trim(str(message))}")
    done, total = result.get("stepsCompleted") or 0, result.get("stepsTotal") or 0
    return result.get("data") is not None and done >= total


def shape_table(data: JsonDict, limit: int) -> JsonDict:
    """Turn ``{columns, values}`` into at most ``limit`` rows of named, trimmed cells."""
    columns, values = data.get("columns"), data.get("values")
    if not isinstance(columns, list) or not isinstance(values, list):
        raise S1Error(f"Unrecognised query result with keys: {', '.join(sorted(data))}")
    names = [str(c.get("name")) if isinstance(c, dict) else str(c) for c in columns]
    rows = [
        {name: trim(cell) for name, cell in zip(names, row, strict=False) if cell is not None}
        for row in values[:limit]
    ]
    result: JsonDict = {"total": len(values), "truncated": len(values) > limit, "rows": rows}
    if data.get("partialResultsDueToTimeLimit"):
        result["truncated"] = True
    if data.get("warnings"):
        result["warnings"] = trim(str(data["warnings"]))
    return result


async def run_power_query(client: AsyncS1Client, body: JsonDict, *, limit: int) -> JsonDict:
    """Launch a query, wait for it and return its rows."""
    deadline = time.monotonic() + TIMEOUT_SECONDS
    result, forward_tag = await client.launch_query(body)
    query_id = result.get("id")
    try:
        while not _finished(result):
            if not query_id or time.monotonic() > deadline:
                raise S1Error("Query did not finish in time; narrow it or shorten the range")
            await asyncio.sleep(POLL_SECONDS)
            step = result.get("stepsCompleted") or 0
            result = await client.poll_query(query_id, forward_tag, step)
        return shape_table(result["data"], limit)
    finally:
        if query_id:
            try:
                await client.delete_query(query_id, forward_tag)
            except S1Error as exc:  # it expires on its own; do not hide the real outcome
                logger.warning("Could not delete a finished query: %s", type(exc).__name__)
