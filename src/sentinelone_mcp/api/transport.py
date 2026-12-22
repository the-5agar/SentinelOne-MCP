"""Async HTTP client for the SentinelOne Management API with retries and pagination."""

import asyncio
import os
import random
from collections.abc import AsyncIterator
from typing import Any, Self
from urllib.parse import quote

import httpx

from sentinelone_mcp.api.errors import S1Error, from_response

RETRY_STATUS = frozenset({429, 502, 503, 504})
RETRY_ERRORS = (httpx.ConnectError, httpx.TimeoutException)
FORWARD_TAG = "X-Dataset-Query-Forward-Tag"


def _client_options(base_url: str | None, api_token: str | None, timeout: float) -> dict[str, Any]:
    """Keyword arguments for ``httpx.Client`` / ``httpx.AsyncClient``."""
    base_url = (base_url or os.environ.get("S1_BASE_URL", "")).rstrip("/")
    api_token = api_token or os.environ.get("S1_API_TOKEN", "")
    if not base_url or not api_token:
        raise ValueError("Set S1_BASE_URL and S1_API_TOKEN")
    return {
        "base_url": f"{base_url}/web/api/v2.1",
        "headers": {"Authorization": f"ApiToken {api_token}", "Accept": "application/json"},
        "timeout": httpx.Timeout(timeout, connect=5.0),
    }


def _backoff_delay(attempt: int, retry_after: str | None = None) -> float:
    if retry_after and retry_after.isdigit():
        return float(min(int(retry_after), 60))
    return min(2**attempt, 30) * random.uniform(0.5, 1.0)  # noqa: S311 (retry jitter, not security)


def _error_body(resp: httpx.Response) -> dict[str, Any] | None:
    try:
        body = resp.json()
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def _success_body(resp: httpx.Response) -> dict[str, Any]:
    return resp.json() if resp.content else {}


def _retry_delay_or_raise(resp: httpx.Response, attempt: int, attempts: int) -> float:
    """Seconds to wait before retrying a failed response; raise its typed error if final."""
    if resp.status_code in RETRY_STATUS and attempt < attempts:
        return _backoff_delay(attempt, resp.headers.get("Retry-After"))
    raise from_response(resp.status_code, _error_body(resp))


def _network_error(exc: Exception) -> S1Error:
    return S1Error(f"Network error: {type(exc).__name__}")


def _next_cursor(body: dict[str, Any]) -> str | None:
    return (body.get("pagination") or {}).get("nextCursor")


class AsyncS1Client:
    """Client with retries, typed errors and cursor pagination.

    Bound to the event loop it is first used in, so create one per loop.
    """

    def __init__(
        self,
        base_url: str | None = None,
        api_token: str | None = None,
        timeout: float = 30.0,
        max_retries: int = 3,
    ) -> None:
        self.max_retries = max_retries
        options = _client_options(base_url, api_token, timeout)
        self._api_token = options["headers"]["Authorization"].removeprefix("ApiToken ")
        self._http = httpx.AsyncClient(**options)

    # ---- lifecycle -------------------------------------------------------
    async def aclose(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    # ---- core request ----------------------------------------------------
    async def _send(self, method: str, url: str | httpx.URL, **kwargs: Any) -> httpx.Response:
        """Send a request, retrying transient failures; raise a typed error otherwise."""
        attempts = self.max_retries + 1

        for attempt in range(1, attempts + 1):
            try:
                resp = await self._http.request(method, url, **kwargs)
            except RETRY_ERRORS as exc:
                if attempt < attempts:
                    await asyncio.sleep(_backoff_delay(attempt))
                    continue
                raise _network_error(exc) from exc

            if resp.is_success:
                return resp
            await asyncio.sleep(_retry_delay_or_raise(resp, attempt, attempts))

        raise S1Error("Retries exhausted")

    async def request(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return _success_body(await self._send(method, path, params=params))

    async def get(self, path: str, **params: Any) -> dict[str, Any]:
        return await self.request("GET", path, params=params)

    # ---- PowerQuery ------------------------------------------------------
    # The only non-GET requests: they start and discard a search, never change data.
    async def _query_request(
        self, method: str, suffix: str = "", forward_tag: str | None = None, **kwargs: Any
    ) -> httpx.Response:
        headers = {"Authorization": f"Bearer {self._api_token}"}
        if forward_tag:
            headers[FORWARD_TAG] = forward_tag  # routes to the node that holds the query
        url = self._http.base_url.join(f"/sdl/v2/api/queries{suffix}")
        return await self._send(method, url, headers=headers, **kwargs)

    async def launch_query(self, body: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
        """Start a query; return its first result and the routing tag."""
        resp = await self._query_request("POST", json=body)
        return _success_body(resp), resp.headers.get(FORWARD_TAG)

    async def poll_query(
        self, query_id: str, forward_tag: str | None, last_step_seen: int
    ) -> dict[str, Any]:
        resp = await self._query_request(
            "GET",
            f"/{quote(query_id, safe='')}",
            forward_tag,
            params={"lastStepSeen": last_step_seen},
        )
        return _success_body(resp)

    async def delete_query(self, query_id: str, forward_tag: str | None) -> None:
        await self._query_request("DELETE", f"/{quote(query_id, safe='')}", forward_tag)

    # ---- pagination ------------------------------------------------------
    async def paginate(
        self, path: str, max_items: int = 100, page_size: int = 100, **params: Any
    ) -> AsyncIterator[dict[str, Any]]:
        params = {**params, "limit": min(page_size, max_items)}
        count = 0
        while True:
            body = await self.request("GET", path, params=params)
            for item in body.get("data", []):
                yield item
                count += 1
                if count >= max_items:
                    return
            cursor = _next_cursor(body)
            if not cursor:
                return
            params["cursor"] = cursor
