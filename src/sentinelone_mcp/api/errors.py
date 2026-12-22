"""Exceptions for failed SentinelOne API calls, mapped from the HTTP status."""

from typing import Any


class S1Error(Exception):
    """Base class for any failed SentinelOne API call."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class AuthError(S1Error): ...


class PermissionDenied(S1Error): ...


class NotFound(S1Error): ...


class ValidationFailed(S1Error): ...


class RateLimited(S1Error): ...


class ServerError(S1Error): ...


_BY_STATUS: dict[int, type[S1Error]] = {
    400: ValidationFailed,
    401: AuthError,
    403: PermissionDenied,
    404: NotFound,
    429: RateLimited,
}


def from_response(status: int, body: dict[str, Any] | None) -> S1Error:
    """Build the matching exception from a status code and the JSON error body."""
    errors = (body or {}).get("errors") or []
    detail = "; ".join(f"{e.get('title', '')}: {e.get('detail', '')}" for e in errors)
    if not detail and body:  # the query API reports {"message": ...} or {"error": {...}}
        error = body.get("error")
        source = error if isinstance(error, dict) else body
        detail = str(source.get("message") or "")[:500]
    return _BY_STATUS.get(status, ServerError)(f"HTTP {status} - {detail or 'no detail'}", status)
