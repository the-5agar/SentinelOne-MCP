"""Mapping of API error responses to typed errors."""

import pytest

from sentinelone_mcp.api.errors import (
    AuthError,
    NotFound,
    RateLimited,
    ServerError,
    ValidationFailed,
    from_response,
)


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (400, ValidationFailed),
        (401, AuthError),
        (404, NotFound),
        (429, RateLimited),
        (500, ServerError),
    ],
)
def test_from_response_maps_status(status, expected):
    err = from_response(status, {"errors": [{"title": "Bad", "detail": "why"}]})
    assert type(err) is expected
    assert err.status == status
    assert "Bad: why" in str(err)


def test_from_response_without_body():
    assert str(from_response(503, None)) == "HTTP 503 - no detail"
