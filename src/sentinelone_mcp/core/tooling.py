"""What every tool module shares: the API client, argument types and error mapping."""

from collections.abc import Callable, Generator
from contextlib import contextmanager
from functools import cache
from typing import Annotated, Any

from fastmcp.exceptions import ToolError
from pydantic import Field

from sentinelone_mcp.api.errors import S1Error
from sentinelone_mcp.api.transport import AsyncS1Client
from sentinelone_mcp.core.filtering import FilterError
from sentinelone_mcp.core.query import Query

ClientFactory = Callable[[], AsyncS1Client]

READ_ONLY = {"readOnlyHint": True, "idempotentHint": True, "openWorldHint": True}
MAX_PAGE_SIZE = 100  # per call; the API allows 1000, which would flood the model's context

Limit = Annotated[
    int,
    Field(ge=1, le=MAX_PAGE_SIZE, description=f"Items per page, 1-{MAX_PAGE_SIZE}. Keep it small."),
]
Cursor = Annotated[str | None, Field(description="'nextCursor' from the previous response.")]


@cache
def default_client() -> AsyncS1Client:
    """Create the API client once; credentials come from S1_BASE_URL / S1_API_TOKEN."""
    return AsyncS1Client()


async def close_default_client() -> None:
    """Close the shared client if one was created; safe to call when none exists."""
    if default_client.cache_info().currsize:
        client = default_client()
        default_client.cache_clear()
        await client.aclose()


@contextmanager
def tool_errors() -> Generator[None]:
    """Turn expected failures into ToolErrors that are safe to show the model."""
    try:
        yield
    except FilterError as exc:
        raise ToolError(f"Invalid input: {exc}") from exc
    except S1Error as exc:
        raise ToolError(f"SentinelOne API error: {exc}") from exc
    except ValueError as exc:  # AsyncS1Client raises this when credentials are missing
        raise ToolError(str(exc)) from exc


async def execute(client_factory: ClientFactory, build: Callable[[], Query]) -> dict[str, Any]:
    """Build a validated query, send it and return the cleaned result."""
    with tool_errors():
        query = build()
        return query.parse(await client_factory().get(query.path, **query.params))
