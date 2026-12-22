"""MCP server: read-only SentinelOne tools plus the skills that explain them."""

import logging
import os
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from fastmcp import FastMCP
from fastmcp.server.auth import AuthProvider
from fastmcp.server.lifespan import lifespan
from fastmcp.skills.provider import SkillsDirectoryProvider

from sentinelone_mcp.auth import build_auth_provider
from sentinelone_mcp.core.detections.tools import register_detection_tools
from sentinelone_mcp.core.hosts.tools import register_host_tools
from sentinelone_mcp.core.hunting.tools import register_hunting_tools
from sentinelone_mcp.core.org.tools import register_org_tools
from sentinelone_mcp.core.threats.tools import register_threat_tools
from sentinelone_mcp.core.tooling import (
    ClientFactory,
    close_default_client,
    default_client,
)
from sentinelone_mcp.metadata import ICONS, INSTRUCTIONS, SERVER_DESCRIPTION, SERVER_NAME
from sentinelone_mcp.middleware import ToolCallLoggingMiddleware
from sentinelone_mcp.prompts import register_prompts

SKILLS_DIR = Path(__file__).parent / "skills"
LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"
DEFAULT_SHUTDOWN_TIMEOUT = 10

logger = logging.getLogger("sentinelone_mcp.server")


def configure_logging() -> None:
    """Send this package's logs to stderr; LOG_LEVEL (default INFO) sets the level.

    stderr keeps stdout free for the MCP protocol when running over stdio.
    """
    level = os.environ.get("LOG_LEVEL", "INFO").upper()
    if level not in logging.getLevelNamesMapping():
        level = "INFO"
    package_logger = logging.getLogger("sentinelone_mcp")
    package_logger.setLevel(level)
    if not package_logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter(LOG_FORMAT))
        package_logger.addHandler(handler)
        package_logger.propagate = False


def shutdown_timeout() -> int:
    """Seconds in-flight requests get to finish on shutdown (SHUTDOWN_TIMEOUT_SECONDS)."""
    raw = os.environ.get("SHUTDOWN_TIMEOUT_SECONDS", str(DEFAULT_SHUTDOWN_TIMEOUT))
    try:
        seconds = int(raw)
    except ValueError:
        seconds = -1
    if seconds < 0:
        logger.warning(
            "Invalid SHUTDOWN_TIMEOUT_SECONDS; using %s seconds", DEFAULT_SHUTDOWN_TIMEOUT
        )
        return DEFAULT_SHUTDOWN_TIMEOUT
    return seconds


@lifespan
async def server_lifespan(server: FastMCP[Any]) -> AsyncIterator[dict[str, Any]]:
    """Log start and stop and release the shared API client on shutdown."""
    logger.info("Server starting")
    try:
        yield {}
    finally:
        await close_default_client()
        logger.info("Server stopped; API client closed")


def create_server(
    client_factory: ClientFactory = default_client, auth: AuthProvider | None = None
) -> FastMCP:
    """Build the server. S1 credentials are read only when a tool is first called.

    Entra ID auth comes from `auth`, or from APP_ENV=production when `auth` is None.
    """
    mcp = FastMCP(
        SERVER_NAME,
        auth=auth or build_auth_provider(),
        instructions=INSTRUCTIONS,
        description=SERVER_DESCRIPTION,
        icons=ICONS,
        lifespan=server_lifespan,
        providers=[SkillsDirectoryProvider(SKILLS_DIR)],
    )
    mcp.add_middleware(ToolCallLoggingMiddleware())
    register_threat_tools(mcp, client_factory)
    register_host_tools(mcp, client_factory)
    register_detection_tools(mcp, client_factory)
    register_org_tools(mcp, client_factory)
    register_hunting_tools(mcp, client_factory)
    register_prompts(mcp)
    return mcp


mcp = create_server()


def main() -> None:
    """Serve over streamable HTTP; SIGINT/SIGTERM drain requests, then run the lifespan exit."""
    configure_logging()
    mcp.run(
        transport="streamable-http",
        uvicorn_config={"timeout_graceful_shutdown": shutdown_timeout()},
    )


if __name__ == "__main__":
    main()
