"""Threat-record cleanup: shrink raw SentinelOne exports for LLM triage."""

from sentinelone_mcp.core.threats.pipeline import CleanResult, clean_file
from sentinelone_mcp.core.threats.slim import slim_all, slim_threat

__all__ = ["CleanResult", "clean_file", "slim_all", "slim_threat"]
