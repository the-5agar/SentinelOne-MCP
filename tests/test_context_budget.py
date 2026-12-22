"""Context budget: what the model pays to connect, to read a skill, and to page results.

Sizes are characters (roughly 4 per token). Raise a limit only on purpose.
"""

import asyncio
import json
from pathlib import Path

import pytest
from fastmcp import Client

from conftest import FakeAsyncS1Client
from sentinelone_mcp.core.threats.tools import MAX_PAGE_SIZE
from sentinelone_mcp.metadata import INSTRUCTIONS
from sentinelone_mcp.server import SKILLS_DIR, create_server

INSTRUCTIONS_BUDGET = 1_300  # sent on every connection
TOOLS_BUDGET = 13_000  # all tool names, descriptions and schemas, sent on every connection
SKILL_BUDGET = 3_200  # a SKILL.md is read whole
REFERENCE_BUDGET = 3_200  # a reference is read whole, one per task
SKILL_PATH_BUDGET = 8_000  # entry skill + threats skill + the largest everyday reference
RARE_REFERENCE_BUDGETS = {"filters-all.md": 4_500}  # exhaustive lists, read only when needed


def _chars(path: Path) -> int:
    return len(path.read_text(encoding="utf-8"))


def _tools():
    async def go():
        async with Client(create_server(FakeAsyncS1Client)) as client:
            return await client.list_tools()

    return asyncio.run(go())


def test_instructions_stay_small():
    assert len(INSTRUCTIONS) <= INSTRUCTIONS_BUDGET


def test_tool_schemas_stay_small():
    total = sum(
        len(json.dumps({"n": t.name, "d": t.description, "s": t.input_schema})) for t in _tools()
    )
    assert total <= TOOLS_BUDGET


@pytest.mark.parametrize(
    "skill_md", sorted(SKILLS_DIR.glob("*/SKILL.md")), ids=lambda p: p.parent.name
)
def test_each_skill_stays_small(skill_md):
    assert _chars(skill_md) <= SKILL_BUDGET


@pytest.mark.parametrize(
    "reference", sorted(SKILLS_DIR.glob("*/references/*.md")), ids=lambda p: p.name
)
def test_each_reference_stays_small(reference):
    assert _chars(reference) <= RARE_REFERENCE_BUDGETS.get(reference.name, REFERENCE_BUDGET)


def test_worst_case_skill_path_stays_small():
    entry = _chars(SKILLS_DIR / "sentinelone" / "SKILL.md")
    threats = _chars(SKILLS_DIR / "threats" / "SKILL.md")
    everyday = [
        _chars(p)
        for p in (SKILLS_DIR / "threats" / "references").glob("*.md")
        if p.name not in RARE_REFERENCE_BUDGETS
    ]
    assert entry + threats + max(everyday) <= SKILL_PATH_BUDGET


def test_page_size_is_capped_on_every_paged_tool():
    paged = [t for t in _tools() if "limit" in t.input_schema["properties"]]
    assert {t.name for t in paged} == {
        "list_threats",
        "get_threat_timeline",
        "get_threat_events",
        "get_threat_notes",
        "get_quarantined_files",
        "list_agents",
        "get_agent_applications",
        "list_activities",
        "list_activity_types",
        "list_exclusions",
        "list_blocklist",
        "list_alerts",
        "list_iocs",
        "run_power_query",
    }
    for tool in paged:
        assert tool.input_schema["properties"]["limit"]["maximum"] == MAX_PAGE_SIZE


def test_oversized_page_is_rejected_without_calling_the_api():
    fake = FakeAsyncS1Client()

    async def go():
        async with Client(create_server(lambda: fake)) as client:
            return await client.call_tool(
                "list_threats", {"limit": MAX_PAGE_SIZE + 1}, raise_on_error=False
            )

    assert asyncio.run(go()).is_error
    assert fake.calls == []
