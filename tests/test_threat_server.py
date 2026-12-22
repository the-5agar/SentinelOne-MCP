"""End-to-end: tools and skills through an in-memory FastMCP client."""

import asyncio
import re
from pathlib import Path

import pytest
from fastmcp import Client
from fastmcp.skills import SkillsClientExtension

from conftest import FakeAsyncS1Client
from sentinelone_mcp.api.errors import S1Error
from sentinelone_mcp.server import SKILLS_DIR, create_server

EXPECTED_TOOLS = {
    "list_threats",
    "count_threats",
    "get_threat",
    "get_threat_timeline",
    "get_threat_events",
    "summarize_threat_events",
    "get_threat_notes",
    "get_quarantined_files",
    "get_exclusion_options",
    "list_agents",
    "count_agents",
    "get_agent_applications",
    "list_activities",
    "list_activity_types",
    "list_exclusions",
    "list_blocklist",
    "list_alerts",
    "list_iocs",
    "get_org_overview",
    "run_power_query",
}
EXPECTED_SKILLS = {"sentinelone", "threats", "hosts", "detections", "hunting"}


def _run(client_factory, action):
    async def go():
        async with Client(create_server(client_factory), extensions=[SkillsClientExtension()]) as c:
            return await action(c)

    return asyncio.run(go())


def test_tools_are_registered_read_only():
    async def action(client):
        return await client.list_tools()

    tools = _run(FakeAsyncS1Client, action)
    assert {t.name for t in tools} == EXPECTED_TOOLS
    assert all(t.annotations and t.annotations.read_only_hint for t in tools)
    assert all(t.description for t in tools)


def test_list_threats_with_filters(raw_threat):
    fake = FakeAsyncS1Client({"/threats": {"data": [raw_threat], "pagination": {"totalItems": 1}}})

    async def action(client):
        return await client.call_tool(
            "list_threats",
            {"filters": {"confidenceLevels": "malicious", "failedActions": True}, "limit": 5},
        )

    result = _run(lambda: fake, action)
    assert result.data["total"] == 1
    assert result.data["items"][0]["threat"]["name"] == "evil.exe"
    assert fake.calls == [
        ("/threats", {"confidenceLevels": "malicious", "failedActions": "true", "limit": 5})
    ]


def test_invalid_filter_becomes_tool_error():
    async def action(client):
        return await client.call_tool(
            "count_threats", {"filters": {"nope": 1}}, raise_on_error=False
        )

    result = _run(FakeAsyncS1Client, action)
    assert result.is_error
    assert "Unknown filter" in result.content[0].text


def test_api_error_becomes_tool_error_without_leaking_internals():
    class Failing(FakeAsyncS1Client):
        async def get(self, path, **params):
            raise S1Error("HTTP 401 Unauthorized", 401)

    async def action(client):
        return await client.call_tool("get_threat", {"threat_id": "1"}, raise_on_error=False)

    result = _run(Failing, action)
    assert result.is_error
    assert "SentinelOne API error: HTTP 401" in result.content[0].text


def test_missing_credentials_is_a_clear_tool_error():
    def no_credentials():
        raise ValueError("Set S1_BASE_URL and S1_API_TOKEN")

    async def action(client):
        return await client.call_tool("count_threats", {}, raise_on_error=False)

    result = _run(no_credentials, action)
    assert result.is_error
    assert "S1_API_TOKEN" in result.content[0].text


def test_skills_are_discoverable():
    async def action(client):
        return [entry.uri for entry in await client.list_skills()]

    uris = _run(FakeAsyncS1Client, action)
    assert {u.split("/")[2] for u in uris} == EXPECTED_SKILLS


@pytest.mark.parametrize("skill", sorted(EXPECTED_SKILLS))
def test_skill_frontmatter_matches_folder(skill):
    text = (SKILLS_DIR / skill / "SKILL.md").read_text(encoding="utf-8")
    front = re.match(r"---\nname: (.+)\ndescription: (.+)\n---\n", text)
    assert front, "SKILL.md needs name and description frontmatter"
    assert front.group(1) == skill
    assert len(front.group(2)) <= 1024


def test_skill_references_exist():
    for skill_md in Path(SKILLS_DIR).glob("*/SKILL.md"):
        for ref in re.findall(r"`(references/[\w./-]+)`", skill_md.read_text(encoding="utf-8")):
            assert (skill_md.parent / ref).is_file(), f"{skill_md}: missing {ref}"


def test_global_skill_routes_to_existing_skills():
    text = (SKILLS_DIR / "sentinelone" / "SKILL.md").read_text(encoding="utf-8")
    routed = set(re.findall(r"\| `(\w[\w-]*)` \|", text))
    assert routed == EXPECTED_SKILLS - {"sentinelone"}


def test_threats_skill_covers_every_reference_file():
    skill = SKILLS_DIR / "threats"
    text = (skill / "SKILL.md").read_text(encoding="utf-8")
    for ref in (skill / "references").glob("*.md"):
        assert f"references/{ref.name}" in text, f"{ref.name} is not linked from SKILL.md"
