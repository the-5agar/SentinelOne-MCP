"""Fetching, summarizing and rendering threat events."""

import asyncio
import json
from pathlib import Path

import pytest

from conftest import FakeAsyncS1Client, make_event
from sentinelone_mcp.core.threats import async_service
from sentinelone_mcp.core.threats.events import (
    EventFetch,
    build_process_tree,
    render_report,
    summarize_events,
)

EVENTS_PATH = "/threats/5/explore/events"


class TestProcessTree:
    def test_identical_leaf_children_are_merged(self, attack_events):
        tree = build_process_tree(attack_events)

        assert tree["process_count"] == 5
        assert tree["root_count"] == 1
        explorer = tree["roots"][0]
        assert explorer["name"] == "explorer.exe"
        dropper = explorer["children"][0]
        assert dropper["name"] == "dropper.exe"
        assert dropper["cmd"] == "dropper.exe --go"
        assert dropper["indicators"] == 1
        assert dropper["network"] == 1
        (conhost,) = dropper["children"]
        assert (conhost["name"], conhost["instances"], conhost["events"]) == ("conhost.exe", 3, 3)

    def test_cycles_do_not_loop_forever(self):
        events = [
            make_event(processUniqueKey="a", parentProcessUniqueKey="b", processName="a.exe"),
            make_event(processUniqueKey="b", parentProcessUniqueKey="a", processName="b.exe"),
        ]
        tree = build_process_tree(events)
        assert tree["process_count"] == 2
        assert tree["root_count"] >= 1

    def test_self_parent_is_ignored(self):
        events = [make_event(processUniqueKey="a", parentProcessUniqueKey="a", processName="a")]
        assert build_process_tree(events)["root_count"] == 1

    def test_events_without_process_key_are_skipped(self):
        assert build_process_tree([make_event(eventType="x")]) == {
            "process_count": 0,
            "root_count": 0,
            "roots": [],
        }

    def test_depth_is_capped(self):
        events = [
            make_event(
                processUniqueKey=f"p{i}",
                parentProcessUniqueKey=f"p{i - 1}" if i else None,
                processName=f"p{i}.exe",
            )
            for i in range(30)
        ]
        node = build_process_tree(events)["roots"][0]
        depth = 0
        while node["children"]:
            node = node["children"][0]
            depth += 1
        assert depth == 8


class TestSummary:
    def test_sections(self, attack_events):
        s = summarize_events(attack_events)

        assert s["total_events"] == len(attack_events)
        assert s["first_seen"] == "2026-03-31 08:04Z"
        assert s["event_types"]["Process Creation"] == 4
        assert s["command_lines"] == [
            {"process": "dropper.exe", "cmd": "dropper.exe --go", "count": 1}
        ]
        assert s["indicators"][0]["name"] == "Remote Memory Free"
        assert s["network"][0]["ip"] == "203.0.113.7"
        assert s["dns"] == [{"domain": "evil.example", "count": 1}]
        assert len(s["registry_run_keys"]) == 1
        assert s["registry_total"] == 1

    def test_notable_files_skip_deletions_and_hashes_skip_placeholders(self, attack_events):
        s = summarize_events(attack_events)
        assert [f["path"] for f in s["notable_files"]] == [
            "C:\\Users\\bob\\AppData\\Roaming\\evil.exe"
        ]
        assert s["unique_hashes"] == [{"sha1": "a" * 40, "name": "dropper.exe"}]

    def test_empty_events(self):
        s = summarize_events([])
        assert s["total_events"] == 0
        assert s["first_seen"] is None
        assert s["process_tree"]["roots"] == []
        json.dumps(s)

    def test_summary_is_json_serializable(self, attack_events):
        json.dumps(summarize_events(attack_events))


class TestRender:
    def test_report_contents(self, attack_events):
        fetch = EventFetch("5", 99, attack_events, truncated=True)
        text = render_report(summarize_events(attack_events), fetch)

        assert "Threat 5: analysed 10 of 99 events (TRUNCATED: 99 exist)." in text
        assert "- explorer.exe" in text
        assert "conhost.exe x3" in text
        assert "cmd: dropper.exe --go" in text
        assert "Remote Memory Free by dropper.exe" in text
        assert "203.0.113.7:443 TCP OUTGOING" in text
        assert "DNS: evil.example" in text

    def test_report_without_fetch_or_data(self):
        text = render_report(summarize_events([]))
        assert "no connections" in text
        assert not text.startswith("Threat ")

    def test_tree_is_truncated(self):
        events = [
            make_event(
                processUniqueKey=f"p{i}",
                parentProcessUniqueKey="root",
                processName=f"p{i}.exe",  # distinct names, so leaves are not merged
                parentProcessName="root.exe",
            )
            for i in range(40)
        ]
        text = render_report(summarize_events(events))
        assert "tree truncated at 25 lines (41 processes)" in text


def test_service_returns_report_dict(attack_events):
    client = FakeAsyncS1Client(
        {EVENTS_PATH: {"data": attack_events, "pagination": {"totalItems": 10}}}
    )
    out = asyncio.run(async_service.summarize_threat_events(client, "5"))

    assert set(out) == {"threatId", "total", "analysed", "truncated", "report"}
    assert (out["analysed"], out["total"], out["truncated"]) == (10, 10, False)
    assert "Process tree" in out["report"]
    json.dumps(out)


def test_sample_export_summarizes():
    sample = Path(__file__).parents[1] / "data" / "events.json"
    if not sample.exists():
        pytest.skip("sample export not present")
    events = json.loads(sample.read_text(encoding="utf-8"))["data"]
    summary = summarize_events(events)
    assert summary["total_events"] == len(events)
    assert render_report(summary)
