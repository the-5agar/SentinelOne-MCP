"""Tests for the threat cleanup package."""

import json
from pathlib import Path

import pytest

from sentinelone_mcp.core.threats import clean_file, slim_all, slim_threat
from sentinelone_mcp.core.threats.__main__ import main
from sentinelone_mcp.core.threats.cleaning import is_empty, remove_empty
from sentinelone_mcp.core.threats.normalize import norm_ips, norm_time, summarize_mitigation, trim
from sentinelone_mcp.core.threats.pipeline import load_records


@pytest.fixture
def raw_record() -> dict:
    return {
        "id": "42",
        "agentDetectionInfo": {
            "agentIpV4": "10.0.0.1, 10.0.0.1,10.0.0.2",
            "agentOsName": "Windows 11",
            "siteName": "DET-SITE",
            "agentLastLoggedInUserName": "alice",
            "accountName": "noise-to-drop",
        },
        "agentRealtimeInfo": {
            "agentComputerName": "HOST1",
            "siteName": "RT-SITE",
            "agentInfected": False,
            "activeThreats": 0,
        },
        "threatInfo": {
            "threatName": "evil.exe",
            "classification": "Malware",
            "identifiedAt": "2026-03-17T08:30:52.619000Z",
            "filePath": "C:\\" + "a" * 400,
            "isFileless": False,
            "failedActions": True,
            "analystVerdict": "undefined",
            "analystVerdictDescription": "Undefined",
            "storyline": "noise-to-drop",
        },
        "mitigationStatus": [
            {
                "action": "quarantine",
                "status": "success",
                "actionsCounters": {"success": 2, "total": 2},
            },
            {"action": "kill", "status": "success"},
        ],
    }


class TestCleaning:
    @pytest.mark.parametrize("value", [None, "", "   ", [], {}, (), set()])
    def test_is_empty_true(self, value):
        assert is_empty(value)

    @pytest.mark.parametrize("value", [0, False, "x", [0], {"a": None}])
    def test_is_empty_false(self, value):
        assert not is_empty(value)

    def test_remove_empty_is_recursive_and_keeps_falsy_values(self):
        data = {"a": None, "b": {"c": "", "d": []}, "e": [{"f": None}, {"g": 0}], "h": False}
        assert remove_empty(data) == {"e": [{"g": 0}], "h": False}

    def test_remove_empty_does_not_mutate_input(self):
        data = {"a": None, "b": 1}
        remove_empty(data)
        assert data == {"a": None, "b": 1}


class TestNormalize:
    def test_norm_time_to_utc_minute(self):
        assert norm_time("2026-03-17T08:30:52.619000Z") == "2026-03-17 08:30Z"

    def test_norm_time_converts_offsets(self):
        assert norm_time("2026-03-17T10:30:00+02:00") == "2026-03-17 08:30Z"

    def test_norm_time_assumes_utc_when_naive(self):
        assert norm_time("2026-03-17T08:30:00") == "2026-03-17 08:30Z"

    @pytest.mark.parametrize("value", [None, ""])
    def test_norm_time_missing(self, value):
        assert norm_time(value) is None

    def test_norm_time_garbage_returned_unchanged(self):
        assert norm_time("not-a-date") == "not-a-date"

    def test_norm_ips_dedupes_in_order(self):
        assert norm_ips("10.0.0.2, 10.0.0.1,10.0.0.2,,") == ["10.0.0.2", "10.0.0.1"]

    @pytest.mark.parametrize("value", [None, ""])
    def test_norm_ips_missing(self, value):
        assert norm_ips(value) is None

    def test_trim(self):
        assert trim("abc", 5) == "abc"
        assert trim("abcdefgh", 5) == "abcde...[+3 chars]"
        assert trim(None) is None

    def test_summarize_mitigation(self):
        actions = [
            {
                "action": "quarantine",
                "status": "success",
                "actionsCounters": {"success": 1, "total": 2},
            },
            {"action": "kill", "status": "failed", "actionsCounters": {"total": 0}},
        ]
        assert summarize_mitigation(actions) == ["quarantine: success (1/2)", "kill: failed"]
        assert summarize_mitigation(None) == []


class TestSlim:
    def test_slim_threat_shape(self, raw_record):
        slim = slim_threat(raw_record)
        assert slim["id"] == "42"
        assert slim["threat"]["identifiedAt"] == "2026-03-17 08:30Z"
        assert slim["threat"]["flags"] == ["failedActions"]  # False flags dropped
        assert slim["host"]["ip"] == ["10.0.0.1", "10.0.0.2"]
        assert slim["host"]["site"] == "RT-SITE"  # realtime block wins, no duplicate
        assert slim["host"]["os"] == "Windows 11"  # falls back to detection block
        assert slim["host"]["agentInfected"] is False  # False kept for real state fields
        assert slim["host"]["activeThreats"] == 0
        assert slim["status"]["analystVerdict"] == "Undefined"  # description preferred
        assert slim["mitigationActions"] == ["quarantine: success (2/2)", "kill: success"]

    def test_slim_threat_drops_unlisted_fields(self, raw_record):
        assert "noise-to-drop" not in json.dumps(slim_threat(raw_record))

    def test_slim_threat_trims_long_path(self, raw_record):
        assert slim_threat(raw_record)["file"]["path"].endswith("...[+103 chars]")

    def test_id_falls_back_to_threat_id(self):
        assert slim_threat({"threatInfo": {"threatId": "7"}}) == {"id": "7"}

    def test_empty_record_gives_empty_dict(self):
        assert slim_threat({}) == {}

    def test_null_sections_are_tolerated(self):
        record = {"agentDetectionInfo": None, "agentRealtimeInfo": None, "threatInfo": None}
        assert slim_threat(record) == {}

    def test_slim_all_preserves_order(self):
        records = [{"id": "1"}, {"id": "2"}]
        assert [r["id"] for r in slim_all(records)] == ["1", "2"]


class TestPipeline:
    def test_clean_file_writes_both_outputs(self, tmp_path, raw_record):
        source = tmp_path / "threat.json"
        source.write_text(json.dumps([raw_record]), encoding="utf-8")
        original = source.read_text(encoding="utf-8")

        result = clean_file(source, tmp_path / "out")

        assert result.records == 1
        assert result.compact_chars < result.raw_chars
        assert 0 < result.reduction_pct < 100
        pretty = json.loads(result.pretty_path.read_text(encoding="utf-8"))
        compact_text = result.llm_path.read_text(encoding="utf-8")
        assert json.loads(compact_text) == pretty
        assert "\n" not in compact_text
        assert result.llm_path.name == "threat_llm.json"
        assert source.read_text(encoding="utf-8") == original

    def test_empty_list(self, tmp_path):
        source = tmp_path / "threat.json"
        source.write_text("[]", encoding="utf-8")
        result = clean_file(source)
        assert result.records == 0
        assert result.llm_path.read_text(encoding="utf-8") == "[]"

    @pytest.mark.parametrize("payload", ['{"a": 1}', "[1, 2]", '"text"'])
    def test_load_records_rejects_wrong_shape(self, tmp_path, payload):
        source = tmp_path / "bad.json"
        source.write_text(payload, encoding="utf-8")
        with pytest.raises(ValueError, match="expected a JSON list"):
            load_records(source)

    def test_load_records_rejects_invalid_json(self, tmp_path):
        source = tmp_path / "bad.json"
        source.write_text("{oops", encoding="utf-8")
        with pytest.raises(json.JSONDecodeError):
            load_records(source)


class TestCli:
    def test_success(self, tmp_path, raw_record, capsys):
        source = tmp_path / "threat.json"
        source.write_text(json.dumps([raw_record]), encoding="utf-8")
        assert main([str(source), "-o", str(tmp_path / "out")]) == 0
        assert "Records: 1" in capsys.readouterr().out
        assert (tmp_path / "out" / "threat_llm.json").exists()

    def test_missing_file_returns_error_code(self, tmp_path, capsys):
        assert main([str(Path(tmp_path) / "nope.json")]) == 1
        assert "error:" in capsys.readouterr().err

    def test_bad_shape_returns_error_code(self, tmp_path, capsys):
        source = tmp_path / "bad.json"
        source.write_text("{}", encoding="utf-8")
        assert main([str(source)]) == 1
        assert "expected a JSON list" in capsys.readouterr().err
