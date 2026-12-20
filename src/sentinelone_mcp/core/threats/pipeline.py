"""File-level entry point: raw SentinelOne export in, LLM-ready JSON out."""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentinelone_mcp.core.threats.slim import slim_all


@dataclass(frozen=True)
class CleanResult:
    """Outcome of one cleanup run."""

    records: int
    raw_chars: int
    compact_chars: int
    pretty_path: Path
    llm_path: Path

    @property
    def reduction_pct(self) -> int:
        if not self.raw_chars:
            return 0
        return 100 - 100 * self.compact_chars // self.raw_chars

    @property
    def approx_tokens(self) -> int:
        return self.compact_chars // 4


def load_records(path: Path) -> list[dict[str, Any]]:
    """Read a threat export and check it is a JSON list of objects."""
    with path.open(encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        raise ValueError(f"{path}: expected a JSON list of threat objects")
    return data


def clean_file(
    source: Path,
    out_dir: Path | None = None,
    *,
    stem: str | None = None,
) -> CleanResult:
    """Slim ``source`` and write ``<stem>_clean.json`` and ``<stem>_llm.json``.

    ``_clean`` is indented for humans, ``_llm`` is compact for the model.
    The source file is never modified.
    """
    out_dir = out_dir or source.parent
    stem = stem or source.stem
    out_dir.mkdir(parents=True, exist_ok=True)

    records = load_records(source)
    slimmed = slim_all(records)

    pretty_path = out_dir / f"{stem}_clean.json"
    llm_path = out_dir / f"{stem}_llm.json"
    compact = json.dumps(slimmed, separators=(",", ":"), ensure_ascii=False)
    pretty_path.write_text(json.dumps(slimmed, indent=2, ensure_ascii=False), encoding="utf-8")
    llm_path.write_text(compact, encoding="utf-8")

    return CleanResult(
        records=len(slimmed),
        raw_chars=len(json.dumps(records, separators=(",", ":"))),
        compact_chars=len(compact),
        pretty_path=pretty_path,
        llm_path=llm_path,
    )
