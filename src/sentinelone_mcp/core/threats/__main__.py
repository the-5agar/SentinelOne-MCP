"""CLI: ``python -m sentinelone_mcp.threats threat.json [-o OUT_DIR]``."""

import argparse
import json
import sys
from pathlib import Path

from sentinelone_mcp.core.threats.pipeline import clean_file


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Slim a SentinelOne threat export for LLM triage.")
    parser.add_argument("source", type=Path, help="raw threat export (JSON list)")
    parser.add_argument(
        "-o", "--out-dir", type=Path, help="output folder (default: next to source)"
    )
    args = parser.parse_args(argv)

    try:
        result = clean_file(args.source, args.out_dir)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(f"Records: {result.records}")
    print(
        f"Size: {result.raw_chars:,} -> {result.compact_chars:,} chars "
        f"({result.reduction_pct}% smaller, ~{result.approx_tokens:,} tokens)"
    )
    print(f"Wrote {result.pretty_path}\nWrote {result.llm_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
