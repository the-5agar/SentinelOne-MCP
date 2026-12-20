"""Call any SentinelOne GET endpoint, paginating through the results.

    uv run python examples/call_endpoint.py /threats -p incidentStatuses=unresolved --max 50
    uv run python examples/call_endpoint.py /threats/123/timeline --max 20 -o timeline.json
    uv run python examples/call_endpoint.py /system/status --one

Needs S1_BASE_URL and S1_API_TOKEN (environment or .env). Read-only: GET only.
"""

import argparse
import asyncio
import json
import sys

from dotenv import load_dotenv

from sentinelone_mcp.api.errors import S1Error
from sentinelone_mcp.api.transport import AsyncS1Client


async def fetch(args: argparse.Namespace, params: dict[str, str]) -> dict | list:
    async with AsyncS1Client() as client:
        if args.one:
            return await client.get(args.path, **params)
        return [
            item async for item in client.paginate(args.path, args.max, args.page_size, **params)
        ]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("path", help="endpoint path after /web/api/v2.1, e.g. /threats")
    parser.add_argument("-p", "--param", action="append", default=[], metavar="KEY=VALUE")
    parser.add_argument("--max", type=int, default=100, help="most items to fetch (default 100)")
    parser.add_argument("--page-size", type=int, default=100, help="items per request (max 1000)")
    parser.add_argument("--one", action="store_true", help="single request, print the whole body")
    parser.add_argument("-o", "--out", help="write JSON to this file instead of printing")
    args = parser.parse_args()

    params = dict(item.split("=", 1) for item in args.param if "=" in item)
    load_dotenv()
    try:
        result = asyncio.run(fetch(args, params))
    except (ValueError, S1Error) as exc:
        sys.exit(f"error: {exc}")

    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"Wrote {args.out}" + ("" if args.one else f" ({len(result)} items)"))
    else:
        print(text)


if __name__ == "__main__":
    main()
