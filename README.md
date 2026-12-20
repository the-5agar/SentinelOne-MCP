# Triage Agent

Read-only SentinelOne threat triage tools and skills, served over MCP with [FastMCP](https://gofastmcp.com).

## Layout

```
src/triage_agent/
├── server.py          MCP server: tools + skills
├── api/               SentinelOne async API client (retries, pagination) and typed errors
├── core/threats/      threat logic
│   ├── filters.py     validation of filters and paging against the API docs
│   ├── slim.py        raw threat record -> compact record for an LLM
│   ├── events/        fetch, summarize and render the events of a threat
│   ├── service.py     builds validated requests and shapes responses (no I/O)
│   ├── async_service.py  awaits those requests; returns cleaned, JSON-serializable results
│   ├── tools.py       FastMCP tool definitions (async)
│   └── pipeline.py    `clean-threats` CLI: slim a raw export file
├── skills/            skills served to agents (`sentinelone` routes to `threats`)
calculator/            LangGraph quickstart demo, unrelated to triage (repo root)
data/                  sample exports (threat.json, events.json)
docs/                  SentinelOne API 2.1 reference (PDF)
examples/              usage examples; `check_endpoints.py` calls every endpoint live
tests/                 pytest suite (offline: fake API client)
SKILLS/                engineering skills used while developing this repo
```

## Setup

```powershell
uv sync
$env:S1_BASE_URL = "https://<your-console>.sentinelone.net"
$env:S1_API_TOKEN = "<api token>"   # never commit this
```

## Production authentication (Microsoft Entra ID)

Auth is off unless `APP_ENV=production`. In production the server requires Entra ID tokens
and refuses to start if any setting below is missing or `SERVER_BASE_URL` is not `https://`.

```powershell
$env:APP_ENV = "production"
$env:AZURE_TENANT_ID = "<tenant GUID>"
$env:AZURE_CLIENT_ID = "<app registration client id>"
$env:AZURE_CLIENT_SECRET = "<client secret>"      # never commit this
$env:AZURE_REQUIRED_SCOPES = "access_as_user"     # comma-separated, as exposed under "Expose an API"
$env:SERVER_BASE_URL = "https://<public host>"    # redirect URI: <base>/auth/callback
$env:JWT_SIGNING_KEY = "<random secret>"          # optional; keeps sessions valid across restarts
```

App registration: Web redirect URI `<SERVER_BASE_URL>/auth/callback`, an exposed scope, and
`requestedAccessTokenVersion: 2` in the manifest.

## Use

Run the MCP server (stdio):

```powershell
uv run triage-mcp
```

Tools: `list_threats`, `count_threats`, `get_threat`, `get_threat_timeline`, `get_threat_events`,
`summarize_threat_events`, `get_threat_notes`, `get_quarantined_files`. Agents should read the
`sentinelone` skill first; it points to the `threats` skill and its references.

The client and services are async: `async with AsyncS1Client() as client: await async_service.count_threats(client)`.
Create one `AsyncS1Client` per event loop.

Filter threats from Python: `uv run python examples/filter_threats.py`.

Slim a raw export for an LLM:

```powershell
uv run clean-threats data/threat.json -o out
```

## Quality checks

```powershell
uv run ruff format; uv run ruff check; uv run mypy; uv run pytest
```
