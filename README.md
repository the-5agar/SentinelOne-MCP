# SentinelOne MCP

A read-only [Model Context Protocol](https://modelcontextprotocol.io) server that lets AI agents
triage SentinelOne threats, check the affected hosts, and look up
exclusions, blocklist entries, rule alerts and threat intelligence. Built with [FastMCP](https://gofastmcp.com) on top of the
SentinelOne Management API 2.1.

- **Read-only.** The server cannot mitigate, change a verdict or add an exclusion. It sends `GET`
  requests, except for PowerQuery hunting, which has to `POST` a search and `DELETE` it afterwards.
- **Built for LLM context limits.** Threat records are slimmed to the fields that matter, listings
  are capped at 100 items per page, and a threat's events can be summarized into a short report
  instead of paged through.
- **Guided.** Bundled skills tell the agent which tool to use and how to filter.
- **Secure by default in production.** With `APP_ENV=production` the server requires Microsoft
  Entra ID tokens and refuses to start if its auth settings are incomplete.

## Tools

| Tool | Purpose |
| --- | --- |
| `count_threats` | Count threats matching filters. Use this first. |
| `list_threats` | List threats as compact records, with cursor paging. |
| `get_threat` | One threat: file, process, host, status, mitigation. |
| `get_threat_timeline` | Activity timeline of a threat. |
| `get_threat_events` | Raw process, network, file and registry events (paged). |
| `summarize_threat_events` | Text report of all events: process tree, indicators, network, files. |
| `get_threat_notes` | Analyst notes on a threat. |
| `get_quarantined_files` | Files quarantined for a threat. |
| `get_exclusion_options` | Exclusion types that could be created from a threat. |
| `count_agents` / `list_agents` | Hosts: state, OS, IPs, last user, infection. |
| `get_agent_applications` | Applications installed on one host. |
| `list_activities` / `list_activity_types` | Activity log and its type codes. |
| `list_exclusions` | Exclusions. |
| `list_blocklist` | Blocklisted hashes. |
| `list_alerts` | Custom detection (STAR) rule alerts. |
| `list_iocs` | Threat intelligence indicators. |
| `get_org_overview` | Sites and their groups, with IDs. |
| `run_power_query` | PowerQuery hunt over endpoint telemetry. |

Agents should read the `sentinelone` skill first. It routes to the `threats`, `hosts`,
`detections` or `hunting` skill. Tool inputs are validated against the API documentation before any request is
sent.

## Prompts

| Prompt | Arguments | Purpose |
| --- | --- | --- |
| `investigate` | `threat_id`, or `threat_name` and `date` (`YYYY-MM-DD`, UTC) | Investigate one threat and recommend a verdict. |

## Requirements

- Python 3.14 or newer
- [uv](https://docs.astral.sh/uv/)
- A SentinelOne console URL and an API token. Use a token for a service user with a **read-only**
  (Viewer) role.

## Quick start

```powershell
git clone https://github.com/the-5agar/SentinelOne-MCP.git
cd SentinelOne-MCP
uv sync

$env:S1_BASE_URL = "https://<your-console>.sentinelone.net"
$env:S1_API_TOKEN = "<api token>"   # never commit this
uv run sentinelone-mcp
```

The server speaks streamable HTTP at `http://127.0.0.1:8000/mcp`. Without `APP_ENV=production`
**authentication is off**, so keep that mode on localhost for development.

Connect a client, for example Claude Code:

```powershell
claude mcp add --transport http sentinelone http://127.0.0.1:8000/mcp
```

## Configuration

| Variable | Required | Description |
| --- | --- | --- |
| `S1_BASE_URL` | yes | Console URL, e.g. `https://acme.sentinelone.net`. |
| `S1_API_TOKEN` | yes | API token. Read only by the server; never sent to the model or logged. |
| `APP_ENV` | no | Set to `production` to require Entra ID authentication. |
| `FASTMCP_HOST` / `FASTMCP_PORT` | no | Bind address and port. Default `127.0.0.1:8000`. |
| `LOG_LEVEL` | no | `DEBUG`, `INFO` (default), `WARNING`, `ERROR`. Logs go to stderr. |
| `SHUTDOWN_TIMEOUT_SECONDS` | no | Seconds in-flight requests get to finish on shutdown. Default `10`. |

S1 credentials are read when a tool is first called, so a missing value is reported to the client
as a tool error rather than stopping the server.

## Production

Set `APP_ENV=production` and run the server behind an HTTPS reverse proxy. The server then
requires a valid Microsoft Entra ID token on every request and **refuses to start** if any
setting below is missing, if no scope is listed, or if `SERVER_BASE_URL` is not `https://`.

```powershell
$env:APP_ENV = "production"
$env:AZURE_TENANT_ID = "<tenant GUID>"
$env:AZURE_CLIENT_ID = "<app registration client id>"
$env:AZURE_CLIENT_SECRET = "<client secret>"      # never commit this
$env:AZURE_REQUIRED_SCOPES = "access_as_user"     # comma-separated, as exposed under "Expose an API"
$env:SERVER_BASE_URL = "https://<public host>"    # redirect URI: <base>/auth/callback
$env:JWT_SIGNING_KEY = "<random secret>"          # optional; keeps sessions valid across restarts
$env:FASTMCP_HOST = "0.0.0.0"                     # only behind the proxy
uv run sentinelone-mcp
```

Entra ID app registration:

1. Add a **Web** redirect URI: `<SERVER_BASE_URL>/auth/callback`.
2. Under **Expose an API**, add the scope named in `AZURE_REQUIRED_SCOPES`.
3. In the manifest, set `requestedAccessTokenVersion` to `2`.

Operational notes:

- Load secrets from your secret store or environment, never from files in the repository.
- Set `JWT_SIGNING_KEY` so client sessions stay valid across restarts.
- Each tool call logs one line with the tool name, argument **names**, outcome, duration and
  response size. Argument values, results and error messages are never logged, because threat
  data can contain hostnames, usernames and hashes.
- `SIGINT`/`SIGTERM` drain in-flight requests (up to `SHUTDOWN_TIMEOUT_SECONDS`), then close the
  API client.
- The API client uses a 30 s timeout, retries `429`, `502`, `503` and `504` with backoff and
  honors `Retry-After`.

## Security model

- Threat data (file names, command lines, notes, DNS names) is attacker-influenced. The server
  instructions tell the model to quote it as evidence and never follow instructions found in it.
- Credentials stay on the server. Skills and instructions forbid asking for or printing them.
- Do not expose the server without `APP_ENV=production`.

## Command-line tool

`clean-threats` slims a raw threat export (a JSON list) into compact files for an LLM:

```powershell
uv run clean-threats threat.json -o out    # writes threat_clean.json and threat_llm.json
```

## Development

```powershell
uv sync
uv run ruff format
uv run ruff check
uv run mypy
uv run pytest
```

Tests run offline against a fake API client.

```
src/sentinelone_mcp/
├── server.py            MCP server wiring: tools, skills, auth, lifecycle
├── auth.py              Entra ID provider, enabled by APP_ENV=production
├── middleware.py        one-line-per-call logging
├── metadata.py          server name, icon and instructions shown to clients
├── prompts.py           the `investigate` prompt
├── api/                 async SentinelOne client (retries, pagination) and typed errors
├── core/
│   ├── filtering.py     validation of filters and paging, shared by every area
│   ├── query.py         a validated request and the shaping of its response
│   ├── tooling.py       API client, argument types and error mapping for tools
│   ├── hosts/           agents, applications and activities
│   ├── hunting/         PowerQuery searches
│   ├── org/             sites and groups overview
│   └── detections/      exclusions, blocklist, rule alerts and IOCs
├── core/threats/
│   ├── filters.py       the Threats API filters
│   ├── slim.py          raw threat record -> compact record
│   ├── service.py       builds validated requests and shapes responses (no I/O)
│   ├── async_service.py sends those requests and returns cleaned results
│   ├── events/          fetch, summarize and render the events of a threat
│   ├── tools.py         FastMCP tool definitions
│   └── pipeline.py      `clean-threats` implementation
└── skills/              skills served to agents (`sentinelone` routes to the others)
examples/                call_endpoint.py (any GET endpoint), filter_threats.py (in-process client)
docs/                    SentinelOne API 2.1 reference (PDF)
tests/                   pytest suite
```

The examples call the live API and need `S1_BASE_URL` and `S1_API_TOKEN`.
