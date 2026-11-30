# AGENTFENCE

AGENTFENCE is a local, application-level firewall for AI agents that call tools through the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/). It sits between an MCP host and one configured MCP server, checks every call against operator-owned rules, and forwards only calls that match an allow rule.

**Status: local MVP.** The project includes a working demo MCP server and operator dashboard. It has not yet been integrated with a particular desktop agent or production MCP server. It is not an operating-system sandbox or a production security boundary.

## What it does

- Serves an MCP Streamable HTTP endpoint on `127.0.0.1`.
- Starts one configured MCP STDIO upstream process; the command and arguments come from administrator-controlled YAML.
- Shows, adds, edits, and removes firewall rules in the password-protected dashboard.
- Evaluates exact upstream/tool matches and argument conditions before forwarding a call.
- Blocks unmatched calls by default. A matching block rule overrides every matching allow rule.
- Validates call arguments against the upstream tool schema and optional rule-specific JSON Schema.
- Applies request size, nesting, secret-pattern, destructive-command, and path-traversal filters.
- Quarantines a tool after its published schema changes until an operator reviews the new schema.
- Records decisions and outcomes in a local SQLite WAL audit log with a tamper-evident hash chain.

There is no per-call approval queue. The dashboard's Allow and Block choices define standing rules; the gateway does not pause a request for a one-time human decision.

## Request flow

```mermaid
flowchart LR
    Agent[AI agent / MCP host]
    Gateway[AgentFence MCP gateway]
    Rules[Operator firewall rules<br/>exact tool + argument conditions]
    Filters[Schema, size, and pattern checks]
    Audit[(SQLite audit log)]
    UI[Loopback rules dashboard]
    Client[MCP STDIO client]
    Child[Configured MCP server process]

    Agent <-->|Streamable HTTP<br/>127.0.0.1:8765/mcp| Gateway
    Gateway --> Rules
    Rules -->|no matching allow / block rule| Audit
    Rules --> Filters
    Filters -->|blocked| Audit
    Filters -->|allowed| Client
    Client <-->|STDIO JSON-RPC| Child
    Gateway --> Audit
    UI -->|add, edit, remove rules| Rules
```

1. The MCP host lists tools from AgentFence. A tool is published only if its policy contains a possible allow rule and its schema is approved.
2. When the host calls a tool, AgentFence maps its public name to the exact configured upstream and tool. Unmatched tools are blocked without being sent upstream.
3. Matching rules are evaluated against the call arguments. All conditions on one rule must match. If any matching rule blocks, the call is blocked. Otherwise, a matching allow rule must exist; if it does not, the call is blocked by default.
4. The gateway checks request size, argument shape, the upstream's declared JSON Schema, rule-specific JSON Schema, and built-in pattern filters. It then rechecks the current rule before recording authorization and forwarding the call.
5. Results are checked for size and obvious secret patterns. Flagged results are withheld. Other tool results remain untrusted content; AgentFence does not detect every prompt injection.
6. The audit log records rule outcomes, metadata, argument digests, and chained event hashes. It does not store full tool arguments or results.

## Firewall rules

Rules are stored in `config/policy.yaml` and can be managed from the dashboard. Each rule names one upstream and one tool, an action (`allow` or `block`), and optional conditions. Multiple rules can target the same tool. A block rule always wins when it matches.

Available argument operators:

| Operator | Example | Meaning |
| --- | --- | --- |
| `equals` | `mode` equals `"read"` | Exact JSON scalar match |
| `not_equals` | `operation` not equal to `"delete"` | Scalar must differ |
| `contains` | `query` contains `"reports"` | String contains the text, or list contains the scalar |
| `starts_with` | `name` starts with `"agentfence-demo-"` | String prefix match |
| `ends_with` | `file` ends with `".txt"` | String suffix match |
| `path_under` | `path` is under `/srv/reports` | Resolve the argument path and require it to be inside the configured directory |
| `exists` | `path` is present | The argument path exists in the JSON object |
| `missing` | `admin` is missing | The argument path does not exist |

Argument paths use dot notation, such as `file.path` or `items.0.path`. All conditions on a rule are ANDed. The dashboard form supports up to four conditions per rule plus an optional advanced JSON Schema guard.

Example: allow a file-reading tool only for files under a specific directory, and block a sensitive operation:

```yaml
version: 2
rules:
  - id: allow-reports-read
    name: Allow reads under reports
    upstream: files
    tool: read_file
    action: allow
    conditions:
      - path: path
        operator: path_under
        value: /srv/reports
  - id: block-file-delete
    name: Block file deletion
    upstream: files
    tool: delete_file
    action: block
```

`path_under` is a rule on the path argument. It is not a filesystem sandbox: an upstream tool may interpret paths differently, and this check does not isolate the upstream process from symlinks, races, or other filesystem access. Use a restricted OS account or a real sandbox for isolation.

## Dashboard and local demo

Run `agentfence serve` and open `http://127.0.0.1:8765/`. The dashboard lets the operator:

- View the active rule set and the block-by-default behavior.
- Add, edit, and remove rules.
- Scope a rule to specific argument values or file paths.
- Review schema changes and trust a published schema after inspection.
- Run sample calls through the same gateway handler used by MCP.
- Inspect recent allow/block decisions in the audit trail.

The starter demo policy:

- Allows `demo/echo`.
- Allows `demo/write_note` only when `name` starts with `agentfence-demo-`.
- Explicitly blocks `demo/delete_note`.
- Blocks every other tool or argument combination by default.

The demo includes an unmatched note-write request to show that the default block prevents the note from reaching the upstream server.

## Infrastructure

| Component | Technology | Purpose |
| --- | --- | --- |
| Gateway | Python 3.11+, MCP Python SDK 2.3.0, Uvicorn | Hosts the local MCP endpoint and rule evaluation |
| MCP ingress | Streamable HTTP on loopback | Agent-to-gateway transport |
| MCP upstream | MCP STDIO client | Starts and communicates with the configured child process |
| Dashboard | Starlette routes rendered in Python | Authenticated rule management, schema review, demo, and audit views |
| Configuration | YAML and Pydantic | Validates upstreams, rules, and argument conditions |
| Schema validation | `jsonschema` | Checks MCP tool arguments against declared and rule-specific schemas |
| Local storage | Python `sqlite3`, SQLite WAL | Stores schema fingerprints and audit events |
| Pattern filters | Python regular expressions | Catches a limited set of recognizable risky strings |

No model provider, cloud service, external database, Redis, PostgreSQL, or Kubernetes is required. The MVP supports one gateway worker and one configured upstream on one machine.

## Install and run

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
agentfence init
agentfence serve
```

`agentfence init` creates `config/gateway.yaml`, `config/policy.yaml`, a private `data/` directory, and a mode-0600 `.env` file containing an operator password and session-signing secret. It prints the generated password once. Keep it private.

Addresses:

- MCP endpoint: `http://127.0.0.1:8765/mcp`
- Operator dashboard: `http://127.0.0.1:8765/`

Configure your MCP host to use the HTTP endpoint. Host configuration differs by agent, and compatibility with a specific host has not yet been verified in this project.

To verify the local audit hash chain:

```bash
agentfence verify-audit
```

## Security boundaries and limitations

- The gateway binds to loopback. The MCP endpoint does not authenticate local callers; any local process that can reach the port can invoke tools published by allow rules.
- The upstream process is a normal child process with the gateway's OS account privileges. AgentFence does not sandbox it.
- Built-in string filters are heuristics, not a shell parser, comprehensive secrets detector, PII classifier, or prompt-injection defense.
- Path rules constrain the submitted argument after path resolution, but cannot prevent the upstream from interpreting it differently or accessing other resources.
- The audit hash chain is tamper-evident, not immutable; a local administrator who can rewrite the database can recompute it.
- Schema changes block the affected tool until an operator reviews the published schema. This schema review is separate from tool-call approval; there is no per-call approval workflow.
- The MVP has one local operator, no remote access, no OAuth, no high availability, and a 128-tool upstream catalog limit.

Keep upstream commands and policy files under administrator control. Do not use this MVP for high-impact tools until its exact host/upstream combination has been exercised and the implementation has had an independent security review.

## Source layout

| File | Responsibility |
| --- | --- |
| `src/agentfence/cli.py` | Setup, startup, credentials, and audit verification |
| `src/agentfence/gateway.py` | MCP tool listing, rule evaluation, filtering, forwarding, and audit events |
| `src/agentfence/upstream.py` | Managed MCP STDIO client process and tool catalog |
| `src/agentfence/config.py` | Strict gateway and firewall rule models, migration, and condition matching |
| `src/agentfence/security.py` | JSON Schema checks, size/depth limits, and built-in pattern scans |
| `src/agentfence/audit.py` | SQLite WAL schema, tool schema fingerprints, and hash-chained audit records |
| `src/agentfence/dashboard.py` | Login, firewall rule management, demo actions, and schema review |
| `src/agentfence/sample_server.py` | Demo MCP server with echo, note-write, and note-delete tools |

## Policy migration

The gateway can read the earlier version 1 policy format. Old `allow` rules are retained, old `deny` and `ask` rules become block rules, and the previous default is discarded so unmatched calls block. The dashboard writes the new version 2 format on the next rule change.
