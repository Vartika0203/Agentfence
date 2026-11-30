# Vartika / AgentFence — Complete Project Analysis

> [!IMPORTANT]
> This analysis is based on reading **every source file** in the project, not the README.

## What This Project Is

**AgentFence** is a **local, application-level firewall for AI agents** that use the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/). It sits as a **man-in-the-middle proxy** between an MCP host (like an AI agent/desktop app) and a configured MCP server, enforcing operator-defined allow/block rules before any tool call reaches the upstream.

Think of it as **iptables, but for AI tool calls** — every call an AI makes to an MCP tool passes through AgentFence's rule engine before it can execute.

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Agent Side
        A["AI Agent / MCP Host"]
    end
    subgraph AgentFence Gateway
        GW["Starlette + MCP Server<br/>(Streamable HTTP on 127.0.0.1:8765)"]
        RE["Rule Engine<br/>(PolicySnapshot)"]
        SF["Security Filters<br/>(size, secrets, traversal)"]
        AL["SQLite Audit Log<br/>(hash-chained, WAL mode)"]
        DB["Dashboard<br/>(password-protected HTML UI)"]
    end
    subgraph Upstream
        CL["MCP STDIO Client"]
        UP["Configured MCP Server<br/>(child process)"]
    end

    A <-->|"Streamable HTTP<br/>POST /mcp"| GW
    GW --> RE
    RE -->|"blocked"| AL
    RE -->|"allowed"| SF
    SF -->|"blocked"| AL
    SF -->|"passed"| CL
    CL <-->|"STDIO JSON-RPC"| UP
    GW --> AL
    DB -->|"add/edit/remove rules"| RE
```

---

## File-by-File Breakdown

### 1. `pyproject.toml` — Package Definition
[pyproject.toml](file:///home/xploit/Desktop/projects/Vartika/pyproject.toml)

- **Package name:** `agentfence`, version `0.2.0`
- **Python:** ≥ 3.11
- **Key dependencies:**
  - `mcp==2.3.0` — MCP Python SDK (the core protocol library)
  - `jsonschema` — validates tool arguments against JSON Schema
  - `pydantic` — strict config/model validation
  - `PyYAML` — reads YAML config files
  - `uvicorn` — ASGI server to serve the HTTP endpoint
- **CLI entry point:** `agentfence` → `agentfence.cli:main`
- **Packages CSS files** alongside Python code (`*.css` in `package-data`)

### 2. `src/agentfence/__init__.py` — Package Root
[\_\_init\_\_.py](file:///home/xploit/Desktop/projects/Vartika/src/agentfence/__init__.py)

Just a version string: `__version__ = "0.2.0"`. Nothing else.

---

### 3. `src/agentfence/config.py` — Configuration & Rule Engine ⭐
[config.py](file:///home/xploit/Desktop/projects/Vartika/src/agentfence/config.py) (350 lines)

This is the **brain of the rule evaluation system**. Contains:

#### Pydantic Models (all `extra="forbid"`, `strict=True`)

| Model | Purpose |
|---|---|
| `UpstreamConfig` | Defines one MCP server process: command, args, cwd, env. IDs are `[A-Za-z0-9_-]+`, command can't have NUL bytes, env keys must be valid identifiers. |
| `GatewayConfig` | Top-level config: version=1, host locked to `127.0.0.1`, port 1024–65535, max argument/result sizes, exactly 1 upstream (MVP limit). |
| `ArgumentCondition` | A single condition on a rule: path (dot-separated, max 24 levels), operator, and optional value. Validates that `path_under` uses absolute paths, `exists`/`missing` have no value, `equals` uses scalars only. |
| `PolicyRule` | One firewall rule: id, name, upstream, tool, action (`allow`/`block`), up to 4 conditions, optional JSON Schema guard. |
| `PolicyFile` | The whole policy: version=2, up to 1000 rules, unique IDs enforced. |

#### Rule Evaluation Logic

- **`_lookup_argument(arguments, path)`** — Walks a JSON object using dot notation (e.g., `file.path` or `items.0.name`). Returns `(found, value)`.
- **`_strict_equal(actual, expected)`** — Type-strict equality: `true ≠ 1`, `1 ≠ "1"`.
- **`_condition_matches(condition, arguments, base_directory)`** — Evaluates one condition:
  - `exists` / `missing` — check if the path exists in the arguments
  - `equals` / `not_equals` — strict scalar comparison
  - `contains` — substring for strings, element membership for lists
  - `starts_with` / `ends_with` — string prefix/suffix
  - `path_under` — resolves a filesystem path and checks it's under a directory (uses `Path.resolve()` + `relative_to()`)

#### `PolicySnapshot` — The runtime policy evaluator
- Indexes rules by `(upstream, tool)` tuple for fast lookup
- **`decide(upstream, tool, arguments)`** — The core decision function:
  1. Get all matching rules (conditions + optional JSON Schema all match)
  2. If **any** match is `block` → **blocked** (block wins)
  3. If **any** match is `allow` → **allowed**
  4. Otherwise → **blocked by default** (fail-closed)
- **`can_allow_tool(upstream, tool)`** — Determines if a tool should even be published: returns `True` if there's at least one allow rule and no unconditional block.
- **`matching_rules()`** — Evaluates all conditions (ANDed within a rule) + optional per-rule JSON Schema.

#### Policy Migration (`_migrate_v1_policy`)
Converts old v1 format: old `deny`/`ask` become `block`, old default is discarded (everything blocks by default).

---

### 4. `src/agentfence/gateway.py` — MCP Gateway Core ⭐
[gateway.py](file:///home/xploit/Desktop/projects/Vartika/src/agentfence/gateway.py) (403 lines)

The **central gateway** that ties everything together.

#### `RuntimeSlot`
A simple holder for the currently running `Runtime` instance. Shared between the gateway and dashboard.

#### `GatewayService` — The main service class

**Tool Listing (`visible_tools`):**
1. Iterates all upstreams → lists their tools
2. Filters out tools that `can_allow_tool()` returns `False` for
3. Validates each tool's input schema is well-formed
4. Checks schema fingerprint against the audit DB:
   - `enrolled` — first time seeing this schema, auto-approved
   - `drift` — schema changed since last approval → **quarantined** (hidden until operator reviews)
   - `approved` — schema matches the trusted fingerprint
5. Renames tools to `{upstream_id}__{tool_name}` (double underscore) for the external MCP namespace

**Tool Calling (`on_call_tool`):**
This is the **hot path** — what happens when an AI agent calls a tool:

1. **Parse external name** — splits `demo__echo` → upstream=`demo`, tool=`echo`
2. **Validate arguments** — must be a dict, must be JSON-serializable
3. **First policy check** — `policy.decide()` evaluates rules against arguments
4. **Fetch upstream tool** — verifies the tool still exists upstream
5. **Security scan** — `scan_arguments()` checks size, nesting depth, secrets, dangerous commands, path traversal
6. **Schema validation** — validates arguments against the upstream's declared JSON Schema
7. **Schema drift check** — re-checks the schema fingerprint hasn't drifted
8. **Second policy check** — re-evaluates rules immediately before forwarding (catches race with dashboard edits)
9. **Audit authorization** — records the allow decision before the side effect
10. **Forward to upstream** — `runtime.call_tool()` sends the actual call
11. **Scan result** — checks response size and for leaked secrets
12. **Audit result** — records the outcome (but NOT the full result content)

Every blocked or failed step produces an audit event. A cancelled call gets `ambiguous_cancelled` status.

#### `build_gateway()`
Constructs the Starlette ASGI app:
- Wires up MCP server with `Server()` from the MCP SDK
- Manages the upstream lifecycle via `Runtime.run()` in the lifespan context
- Exposes `/mcp` as a Streamable HTTP endpoint
- Injects dashboard routes as custom Starlette routes

---

### 5. `src/agentfence/upstream.py` — MCP Client Manager
[upstream.py](file:///home/xploit/Desktop/projects/Vartika/src/agentfence/upstream.py) (120 lines)

#### `ToolDescription` (frozen dataclass)
Holds metadata about one upstream tool: name, external name (`upstream__tool`), description, input schema, and a SHA-256 of the tool contract (name + description + schema).

#### `Runtime` — Owns the child MCP server processes
- **`run()`** — async context manager that starts MCP STDIO clients for each upstream using `AsyncExitStack`. Cleans up on exit.
- **`list_upstream_tools(upstream_id)`** — Paginates through the upstream's tool list (max 20 pages, 128-tool hard limit). Computes a SHA-256 fingerprint of each tool's contract for drift detection.
- **`get_tool()`** — Finds one tool by name (re-lists each time for freshness).
- **`call_tool()`** — Forwards a call to the upstream MCP client with a 60-second timeout.
- **`upstream_config()`** — Looks up the `UpstreamConfig` by ID.

---

### 6. `src/agentfence/security.py` — Security Filters
[security.py](file:///home/xploit/Desktop/projects/Vartika/src/agentfence/security.py) (108 lines)

#### Pattern-based threat detection

**Secret patterns detected:**
- PEM private keys (`-----BEGIN ... PRIVATE KEY-----`)
- AWS access keys (`AKIA...`)
- GitHub tokens (`ghp_`, `gho_`, `ghs_`, etc.)
- OpenAI API keys (`sk-...`)
- Slack tokens (`xoxb-`, `xoxp-`, etc.)

**Dangerous command patterns:**
- `rm -rf /` or `rm -rf ~`
- `mkfs`, `shutdown`, `reboot`, `poweroff`
- `curl ... | sh` / `wget ... | bash` (pipe-to-shell)

**Path traversal:** `../` sequences

#### Core functions
- **`scan_arguments(arguments, max_bytes)`** — Serializes to JSON, checks size limit, then walks every string in the argument tree checking all patterns. Also enforces max nesting depth (24) and max object properties (2048).
- **`validate_schema(value, schema)`** — Uses `jsonschema` to validate arguments against the tool's declared input schema.
- **`scan_result(result, max_bytes)`** — Same as scan_arguments but for the response (only checks size + secrets, not dangerous commands).
- **`sha256_json(value)`** — Canonical JSON → SHA-256 digest.

---

### 7. `src/agentfence/audit.py` — Audit Log System
[audit.py](file:///home/xploit/Desktop/projects/Vartika/src/agentfence/audit.py) (229 lines)

#### SQLite Schema

**`audit_events` table** — Append-only, hash-chained:
| Column | Purpose |
|---|---|
| `seq` | Auto-incrementing sequence |
| `created_at` | ISO 8601 UTC timestamp |
| `event_type` | `tool_call`, `tool_result`, `tool_schema`, `policy_rule` |
| `upstream` | Which upstream |
| `tool` | Which tool |
| `outcome` | `authorized`, `blocked`, `returned`, `tool_error`, `ambiguous_cancelled`, etc. |
| `detail` | Human-readable reason (max 240 chars) |
| `arguments_sha256` | Digest of arguments (NOT the full args) |
| `previous_hash` | SHA-256 of the preceding event's record |
| `event_hash` | SHA-256 of this event's record (including `previous_hash`) |

**Tamper evidence:** Each event's hash includes the previous event's hash → a blockchain-style chain. SQLite triggers prevent UPDATE and DELETE.

**`tool_schemas` table** — Tracks schema fingerprints:
| Column | Purpose |
|---|---|
| `upstream, tool` | Primary key |
| `schema_sha256` | Current trusted fingerprint |
| `status` | `approved` or `drift` |

#### Key methods
- **`append_event()`** — `BEGIN IMMEDIATE` transaction, computes hash chain, inserts
- **`observe_tool_schema()`** — Returns `enrolled` (first time), `drift` (changed), or `approved`/`drift` (existing status)
- **`trust_tool_schema()`** — Operator approves a drifted schema
- **`verify_chain()`** — Walks all events, recomputes every hash, verifies the chain is intact
- **Security:** Directory must be mode 0700, DB file is mode 0600, WAL/SHM files are chmod'd

---

### 8. `src/agentfence/dashboard.py` — Operator Web UI
[dashboard.py](file:///home/xploit/Desktop/projects/Vartika/src/agentfence/dashboard.py) (943 lines — the largest file)

A **server-rendered HTML dashboard** using Starlette. No JavaScript frameworks — pure server-side rendering with inline CSS.

#### Authentication
- HMAC-signed session cookies (`agentfence_session`)
- Session payload: `{csrf, exp}` → base64-urlsafe + HMAC-SHA256 signature
- 8-hour session lifetime
- Rate limiting: 5 failed login attempts per IP per minute
- CSRF tokens on every mutating form
- Same-origin validation via `Origin`, `Referer`, or `Sec-Fetch-*` headers

#### Routes

| Route | Method | Function |
|---|---|---|
| `/` | GET | `home()` — Main dashboard with all sections |
| `/login` | GET | `login_page()` — Password form |
| `/login` | POST | `login()` — Authenticate |
| `/logout` | POST | `logout()` — Clear session |
| `/rules/save` | POST | `save_rule()` — Add or edit a rule |
| `/rules/delete` | POST | `delete_rule()` — Remove a rule |
| `/demo/call` | POST | `run_demo()` — Execute a demo scenario |
| `/schemas/trust` | POST | `trust_schema()` — Approve a drifted schema |

#### Dashboard Sections
1. **Overview** — Gateway status, connected upstreams, tools with allow rules, active rule count
2. **Firewall Rules** — Table of all rules with edit/remove buttons + rule editor form (supports up to 4 conditions per rule + advanced JSON Schema)
3. **Live Demo** — 4 scenarios: allowed echo, scoped note write, unmatched write (default block), explicit block
4. **Schema Registry** — Shows tool schema status (approved/drift), lets operator inspect and trust new schemas
5. **Audit Trail** — Latest 40 events from the hash-chained audit log

#### Security headers
Every response gets: `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `Cache-Control: no-store`, strict `Content-Security-Policy`.

#### Policy file writes
Uses atomic write: `mkstemp` → write → `fsync` → `os.replace()`. Prevents corruption on crash.

---

### 9. `src/agentfence/sample_server.py` — Demo MCP Server
[sample_server.py](file:///home/xploit/Desktop/projects/Vartika/src/agentfence/sample_server.py) (115 lines)

A minimal MCP server that runs as a **STDIO child process**. Provides 3 tools:

| Tool | What it does |
|---|---|
| `echo` | Returns the input message (harmless test) |
| `write_note` | Creates/replaces a `.txt` file in `data/demo-notes/` (name validated: `[A-Za-z0-9_-]{1,48}`) |
| `delete_note` | Deletes a note file |

All tool schemas use `additionalProperties: false` for strict validation.

---

### 10. `src/agentfence/cli.py` — CLI Entry Point
[cli.py](file:///home/xploit/Desktop/projects/Vartika/src/agentfence/cli.py) (195 lines)

Three subcommands:

| Command | What it does |
|---|---|
| `agentfence init` | Creates `config/gateway.yaml`, `config/policy.yaml`, `data/` dir, and `.env` with auto-generated operator password + session secret. All files are mode-0600/0700. |
| `agentfence serve` | Loads `.env`, validates password (≥7 chars) and secret (≥32 bytes), loads configs, verifies audit chain integrity, builds gateway + dashboard, runs Uvicorn on loopback. |
| `agentfence verify-audit` | Reads the SQLite DB and verifies every hash in the audit chain. |

#### `.env` handling
Custom `_load_dotenv()` — only sets `AGENTFENCE_*` vars that aren't already in the environment. Strips quotes. Forces file to mode 0600.

---

### 11. Config Files

#### `config/gateway.yaml`
[gateway.yaml](file:///home/xploit/Desktop/projects/Vartika/config/gateway.yaml)

```yaml
version: 1
host: 127.0.0.1
port: 8765
database: data/agentfence.sqlite3
max_arguments_bytes: 32768    # 32KB max per tool call
max_result_bytes: 131072      # 128KB max per tool result
upstreams:
  - id: demo
    command: .venv/bin/python
    args: [-m, agentfence.sample_server]
    cwd: .
```

#### `config/policy.yaml`
[policy.yaml](file:///home/xploit/Desktop/projects/Vartika/config/policy.yaml)

Three starter rules:
1. **Allow** `demo/echo` — unconditional
2. **Allow** `demo/write_note` — only if `name` starts with `agentfence-demo-`
3. **Block** `demo/delete_note` — unconditional

---

### 12. CSS Files

| File | Purpose |
|---|---|
| [tokens.css](file:///home/xploit/Desktop/projects/Vartika/src/agentfence/tokens.css) | Design tokens: spacing scale, typography, colors (dark theme with oklch), animation timings, z-index layers. Uses "Host Grotesk" + "Atkinson Hyperlegible Mono" fonts. |
| [base.css](file:///home/xploit/Desktop/projects/Vartika/src/agentfence/base.css) | Reset + base typography, responsive breakpoints, dark mode, reduced-motion support, duotone image filter system. |
| [dashboard.css](file:///home/xploit/Desktop/projects/Vartika/src/agentfence/dashboard.css) | Full dashboard UI: topbar, rule editor, condition rows, tables, pills (allow/deny badges), login card, schema review, responsive layouts down to 320px. Imports tokens + base via `@import`. |

The CSS is inlined into every HTML response at runtime (no external stylesheets).

---

## Request Flow in Detail

```mermaid
sequenceDiagram
    participant Agent as AI Agent
    participant GW as AgentFence Gateway
    participant Policy as Rule Engine
    participant Security as Security Filters
    participant Schema as Schema Validator
    participant Audit as Audit Log (SQLite)
    participant Up as Upstream MCP Server

    Agent->>GW: POST /mcp (CallTool: demo__echo)
    GW->>GW: Split name → upstream=demo, tool=echo
    GW->>Policy: decide(demo, echo, args)
    Policy->>Policy: Find matching rules, evaluate conditions
    alt Block rule matches or no allow rule
        Policy-->>GW: BLOCK
        GW->>Audit: Record blocked event
        GW-->>Agent: Error: blocked by rule
    else Allow rule matches
        Policy-->>GW: ALLOW (rule_id)
        GW->>Up: Fetch tool metadata
        GW->>Security: scan_arguments(args, 32KB)
        alt Secret/traversal/command detected
            Security-->>GW: Issue found
            GW->>Audit: Record blocked event
            GW-->>Agent: Error: security filter
        end
        GW->>Schema: validate(args, tool.inputSchema)
        GW->>GW: Check schema drift status
        GW->>Policy: RE-EVALUATE (catch dashboard edits)
        GW->>Audit: Record authorized event
        GW->>Up: call_tool(echo, args)
        Up-->>GW: Result
        GW->>Security: scan_result(result, 128KB)
        GW->>Audit: Record result event
        GW-->>Agent: Tool result
    end
```

---

## Key Design Decisions

1. **Fail-closed by default** — If no rule matches, the call is blocked. If the policy file can't load, everything is blocked.
2. **Block wins** — A matching block rule always overrides matching allow rules.
3. **No per-call approval** — This is a standing-rule firewall, not an approval queue. The old approval system was removed (table dropped on init).
4. **Double policy check** — Rules are evaluated twice: once at the start and once just before forwarding. This handles race conditions with concurrent dashboard edits.
5. **Schema quarantine** — If an upstream changes its tool schema, the tool is blocked until the operator manually approves the new schema.
6. **Audit before effect** — The authorization is logged before the upstream call executes. If the audit write fails, the call is never sent.
7. **Loopback only** — Hard-coded to `127.0.0.1`. No remote access by design.
8. **Atomic policy writes** — Dashboard policy changes use `mkstemp` + `fsync` + `os.replace()` to prevent corruption.
9. **Hash-chained audit** — Each audit event includes the hash of the previous event. Tamper-evident but not immutable (a local admin could recompute the chain).

---

## Current Limitations

- **Single upstream only** — `max_length=1` on the upstreams list
- **128-tool limit** per upstream
- **No tests** — No test files found in the project
- **No CI/CD** — No GitHub Actions, Dockerfile, or Makefile
- **No OAuth/API keys** — Only password auth for the dashboard
- **Not a real sandbox** — The upstream process runs with full OS privileges
- **Heuristic security** — Pattern matching, not a shell parser or comprehensive detector
- **No hot-reload** — Config changes require restarting the server (except policy rules, which are re-read per request)

---

## Tech Stack Summary

| Layer | Technology |
|---|---|
| Language | Python 3.11+ |
| Protocol | MCP (Model Context Protocol) SDK 2.3.0 |
| Transport (ingress) | Streamable HTTP via Starlette/Uvicorn |
| Transport (upstream) | STDIO JSON-RPC |
| Config | YAML + Pydantic v2 (strict mode) |
| Validation | jsonschema + regex patterns |
| Storage | SQLite WAL mode (audit + schema tracking) |
| UI | Server-rendered HTML (no JS framework) |
| Auth | HMAC-signed cookies + CSRF tokens |
| Crypto | SHA-256 hashing (hashlib) |
