#!/usr/bin/env bash
# One-command launcher for AgentFence: local MCP firewall + operator dashboard.
#
# Self-heals the stale paths left behind when this folder is copied or moved:
#   - recreates .venv / reinstalls the editable package if needed
#   - rewrites the upstream python command in config/gateway.yaml
#   - verifies the audit hash chain before starting
#
# Optional environment variable:
#   OPEN_BROWSER=1   try to open the dashboard with xdg-open

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV="$PROJECT_DIR/.venv"
VENV_PY="$VENV/bin/python"
CONFIG="$PROJECT_DIR/config/gateway.yaml"
POLICY="$PROJECT_DIR/config/policy.yaml"

cd "$PROJECT_DIR"

if [[ ! -f "$CONFIG" || ! -f "$POLICY" ]]; then
    echo "Missing config files. Run: $VENV_PY -m agentfence.cli init" >&2
    exit 2
fi

if [[ ! -x "$VENV_PY" ]]; then
    echo "Creating virtual environment in $VENV ..."
    python3 -m venv "$VENV"
fi

# Reinstall if the package is not importable or the console-script shebang is stale.
if ! "$VENV_PY" -c 'import agentfence' >/dev/null 2>&1 \
   || [[ "$(head -n 1 "$VENV/bin/agentfence" 2>/dev/null || true)" != "#!$VENV_PY" ]]; then
    echo "Installing AgentFence into $VENV ..."
    "$VENV_PY" -m pip install -e . -q
fi

# Repair the upstream command if this folder was moved from another path.
"$VENV_PY" - "$CONFIG" "$VENV_PY" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
expected = sys.argv[2]
lines = path.read_text().splitlines(keepends=True)
changed = False
for index, line in enumerate(lines):
    stripped = line.lstrip()
    if not stripped.startswith("command:"):
        continue
    indent = line[: len(line) - len(stripped)]
    current = stripped[len("command:") :].strip()
    if current != expected:
        lines[index] = f"{indent}command: {expected}\n"
        changed = True
if changed:
    path.write_text("".join(lines))
    print(f"Updated upstream command in {path}")
PY

if [[ ! -f "$PROJECT_DIR/.env" ]]; then
    echo "Missing .env with operator credentials. Run: $VENV_PY -m agentfence.cli init" >&2
    exit 2
fi

echo "AgentFence $("$VENV_PY" -c 'from agentfence import __version__; print(__version__)')"
"$VENV_PY" -m agentfence.cli verify-audit

read -r HOST PORT < <("$VENV_PY" - <<'PY'
import yaml
from pathlib import Path
cfg = yaml.safe_load(Path("config/gateway.yaml").read_text())
print(cfg.get("host", "127.0.0.1"), cfg.get("port", 8765))
PY
)
HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8765}"

URL="http://${HOST}:${PORT}/"
echo
echo "Dashboard: $URL"
echo "MCP:       ${URL}mcp"
echo "Press Ctrl+C to stop."
if [[ "${OPEN_BROWSER:-0}" == "1" ]] && command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$URL" >/dev/null 2>&1 &
fi

exec "$VENV_PY" -m agentfence.cli serve --config "$CONFIG" --policy "$POLICY"
