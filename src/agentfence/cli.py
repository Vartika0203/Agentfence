from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path

import uvicorn
import yaml

from .audit import AuditLog
from .config import load_gateway_config, load_policy
from .dashboard import Dashboard
from .gateway import RuntimeSlot, build_gateway


def _load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip("\"'")
        if key.startswith("AGENTFENCE_") and key not in os.environ:
            os.environ[key] = value


def _write_new(path: Path, content: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        with path.open("x", encoding="utf-8") as file:
            file.write(content)
        os.chmod(path, mode)
    except FileExistsError as exc:
        raise SystemExit(f"Refusing to overwrite existing file: {path}") from exc


def initialize(project_root: Path) -> None:
    project_root.mkdir(parents=True, exist_ok=True)
    gateway = {
        "version": 1,
        "host": "127.0.0.1",
        "port": 8765,
        "database": "data/agentfence.sqlite3",
        "max_arguments_bytes": 32768,
        "max_result_bytes": 131072,
        "upstreams": [
            {
                "id": "demo",
                "command": sys.executable,
                "args": ["-m", "agentfence.sample_server"],
                "cwd": ".",
                "env": {},
            }
        ],
    }
    policy = {
        "version": 2,
        "rules": [
            {
                "id": "allow-demo-echo",
                "name": "Allow demo echo",
                "upstream": "demo",
                "tool": "echo",
                "action": "allow",
            },
            {
                "id": "allow-demo-note-prefix",
                "name": "Allow demo-prefixed notes",
                "upstream": "demo",
                "tool": "write_note",
                "action": "allow",
                "conditions": [
                    {"path": "name", "operator": "starts_with", "value": "agentfence-demo-"}
                ],
            },
            {
                "id": "block-demo-delete",
                "name": "Block demo note deletion",
                "upstream": "demo",
                "tool": "delete_note",
                "action": "block",
            },
        ],
    }
    _write_new(project_root / "config/gateway.yaml", yaml.safe_dump(gateway, sort_keys=False))
    _write_new(project_root / "config/policy.yaml", yaml.safe_dump(policy, sort_keys=False))
    data_dir = project_root / "data"
    data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(data_dir, 0o700)
    except OSError:
        pass
    password = secrets.token_urlsafe(24)
    secret = secrets.token_urlsafe(48)
    _write_new(
        project_root / ".env",
        f"AGENTFENCE_OPERATOR_PASSWORD={password}\nAGENTFENCE_SESSION_SECRET={secret}\n",
    )
    print(f"Created starter configuration in {project_root}")
    print("The local operator password is:")
    print(password)
    print("Keep it private. It is also saved in the mode-0600 .env file.")
    print("Next: install the package, then run `agentfence serve` from this directory.")


def serve(config_path: Path, policy_path: Path) -> None:
    _load_dotenv(Path.cwd() / ".env")
    password = os.environ.get("AGENTFENCE_OPERATOR_PASSWORD", "")
    secret = os.environ.get("AGENTFENCE_SESSION_SECRET", "")
    if len(password) < 7:
        raise SystemExit("Set AGENTFENCE_OPERATOR_PASSWORD to at least 7 characters (or run `agentfence init`).")
    if len(secret.encode("utf-8")) < 32:
        raise SystemExit("Set AGENTFENCE_SESSION_SECRET to at least 32 bytes (or run `agentfence init`).")
    try:
        config = load_gateway_config(config_path)
        load_policy(policy_path)
    except Exception as exc:
        raise SystemExit(f"Configuration error: {exc}") from exc

    database_path = Path(config.database)
    if not database_path.is_absolute():
        database_path = Path.cwd() / database_path
    audit = AuditLog(database_path)
    valid, checked = audit.verify_chain()
    if not valid:
        raise SystemExit(f"Audit chain integrity check failed at event {checked}; gateway will not start.")
    runtime_slot = RuntimeSlot()
    dashboard = Dashboard(
        audit=audit,
        runtime_slot=runtime_slot,
        gateway_service=None,
        policy_path=policy_path.resolve(),
        operator_password=password,
        session_secret=secret,
    )
    app, service = build_gateway(
        config,
        policy_path,
        audit,
        runtime_slot,
        extra_routes=dashboard.routes(),
    )
    dashboard.gateway_service = service
    print(f"AgentFence listening on http://{config.host}:{config.port}/")
    print(f"MCP endpoint: http://{config.host}:{config.port}/mcp")
    print("Press Ctrl+C to stop the local gateway.")
    uvicorn.run(app, host=config.host, port=config.port, log_level="info", access_log=False)


def verify_audit(database_path: Path) -> None:
    if not database_path.is_file():
        raise SystemExit(f"Audit database not found: {database_path}")
    audit = AuditLog(database_path)
    valid, count = audit.verify_chain()
    if valid:
        print(f"Audit chain valid: {count} event(s).")
        return
    print(f"Audit chain invalid at event {count}.", file=sys.stderr)
    raise SystemExit(1)


def main() -> None:
    parser = argparse.ArgumentParser(prog="agentfence", description="Local MCP policy gateway")
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init", help="create starter configuration and local credentials")
    init_parser.add_argument("--directory", type=Path, default=Path.cwd())

    serve_parser = subparsers.add_parser("serve", help="start the loopback MCP rule gateway and dashboard")
    serve_parser.add_argument("--config", type=Path, default=Path("config/gateway.yaml"))
    serve_parser.add_argument("--policy", type=Path, default=Path("config/policy.yaml"))

    audit_parser = subparsers.add_parser("verify-audit", help="verify the SQLite audit hash chain")
    audit_parser.add_argument("--database", type=Path, default=Path("data/agentfence.sqlite3"))

    args = parser.parse_args()
    if args.command == "init":
        initialize(args.directory.resolve())
    elif args.command == "serve":
        serve(args.config, args.policy)
    elif args.command == "verify-audit":
        verify_audit(args.database)


if __name__ == "__main__":
    main()
