from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from mcp import types
from mcp.server import Server, ServerRequestContext
from starlette.applications import Starlette
from starlette.routing import Route

from .audit import AuditLog
from .config import GatewayConfig, PolicySnapshot, load_policy
from .security import SecurityInputError, scan_arguments, scan_result, sha256_json, validate_schema
from .upstream import Runtime

logger = logging.getLogger("agentfence")


def tool_result_error(message: str) -> types.CallToolResult:
    return types.CallToolResult.model_validate(
        {"content": [{"type": "text", "text": message}], "isError": True}
    )


class RuntimeSlot:
    def __init__(self):
        self.current: Runtime | None = None


class GatewayService:
    def __init__(
        self,
        config: GatewayConfig,
        policy_path: Path,
        audit: AuditLog,
        runtime_slot: RuntimeSlot,
    ):
        self.config = config
        self.policy_path = policy_path
        self.audit = audit
        self.runtime_slot = runtime_slot

    @property
    def runtime(self) -> Runtime:
        if self.runtime_slot.current is None:
            raise RuntimeError("MCP upstreams are not running")
        return self.runtime_slot.current

    def policy(self) -> PolicySnapshot | None:
        try:
            return load_policy(self.policy_path)
        except Exception as exc:
            logger.error("Policy file could not be loaded; tool access is disabled (%s)", type(exc).__name__)
            return None

    def _base_directory(self, upstream_id: str) -> Path:
        upstream = self.runtime.upstream_config(upstream_id)
        if upstream is None or not upstream.cwd:
            return Path.cwd()
        directory = Path(upstream.cwd).expanduser()
        if not directory.is_absolute():
            directory = Path.cwd() / directory
        return directory.resolve(strict=False)

    def audit_failure(
        self,
        *,
        event_type: str,
        upstream: str,
        tool: str,
        outcome: str,
        detail: str,
        arguments_sha256: str = "",
    ) -> types.CallToolResult:
        self.audit.append_event(
            event_type=event_type,
            upstream=upstream,
            tool=tool,
            outcome=outcome,
            detail=detail,
            arguments_sha256=arguments_sha256,
        )
        return tool_result_error(detail)

    async def visible_tools(self) -> list[types.Tool]:
        policy = self.policy()
        if policy is None:
            return []
        available: list[types.Tool] = []
        for upstream in self.config.upstreams:
            for tool in await self.runtime.list_upstream_tools(upstream.id):
                if not policy.can_allow_tool(upstream.id, tool.name):
                    continue
                schema_issue = validate_schema({}, tool.input_schema)
                if schema_issue and not schema_issue.startswith("arguments do not match the tool schema"):
                    self.audit.append_event(
                        event_type="tool_schema",
                        upstream=upstream.id,
                        tool=tool.name,
                        outcome="invalid",
                        detail="invalid upstream input schema",
                    )
                    continue
                schema_status = self.audit.observe_tool_schema(upstream.id, tool.name, tool.schema_sha256)
                if schema_status == "enrolled":
                    self.audit.append_event(
                        event_type="tool_schema",
                        upstream=upstream.id,
                        tool=tool.name,
                        outcome="enrolled",
                        detail="first schema recorded under an allow rule",
                    )
                elif schema_status == "drift":
                    self.audit.append_event(
                        event_type="tool_schema",
                        upstream=upstream.id,
                        tool=tool.name,
                        outcome="quarantined",
                        detail="schema changed; operator review required",
                    )
                    continue
                if schema_status not in {"approved", "enrolled"}:
                    continue
                available.append(
                    types.Tool.model_validate(
                        {
                            "name": tool.external_name,
                            "description": tool.description,
                            "inputSchema": tool.input_schema,
                        }
                    )
                )
        return available

    @staticmethod
    def _split_external_name(name: str, upstream_ids: list[str]) -> tuple[str, str] | None:
        for upstream_id in upstream_ids:
            prefix = f"{upstream_id}__"
            if name.startswith(prefix) and len(name) > len(prefix):
                return upstream_id, name[len(prefix) :]
        return None

    async def on_call_tool(
        self,
        _ctx: ServerRequestContext[Any, Any],
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        split = self._split_external_name(params.name, [item.id for item in self.config.upstreams])
        if split is None:
            return self.audit_failure(
                event_type="tool_call",
                upstream="unknown",
                tool=params.name,
                outcome="blocked",
                detail="tool is not configured",
            )
        upstream_id, name = split
        arguments = params.arguments or {}
        if not isinstance(arguments, dict):
            return self.audit_failure(
                event_type="tool_call",
                upstream=upstream_id,
                tool=name,
                outcome="blocked",
                detail="tool arguments must be a JSON object",
            )
        try:
            args_digest = sha256_json(arguments)
        except SecurityInputError:
            return self.audit_failure(
                event_type="tool_call",
                upstream=upstream_id,
                tool=name,
                outcome="blocked",
                detail="tool arguments must be JSON-compatible",
            )

        policy = self.policy()
        if policy is None:
            return self.audit_failure(
                event_type="tool_call",
                upstream=upstream_id,
                tool=name,
                outcome="blocked",
                detail="policy unavailable; request blocked",
                arguments_sha256=args_digest,
            )
        action, matched_rule, reason = policy.decide(
            upstream_id,
            name,
            arguments,
            base_directory=self._base_directory(upstream_id),
        )
        if action != "allow":
            return self.audit_failure(
                event_type="tool_call",
                upstream=upstream_id,
                tool=name,
                outcome="blocked",
                detail=reason,
                arguments_sha256=args_digest,
            )

        try:
            tool = await self.runtime.get_tool(upstream_id, name)
        except Exception as exc:
            logger.warning("Upstream tool inventory failed (%s)", type(exc).__name__)
            return self.audit_failure(
                event_type="tool_call",
                upstream=upstream_id,
                tool=name,
                outcome="blocked",
                detail="upstream tool inventory unavailable",
                arguments_sha256=args_digest,
            )
        if tool is None:
            return self.audit_failure(
                event_type="tool_call",
                upstream=upstream_id,
                tool=name,
                outcome="blocked",
                detail="tool is no longer available upstream",
                arguments_sha256=args_digest,
            )

        argument_size, scanner_issue = scan_arguments(arguments, self.config.max_arguments_bytes)
        if scanner_issue:
            return self.audit_failure(
                event_type="tool_call",
                upstream=upstream_id,
                tool=name,
                outcome="blocked",
                detail=f"security filter blocked the call: {scanner_issue}",
                arguments_sha256=args_digest,
            )
        schema_issue = validate_schema(arguments, tool.input_schema)
        if schema_issue:
            return self.audit_failure(
                event_type="tool_call",
                upstream=upstream_id,
                tool=name,
                outcome="blocked",
                detail=schema_issue,
                arguments_sha256=args_digest,
            )

        schema_status = self.audit.observe_tool_schema(upstream_id, name, tool.schema_sha256)
        if schema_status == "enrolled":
            self.audit.append_event(
                event_type="tool_schema",
                upstream=upstream_id,
                tool=name,
                outcome="enrolled",
                detail="first schema recorded under an allow rule",
            )
        if schema_status == "drift":
            self.audit.append_event(
                event_type="tool_schema",
                upstream=upstream_id,
                tool=name,
                outcome="quarantined",
                detail="schema changed; operator review required",
                arguments_sha256=args_digest,
            )
            return tool_result_error("tool schema changed and is blocked pending operator review")
        if schema_status not in {"approved", "enrolled"}:
            return tool_result_error("tool schema is not approved")

        # Re-evaluate immediately before the audit authorization and upstream call so
        # policy edits made during upstream validation take effect for this request.
        current_policy = self.policy()
        if current_policy is None:
            return self.audit_failure(
                event_type="tool_call",
                upstream=upstream_id,
                tool=name,
                outcome="blocked",
                detail="policy unavailable; request blocked",
                arguments_sha256=args_digest,
            )
        action, matched_rule, reason = current_policy.decide(
            upstream_id,
            name,
            arguments,
            base_directory=self._base_directory(upstream_id),
        )
        if action != "allow" or matched_rule is None:
            return self.audit_failure(
                event_type="tool_call",
                upstream=upstream_id,
                tool=name,
                outcome="blocked",
                detail=reason,
                arguments_sha256=args_digest,
            )

        # Record authorization before the side effect. A database failure here
        # prevents execution, so an unlogged call never reaches the upstream.
        self.audit.append_event(
            event_type="tool_call",
            upstream=upstream_id,
            tool=name,
            outcome="authorized",
            detail=f"rule={matched_rule.id}; action=allow; argument_bytes={argument_size}",
            arguments_sha256=args_digest,
        )
        try:
            result = await self.runtime.call_tool(upstream_id, name, arguments)
        except asyncio.CancelledError:
            self.audit.append_event(
                event_type="tool_result",
                upstream=upstream_id,
                tool=name,
                outcome="ambiguous_cancelled",
                detail="caller disconnected during upstream call; side effect status is uncertain",
                arguments_sha256=args_digest,
            )
            raise
        except Exception as exc:
            logger.warning("Upstream tool call failed (%s)", type(exc).__name__)
            self.audit.append_event(
                event_type="tool_result",
                upstream=upstream_id,
                tool=name,
                outcome="ambiguous_error",
                detail=f"upstream call failed ({type(exc).__name__}); side effect status is uncertain",
                arguments_sha256=args_digest,
            )
            return tool_result_error("upstream tool call failed; no retry was attempted")

        result_dump = result.model_dump(mode="json", by_alias=True, exclude_none=True)
        result_issue = scan_result(result_dump, self.config.max_result_bytes)
        if result_issue:
            self.audit.append_event(
                event_type="tool_result",
                upstream=upstream_id,
                tool=name,
                outcome="blocked",
                detail=result_issue,
                arguments_sha256=args_digest,
            )
            return tool_result_error(f"{result_issue}; result withheld from the agent")
        is_error = bool(getattr(result, "isError", getattr(result, "is_error", False)))
        self.audit.append_event(
            event_type="tool_result",
            upstream=upstream_id,
            tool=name,
            outcome="tool_error" if is_error else "returned",
            detail="result content withheld from audit log",
            arguments_sha256=args_digest,
        )
        return result


def build_gateway(
    config: GatewayConfig,
    policy_path: Path,
    audit: AuditLog,
    runtime_slot: RuntimeSlot,
    extra_routes: list[Route] | None = None,
) -> tuple[Starlette, GatewayService]:
    service = GatewayService(config, policy_path, audit, runtime_slot)

    @asynccontextmanager
    async def lifespan(_server: Server):
        runtime = Runtime(config)
        async with runtime.run():
            runtime_slot.current = runtime
            try:
                yield runtime
            finally:
                runtime_slot.current = None

    async def list_tools(
        _ctx: ServerRequestContext[Any, Any], _params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        return types.ListToolsResult(tools=await service.visible_tools())

    async def call_tool(
        ctx: ServerRequestContext[Any, Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        return await service.on_call_tool(ctx, params)

    mcp_server = Server(
        "agentfence",
        version="0.2.0",
        title="AgentFence Local MCP Gateway",
        description="Loopback-only MCP tool firewall with rule evaluation and audit controls.",
        lifespan=lifespan,
        on_list_tools=list_tools,
        on_call_tool=call_tool,
    )
    app = mcp_server.streamable_http_app(
        streamable_http_path="/mcp",
        host="127.0.0.1",
        max_request_body_size=config.max_arguments_bytes + 16384,
        max_sessions=16,
        custom_starlette_routes=extra_routes or [],
    )
    return app, service
