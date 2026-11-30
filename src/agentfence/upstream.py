from __future__ import annotations

from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from typing import Any, AsyncIterator

from mcp import Client, StdioServerParameters, types

from .config import GatewayConfig, UpstreamConfig
from .security import sha256_json


@dataclass(frozen=True)
class ToolDescription:
    upstream: str
    name: str
    external_name: str
    description: str
    input_schema: dict[str, Any]
    schema_sha256: str
    raw_tool: Any


class Runtime:
    """Owns configured MCP STDIO child processes for one gateway lifespan."""

    def __init__(self, config: GatewayConfig):
        self.config = config
        self.clients: dict[str, Client] = {}
        self._tools: dict[tuple[str, str], ToolDescription] = {}

    @asynccontextmanager
    async def run(self) -> AsyncIterator[Runtime]:
        async with AsyncExitStack() as stack:
            for upstream in self.config.upstreams:
                client = Client(self._parameters(upstream), read_timeout_seconds=60)
                await stack.enter_async_context(client)
                self.clients[upstream.id] = client
            try:
                yield self
            finally:
                self.clients.clear()
                self._tools.clear()

    @staticmethod
    def _parameters(upstream: UpstreamConfig) -> StdioServerParameters:
        return StdioServerParameters(
            command=upstream.command,
            args=upstream.args,
            env=upstream.env or None,
            cwd=upstream.cwd,
        )

    async def list_upstream_tools(self, upstream_id: str) -> list[ToolDescription]:
        client = self.clients.get(upstream_id)
        if client is None:
            raise RuntimeError("configured MCP upstream is unavailable")
        tools: list[Any] = []
        cursor: str | None = None
        for _ in range(20):
            # Use the underlying session call so every request gets a fresh inventory;
            # the high-level Client convenience method may serve a cached tool list.
            result = await client.session.list_tools(params=types.PaginatedRequestParams(cursor=cursor))
            tools.extend(result.tools)
            cursor = getattr(result, "next_cursor", None) or getattr(result, "nextCursor", None)
            if not cursor:
                break
        else:
            raise RuntimeError("upstream tool catalog has too many pages")
        if len(tools) > 128:
            raise RuntimeError("upstream publishes more than the 128-tool MVP limit")

        descriptions: list[ToolDescription] = []
        seen: set[str] = set()
        for tool in tools:
            name = getattr(tool, "name", None)
            if not isinstance(name, str) or not name or name in seen:
                continue
            seen.add(name)
            dump = tool.model_dump(mode="json", by_alias=True, exclude_none=True)
            schema = dump.get("inputSchema", dump.get("input_schema"))
            if not isinstance(schema, dict):
                # MCP tools must declare an input schema. Do not invent an empty
                # schema for a malformed upstream response.
                continue
            external_name = f"{upstream_id}__{name}"
            if len(external_name) > 128:
                continue
            description = getattr(tool, "description", None) or getattr(tool, "title", None) or ""
            description = str(description)[:4000]
            contract_digest = sha256_json(
                {"name": name, "description": description, "inputSchema": schema}
            )
            info = ToolDescription(
                upstream=upstream_id,
                name=name,
                external_name=external_name,
                description=description,
                input_schema=schema,
                schema_sha256=contract_digest,
                raw_tool=tool,
            )
            descriptions.append(info)
            self._tools[(upstream_id, name)] = info
        return descriptions

    async def get_tool(self, upstream_id: str, name: str) -> ToolDescription | None:
        for tool in await self.list_upstream_tools(upstream_id):
            if tool.name == name:
                return tool
        return None

    async def call_tool(self, upstream_id: str, name: str, arguments: dict[str, Any]) -> Any:
        client = self.clients.get(upstream_id)
        if client is None:
            raise RuntimeError("configured MCP upstream is unavailable")
        return await client.call_tool(name, arguments, read_timeout_seconds=60)

    def upstream_config(self, upstream_id: str) -> UpstreamConfig | None:
        return next((item for item in self.config.upstreams if item.id == upstream_id), None)
