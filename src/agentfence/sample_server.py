from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Any

from mcp import types
from mcp.server import Server, ServerRequestContext
from mcp.server.stdio import stdio_server

NOTES = Path("data/demo-notes")
NAME_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,48}")


async def list_tools(
    _ctx: ServerRequestContext[Any, Any], _params: types.PaginatedRequestParams | None
) -> types.ListToolsResult:
    return types.ListToolsResult(
        tools=[
            types.Tool.model_validate(
                {
                    "name": "echo",
                    "description": "Return a short message for trying the gateway.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"message": {"type": "string", "maxLength": 500}},
                        "required": ["message"],
                        "additionalProperties": False,
                    },
                }
            ),
            types.Tool.model_validate(
                {
                    "name": "write_note",
                    "description": "Create or replace a note in the demo notes folder.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "name": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,48}$"},
                            "text": {"type": "string", "maxLength": 4000},
                        },
                        "required": ["name", "text"],
                        "additionalProperties": False,
                    },
                }
            ),
            types.Tool.model_validate(
                {
                    "name": "delete_note",
                    "description": "Delete a note from the demo notes folder.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"name": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,48}$"}},
                        "required": ["name"],
                        "additionalProperties": False,
                    },
                }
            ),
        ]
    )


async def call_tool(
    _ctx: ServerRequestContext[Any, Any], params: types.CallToolRequestParams
) -> types.CallToolResult:
    arguments = params.arguments or {}
    if params.name == "echo":
        message = arguments.get("message", "")
        return types.CallToolResult.model_validate(
            {"content": [{"type": "text", "text": str(message)}], "isError": False}
        )
    if params.name == "write_note":
        name = str(arguments.get("name", ""))
        text = str(arguments.get("text", ""))
        if not NAME_PATTERN.fullmatch(name):
            return types.CallToolResult.model_validate(
                {"content": [{"type": "text", "text": "Invalid note name."}], "isError": True}
            )
        NOTES.mkdir(parents=True, exist_ok=True)
        (NOTES / f"{name}.txt").write_text(text, encoding="utf-8")
        return types.CallToolResult.model_validate(
            {"content": [{"type": "text", "text": f"Saved demo note {name}.txt"}], "isError": False}
        )
    if params.name == "delete_note":
        name = str(arguments.get("name", ""))
        if not NAME_PATTERN.fullmatch(name):
            return types.CallToolResult.model_validate(
                {"content": [{"type": "text", "text": "Invalid note name."}], "isError": True}
            )
        path = NOTES / f"{name}.txt"
        try:
            path.unlink()
        except FileNotFoundError:
            return types.CallToolResult.model_validate(
                {"content": [{"type": "text", "text": "Note not found."}], "isError": True}
            )
        return types.CallToolResult.model_validate(
            {"content": [{"type": "text", "text": f"Deleted demo note {name}.txt"}], "isError": False}
        )
    return types.CallToolResult.model_validate(
        {"content": [{"type": "text", "text": "Unknown tool."}], "isError": True}
    )


server = Server("agentfence-demo-upstream", version="0.1.0", on_list_tools=list_tools, on_call_tool=call_tool)


async def main() -> None:
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
