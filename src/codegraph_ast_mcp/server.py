#!/usr/bin/env python3
"""JSON-RPC 2.0 stdio MCP Server for Polyglot Tree-sitter Call-Graph & Context Compression."""

from __future__ import annotations

import json
import sys
from typing import Any

from codegraph_ast_mcp import __version__
from codegraph_ast_mcp.engine import (
    compute_blast_radius,
    find_callees,
    find_callers,
    surgical_ast_slice,
    sync_repository,
)

TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "codegraph_sync",
        "description": "Incrementally indexes a polyglot repository (Python, TS/JS, Vue, Go, PHP, C/C++) using native Tree-sitter + SQLite WAL.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "root_dir": {"type": "string", "default": "."},
                "force": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "codegraph_callers",
        "description": "Finds where a symbol or HTTP route is defined and every upstream caller, importer, subclass, or frontend fetch/axios consumer.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "symbol": {"type": "string"},
                "root_dir": {"type": "string", "default": "."},
                "limit": {"type": "integer", "default": 30},
            },
            "required": ["symbol"],
        },
    },
    {
        "name": "codegraph_callees",
        "description": "Finds all downstream functions, methods, or HTTP endpoints invoked inside a symbol.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "symbol": {"type": "string"},
                "root_dir": {"type": "string", "default": "."},
                "limit": {"type": "integer", "default": 40},
            },
            "required": ["symbol"],
        },
    },
    {
        "name": "codegraph_blast_radius",
        "description": "Computes multi-hop reverse BFS blast radius across backend functions, HTTP routes, and frontend Vue/TS components before refactoring.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "root_dir": {"type": "string", "default": "."},
                "depth": {"type": "integer", "default": 2},
            },
            "required": ["target"],
        },
    },
    {
        "name": "surgical_ast_slice",
        "description": "Returns only the exact AST symbol lines (start_line..end_line) instead of reading an entire file, cutting LLM token usage by 75-92%.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "symbol": {"type": "string"},
                "root_dir": {"type": "string", "default": "."},
            },
            "required": ["symbol"],
        },
    },
]

DISPATCH: dict[str, Any] = {
    "codegraph_sync": sync_repository,
    "codegraph_callers": find_callers,
    "codegraph_callees": find_callees,
    "codegraph_blast_radius": compute_blast_radius,
    "surgical_ast_slice": surgical_ast_slice,
}


def handle_rpc(req: dict[str, Any]) -> dict[str, Any] | None:
    method = req.get("method", "")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized" or req_id is None:
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "codegraph-ast-mcp", "version": __version__},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SCHEMA}}
    if method == "tools/call":
        tname = params.get("name", "")
        args = params.get("arguments") or {}
        try:
            if tname not in DISPATCH:
                raise ValueError(f"Unknown tool: {tname}")
            out = DISPATCH[tname](**args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False, indent=2)}]},
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": f"Error in {tname}: {exc}"}]},
            }
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> int:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            resp = handle_rpc(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
        except Exception as exc:  # noqa: BLE001
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
