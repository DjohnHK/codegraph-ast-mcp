from __future__ import annotations

import json
from pathlib import Path

from codegraph_ast_mcp.engine import (
    compute_blast_radius,
    find_callers,
    surgical_ast_slice,
    sync_repository,
)
from codegraph_ast_mcp.server import handle_rpc


def test_polyglot_callgraph_and_cross_stack_routes(tmp_path: Path) -> None:
    repo = tmp_path / "sample_app"
    (repo / "backend").mkdir(parents=True)
    (repo / "frontend").mkdir(parents=True)
    db_file = tmp_path / "test_cg.db"

    (repo / "backend" / "billing.py").write_text(
        """# Padding header
def compute_invoice_tax(subtotal: float) -> float:
    return round(subtotal * 0.12, 2)

@router.post("/api/invoices/checkout")
def checkout_invoice(payload: dict) -> dict:
    tax = compute_invoice_tax(payload["amount"])
    return {"total": payload["amount"] + tax}
""" + ("\n# extra line" * 40),
        encoding="utf-8",
    )

    (repo / "frontend" / "CheckoutPanel.vue").write_text(
        """<template><div>Checkout</div></template>
<script lang="ts">
export async function submitOrder(amount: number) {
  return await axios.post("/api/invoices/checkout", { amount });
}
</script>
""",
        encoding="utf-8",
    )

    sync_res = sync_repository(str(repo), db_path=str(db_file))
    assert sync_res["ok"] is True
    assert sync_res["files_total"] == 2
    assert sync_res["symbols_total"] >= 4

    callers = find_callers("compute_invoice_tax", str(repo), db_path=str(db_file))
    assert callers["callers_count"] == 1
    assert callers["callers"][0]["caller_symbol"] == "checkout_invoice"

    blast = compute_blast_radius("compute_invoice_tax", str(repo), depth=3, db_path=str(db_file))
    assert "/api/invoices/checkout/" in blast["http_routes"]
    assert blast["summary"]["files_impacted"] == 2

    sliced = surgical_ast_slice("compute_invoice_tax", str(repo), db_path=str(db_file))
    assert sliced["ok"] is True
    assert "subtotal * 0.12" in sliced["code"]
    assert sliced["token_savings_pct"] > 80.0


def test_mcp_rpc_tools_list() -> None:
    resp = handle_rpc({"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}})
    assert resp is not None
    names = {t["name"] for t in resp["result"]["tools"]}
    assert names == {
        "codegraph_sync",
        "codegraph_callers",
        "codegraph_callees",
        "codegraph_blast_radius",
        "surgical_ast_slice",
    }
    init_resp = handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp is not None
    assert json.loads(json.dumps(init_resp))["result"]["serverInfo"]["name"] == "codegraph-ast-mcp"
