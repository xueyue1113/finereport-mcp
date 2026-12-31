"""Offline deterministic unit + ASGI security tests for finereport-mcp.

Runs completely offline with NO FineReport 8075 instance required.
Uses an isolated temporary SQLite database and Fernet encryption key.
"""
import asyncio
import atexit
import io
import json
import os
import shutil
import sqlite3
import tempfile
from typing import Any, Dict


from cryptography.fernet import Fernet


_TMP_DIR = tempfile.mkdtemp(prefix="finereport_mcp_unit_")
_TMP_DB = os.path.join(_TMP_DIR, "test_gateway.db")
_TMP_KEY = Fernet.generate_key().decode("ascii")


os.environ["DB_PATH"] = _TMP_DB
os.environ["TOKEN_ENCRYPTION_KEY"] = _TMP_KEY
os.environ["DEFAULT_FR_BASE_URL"] = "http://mock-fr:8075/webroot/decision"
os.environ["BOOTSTRAP_ADMIN_USERS"] = "admin"


def _cleanup_tmp() -> None:
    shutil.rmtree(_TMP_DIR, ignore_errors=True)


atexit.register(_cleanup_tmp)


import httpx
from openpyxl import Workbook


from finereport_mcp import main as gw_main
from finereport_mcp import pipeline
from finereport_mcp.crypto import hash_token
from finereport_mcp.parser import build_column_profiles, parse_excel_datasets
from finereport_mcp.sanitizer import DEFAULT_MASK_RULES, mask_rows_by_rules


MCP_ACCEPT = "application/json, text/event-stream"


def _parse_mcp_response(resp: httpx.Response) -> Dict[str, Any]:
    ct = resp.headers.get("content-type", "")
    text = resp.text.strip()
    if "text/event-stream" in ct or text.startswith("event:") or text.startswith("data:"):
        data_lines = [line[5:].strip() for line in resp.text.splitlines() if line.startswith("data:")]
        for raw in reversed(data_lines):
            if raw:
                return json.loads(raw)
        raise AssertionError(f"Empty SSE response from /mcp: {resp.text!r}")
    return resp.json()


def _make_cpt_xlsx_bytes() -> bytes:
    """Create a realistic multi-header CPT Excel workbook with margin col, %, total row, and notes."""
    wb = Workbook()
    ws = wb.active
    ws.title = "经营总览"

    ws.cell(row=1, column=2, value="2026年区域经营分析表")
    ws.merge_cells(start_row=1, start_column=2, end_row=1, end_column=6)

    ws.cell(row=2, column=2, value="区域")
    ws.merge_cells(start_row=2, start_column=2, end_row=3, end_column=2)

    ws.cell(row=2, column=3, value="华东业绩")
    ws.merge_cells(start_row=2, start_column=3, end_row=2, end_column=5)
    ws.cell(row=3, column=3, value="销售额")
    ws.cell(row=3, column=4, value="成本")
    ws.cell(row=3, column=5, value="达成率")

    ws.cell(row=2, column=6, value="客户手机")
    ws.merge_cells(start_row=2, start_column=6, end_row=3, end_column=6)

    ws.cell(row=4, column=2, value="上海")
    ws.cell(row=4, column=3, value=100)
    ws.cell(row=4, column=4, value=40)
    c_pct1 = ws.cell(row=4, column=5, value=0.855)
    c_pct1.number_format = "0.0%"
    ws.cell(row=4, column=6, value="13812345678")

    ws.cell(row=5, column=2, value="杭州")
    ws.cell(row=5, column=3, value=200)
    ws.cell(row=5, column=4, value=80)
    c_pct2 = ws.cell(row=5, column=5, value=0.92)
    c_pct2.number_format = "0.0%"
    ws.cell(row=5, column=6, value="13987654321")

    ws.cell(row=6, column=2, value="合计")
    ws.cell(row=6, column=3, value=300)
    ws.cell(row=6, column=4, value=120)
    c_pct3 = ws.cell(row=6, column=5, value=0.89)
    c_pct3.number_format = "0.0%"
    ws.cell(row=6, column=6, value="")

    ws.cell(row=8, column=2, value="注：数据统计口径为含税金额。")
    ws.cell(row=9, column=2, value="注：数据统计口径为含税金额。")

    ws2 = wb.create_sheet(title="基础信息")
    ws2.cell(row=1, column=1, value="单据编号")
    ws2.cell(row=1, column=2, value="SO-2026-001")
    ws2.cell(row=1, column=3, value="单据日期")
    ws2.cell(row=1, column=4, value="2026-04-01")
    ws2.cell(row=2, column=1, value="部门")
    ws2.cell(row=2, column=2, value="数据中台")
    ws2.cell(row=2, column=3, value="金额")
    ws2.cell(row=2, column=4, value=12800)

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def test_1_zero_plaintext_security() -> None:
    print("=== [1/6] Zero-Plaintext Security (SHA-256 + Fernet) ===")
    db = gw_main.db
    raw_gw_token = "frmcp_unit_raw_gateway_secret_value_XYZ"
    raw_fr_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.SUPER_SECRET_FR_JWT"

    saved = db.save_token(
        raw_gw_token,
        {
            "user_id": "alice",
            "user_name": "Alice",
            "dept_id": "eng",
            "roles": ["user"],
            "is_admin": False,
        },
        server_id="default",
        ttl_hours=24,
        fr_auth_token=raw_fr_jwt,
    )
    assert saved["server_id"] == "default"

    raw_open_secret = "FR_OPEN_PLATFORM_TOP_SECRET_999"
    srv = db.upsert_server({
        "id": "sec-test",
        "name": "Secure FR",
        "base_url": "http://mock-fr-2:8075/webroot/decision",
        "open_client_id": "cid_123",
        "open_secret": raw_open_secret,
    })
    assert srv["has_open_secret"] is True
    assert "open_secret" not in srv
    assert "open_secret_enc" not in srv

    conn = sqlite3.connect(_TMP_DB)
    try:
        tok_row = conn.execute(
            "SELECT token_hash, fr_auth_token_enc FROM mcp_tokens WHERE user_id = ?",
            ("alice",),
        ).fetchone()
        assert tok_row is not None
        assert tok_row[0] == hash_token(raw_gw_token), "token_hash must be SHA-256 digest"
        assert tok_row[1].startswith("enc:"), "fr_auth_token_enc must be Fernet encrypted"

        srv_row = conn.execute(
            "SELECT open_secret_enc FROM fr_servers WHERE id = ?",
            ("sec-test",),
        ).fetchone()
        assert srv_row is not None
        assert srv_row[0].startswith("enc:"), "open_secret_enc must be Fernet encrypted"

        all_dump = "\n".join(conn.iterdump())
        assert raw_gw_token not in all_dump, "Raw gateway token leaked in SQLite!"
        assert raw_fr_jwt not in all_dump, "Raw FR JWT leaked in SQLite!"
        assert raw_open_secret not in all_dump, "Raw open_secret leaked in SQLite!"
    finally:
        conn.close()

    got = db.get_token(raw_gw_token)
    assert got is not None and got["fr_auth_token"] == raw_fr_jwt

    db.delete_server("sec-test")
    print("PASS: Zero-plaintext verified for tokens & fr_servers.open_secret_enc")


def test_2_cpt_structuring_and_post_masking() -> None:
    print("=== [2/6] CPT Structuring Engine & Post-Masking Anti-Leak ===")
    raw_bytes = _make_cpt_xlsx_bytes()
    datasets, first_title = parse_excel_datasets(raw_bytes, fallback_name="经营分析")
    assert "2026年区域经营分析表" in first_title, f"Unexpected title: {first_title!r}"
    assert len(datasets) >= 1, f"Expected datasets, got {datasets}"

    ds0 = datasets[0]
    cols = ds0["columns"]

    assert len(cols) == 5, f"Expected 5 columns after stripping empty margin, got {cols}"
    assert "区域" in cols[0], cols
    assert any("华东业绩 / 销售额" == c for c in cols), f"Expected compound header '华东业绩 / 销售额', got {cols}"
    assert any("华东业绩 / 成本" == c for c in cols), f"Expected compound header '华东业绩 / 成本', got {cols}"
    assert any("华东业绩 / 达成率" == c for c in cols), f"Expected compound header '华东业绩 / 达成率', got {cols}"

    pct_col = "华东业绩 / 达成率"
    assert "%" in str(ds0["rows"][0][pct_col]), f"Expected percentage format, got {ds0['rows'][0][pct_col]!r}"

    assert ds0.get("total_row_indices") == [2], f"Expected total row at index 2, got {ds0.get('total_row_indices')}"

    profiles = ds0.get("column_profiles") or {}
    rev_col = "华东业绩 / 销售额"
    assert rev_col in profiles and profiles[rev_col]["sum"] == 300, f"Bad revenue profile: {profiles}"

    notes = ds0.get("notes") or []
    matching_notes = [n for n in notes if "含税金额" in n]
    assert len(matching_notes) == 1, f"Expected deduplicated note, got {notes}"

    if len(datasets) >= 2:
        kv = datasets[1].get("key_values") or {}
        assert kv.get("单据编号") == "SO-2026-001" and kv.get("单据日期") == "2026-04-01", f"Bad form KV: {kv}"

    masked = mask_rows_by_rules(
        [{"secret_margin": 42, "revenue": 100, "phone": "13812345678"}],
        [{"enabled": True, "name": "利润率", "keywords": ["secret_margin"], "mode": "full"}],
        inline=True,
    )
    assert masked[0]["secret_margin"] != 42 and "*" in str(masked[0]["secret_margin"]), masked
    assert masked[0]["revenue"] == 100, masked
    assert "*" in str(masked[0]["phone"]), masked

    orig_fetch = pipeline.fetch_user_reports
    orig_query = pipeline.query_report_live

    async def _fake_fetch(*_args, **_kwargs):
        return [{
            "entry_id": "cpt-unit-1",
            "name": "经营分析",
            "folder": "财务",
            "report_type": "cpt",
            "path": "demo/unit.cpt",
            "query_mode": "excel_export",
        }]

    async def _fake_query(*_args, **_kwargs):
        return {
            "report_title": "2026年区域经营分析表",
            "query_mode": "excel_export",
            "source": "unit_mock",
            "datasets": datasets,
        }

    pipeline.fetch_user_reports = _fake_fetch
    pipeline.query_report_live = _fake_query
    pipeline._tree_cache.clear()
    pipeline._query_cache.clear()

    orig_mask_st2 = {k: gw_main.db.get_settings().get(k) for k in ("field_mask_enabled", "mask_field_rules", "param_probe_fail_closed_enabled")}
    cost_rule = {"enabled": True, "name": "成本规则", "keywords": ["成本"], "mode": "full"}
    try:
        gw_main.db.update_settings({"field_mask_enabled": True, "param_probe_fail_closed_enabled": False, "mask_field_rules": list(DEFAULT_MASK_RULES) + [cost_rule]})
        tok_info = gw_main.db.get_token("frmcp_unit_raw_gateway_secret_value_XYZ")
        res = asyncio.run(pipeline.execute_secure_query(tok_info, "cpt-unit-1", {}, channel="REST"))
        res_ds = res["datasets"][0]
        res_profiles = res_ds.get("column_profiles") or {}
        cost_prof = res_profiles.get("华东业绩 / 成本") or {}
        assert cost_prof.get("kind") != "numeric" and "sum" not in cost_prof, f"Masked cost column leaked numeric profile: {res_profiles}"
        assert res_profiles["华东业绩 / 销售额"]["sum"] == 300, res_profiles

        assert "*" in str(res_ds["rows"][0]["华东业绩 / 成本"]), res_ds["rows"][0]
        assert "*" in str(res_ds["rows"][0]["客户手机"]), res_ds["rows"][0]

        rev_rule = {"enabled": True, "name": "销售额规则", "keywords": ["销售额"], "mode": "full"}
        gw_main.db.update_settings({"mask_field_rules": list(DEFAULT_MASK_RULES) + [cost_rule, rev_rule]})
        pipeline._query_cache.clear()
        res2 = asyncio.run(pipeline.execute_secure_query(tok_info, "cpt-unit-1", {}, channel="REST"))
        res2_profiles = res2["datasets"][0].get("column_profiles") or {}
        rev2_prof = res2_profiles.get("华东业绩 / 销售额") or {}
        assert rev2_prof.get("kind") != "numeric" and "sum" not in rev2_prof, f"Rule masked column leaked numeric profile: {res2_profiles}"
    finally:
        pipeline.fetch_user_reports = orig_fetch
        pipeline.query_report_live = orig_query
        gw_main.db.update_settings(orig_mask_st2)
        pipeline._tree_cache.clear()
        pipeline._query_cache.clear()

    print("PASS: CPT multi-headers, %, margin strip, total-row tag, form KV, note dedup & post-masking anti-leak")


async def _run_asgi_tests() -> None:
    db = gw_main.db
    admin_tok = "frmcp_unit_admin_token"
    user_tok = "frmcp_unit_user_token"
    db.save_token(
        admin_tok,
        {"user_id": "admin", "user_name": "Admin", "roles": ["admin"], "is_admin": True, "admin_source": "allowlist"},
        server_id="default",
        ttl_hours=24,
        fr_auth_token="fr_jwt_admin",
    )
    db.save_token(
        user_tok,
        {"user_id": "bob", "user_name": "Bob", "roles": ["user"], "is_admin": False, "admin_source": "none"},
        server_id="default",
        ttl_hours=24,
        fr_auth_token="fr_jwt_bob",
    )
    adm_hdr = {"Authorization": f"Bearer {admin_tok}"}
    usr_hdr = {"Authorization": f"Bearer {user_tok}"}

    transport = httpx.ASGITransport(app=gw_main.app)
    async with gw_main.mcp_server.session_manager.run():
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            print("=== [3/6] Multi-FR Server Admin CRUD & RBAC ===")
            for method, path, kwargs in [
                ("GET", "/api/admin/servers", {}),
                ("POST", "/api/admin/servers", {"json": {"name": "X", "base_url": "http://x/webroot/decision"}}),
                ("DELETE", "/api/admin/servers/default", {}),
                ("GET", "/api/settings", {}),
                ("POST", "/api/settings", {"json": {"rate_limit_per_min": 99}}),
                ("GET", "/api/dashboard/stats", {}),
                ("GET", "/api/audit/logs", {}),
                ("GET", "/api/audit/export", {}),
            ]:
                r = await client.request(method, path, headers=usr_hdr, **kwargs)
                assert r.status_code == 403, f"Expected 403 for non-admin on {method} {path}, got {r.status_code}"

            r_del_last = await client.delete("/api/admin/servers/default", headers=adm_hdr)
            assert r_del_last.status_code == 400, f"Expected 400 deleting last enabled server, got {r_del_last.status_code}"

            r_create = await client.post(
                "/api/admin/servers",
                headers=adm_hdr,
                json={
                    "id": "bi-prod",
                    "name": "BI Prod",
                    "base_url": "http://bi-prod:8075/webroot/decision",
                    "open_secret": "TOP_SECRET_API_KEY",
                    "enabled": True,
                },
            )
            assert r_create.status_code == 200, r_create.text
            r_list = await client.get("/api/admin/servers", headers=adm_hdr)
            assert r_list.status_code == 200
            servers = r_list.json()
            bi = next((s for s in servers if s["id"] == "bi-prod"), None)
            assert bi is not None and bi["has_open_secret"] is True
            assert "open_secret" not in bi and "open_secret_enc" not in bi
            assert "TOP_SECRET_API_KEY" not in r_list.text

            r_upd = await client.post(
                "/api/admin/servers",
                headers=adm_hdr,
                json={"id": "bi-prod", "name": "BI Prod Renamed", "base_url": "http://bi-prod:8075/webroot/decision"},
            )
            assert r_upd.status_code == 200 and r_upd.json()["name"] == "BI Prod Renamed"
            r_del = await client.delete("/api/admin/servers/bi-prod", headers=adm_hdr)
            assert r_del.status_code == 200 and r_del.json()["deleted"] is True

            r_set = await client.post(
                "/api/settings",
                headers=adm_hdr,
                json={
                    "mask_field_rules": [{"enabled": True, "name": "薪资规则", "keywords": ["salary", "secret_col"], "mode": "full"}],
                    "rate_limit_per_min": 55,
                    "sync_fr_admin": True,
                    "admin_users": ["admin", "super_ops"],
                    "public_base_url": "https://mcp.example.com",
                },
            )
            assert r_set.status_code == 200
            s_json = r_set.json()
            assert s_json["rate_limit_per_min"] == 55
            assert s_json["public_base_url"] == "https://mcp.example.com"
            assert s_json["mask_field_rules"][0]["keywords"] == ["salary", "secret_col"]
            assert "custom_mask_keywords" not in s_json
            assert "super_ops" in s_json["admin_users"]
            print("PASS: RBAC 403, server CRUD, secret masking, last-server guard & hot-apply settings")

            print("=== [4/6] FineReport Native Admin Auto-Sync & Token Exchange ===")
            orig_verify = gw_main.verify_fr_token
            orig_detect = gw_main.detect_fr_admin

            async def _fake_verify(_base_url: str, tok: str):
                if tok == "tok_native_admin":
                    return {"user_id": "fr_boss", "user_name": "FR Boss", "fr_auth_token": tok, "reports": [{"entry_id": "r1"}]}
                return {"user_id": "fr_staff", "user_name": "FR Staff", "fr_auth_token": tok, "reports": []}

            async def _fake_detect(_base_url: str, tok: str, _paths=None):
                return tok == "tok_native_admin"

            gw_main.verify_fr_token = _fake_verify
            gw_main.detect_fr_admin = _fake_detect
            try:
                r_adm_ex = await client.post("/api/token/exchange", json={"fr_auth_token": "tok_native_admin"})
                assert r_adm_ex.status_code == 200, r_adm_ex.text
                ex_adm = r_adm_ex.json()
                assert ex_adm["user"]["is_admin"] is True and ex_adm["user"]["admin_source"] in ("fr_admin", "fr_native"), ex_adm

                r_usr_ex = await client.post("/api/token/exchange", json={"fr_auth_token": "tok_staff"})
                assert r_usr_ex.status_code == 200, r_usr_ex.text
                ex_usr = r_usr_ex.json()
                assert ex_usr["user"]["is_admin"] is False, ex_usr
            finally:
                gw_main.verify_fr_token = orig_verify
                gw_main.detect_fr_admin = orig_detect
            print("PASS: Native FR admin auto-synced (is_admin=True, admin_source='fr_native') & non-admin blocked")

            print("=== [5/6] MCP Protocol (4 Tools + Resource Template + Prompt + 401) ===")
            r_unauth = await client.post(
                "/mcp",
                headers={"Accept": MCP_ACCEPT, "Content-Type": "application/json"},
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
            )
            assert r_unauth.status_code == 401, f"Expected 401 on unauthenticated /mcp, got {r_unauth.status_code}"

            mcp_hdr = {
                "Authorization": f"Bearer {admin_tok}",
                "Accept": MCP_ACCEPT,
                "Content-Type": "application/json",
            }
            r_init = await client.post(
                "/mcp",
                headers=mcp_hdr,
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "unit", "version": "1.0.0"}}},
            )
            assert r_init.status_code == 200, r_init.text
            if r_init.headers.get("mcp-session-id"):
                mcp_hdr["mcp-session-id"] = r_init.headers["mcp-session-id"]

            r_tools = await client.post("/mcp", headers=mcp_hdr, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            assert r_tools.status_code == 200
            tool_names = [t["name"] for t in _parse_mcp_response(r_tools)["result"]["tools"]]
            assert tool_names == ["whoami", "list_my_reports", "ask_report", "inspect_report_params", "query_report", "analyze_report", "export_report"], f"Unexpected tools: {tool_names}"

            r_tpl = await client.post("/mcp", headers=mcp_hdr, json={"jsonrpc": "2.0", "id": 3, "method": "resources/templates/list", "params": {}})
            assert r_tpl.status_code == 200
            templates = _parse_mcp_response(r_tpl)["result"]["resourceTemplates"]
            assert any(t.get("uriTemplate") == "fr://reports/{entry_id}" for t in templates), templates

            r_prm = await client.post("/mcp", headers=mcp_hdr, json={"jsonrpc": "2.0", "id": 4, "method": "prompts/list", "params": {}})
            assert r_prm.status_code == 200
            prompts = _parse_mcp_response(r_prm)["result"]["prompts"]
            assert any(p.get("name") == "analyze_finereport" for p in prompts), prompts
            print("PASS: Unauth /mcp=401, 4 tools, fr://reports/{entry_id}, analyze_finereport")

            print("=== [6/6] Native Toolbar Audit Hook + Audit CSV Export + Fail-Closed 503 ===")

            class _FakeProxyClient:
                async def request(self, method: str, url: str, headers=None, content=None):
                    return httpx.Response(
                        status_code=200,
                        content=b"PK\x03\x04mock_excel",
                        headers={"content-type": "application/octet-stream", "content-disposition": "attachment; filename=demo.xlsx"},
                    )

            orig_proxy = gw_main._proxy_client
            gw_main._proxy_client = _FakeProxyClient()
            try:
                r_exp = await client.get("/webroot/decision/view/report?op=export&format=excel&viewlet=demo.cpt", headers=usr_hdr)
                assert r_exp.status_code == 200, r_exp.text
                logs_exp = db.query_audit_logs(channel="WEB_EXPORT", action="fr_toolbar_export", limit=5)
                assert any(l["user_id"] == "bob" for l in logs_exp), f"Missing WEB_EXPORT audit: {logs_exp}"

                r_wr = await client.post("/webroot/decision/view/report?op=fr_write&cmd=submit_w_report&viewlet=write.cpt", headers=usr_hdr)
                assert r_wr.status_code == 200, r_wr.text
                logs_wr = db.query_audit_logs(channel="WEB_WRITE", action="fr_write_submit", limit=5)
                assert any(l["user_id"] == "bob" for l in logs_wr), f"Missing WEB_WRITE audit: {logs_wr}"

                db.update_settings({"audit_queue_healthy": False, "fail_closed_enabled": True})
                r_fc = await client.get("/webroot/decision/view/report?op=export&format=excel&viewlet=demo.cpt", headers=usr_hdr)
                assert r_fc.status_code == 503, f"Expected Fail-Closed 503, got {r_fc.status_code}"
                db.update_settings({"audit_queue_healthy": True})
            finally:
                gw_main._proxy_client = orig_proxy

            r_csv_usr = await client.get("/api/audit/export", headers=usr_hdr)
            assert r_csv_usr.status_code == 403
            r_csv_adm = await client.get("/api/audit/export", headers=adm_hdr)
            assert r_csv_adm.status_code == 200
            assert r_csv_adm.content.startswith(b"\xef\xbb\xbf"), "Audit CSV missing UTF-8 BOM"
            csv_text = r_csv_adm.content.decode("utf-8-sig")
            assert "fr_toolbar_export" in csv_text and "fr_write_submit" in csv_text, csv_text[:400]
            print("PASS: Toolbar export/write audits, Fail-Closed 503 & Audit CSV UTF-8 BOM export")

            await test_dual_layer_page_audit(client, db, gw_main, adm_hdr, usr_hdr, user_tok)


async def test_dual_layer_page_audit(client, db, gw_main, adm_hdr, usr_hdr, user_tok) -> None:
    print("=== [7/7] Dual-Layer Page Behavioral Audit (WEB_ACTION + WEB_QUERY) ===")

    r_wm = await client.get("/api/v1/watermark-config", headers=usr_hdr)
    assert r_wm.status_code == 200, r_wm.text
    assert r_wm.json().get("client_behavior_audit_enabled") is True, r_wm.json()

    r_tamper = await client.post(
        "/api/v1/audit/client-event",
        headers=usr_hdr,
        json={"event_type": "watermark_tamper", "target": "r1", "report_name": "销售日报", "source": "portal", "meta": {"reason": "removed"}},
    )
    assert r_tamper.status_code == 200 and r_tamper.json()["recorded"] is True, r_tamper.text
    logs_t = db.query_audit_logs(channel="WEB_ACTION", action="watermark_tamper", limit=5)
    assert any(l["user_id"] == "bob" and l["risk_level"] == "HIGH" for l in logs_t), logs_t

    secret_copied = "SUPER_SECRET_CLIPBOARD_TEXT_12345"
    r_copy = await client.post(
        "/api/v1/audit/client-event",
        headers=usr_hdr,
        json={
            "event_type": "copy",
            "target": "r1",
            "report_name": "销售日报",
            "source": "iframe",
            "meta": {"char_count": len(secret_copied), "text": secret_copied, "content": secret_copied, "clipboard": secret_copied, "raw": secret_copied},
        },
    )
    assert r_copy.status_code == 200 and r_copy.json()["recorded"] is True, r_copy.text
    logs_c = db.query_audit_logs(channel="WEB_ACTION", action="copy", limit=5)
    assert any(l["user_id"] == "bob" and l["risk_level"] == "WARN" for l in logs_c), logs_c
    assert all(secret_copied not in str(l.get("raw_params", "")) and secret_copied not in str(l.get("detail", "")) for l in logs_c), logs_c

    r_shot = await client.post(
        "/api/v1/audit/client-event",
        headers=usr_hdr,
        json={"event_type": "screenshot_suspect", "target": "r1", "source": "portal", "meta": {"shortcut": "PrintScreen"}},
    )
    assert r_shot.status_code == 200 and r_shot.json()["recorded"] is True, r_shot.text
    logs_s = db.query_audit_logs(channel="WEB_ACTION", action="screenshot_suspect", limit=5)
    assert any(l["user_id"] == "bob" and l["risk_level"] == "WARN" for l in logs_s), logs_s

    client.cookies.clear()
    r_prt = await client.post(
        "/api/v1/audit/client-event",
        cookies={"fr_gw_session": user_tok},
        json={"event_type": "browser_print", "target": "r1", "source": "portal", "meta": {"shortcut": "Ctrl/Cmd+P"}},
    )
    assert r_prt.status_code == 200 and r_prt.json()["recorded"] is True, r_prt.text
    logs_p = db.query_audit_logs(channel="WEB_ACTION", action="browser_print", limit=5)
    assert any(l["user_id"] == "bob" and l["risk_level"] == "WARN" for l in logs_p), logs_p

    r_dw = await client.post(
        "/api/v1/audit/client-event",
        headers=usr_hdr,
        json={"event_type": "dwell", "target": "r1", "report_name": "销售日报", "meta": {"duration_sec": 42}},
    )
    assert r_dw.status_code == 200 and r_dw.json()["recorded"] is True, r_dw.text
    logs_d = db.query_audit_logs(channel="WEB_ACTION", action="report_dwell", limit=5)
    assert any(l["user_id"] == "bob" and l["risk_level"] == "NORMAL" and l["latency_ms"] == 42000 for l in logs_d), logs_d

    r_bad = await client.post(
        "/api/v1/audit/client-event",
        headers=usr_hdr,
        json={"event_type": "evil_unknown"},
    )
    assert r_bad.status_code == 400, r_bad.text

    db.update_settings({"client_behavior_audit_enabled": False})
    try:
        r_dis = await client.post(
            "/api/v1/audit/client-event",
            headers=usr_hdr,
            json={"event_type": "copy", "meta": {"char_count": 5}},
        )
        assert r_dis.status_code == 200 and r_dis.json() == {"recorded": False, "reason": "disabled"}, r_dis.text
    finally:
        db.update_settings({"client_behavior_audit_enabled": True})

    class _FakeQueryProxyClient:
        async def request(self, method: str, url: str, headers=None, content=None):
            return httpx.Response(status_code=200, content=b"{}", headers={"content-type": "application/json"})

    orig_proxy = gw_main._proxy_client
    gw_main._proxy_client = _FakeQueryProxyClient()
    try:
        r_param = await client.post(
            "/webroot/decision/view/report?op=fr_dialog&cmd=parameters_d&viewlet=demo.cpt",
            headers={**usr_hdr, "content-type": "application/x-www-form-urlencoded"},
            content=b"region=East&password=should_strip",
        )
        assert r_param.status_code == 200, r_param.text
        logs_pq = db.query_audit_logs(channel="WEB_QUERY", action="fr_param_query", limit=5)
        assert any(l["user_id"] == "bob" and "should_strip" not in str(l.get("raw_params", "")) for l in logs_pq), logs_pq

        r_page = await client.get(
            "/webroot/decision/view/report?op=view&cmd=page_content&pn=2&viewlet=demo.cpt",
            headers=usr_hdr,
        )
        assert r_page.status_code == 200, r_page.text
        logs_pg = db.query_audit_logs(channel="WEB_QUERY", action="fr_page_nav", limit=5)
        assert any(l["user_id"] == "bob" and "2" in str(l.get("detail", "")) for l in logs_pg), logs_pg

        r_fvs = await client.post(
            "/webroot/decision/v10/duchamp/compute/attribute",
            headers=usr_hdr,
        )
        assert r_fvs.status_code == 200, r_fvs.text
        logs_fvs = db.query_audit_logs(channel="WEB_QUERY", action="fvs_data_query", limit=5)
        assert any(l["user_id"] == "bob" for l in logs_fvs), logs_fvs

        before_cnt = len(db.query_audit_logs(channel="WEB_QUERY", limit=100))
        r_res = await client.get(
            "/webroot/decision/view/report?op=resource&resource=/com/fr/web/core/js/jquery.js",
            headers=usr_hdr,
        )
        assert r_res.status_code == 200, r_res.text
        after_cnt = len(db.query_audit_logs(channel="WEB_QUERY", limit=100))
        assert after_cnt == before_cnt, f"Static op=resource should not be logged: {before_cnt} -> {after_cnt}"
    finally:
        gw_main._proxy_client = orig_proxy
    print("PASS: Dual-layer WEB_ACTION + WEB_QUERY audit (cookie auth, raw text strip, dwell, static skip)")

    await test_large_cpt_full_summary_and_analyze(client, usr_hdr)
    await test_streaming_export_and_oom_guard(client, usr_hdr)


def _build_10k_cpt_xlsx_bytes() -> tuple[bytes, float, dict[str, float]]:
    """Build a 10,000-row CPT .xlsx with 2-level merged header + bottom 总计 row."""
    wb = Workbook()
    ws = wb.active
    ws.title = "万行经营明细"

    ws.append(["大区", "品类", "经营指标", ""])
    ws.merge_cells("C1:D1")

    ws.append(["大区", "品类", "销售额", "成本"])

    regions = ["华东", "华南", "华北", "西南"]
    categories = ["电子", "家居", "服饰", "食品"]
    expected_total_sales = 0.0
    expected_region_sales: dict[str, float] = {r: 0.0 for r in regions}

    for i in range(10000):
        region = regions[i % len(regions)]
        category = categories[(i // 4) % len(categories)]
        sales = float((i % 1000) + 1)
        cost = round(sales * 0.6, 2)
        ws.append([region, category, sales, cost])
        expected_total_sales += sales
        expected_region_sales[region] += sales

    ws.append(["总计", "", expected_total_sales, round(expected_total_sales * 0.6, 2)])

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue(), expected_total_sales, expected_region_sales


async def test_large_cpt_full_summary_and_analyze(client: httpx.AsyncClient, usr_hdr: Dict[str, str]) -> None:
    print("=== [8/9] 10k-row CPT full summary, summary_rows preservation & analyze_report ===")
    db = gw_main.db
    xlsx_bytes, expected_total_sales, expected_region_sales = _build_10k_cpt_xlsx_bytes()
    datasets, title = parse_excel_datasets(xlsx_bytes, fallback_name="万行经营明细")
    assert len(datasets) == 1
    assert len(datasets[0]["rows"]) == 10001, f"Expected 10001 rows (10000 + 总计), got {len(datasets[0]['rows'])}"

    entry_id = "cpt-10k-sales"
    fake_reports = [
        {
            "entry_id": entry_id,
            "name": "万行经营明细表",
            "path": "经营分析/万行经营明细.cpt",
            "folder": "经营分析",
            "report_type": "cpt",
            "query_mode": "excel_export",
            "description": "10k rows test",
        }
    ]
    call_counter = {"query": 0}

    async def _fake_fetch_reports(*_args, **_kwargs):
        return fake_reports

    async def _fake_query_live(*_args, **_kwargs):
        call_counter["query"] += 1
        return {
            "report_title": title or "万行经营明细表",
            "query_mode": "excel_export",
            "source": "LIVE_FR_11.5_MOCK",
            "datasets": datasets,
            "rows": datasets[0]["rows"],
            "preview_url": "http://mock-fr:8075/preview/10k",
        }

    orig_fetch = pipeline.fetch_user_reports
    orig_query = pipeline.query_report_live
    pipeline.fetch_user_reports = _fake_fetch_reports
    pipeline.query_report_live = _fake_query_live
    pipeline._tree_cache.clear()
    pipeline._query_cache.clear()
    orig_max_rows = db.get_settings().get("max_rows_limit", 200)
    orig_mask_st8 = {k: db.get_settings().get(k) for k in ("field_mask_enabled", "mask_field_rules", "param_probe_fail_closed_enabled")}
    cost_rule8 = {"enabled": True, "name": "成本规则", "keywords": ["成本"], "mode": "full"}
    db.update_settings({"max_rows_limit": 200, "cache_ttl_seconds": 120, "param_probe_fail_closed_enabled": False, "field_mask_enabled": True, "mask_field_rules": list(DEFAULT_MASK_RULES) + [cost_rule8]})
    try:
        tok_info = db.get_token("frmcp_unit_user_token")
        assert tok_info is not None

        res = await pipeline.execute_secure_query(
            token_info=tok_info,
            entry_id=entry_id,
            raw_params={"year": "2026"},
            channel="MCP",
        )
        assert call_counter["query"] == 1
        assert res["total_original_rows"] == 10001
        assert res["truncated"] is True
        ds = res["datasets"][0]
        assert len(ds["rows"]) == 200

        sales_col = "经营指标 / 销售额"
        cost_col = "经营指标 / 成本"
        assert sales_col in ds["column_profiles"], ds["column_profiles"].keys()
        assert abs(ds["column_profiles"][sales_col]["sum"] - expected_total_sales) < 1e-2, (
            ds["column_profiles"][sales_col]["sum"],
            expected_total_sales,
        )
        assert cost_col not in ds["column_profiles"], "Sensitive column 成本 must not be profiled!"
        assert ds["rows"][0][cost_col] == "***"
        assert len(ds["summary_rows"]) >= 1, "Bottom 总计 row at index 10000 must be preserved!"
        assert ds["summary_rows"][0][cost_col] == "***"
        assert any(d["column"] == "大区" for d in ds["dimension_overviews"]), ds["dimension_overviews"]
        assert "报表原生总计/合计行" in res["markdown"]
        assert "核心维度分布概览（Top-N）" in res["markdown"]
        assert "analyze_report" in res["markdown"]

        agg = await pipeline.execute_secure_analysis(
            token_info=tok_info,
            entry_id=entry_id,
            raw_params={"year": "2026"},
            group_by=["大区"],
            metrics={sales_col: "sum"},
            sort_by=f"{sales_col}_sum",
            sort_order="desc",
            channel="MCP",
        )
        assert agg["cache_hit"] is True
        assert call_counter["query"] == 1, f"Expected cache hit with 1 query call, got {call_counter['query']}"
        assert agg["mode"] == "aggregate"
        assert agg["matched_rows"] == 10000
        for row in agg["rows"]:
            r_name = row["大区"]
            assert abs(row[f"{sales_col}_sum"] - expected_region_sales[r_name]) < 1e-2

        detail = await pipeline.execute_secure_analysis(
            token_info=tok_info,
            entry_id=entry_id,
            raw_params={"year": "2026"},
            filters=[
                {"column": "大区", "op": "eq", "value": "华东"},
                {"column": sales_col, "op": "gt", "value": 500},
            ],
            limit=10,
            offset=5,
            channel="MCP",
        )
        assert detail["cache_hit"] is True
        assert detail["mode"] == "detail"
        assert detail["returned_rows"] == 10
        assert all(r["大区"] == "华东" and r[sales_col] > 500 for r in detail["rows"])
        assert all(r[cost_col] == "***" for r in detail["rows"])

        try:
            await pipeline.execute_secure_analysis(
                token_info=tok_info,
                entry_id=entry_id,
                raw_params={"year": "2026"},
                filters=[{"column": cost_col, "op": "gt", "value": 100}],
                channel="MCP",
            )
            raise AssertionError("Expected HTTPException(400) when filtering sensitive column 成本")
        except Exception as exc:
            assert getattr(exc, "status_code", None) == 400, f"Expected 400, got {exc!r}"

        r_api = await client.post(
            f"/api/v1/reports/{entry_id}/analyze",
            headers=usr_hdr,
            json={
                "params": {"year": "2026"},
                "group_by": ["大区"],
                "metrics": {sales_col: "sum"},
                "sort_by": f"{sales_col}_sum",
                "sort_order": "desc",
            },
        )
        assert r_api.status_code == 200, r_api.text
        api_json = r_api.json()
        assert api_json["cache_hit"] is True
        assert api_json["matched_rows"] == 10000
        assert call_counter["query"] == 1
    finally:
        pipeline.fetch_user_reports = orig_fetch
        pipeline.query_report_live = orig_query
        db.update_settings(dict(orig_mask_st8, max_rows_limit=orig_max_rows))
        pipeline._tree_cache.clear()
        pipeline._query_cache.clear()

    print("PASS: 10k-row CPT full summary, summary_rows preservation, analyze_report cache hit & REST endpoint")


async def test_streaming_export_and_oom_guard(client: httpx.AsyncClient, usr_hdr: Dict[str, str]) -> None:
    print("=== [9/9] Streaming Excel export, Fail-Closed 503 & OOM oversized guard ===")
    db = gw_main.db
    entry_id = "cpt-big-export"
    fake_reports = [
        {
            "entry_id": entry_id,
            "name": "大报表流式导出",
            "path": "导出测试/大报表.cpt",
            "folder": "导出测试",
            "report_type": "cpt",
            "query_mode": "excel_export",
            "description": "Streaming & OOM test",
        }
    ]
    payload_bytes = b"PK\x03\x04" + b"X" * 4096

    async def _fake_fetch_reports(*_args, **_kwargs):
        return fake_reports

    async def _fake_open_stream(**_kwargs):
        async def _gen():
            yield payload_bytes[:2048]
            yield payload_bytes[2048:]

        return "大报表流式导出.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", _gen()

    async def _fake_oversized_query(*_args, **_kwargs):
        return {
            "oversized": True,
            "raw_size_mb": 88.5,
            "report_title": "大报表流式导出",
            "query_mode": "excel_export",
            "source": "LIVE_FR_11.5_OVERSIZED",
        }

    orig_fetch = pipeline.fetch_user_reports
    orig_stream = pipeline.open_native_excel_export_stream
    orig_query = pipeline.query_report_live
    pipeline.fetch_user_reports = _fake_fetch_reports
    pipeline.open_native_excel_export_stream = _fake_open_stream
    pipeline.query_report_live = _fake_oversized_query
    pipeline._tree_cache.clear()
    pipeline._query_cache.clear()
    try:

        r_exp = await client.get(f"/api/v1/export/{entry_id}", headers=usr_hdr)
        assert r_exp.status_code == 200, r_exp.text
        assert r_exp.content == payload_bytes
        audit_id_hdr = r_exp.headers.get("x-audit-id")
        assert audit_id_hdr and int(audit_id_hdr) > 0, r_exp.headers
        exp_logs = [l for l in db.query_audit_logs(channel="EXPORT", limit=20) if l.get("target") == entry_id]
        assert any(str(len(payload_bytes)) in str(l.get("detail", "")) for l in exp_logs), exp_logs

        db.update_settings({"audit_queue_healthy": False, "fail_closed_enabled": True})
        r_503 = await client.get(f"/api/v1/export/{entry_id}", headers=usr_hdr)
        assert r_503.status_code == 503, f"Expected 503 Fail-Closed on export, got {r_503.status_code}"
        db.update_settings({"audit_queue_healthy": True, "param_probe_fail_closed_enabled": False})

        tok_info = db.get_token("frmcp_unit_user_token")
        assert tok_info is not None
        q_res = await pipeline.execute_secure_query(token_info=tok_info, entry_id=entry_id, channel="MCP")
        assert q_res.get("oversized") is True
        assert q_res.get("raw_size_mb") == 88.5

        try:
            await pipeline.execute_secure_analysis(token_info=tok_info, entry_id=entry_id, channel="MCP")
            raise AssertionError("Expected HTTPException(413) for oversized report in analyze_report")
        except Exception as exc:
            assert getattr(exc, "status_code", None) == 413, f"Expected 413, got {exc!r}"
    finally:
        pipeline.fetch_user_reports = orig_fetch
        pipeline.open_native_excel_export_stream = orig_stream
        pipeline.query_report_live = orig_query
        db.update_settings({"audit_queue_healthy": True, "param_probe_fail_closed_enabled": True})
        pipeline._tree_cache.clear()
        pipeline._query_cache.clear()

    print("PASS: Streaming Excel export, Fail-Closed 503 & OOM oversized guard")


def run() -> None:
    test_1_zero_plaintext_security()
    test_2_cpt_structuring_and_post_masking()
    asyncio.run(_run_asgi_tests())
    asyncio.run(test_10_three_tier_roles_and_security_migration())
    asyncio.run(test_11_mcp_password_auth_for_workbuddy())
    asyncio.run(test_12_oauth_authorization_code_pkce())
    asyncio.run(test_13_native_csv_and_cpt_only())
    asyncio.run(test_14_ask_report_pagination_and_oversized_excel())
    asyncio.run(test_15_fr_pressure_reduction_cache_singleflight())
    asyncio.run(test_16_upstream_session_autorenew())
    asyncio.run(test_17_biz_param_resolver_and_multi_array_transport())
    asyncio.run(test_18_audit_cn_export_and_filters())
    asyncio.run(test_19_export_footer_watermark())
    asyncio.run(test_20_perf_round1_invariants())
    asyncio.run(test_21_perf_round2_safety())
    asyncio.run(test_22_r3_kpi_and_cache_hygiene())
    asyncio.run(test_23_audit_executor_and_group_commit())
    test_24_multiworker_coherence_and_limits()
    asyncio.run(test_25_param_lazy_options_and_lru_cache())
    asyncio.run(test_26_upstream_guardrail_and_circuit_breaker())
    asyncio.run(test_27_profile_mask_and_mcp_param_cache_safety())
    asyncio.run(test_28_cross_worker_shared_cache_and_swr())
    test_29_crypto_settings_identity_ssl_hardening()
    asyncio.run(test_30_mcp_tool_protocol_and_compactness())
    asyncio.run(test_31_slow_empty_guard_and_monitor_test_filter())
    asyncio.run(test_32_updater_module_and_api_guards())
    asyncio.run(test_33_single_table_confirm_guard())
    asyncio.run(test_34_portal_view_decision_entry())
    asyncio.run(test_35_shared_guard_ticket_and_option_search())
    asyncio.run(test_36_mcp_round6_tool_consistency())
    asyncio.run(test_37_mcp_round7_call_friction())
    asyncio.run(test_38_preview_view_ticket_flow())
    asyncio.run(test_39_mcp_audit_coverage())
    asyncio.run(test_40_export_perf_cache_prefetch_and_timings())
    asyncio.run(test_41_native_session_reuse_export())
    asyncio.run(test_42_field_mask_rules_and_export())
    asyncio.run(test_43_mcp_reauth_and_secret_security())
    asyncio.run(test_44_mcp_audit_origin_and_mask_tab())
    asyncio.run(test_45_round3_pool_json_cache_and_budget())
    asyncio.run(test_46_masking_and_audit_categories())
    asyncio.run(test_47_round4_p0_mask_perf())
    asyncio.run(test_48_audit_perf_and_new_settings())
    asyncio.run(test_49_all_deferred_security_perf_hardening())
    asyncio.run(test_50_deep_concurrency_and_contract_regressions())
    asyncio.run(test_51_audit_page_and_perf_regressions())
    asyncio.run(test_52_settings_lock_retention_tz_and_csv_lease())
    asyncio.run(test_53_bug_sweep_r6())
    print("\nALL 53 OFFLINE CORE UNIT TEST GROUPS PASSED!")


async def test_10_three_tier_roles_and_security_migration() -> None:
    """三级角色 + 自动超管同步 fail-closed + 历史超管 token 降级迁移。

    背景：detect_fr_admin 旧实现探测登录配置接口，可能把普通用户提权成超管。
    本组验证修复后的权限边界。
    """
    import finereport_mcp.main as gw_main
    from finereport_mcp.fr_client import detect_fr_admin as real_detect
    from finereport_mcp.database import GatewayDB

    print("=== [10/10] Three-Tier Roles, Fail-Closed Auto-Sync & Security Migration ===")

    assert await real_detect("http://127.0.0.1:9/webroot/decision", "tok_x", []) is False

    db = gw_main.db
    db.update_settings({"sync_fr_admin": False, "admin_users": ["admin"], "auditor_users": ["subboss"]})

    orig_login = gw_main.login_finereport
    orig_detect = gw_main.detect_fr_admin

    async def _fake_login(fr_base_url, username, password, auth_mode="auto"):
        return {
            "fr_auth_token": f"jwt_{username}",
            "user_id": username,
            "user_name": username,
        }

    async def _fake_detect(_base, tok, _paths=None):

        return bool(_paths) and tok.startswith("jwt_")

    gw_main.login_finereport = _fake_login
    gw_main.detect_fr_admin = _fake_detect
    transport = httpx.ASGITransport(app=gw_main.app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            async def _login(u):
                r = await client.post("/api/token/issue", json={"username": u, "password": "pw"})
                assert r.status_code == 200, r.text
                return r.json()["token"], r.json()["user"]

            t_staff, u_staff = await _login("staff_x")
            assert u_staff["is_admin"] is False and u_staff["roles"] == ["user"], u_staff

            t_aud, u_aud = await _login("subboss")
            assert u_aud["is_admin"] is False and u_aud["roles"] == ["auditor"], u_aud
            aud_h = {"Authorization": f"Bearer {t_aud}"}
            for p in ("/api/audit/logs", "/api/admin/mcp/monitor", "/api/dashboard/stats"):
                r = await client.get(p, headers=aud_h)
                assert r.status_code == 200, f"auditor GET {p} -> {r.status_code}"
            r_csv = await client.get("/api/audit/export", headers=aud_h)
            assert r_csv.status_code == 200, r_csv.status_code
            for p in ("/api/settings", "/api/admin/servers"):
                r = await client.get(p, headers=aud_h)
                assert r.status_code == 403, f"auditor 不应访问 {p}，得到 {r.status_code}"
            r_add = await client.post(
                "/api/admin/servers",
                headers=aud_h,
                json={"id": "evil", "name": "evil", "base_url": "http://evil", "auth_mode": "auto"},
            )
            assert r_add.status_code == 403, f"审计员不应能新增服务器，得到 {r_add.status_code}"

            stf_h = {"Authorization": f"Bearer {t_staff}"}
            r = await client.get("/api/audit/logs", headers=stf_h)
            assert r.status_code == 403

            t_adm, u_adm = await _login("admin")
            assert u_adm["is_admin"] is True and u_adm["roles"] == ["admin"]
            adm_h = {"Authorization": f"Bearer {t_adm}"}
            assert (await client.get("/api/settings", headers=adm_h)).status_code == 200

            db.update_settings({"sync_fr_admin": True, "fr_admin_probe_paths": ["/v10/admin/only"]})
            t_boss, u_boss = await _login("frboss_auto")
            assert u_boss["is_admin"] is True and u_boss["roles"] == ["admin"], u_boss
            db.update_settings({"fr_admin_probe_paths": []})
            _, u_boss2 = await _login("frboss_auto2")
            assert u_boss2["is_admin"] is False, "空 probe_paths 时必须 fail-closed"

            db.save_token(
                "frmcp_stale_admin_token", {"user_id": "stale_admin_user", "roles": ["admin"],
                                            "is_admin": True, "admin_source": "fr_admin"},
                server_id="default", ttl_hours=24, fr_auth_token="x",
            )
            db.save_token(
                "frmcp_config_admin_token", {"user_id": "admin", "roles": ["admin"],
                                             "is_admin": True, "admin_source": "config"},
                server_id="default", ttl_hours=24, fr_auth_token="x",
            )
            conn = sqlite3.connect(_TMP_DB)
            conn.execute("DELETE FROM system_settings WHERE key = 'security_role_mig_v1_done'")
            conn.commit()
            conn.close()

            GatewayDB(db_path=db.db_path, cipher=db.cipher)

            info_bad = db.get_token("frmcp_stale_admin_token")
            assert info_bad["is_admin"] is False and info_bad["roles"] == ["user"], info_bad
            assert info_bad["admin_source"] == "demoted_by_security_mig"
            info_keep = db.get_token("frmcp_config_admin_token")
            assert info_keep["is_admin"] is True, "白名单内的 config 管理员不应被降级"
            assert db.get_settings().get("sync_fr_admin") is False

            r = await client.get("/api/audit/logs", headers={"Authorization": "Bearer frmcp_stale_admin_token"})
            assert r.status_code == 403, r.status_code
            r2 = await client.get("/api/settings", headers={"Authorization": "Bearer frmcp_stale_admin_token"})
            assert r2.status_code == 403
    finally:
        gw_main.login_finereport = orig_login
        gw_main.detect_fr_admin = orig_detect
        db.update_settings({"sync_fr_admin": False, "fr_admin_probe_paths": [], "auditor_users": []})

    print("PASS: 三级角色边界、自动超管同步 fail-closed、历史超管 token 降级与即效性")


async def test_11_mcp_password_auth_for_workbuddy() -> None:
    """WorkBuddy 自定义连接器账密直连：Basic / 双 Header -> 自动换网关 Token + 缓存复用 + 全程审计。"""
    import base64
    import finereport_mcp.main as gw_main
    import finereport_mcp.mcp_server as mcp_srv
    from finereport_mcp import pipeline

    print("=== [11/11] WorkBuddy MCP 账密直连（Basic/双Header）+ Token 缓存复用 + 监管审计 ===")
    db = gw_main.db
    mcp_srv._CRED_CACHE.clear()

    login_calls = {"n": 0}
    fake_reports = [{
        "entry_id": "r_mcp_1", "name": "门店经营日报", "folder": "/运营",
        "report_type": "cpt", "query_mode": "excel_export", "description": "",
    }]

    async def _fake_login(fr_base_url, username, password, auth_mode="auto"):
        from finereport_mcp.fr_client import FRAuthError
        login_calls["n"] += 1
        ok_pass = {"张三": "密码123", "wb_bob": "bob-pass", "wb_brute": "right-pass"}
        if ok_pass.get(username) != password:
            raise FRAuthError("用户名或密码错误（mock）")
        return {"fr_auth_token": f"jwt_{username}", "user_id": username, "user_name": username}

    async def _fake_fetch_reports(*_args, **_kwargs):
        return fake_reports

    orig_login = mcp_srv.login_finereport
    orig_fetch = pipeline.fetch_user_reports
    mcp_srv.login_finereport = _fake_login
    pipeline.fetch_user_reports = _fake_fetch_reports

    def _mcp_post(body, headers):
        return client.post("/mcp", json=body, headers={
            "Accept": MCP_ACCEPT, "Content-Type": "application/json", **headers,
        })

    def _basic(u, p):
        return "Basic " + base64.b64encode(f"{u}:{p}".encode("utf-8")).decode("ascii")

    try:
        transport = httpx.ASGITransport(app=gw_main.app)
        mcp_srv.mcp_server.session_manager._has_started = False
        async with mcp_srv.mcp_server.session_manager.run(), httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:

            b_hdr = {"Authorization": _basic("张三", "密码123")}
            r0 = await _mcp_post({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                  "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                                             "clientInfo": {"name": "workbuddy", "version": "1"}}}, b_hdr)
            assert r0.status_code == 200, r0.text
            r1 = await _mcp_post({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, b_hdr)
            assert r1.status_code == 200
            names = [t["name"] for t in _parse_mcp_response(r1)["result"]["tools"]]
            assert "whoami" in names and "list_my_reports" in names, names

            r2 = await _mcp_post({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                  "params": {"name": "whoami", "arguments": {}}}, b_hdr)
            assert r2.status_code == 200, r2.text
            who = json.loads(_parse_mcp_response(r2)["result"]["content"][0]["text"])
            assert who["user_id"] == "张三", who

            r3 = await _mcp_post({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                                  "params": {"name": "list_my_reports", "arguments": {}}}, b_hdr)
            assert r3.status_code == 200, r3.text
            payload = json.loads(_parse_mcp_response(r3)["result"]["content"][0]["text"])
            assert payload["count"] == 1 and payload["reports"][0]["entry_id"] == "r_mcp_1", payload

            assert login_calls["n"] == 1, f"缓存未生效，帆软登录次数={login_calls['n']}"

            h_bob = {"X-FR-Username": "wb_bob", "X-FR-Password": "bob-pass"}
            rb = await _mcp_post({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                                  "params": {"name": "whoami", "arguments": {}}}, h_bob)
            assert rb.status_code == 200, rb.text
            who_b = json.loads(_parse_mcp_response(rb)["result"]["content"][0]["text"])
            assert who_b["user_id"] == "wb_bob", who_b
            assert login_calls["n"] == 2

            conn = sqlite3.connect(_TMP_DB)
            rows_login = conn.execute(
                "SELECT token_prefix FROM unified_report_audit WHERE channel='MCP_AUTH' AND action='login' AND user_id='张三'"
            ).fetchall()
            rows_tool = conn.execute(
                "SELECT token_prefix FROM unified_report_audit WHERE channel='MCP' AND action='list_reports' AND user_id='张三'"
            ).fetchall()
            conn.close()
            assert rows_login and rows_tool, "缺少账密登录或工具调用审计记录"
            assert rows_login[-1][0] and rows_login[-1][0] == rows_tool[-1][0], "工具审计未归因到同一网关 token 前缀"

            bad_h = {"X-FR-Username": "wb_brute", "X-FR-Password": "wrong"}
            rb_bad = await _mcp_post({"jsonrpc": "2.0", "id": 6, "method": "initialize", "params": {}}, bad_h)
            assert rb_bad.status_code == 401 and "error" in rb_bad.json(), (rb_bad.status_code, rb_bad.text)
            saw_429 = False
            for _ in range(10):
                r_b = await _mcp_post({"jsonrpc": "2.0", "id": 7, "method": "initialize", "params": {}}, bad_h)
                if r_b.status_code == 429:
                    saw_429 = True
                    break
            assert saw_429, "连续密码错误未触发防爆破 429"

            assert (await _mcp_post({"jsonrpc": "2.0", "id": 8, "method": "initialize", "params": {}}, {})).status_code == 401
            assert (await _mcp_post({"jsonrpc": "2.0", "id": 9, "method": "initialize", "params": {}},
                                    {"Authorization": "Basic !!!not-base64!!!"})).status_code == 401
    finally:
        mcp_srv.login_finereport = orig_login
        pipeline.fetch_user_reports = orig_fetch
        mcp_srv._CRED_CACHE.clear()

    print("PASS: WorkBuddy 账密直连（Basic 中文/双 Header）、Token 缓存复用、审计归因与防爆破全部通过")


async def test_12_oauth_authorization_code_pkce() -> None:
    """WorkBuddy OAuth 2.1 全流程：401 WWW-Authenticate -> Discovery -> DCR -> 授权页 -> PKCE 换 Token -> 调 /mcp -> 刷新。"""
    import base64
    import hashlib
    import urllib.parse
    import secrets
    import finereport_mcp.main as gw_main
    import finereport_mcp.oauth as oauth_mod
    import finereport_mcp.mcp_server as mcp_srv

    print("=== [12/12] WorkBuddy OAuth 2.1 Authorization Code + PKCE 全流程 ===")
    import re
    db = gw_main.db
    orig_login = oauth_mod.login_finereport
    login_calls = {"n": 0}

    async def _fake_login(fr_base_url, username, password, auth_mode="auto"):
        from finereport_mcp.fr_client import FRAuthError
        login_calls["n"] += 1
        if password != "right-oauth-pass":
            raise FRAuthError("账号或密码错误")
        return {"fr_auth_token": f"jwt_oauth_{username}", "user_id": username, "user_name": username}

    oauth_mod.login_finereport = _fake_login
    oauth_mod._auth_lock = asyncio.Lock()

    try:
        transport = httpx.ASGITransport(app=gw_main.app)
        mcp_srv.mcp_server.session_manager._has_started = False
        async with mcp_srv.mcp_server.session_manager.run(), httpx.AsyncClient(transport=transport, base_url="http://gateway.example.com:8000") as client:

            r401 = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            assert r401.status_code == 401
            assert "resource_metadata=" in r401.headers.get("www-authenticate", ""), dict(r401.headers)

            for suffix in ("", "/mcp"):
                pr = (await client.get(f"/.well-known/oauth-protected-resource{suffix}")).json()
                assert pr["resource"].endswith("/mcp") and pr["authorization_servers"], pr
            as_meta = (await client.get("/.well-known/oauth-authorization-server")).json()
            assert as_meta["registration_endpoint"] and as_meta["authorization_endpoint"] and as_meta["token_endpoint"]

            reg_ep = as_meta["registration_endpoint"]
            bad_reg = await client.post(reg_ep, json={"redirect_uris": ["http://evil.example.com/cb"]})
            assert bad_reg.status_code == 400
            frag_reg = await client.post(reg_ep, json={"redirect_uris": ["https://ok.example.com/cb#x"]})
            assert frag_reg.status_code == 400

            ru_loop = "http://127.0.0.1:54321/oauth/callback"
            ru_deep = "workbuddy://workbuddy/mcp/test/oauth/callback"
            reg1 = await client.post(reg_ep, json={"client_name": "WorkBuddy", "redirect_uris": [ru_loop, ru_deep]})
            assert reg1.status_code == 201, reg1.text
            cid = reg1.json()["client_id"]
            assert reg1.json()["token_endpoint_auth_method"] == "none"
            reg2 = await client.post(reg_ep, json={"client_name": "WorkBuddy", "redirect_uris": [ru_loop, ru_deep]})
            assert reg2.json()["client_id"] == cid, "相同回调注册应复用 client_id"

            verifier = "test-verifier-" + secrets.token_urlsafe(32)
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
            base_params = {
                "response_type": "code", "client_id": cid, "redirect_uri": ru_loop,
                "state": "state_xyz_1", "code_challenge": challenge, "code_challenge_method": "S256",
            }
            pg = await client.get("/oauth/authorize", params=base_params)
            assert pg.status_code == 200 and "登录并授权" in pg.text

            bad_cb = await client.get("/oauth/authorize", params={**base_params, "redirect_uri": "http://127.0.0.1:9999/other"})
            assert bad_cb.status_code == 400

            form = {**base_params, "username": "oauth_demo_user", "password": "bad-pass", "server_id": "default"}
            r_bad = await client.post("/oauth/authorize", data=form)
            assert r_bad.status_code == 401 and r_bad.headers.get("location") is None

            form_ok = {**form, "password": "right-oauth-pass"}
            r_ok1 = await client.post("/oauth/authorize", data=form_ok)
            assert r_ok1.status_code == 200 and 'name="consent_token"' in r_ok1.text, (r_ok1.status_code, r_ok1.text[:200])
            assert "right-oauth-pass" not in r_ok1.text, "确认页泄露明文密码"
            ct1 = re.search(r'name="consent_token"\s+value="([^"]+)"', r_ok1.text).group(1)

            r_csrf_bad = await client.post("/oauth/consent", data={"consent_token": ct1, "action": "approve"}, headers={"Origin": "http://evil.example.com"})
            assert r_csrf_bad.status_code == 403 and r_csrf_bad.headers.get("location") is None

            r_approve1 = await client.post("/oauth/consent", data={"consent_token": ct1, "action": "approve"}, headers={"Origin": str(client.base_url).rstrip("/")})
            assert r_approve1.status_code == 302, r_approve1.text[:200]
            loc1 = r_approve1.headers["location"]
            assert loc1.startswith(ru_loop + "?"), loc1
            q1 = urllib.parse.parse_qs(urllib.parse.urlparse(loc1).query)
            code1 = q1["code"][0]
            assert q1["state"][0] == "state_xyz_1"
            logins_after_first = login_calls["n"]

            r_dup = await client.post("/oauth/consent", data={"consent_token": ct1, "action": "approve"})
            assert r_dup.status_code == 302 and r_dup.headers["location"] == loc1, "同一确认票据重复提交应幂等"
            assert login_calls["n"] == logins_after_first, "确认页重复提交不应重复登录帆软"

            r_deny_pg = await client.post("/oauth/authorize", data=form_ok)
            ct_deny = re.search(r'name="consent_token"\s+value="([^"]+)"', r_deny_pg.text).group(1)
            r_deny = await client.post("/oauth/consent", data={"consent_token": ct_deny, "action": "deny"})
            assert r_deny.status_code == 302 and "error=access_denied" in r_deny.headers["location"] and "code=" not in r_deny.headers["location"]

            tok_ep = as_meta["token_endpoint"]
            bad_pkce = await client.post(tok_ep, data={
                "grant_type": "authorization_code", "code": code1, "client_id": cid,
                "redirect_uri": ru_loop, "code_verifier": "wrong-verifier",
            })
            assert bad_pkce.status_code == 400

            tok_res = await client.post(tok_ep, data={
                "grant_type": "authorization_code", "code": code1, "client_id": cid,
                "redirect_uri": ru_loop, "code_verifier": verifier,
            })
            assert tok_res.status_code == 200, tok_res.text
            tok_data = tok_res.json()
            access_tok = tok_data["access_token"]
            refresh_tok = tok_data["refresh_token"]
            assert access_tok.startswith("frmcp_") and tok_data["token_type"] == "Bearer" and tok_data["expires_in"] > 0

            raw_db = open(_TMP_DB, "rb").read()
            assert access_tok.encode() not in raw_db and refresh_tok.encode() not in raw_db, "OAuth 表泄露明文 Token"

            mcp_h = {"Authorization": f"Bearer {access_tok}", "Accept": MCP_ACCEPT, "Content-Type": "application/json"}
            ri = await client.post("/mcp", headers=mcp_h, json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                                               "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "wb", "version": "1"}}})
            assert ri.status_code == 200, ri.text
            rw = await client.post("/mcp", headers=mcp_h, json={"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                                               "params": {"name": "whoami", "arguments": {}}})
            who = json.loads(_parse_mcp_response(rw)["result"]["content"][0]["text"])
            assert who["user_id"] == "oauth_demo_user", who

            again = await client.post(tok_ep, data={
                "grant_type": "authorization_code", "code": code1, "client_id": cid,
                "redirect_uri": ru_loop, "code_verifier": verifier,
            })
            assert again.status_code == 400

            db.update_settings({"admin_users": ["admin", "oauth_demo_user"]})
            r_ref = await client.post(tok_ep, data={"grant_type": "refresh_token", "refresh_token": refresh_tok, "client_id": cid})
            assert r_ref.status_code == 200, r_ref.text
            new_access = r_ref.json()["access_token"]
            assert new_access != access_tok
            info_new = db.get_token(new_access)
            assert info_new["is_admin"] is True, "refresh 后未按最新 admin_users 重算角色"
            assert info_new["revoked"] is False
            assert db.get_token(access_tok)["revoked"] is True, "refresh 轮换后旧 access token 应被吊销"

            r_old_ref = await client.post(tok_ep, data={"grant_type": "refresh_token", "refresh_token": refresh_tok, "client_id": cid})
            assert r_old_ref.status_code == 400
            assert db.get_token(new_access)["revoked"] is False, "旧 refresh 重放不应误吊销新轮换出的 access token"

            rows_oauth = sqlite3.connect(_TMP_DB).execute(
                "SELECT action FROM unified_report_audit WHERE channel='OAUTH_AUTH' AND user_id='oauth_demo_user'"
            ).fetchall()
            assert any(r[0] == "authorize" for r in rows_oauth)
            db.update_settings({"admin_users": ["admin"]})
    finally:
        oauth_mod.login_finereport = orig_login

    print("PASS: OAuth 2.1 Discovery/DCR/PKCE/幂等授权/一次性 code/Token 刷新与角色重算/MCP 调用全链路通过")


async def test_13_native_csv_and_cpt_only() -> None:
    """原生 CSV 流式导出 + Excel 默认全量分页(不带 simple) + MCP 仅限 CPT（FRM/FVS 拦截）。"""
    import finereport_mcp.main as gw_main
    import finereport_mcp.mcp_server as mcp_srv
    from finereport_mcp import fr_client

    print("=== [13/13] 原生 CSV 流式导出 + 全量分页默认 + MCP 仅支持 CPT ===")
    db = gw_main.db
    saved_type = db.get_settings().get("excel_export_type")
    db.update_settings({"excel_export_type": ""})
    from finereport_mcp import pipeline

    cpt_report = {"entry_id": "cpt_13", "name": "销售明细", "path": "sales.cpt", "report_type": "cpt",
                  "folder": "/销售", "query_mode": "excel_export", "description": ""}
    frm_report = {"entry_id": "frm_13", "name": "填报表单", "path": "form.frm", "report_type": "frm",
                  "folder": "/表单", "query_mode": "excel_export", "description": ""}
    fvs_report = {"entry_id": "fvs_13", "name": "驾驶舱大屏", "path": "board.fvs", "report_type": "fvs",
                  "folder": "/大屏", "query_mode": "fvs_duchamp", "description": ""}

    orig_fetch = pipeline.fetch_user_reports
    orig_stream = pipeline.open_native_excel_export_stream
    captured = {}

    async def _fake_fetch(*_a, **_kw):
        return [cpt_report, frm_report, fvs_report]

    csv_bytes = "地区,销售额\n华东,100\n华北,200\n".encode("utf-8")

    async def _fake_open_stream(**kwargs):
        captured.update(kwargs)
        async def _g():
            yield csv_bytes if kwargs.get("fmt") == "csv" else b"PK\x03\x04mock"
        fn = "销售明细.csv" if kwargs.get("fmt") == "csv" else "销售明细.xlsx"
        return fn, ("text/csv; charset=utf-8" if kwargs.get("fmt") == "csv" else "application/vnd.ms-excel"), _g()

    sent_urls = []

    class _FakeStreamResp:
        status_code = 200
        headers = {"content-type": "text/csv"}
        async def __aenter__(self):
            return self
        async def __aexit__(self, *a):
            return None
        async def aiter_bytes(self, n):
            yield csv_bytes

    class _FakePlainResp:
        status_code = 200
        headers = {"content-type": "text/html"}
        text = "FR.SessionMgr.register('abcdef123456')"
        def json(self): return {"status": "success"}

    class _FakeHTTPXClient:
        def __init__(self, *a, **kw): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return None
        async def aclose(self): pass
        async def get(self, url, params=None, headers=None, timeout=None): return _FakePlainResp()
        async def post(self, url, params=None, data=None, headers=None, timeout=None): return _FakePlainResp()
        def stream(self, method, url, params=None, headers=None, data=None):
            sent_urls.append((url, params))
            return _FakeStreamResp()

    orig_httpx_client = fr_client.httpx.AsyncClient
    pipeline.fetch_user_reports = _fake_fetch
    pipeline.open_native_excel_export_stream = _fake_open_stream
    pipeline._tree_cache.clear()

    try:
        transport = httpx.ASGITransport(app=gw_main.app)
        mcp_srv.mcp_server.session_manager._has_started = False
        async with mcp_srv.mcp_server.session_manager.run(), httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:

            db.save_token("frmcp_csv_cpt_user", {"user_id": "csv_u", "user_name": "csv_u", "roles": ["user"]},
                          server_id="default", ttl_hours=1, fr_auth_token="jwt_csv_u")
            hdr = {"Authorization": "Bearer frmcp_csv_cpt_user"}
            rc = await client.get("/api/v1/export/cpt_13?format=csv&pn=2&op=badop", headers=hdr)
            assert rc.status_code == 200, rc.text
            assert rc.content == csv_bytes and "text/csv" in rc.headers.get("content-type", "")
            assert captured.get("fmt") == "csv" and captured.get("extype") == ""

            fr_client.httpx.AsyncClient = _FakeHTTPXClient
            try:
                _, _, gen = await fr_client.open_native_excel_export_stream(
                    "http://mock-fr/webroot/decision", "tok", cpt_report,
                    params={"pn": "1", "op": "hack", "region": "华东"}, extype="", fmt="csv",
                )
                async for _ in gen:
                    pass
                _, p_csv = sent_urls[-1]
                assert p_csv["format"] == "csv" and "extype" not in p_csv and "pn" not in p_csv and p_csv["op"] == "export", p_csv
            finally:
                fr_client.httpx.AsyncClient = orig_httpx_client

            ctx_tok = _request_ctx_token(mcp_srv, "frmcp_csv_cpt_user")
            lr = json.loads(await mcp_srv.list_my_reports())
            assert [r["entry_id"] for r in lr["reports"]] == ["cpt_13"], lr

            from mcp.server.mcpserver.exceptions import ToolError
            for bad_eid in ("frm_13", "fvs_13"):
                for coro in (mcp_srv.query_report(bad_eid), mcp_srv.export_report(bad_eid)):
                    try:
                        await coro
                        raise AssertionError(f"{bad_eid} 未被 CPT 限制拦截")
                    except ToolError as te:
                        assert "CPT" in str(te), str(te)

            exp_txt = await mcp_srv.export_report("cpt_13", format="csv")
            assert "format=csv" in exp_txt and "帆软原生" in exp_txt, exp_txt
    finally:
        pipeline.fetch_user_reports = orig_fetch
        pipeline.open_native_excel_export_stream = orig_stream
        pipeline._tree_cache.clear()
        db.update_settings({"excel_export_type": saved_type if saved_type is not None else ""})

    print("PASS: 原生 CSV 流式导出、剥离分页/控制参数、MCP 仅 CPT（FRM/FVS 拦截）全部通过")


def _request_ctx_token(mcp_srv, raw_token: str, public_base_url: str = "http://testserver"):
    """为直接 await MCP 工具函数设置请求上下文（复用 _request_ctx ContextVar）。"""
    info = mcp_srv.db.get_token(raw_token)
    mcp_srv._request_ctx.set({
        "token_info": info,
        "gateway_token": raw_token,
        "client_ip": "127.0.0.1",
        "user_agent": "unit-test",
        "public_base_url": public_base_url,
    })
    return raw_token


async def test_14_ask_report_pagination_and_oversized_excel() -> None:
    """工具描述升级：ask_report 一步直达、列表分页与后缀回退、超大报表自动给出带 token 全量 Excel 链接。"""
    import finereport_mcp.main as gw_main
    import finereport_mcp.mcp_server as mcp_srv
    from finereport_mcp import pipeline
    from fastapi import HTTPException

    print("=== [14/14] ask_report 一步查询 + 列表分页 + 超大报表全量 Excel 引导 ===")
    db = gw_main.db
    saved_pub = db.get_settings().get("public_base_url")
    db.update_settings({"public_base_url": ""})
    db.save_token("frmcp_tool14_user", {"user_id": "tool_u14", "user_name": "tool_u14", "roles": ["user"]},
                  server_id="default", ttl_hours=1, fr_auth_token="jwt_tool14_u")

    fake_tree = [
        {"entry_id": "cpt_sales_d14", "name": "销售日报", "path": "sales/d.cpt", "report_type": "cpt",
         "folder": "销售管理", "query_mode": "excel_export", "description": ""},
        {"entry_id": "cpt_sales_m14", "name": "销售月报", "path": "sales/m.cpt", "report_type": "cpt",
         "folder": "销售管理", "query_mode": "excel_export", "description": ""},
        {"entry_id": "cpt_stock14", "name": "库存明细表", "path": "sc/stock.cpt", "report_type": "cpt",
         "folder": "供应链", "query_mode": "excel_export", "description": ""},
    ]
    orig_fetch = pipeline.fetch_user_reports
    orig_exec_query = mcp_srv.execute_secure_query
    orig_exec_analysis = mcp_srv.execute_secure_analysis

    async def _fake_fetch(*_a, **_kw):
        return fake_tree

    called = {}

    async def _fake_query(**kwargs):
        called["query"] = kwargs
        eid = kwargs["entry_id"]
        name = next(r["name"] for r in fake_tree if r["entry_id"] == eid)
        is_big = eid == "cpt_stock14"
        return {
            "entry_id": eid, "report_name": name, "audit_id": 1,
            "row_count": 0 if is_big else 10, "total_original_rows": 0 if is_big else 10,
            "truncated": False, "oversized": is_big, "raw_size_mb": 120 if is_big else 0,
            "datasets": [{"name": name, "columns": ["大区", "销售额"], "rows": [], "total_rows": 10}],
            "summary": f"概况 {name}", "markdown": "# 概况",
            "export_links": {"excel": f"/api/v1/export/{eid}?format=excel", "csv": f"/api/v1/export/{eid}?format=csv"},
            "preview_url": "", "cache_hit": False, "latency_ms": 5,
        }

    async def _fake_analysis(**kwargs):
        called["analysis"] = kwargs
        if kwargs["entry_id"] == "cpt_stock14":
            raise HTTPException(status_code=413, detail="原始数据 120 MB 超过 AI 解析上限 50 MB")
        return {
            "entry_id": kwargs["entry_id"], "report_name": "销售日报", "audit_id": 2, "mode": "group",
            "source_total_rows": 500, "matched_rows": 500, "returned_rows": 2, "truncated": False,
            "summary": "分组汇总完成", "markdown": "| 大区 | 销售额 |\n|---|---|\n| 华东 | 100 |",
            "cache_hit": False, "latency_ms": 3,
        }

    pipeline.fetch_user_reports = _fake_fetch
    pipeline._tree_cache.clear()
    mcp_srv.execute_secure_query = _fake_query
    mcp_srv.execute_secure_analysis = _fake_analysis

    try:
        _request_ctx_token(mcp_srv, "frmcp_tool14_user", public_base_url="http://testserver")

        p1 = json.loads(await mcp_srv.list_my_reports(limit=1, offset=0))
        assert p1["total_matched"] == 3 and p1["returned"] == 1 and p1["has_more"] is True, p1
        p2 = json.loads(await mcp_srv.list_my_reports(limit=1, offset=1))
        assert p2["reports"][0]["entry_id"] != p1["reports"][0]["entry_id"], p2
        suffix_res = json.loads(await mcp_srv.list_my_reports(keyword="库存明细报表"))
        assert suffix_res["total_matched"] == 1 and suffix_res["reports"][0]["entry_id"] == "cpt_stock14", suffix_res

        ask_exact = await mcp_srv.ask_report(keyword="销售日报", group_by=["大区"], metrics={"销售额": "sum"})
        assert "已自动匹配报表：《销售日报》" in ask_exact and "分组汇总完成" in ask_exact, ask_exact
        ask_multi = await mcp_srv.ask_report(keyword="销售", group_by=["大区"], metrics={"销售额": "sum"})
        assert "cpt_sales_d14" in ask_multi and "cpt_sales_m14" in ask_multi, ask_multi
        assert called["analysis"]["group_by"] == ["大区"], called

        miss_out = await mcp_srv.ask_report(keyword="完全不存在的xyz")
        assert "未找到匹配" in miss_out and "严禁拿无关报表" in miss_out and "entry_id=" not in miss_out, miss_out

        from mcp.server.mcpserver.exceptions import ToolError
        try:
            await mcp_srv.query_report("made_up_id_xxx")
            raise AssertionError("非法 entry_id 未拦截")
        except ToolError as te:
            assert "list_my_reports" in str(te), str(te)

        big_analysis = await mcp_srv.analyze_report("cpt_stock14", user_requested_multi=True)
        assert "全量 Excel" in big_analysis and "](http://testserver/api/v1/export/cpt_stock14?format=excel" in big_analysis, big_analysis
        assert "ticket=" in big_analysis and "token=" not in big_analysis, big_analysis

        big_query = await mcp_srv.query_report("cpt_stock14", user_requested_multi=True)
        assert "[点击下载《库存明细表》原生全量 Excel](http://testserver/api/v1/export/" in big_query, big_query
        assert "ticket=" in big_query and "token=" not in big_query, big_query

        exp_txt = await mcp_srv.export_report("cpt_sales_d14", format="excel", params={"KS1": "2026-12-28"})
        assert "](http://testserver/api/v1/export/cpt_sales_d14?format=excel" in exp_txt, exp_txt
        assert "ticket=" in exp_txt and "token=" not in exp_txt and "帆软原生" in exp_txt, exp_txt
    finally:
        pipeline.fetch_user_reports = orig_fetch
        pipeline._tree_cache.clear()
        mcp_srv.execute_secure_query = orig_exec_query
        mcp_srv.execute_secure_analysis = orig_exec_analysis
        db.update_settings({"public_base_url": saved_pub if saved_pub is not None else ""})

    print("PASS: ask_report、分页后缀回退、非法ID引导、超大报表全量 Excel 下载链接全部通过")


async def test_15_fr_pressure_reduction_cache_singleflight() -> None:
    """降低帆软压力：并发单飞合并、同参数跨工具缓存复用、跨 Token 目录缓存、参数缓存与强制刷新。"""
    from finereport_mcp import pipeline

    print("=== [15/15] 帆软减压（单飞合并 / 5分钟缓存复用 / 参数缓存） ===")
    calls = {"tree": 0, "query": 0, "params": 0}
    report = {"entry_id": "cpt_p15", "name": "减压测试表", "path": "p15.cpt", "report_type": "cpt",
              "folder": "测试", "query_mode": "excel_export", "description": ""}

    async def _fake_tree(*_a, **_kw):
        calls["tree"] += 1
        return [report]

    async def _fake_query(*_a, **_kw):
        calls["query"] += 1
        await asyncio.sleep(0.05)
        rows = [{"大区": "华东", "销售额": 100}, {"大区": "华南", "销售额": 200}]
        return {
            "datasets": [{"name": "减压测试表", "kind": "table", "columns": ["大区", "销售额"],
                          "rows": rows, "row_count": 2, "total_rows": 2, "truncated": False}],
            "rows": rows, "report_title": "减压测试表", "source": "FAKE_FR", "query_mode": "excel_export",
            "preview_url": "",
        }

    async def _fake_params(*_a, **_kw):
        calls["params"] += 1
        await asyncio.sleep(0.02)
        return {"entry_id": "cpt_p15", "name": "减压测试表", "parameters": [{"name": "KS1", "label": "开始日期"}]}

    orig_tree, orig_query, orig_params = (
        pipeline.fetch_user_reports,
        pipeline.query_report_live,
        pipeline.inspect_report_params,
    )
    pipeline.fetch_user_reports = _fake_tree
    pipeline.query_report_live = _fake_query
    pipeline.inspect_report_params = _fake_params
    pipeline._tree_cache.clear()
    pipeline._query_cache.clear()
    pipeline._param_cache.clear()
    pipeline._inflight_queries.clear()
    pipeline._user_min_reqs.clear()
    pipeline._user_distinct_entries.clear()

    tok1 = {"user_id": "p15_user", "user_name": "p15_user", "server_id": "default", "fr_auth_token": "fr_tok_1"}
    try:

        r_a, r_b = await asyncio.gather(
            pipeline.execute_secure_query(tok1, "cpt_p15", {"KS1": "2026-12-01"}, channel="MCP"),
            pipeline.execute_secure_query(tok1, "cpt_p15", {"KS1": "2026-12-01"}, channel="MCP"),
        )
        assert calls["query"] == 1, f"并发单飞失败，帆软被查了 {calls['query']} 次"
        assert r_a["row_count"] == 2 and r_b["row_count"] == 2

        ana = await pipeline.execute_secure_analysis(
            tok1, "cpt_p15", {"KS1": "2026-12-01"}, group_by=["大区"], metrics={"销售额": "sum"},
        )
        assert ana["matched_rows"] == 2 and ana["cache_hit"] is True, ana
        assert calls["query"] == 1, calls

        tok2 = dict(tok1, fr_auth_token="fr_tok_2_refreshed")
        await pipeline.list_user_reports_secure(tok1, channel="MCP")
        await pipeline.list_user_reports_secure(tok2, channel="MCP")
        assert calls["tree"] == 1, f"目录树缓存未按 user_id 跨 Token 复用，tree={calls['tree']}"

        i1 = await pipeline.inspect_report_params_secure(tok1, "cpt_p15", channel="MCP")
        i2 = await pipeline.inspect_report_params_secure(tok2, "cpt_p15", channel="MCP")
        assert calls["params"] == 1, f"参数缓存失效，探测了 {calls['params']} 次"
        assert i1["parameters"][0]["name"] == i2["parameters"][0]["name"] == "KS1"

        await pipeline.execute_secure_query(tok1, "cpt_p15", {"KS1": "2026-12-01"}, channel="MCP", force_refresh=True)
        assert calls["query"] == 2, calls
        await pipeline.inspect_report_params_secure(tok1, "cpt_p15", channel="MCP", force_refresh=True)
        assert calls["params"] == 2, calls
    finally:
        pipeline.fetch_user_reports = orig_tree
        pipeline.query_report_live = orig_query
        pipeline.inspect_report_params = orig_params
        pipeline._tree_cache.clear()
        pipeline._query_cache.clear()
        pipeline._param_cache.clear()
        pipeline._inflight_queries.clear()

    print("PASS: 并发单飞=1次、跨工具同参数复用=0新增、目录跨Token复用、参数缓存与force_refresh全部通过")


async def test_16_upstream_session_autorenew() -> None:
    """上游 Token 治理：validity=-2 长效登录、302/非JSON明确报错、单飞自动续期、凭据密文存储。"""
    import glob
    from finereport_mcp import pipeline
    from finereport_mcp import fr_client
    from fastapi import HTTPException

    print("=== [16/16] 上游会话失效治理（validity=-2 / 302识别 / 单飞续期 / 密文落盘） ===")

    captured_bodies = []

    class _Resp:
        status_code = 200
        headers = {"content-type": "application/json"}
        cookies = {}
        text = '{"data":{"accessToken":"jwt_long_live"}}'
        def json(self):
            return {"data": {"accessToken": "jwt_long_live"}}

    class _LoginClient:
        def __init__(self, *a, **kw): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return None
        async def get(self, url, **kw):
            return type("R", (), {"status_code": 200, "json": lambda self: {}, "headers": {}, "text": "{}"})()
        async def post(self, url, json=None, **kw):
            captured_bodies.append(json)
            return _Resp()

    orig_client = fr_client.httpx.AsyncClient
    fr_client.httpx.AsyncClient = _LoginClient
    try:
        tok = await fr_client._try_rsa_or_native_login("http://mock-fr/webroot/decision", "u", "pw")
        assert tok == "jwt_long_live" and captured_bodies[-1]["validity"] == -2, captured_bodies
    finally:
        fr_client.httpx.AsyncClient = orig_client

    r302 = httpx.Response(302, headers={"location": "http://fr/webroot/decision/login?origin=abc"}, content=b"")
    try:
        fr_client._check_not_login_html(r302)
        raise AssertionError("302 未识别为上游失效")
    except fr_client.FRAuthExpiredError as exc:
        assert "UPSTREAM_AUTH_EXPIRED" in str(exc), str(exc)

    db = pipeline.db
    server = db.get_default_server()
    sid = server["id"]
    uid = "u_autorenew_16"
    db.save_user_fr_session(sid, uid, fr_auth_token="fr_old_16", password="secret_pw_plain_16", username=uid)

    login_calls = {"n": 0}
    fetch_calls = {"old": 0, "new": 0}

    async def _fake_login(base, username, password, auth_mode="auto"):
        assert username == uid and password == "secret_pw_plain_16", (username, password)
        login_calls["n"] += 1
        await asyncio.sleep(0.04)
        return {"fr_auth_token": "fr_new_16", "user_id": uid, "user_name": uid}

    async def _fake_fetch(base, ft, *_a, **_kw):
        if ft == "fr_new_16":
            fetch_calls["new"] += 1
            return [{"entry_id": "ok16", "name": "OK", "path": "ok.cpt", "report_type": "cpt"}]
        fetch_calls["old"] += 1
        raise fr_client.FRAuthExpiredError("UPSTREAM_AUTH_EXPIRED: FineReport 会话失效，HTTP 302")

    orig_login, orig_fetch = pipeline.login_finereport, pipeline.fetch_user_reports
    pipeline.login_finereport = _fake_login
    pipeline.fetch_user_reports = _fake_fetch
    pipeline._tree_cache.clear()

    try:
        tok_info = {"user_id": uid, "user_name": uid, "server_id": sid, "fr_auth_token": "fr_old_16"}
        results = await asyncio.gather(*(
            pipeline._get_visible_reports(dict(tok_info), server, force_refresh=True) for _ in range(4)
        ))
        assert all(len(r) == 1 and r[0]["entry_id"] == "ok16" for r in results), results
        assert login_calls["n"] == 1, f"单飞续期失效，向帆软登录了 {login_calls['n']} 次"
        assert fetch_calls["new"] == 4, fetch_calls

        db_path = getattr(db, "db_path", "") or getattr(getattr(db, "_cfg", None), "DB_PATH", "")
        for p in ([db_path] if db_path else []) + glob.glob(db_path + "-wal"):
            raw = open(p, "rb").read()
            assert b"secret_pw_plain_16" not in raw, f"明文密码泄露在 {p} 中"

        async def _bad_login(*_a, **_kw):
            raise fr_client.FRAuthError("用户名或密码错误")
        pipeline.login_finereport = _bad_login
        bad_info = {"user_id": uid, "user_name": uid, "server_id": sid, "fr_auth_token": "fr_dead_16"}

        db.save_user_fr_session(sid, uid, fr_auth_token="fr_old_dead_16", username=uid)
        bad_info["fr_auth_token"] = "fr_old_dead_16"
        try:
            await pipeline._renew_user_fr_session(bad_info, server)
            raise AssertionError("重登失败未抛异常")
        except HTTPException as he:
            assert he.status_code == 401 and "UPSTREAM_AUTH_EXPIRED" in str(he.detail), str(he.detail)
            assert "不要" in str(he.detail) and "数仓" in str(he.detail), str(he.detail)
    finally:
        pipeline.login_finereport = orig_login
        pipeline.fetch_user_reports = orig_fetch
        pipeline._tree_cache.clear()

    print("PASS: validity=-2、302 识别 UPSTREAM_AUTH_EXPIRED、并发单飞续期、密文落盘、失败防冒充提示全部通过")


async def test_17_biz_param_resolver_and_multi_array_transport():
    import time
    import finereport_mcp.mcp_server as mcp_srv
    from finereport_mcp import fr_client, pipeline

    print("=== [17/17] 业务参数智能解析（标签/多选数组/空串覆盖/日期格式/expand_all）与原生数组导出 ===")
    db = gw_main.db
    saved_pub = db.get_settings().get("public_base_url")
    db.update_settings({"public_base_url": ""})
    db.save_token("frmcp_p17_user", {"user_id": "p17_u", "user_name": "p17_u", "roles": ["user"]},
                  server_id="default", ttl_hours=1, fr_auth_token="jwt_p17")

    real_srv = db.get_default_server() or {}
    srv = {"id": real_srv.get("id") or "default", "base_url": real_srv.get("base_url") or "http://mock-fr/webroot/decision", "name": "mock17", "auth_mode": "auto"}
    tok_info = {"user_id": "p17_u", "user_name": "p17_u", "server_id": srv["id"], "fr_auth_token": "jwt_p17"}
    target = {"entry_id": "cpt17", "name": "门店-会员指标", "path": "huxq/门店-会员指标.cpt", "report_type": "cpt", "query_mode": "excel_export", "description": "", "folder": ""}

    shop_options = [
        {"value": "1001", "text": "温州横渎经营部(横渎奶吧)-1001"},
        {"value": "8596", "text": "杭州邵逸夫医院大运河奶吧-8596"},
        {"value": "7028", "text": "杭州测试二店-7028"},
    ]
    fake_params_resp = {
        "parameters": [
            {"name": "SHOP_CODE", "label": "门店", "type": "tagcombocheckbox", "multi_select": True, "delimiter": ",", "default_value": "",
             "options": shop_options, "options_count": 3, "_full_options": shop_options,
             "widget_url": "/webroot/decision/view/report?op=widget&widgetname=shop_code"},
            {"name": "CSQ_CODE", "label": "城市", "type": "tagcombocheckbox", "multi_select": True, "delimiter": ",", "default_value": ""},
            {"name": "KSSJ", "label": "开始时间", "type": "datetime", "date_format": "yyyyMMdd", "multi_select": False, "default_value": "20261228"},
            {"name": "JSSJ", "label": "结束时间", "type": "datetime", "date_format": "yyyyMMdd", "multi_select": False, "default_value": "20261228"},
        ]
    }

    p_key = (srv["id"], "p17_u", "cpt17")
    pipeline._param_cache.clear()
    pipeline._param_options_cache.clear()
    clean_list = []
    opts_map = {}
    for p in fake_params_resp["parameters"]:
        pc = {k: v for k, v in p.items() if k != "_full_options"}
        clean_list.append(pc)
        if p.get("_full_options"):
            opts_map[p["name"]] = p["_full_options"]
    pipeline._param_cache[p_key] = (time.time(), {"parameters": clean_list})
    pipeline._param_options_cache[p_key] = (time.time(), opts_map)

    try:

        norm1, notes1 = await pipeline.resolve_biz_params(
            tok_info, srv, target, {"门店": "8596,1001", "开始时间": "2026-12-28", "CSQ_CODE": ""}
        )
        assert norm1["SHOP_CODE"] == ["8596", "1001"], norm1
        assert norm1["KSSJ"] == "20261228", norm1
        assert "CSQ_CODE" in norm1 and norm1["CSQ_CODE"] == "", norm1
        assert "门店" not in norm1 and "开始时间" not in norm1, norm1

        norm2, _ = await pipeline.resolve_biz_params(tok_info, srv, target, {"SHOP_CODE": "横渎"})
        assert norm2["SHOP_CODE"] == ["1001"], norm2

        norm3, notes3 = await pipeline.resolve_biz_params(tok_info, srv, target, {}, expand_all=["门店"])
        assert norm3["SHOP_CODE"] == ["1001", "8596", "7028"], norm3

        norm4, _ = await pipeline.resolve_biz_params(tok_info, srv, target, {"SHOP_CODE": "全部门店"})
        assert norm4["SHOP_CODE"] == "", norm4
        norm5, _ = await pipeline.resolve_biz_params(tok_info, srv, target, {"SHOP_CODE": "__ALL_ITEMS__"})
        assert norm5["SHOP_CODE"] == ["1001", "8596", "7028"], norm5

        import re as _re
        sess_calls = []

        class _SessResp:
            status_code = 200
            headers = {}
            text = "FR.SessionMgr.register('deadbee123')"
            def json(self): return {"status": "success"}

        class _SessClient:
            async def get(self, url, params=None, headers=None):
                sess_calls.append(("GET", params or {}))
                return _SessResp()
            async def post(self, url, params=None, data=None, headers=None, timeout=None):
                sess_calls.append(("POST", params or {}, data or {}))
                return _SessResp()

        sid = await fr_client._open_cpt_session_and_submit(
            _SessClient(), srv["base_url"], target["path"], "tok",
            {"KSSJ": "20261228", "CSQ_CODE": "", "SHOP_CODE": ["1001", "8596"], "pn": "2"},
        )
        assert sid == "deadbee123", sid
        kinds = [c[0] for c in sess_calls]
        assert kinds == ["GET", "POST", "GET"], sess_calls
        post_params, post_data = sess_calls[1][1], sess_calls[1][2]
        assert post_params.get("op") == "fr_dialog" and post_params.get("cmd") == "parameters_d", post_params
        assert post_data.get("sessionID") == "deadbee123"
        raw_p = post_data["__parameters__"]
        decoded_json = _re.sub(r"\[([0-9a-f]{4,})\]", lambda m: chr(int(m.group(1), 16)), raw_p)
        parsed_pd = json.loads(decoded_json)
        assert parsed_pd["SHOP_CODE"] == ["1001", "8596"] and parsed_pd["CSQ_CODE"] == "" and "pn" not in parsed_pd, parsed_pd

        eq = fr_client.build_cpt_session_export_query(sid, "excel")
        assert eq["op"] == "export" and eq["sessionID"] == sid and eq["format"] == "excel" and "viewlet" not in eq, eq
        eq_csv = fr_client.build_cpt_session_export_query(sid, "csv")
        assert "extype" not in eq_csv and eq_csv.get("encoding") == "UTF-8", eq_csv

        assert pipeline._native_multi_value({"return_array": False, "delimiter": ","}, ["1001", "8596"]) == "1001,8596"
        assert pipeline._native_multi_value({"return_array": True, "delimiter": ","}, ["1001", "8596"]) == ["1001", "8596"]

        comp = pipeline._apply_panel_defaults({"KSSJ": "20261228"}, {"parameters": [
            {"name": "KSSJ", "type": "datetime", "default_value": "20261228"},
            {"name": "CSQ_CODE", "multi_select": True, "default_value": ""},
            {"name": "TY", "type": "text", "default_value": "abc"},
        ]})
        assert comp == {"KSSJ": "20261228", "CSQ_CODE": "", "TY": "abc"}, comp

        norm_rp, notes_rp = await pipeline.resolve_biz_params(tok_info, srv, target, {"门店": "2026-03"}, raw_passthrough=True)
        assert norm_rp == {"门店": "2026-03"}, norm_rp

        assert pipeline._looks_like_empty_residual({"datasets": []}) is True
        assert pipeline._looks_like_empty_residual({"datasets": [{"columns": ["门店编码", "值"], "rows": [{"门店编码": None, "值": 1.17}]}]}) is True
        assert pipeline._looks_like_empty_residual({"datasets": [{"columns": ["门店编码", "值"], "rows": [{"门店编码": "1001", "值": 10}]}]}) is False

        import zipfile as _zf, io as _io
        from finereport_mcp.parser import datasets_to_xlsx_bytes
        inner_xlsx = datasets_to_xlsx_bytes("t", [{"name": "s", "columns": ["门店编码", "金额"], "rows": [{"门店编码": "1", "金额": 5}]}])
        buf_z = _io.BytesIO()
        with _zf.ZipFile(buf_z, "w") as zw:
            zw.writestr("sheet1_1.xlsx", inner_xlsx)
        zds, zimg = fr_client._parse_excel_payload_datasets(buf_z.getvalue(), "t")
        assert zds and sum(d.get("total_rows") or 0 for d in zds) == 1 and zimg is False, zds
        rk = pipeline._rank_and_filter_reports(
            [{"name": "2_企微社群", "folder": "a", "entry_id": "a"}, {"name": "企微社群", "folder": "b", "entry_id": "b"}],
            keyword="企微社群", report_type="",
        )
        assert rk and rk[0]["entry_id"] == "b", [r["name"] for r in rk]

        su1 = pipeline._get_user_semaphore("u_a", 4)
        su1_again = pipeline._get_user_semaphore("u_a", 4)
        su2 = pipeline._get_user_semaphore("u_b", 4)
        assert su1 is su1_again and su1 is not su2
        pipeline._query_cache.clear()
        fake = {"datasets": [{"rows": [{"a": 1}], "columns": ["a"]}]}
        for i in range(40):
            pipeline._put_query_cache(("s", "u", str(i), "{}"), time.time(), fake, cache_ttl=300)
        assert len(pipeline._query_cache) == 40, len(pipeline._query_cache)
        pipeline._query_cache.clear()

        alias_n, alias_notes = await pipeline.resolve_biz_params(
            tok_info, srv, target, {"开始日期": "2026-12-25", "UNKNOWN_FIELD_XYZ": "1"}
        )
        assert alias_n.get("KSSJ") == "20261228" or "KSSJ" in alias_n, alias_n
        assert any("参数未生效" in str(n) and "UNKNOWN_FIELD_XYZ" in n for n in alias_notes), alias_notes

        from finereport_mcp.analytics import compute_full_dataset_summary
        _cs = compute_full_dataset_summary(
            ["门店编码", "统计日期", "销售额"],
            [
                {"门店编码": "1001", "统计日期": 20261225, "销售额": 100.5},
                {"门店编码": "1001", "统计日期": 20261225, "销售额": 200.0},
                {"门店编码": "8596", "统计日期": 20261226, "销售额": 50.0},
            ],
        )
        assert _cs["column_profiles"]["门店编码"]["kind"] == "category", _cs.get("column_profiles")
        assert _cs["column_profiles"]["统计日期"]["kind"] == "category", _cs.get("column_profiles")
        assert _cs["column_profiles"]["销售额"]["sum"] == 350.5, _cs["column_profiles"]
        _dim_cols = [d.get("column") for d in (_cs.get("dimension_overviews") or [])]
        assert "门店编码" in _dim_cols, _dim_cols
        assert pipeline._contains_param_placeholder({"WK": "<必填参数，请传具体值或关键词>"}) is True
        assert pipeline._contains_param_placeholder({"WK": "43"}) is False

        assert pipeline._format_date_str("2026-12-28 23:59:59", "yyyy-MM-dd HH:mm:ss") == "2026-12-28 23:59:59"
        assert pipeline._format_date_str("2026-12-28 23:59:59", "yyyy-MM-dd") == "2026-12-28"

        _mc_opts = [{"value": "10364", "text": "20261228-早餐随心配9折"}, {"value": "999", "text": "其他"}]
        assert pipeline._match_option_codes("1228-早餐随心配9折", _mc_opts) == ["10364"], pipeline._match_option_codes("1228-早餐随心配9折", _mc_opts)

        _cds = {"columns": ["日期", "区域", "金额"], "rows": [{"日期": "2026-12-29", "区域": "杭州", "金额": 100}, {"日期": "日期", "区域": None, "金额": None}, {"日期": None, "区域": None, "金额": 0.0}], "total_row_indices": []}
        pipeline._clean_ds_rows_inplace(_cds)
        assert len(_cds["rows"]) == 1 and _cds["rows"][0]["金额"] == 100, _cds["rows"]

        from finereport_mcp.parser import _detect_multi_block
        assert _detect_multi_block([["杭州", 100, 0.1], ["宁波", 200, 0.2]], ["城市", "金额", "环比"]) is False
        assert _detect_multi_block([["杭州", 100, 1], ["活动", "客单价", "人数"], ["杭州", 200, 2], ["人群", "人均充值", "客单"]], ["时间", "充值人数", "充值金额"]) is True

        assert _detect_multi_block([["温州", 100], ["城市", "金额"], ["宁波", 200], ["城市", "金额"]], ["城市", "金额"]) is False

        assert _detect_multi_block([["中心读书会", "FCol1", "阅读书籍"], ["中心读书会", "FCol2", "参与情况"]], ["学习模块", "对应字段", "对应名称"]) is False

        _h_mc = ["门店编码", "门店名称", "销售时段", "门店时段业绩 / 2026-12-28"]
        assert _detect_multi_block([["1001", "A店", "08:00", 100, 10, 0.1], ["门店编码", "门店名称", "销售时段", "门店时段业绩"], ["门店编码", "门店名称", "销售时段", "2026-12-28"], ["1002", "B店", "09:00", 200, 20, 0.2]], _h_mc) is False

        from finereport_mcp.parser import _dedupe_mirror_columns, parse_excel_datasets as _peds
        _mh, _mr = _dedupe_mirror_columns(["小票号", "小票号_2", "金额"], [{"小票号": "1", "小票号_2": "1", "金额": 5}, {"小票号": "2", "小票号_2": "2", "金额": 7}])
        assert _mh == ["小票号", "金额"] and _mr[0]["金额"] == 5
        _mh2, _ = _dedupe_mirror_columns(["编码", "编码_2"], [{"编码": "1", "编码_2": "9"}])
        assert _mh2 == ["编码", "编码_2"], _mh2

        import openpyxl as _oxl, io as _iox
        _wb = _oxl.Workbook()
        _ws = _wb.active
        _ws.title = "sheet1"
        _ws.append(["会员ID", "会员等级", "手机号码"])
        _ws.append(["M1", "金卡", "13800000000"])
        _ws.append([None, None, None])
        _ws.cell(4, 1, "POS会员卡号"); _ws.merge_cells(start_row=4, start_column=1, end_row=4, end_column=3)
        _ws.cell(4, 4, "开卡日期"); _ws.merge_cells(start_row=4, start_column=4, end_row=4, end_column=5)
        for rr, (cd, dt) in enumerate([("C1", "2026-01-01"), ("C2", "2026-02-01")], 5):
            _ws.cell(rr, 1, cd); _ws.merge_cells(start_row=rr, start_column=1, end_row=rr, end_column=3)
            _ws.cell(rr, 4, dt); _ws.merge_cells(start_row=rr, start_column=4, end_row=rr, end_column=5)
        _ws.append([None, None, None, None, None])
        _ws.cell(8, 1, "社群名称"); _ws.merge_cells(start_row=8, start_column=1, end_row=8, end_column=2)
        _ws.cell(8, 4, "入群时间")
        _ws.cell(9, 1, "群A"); _ws.merge_cells(start_row=9, start_column=1, end_row=9, end_column=2)
        _ws.cell(9, 4, "2026-03-01")
        _bio = _iox.BytesIO(); _wb.save(_bio)
        _ds, _ = _peds(_bio.getvalue(), "t")
        assert len(_ds) == 3, [(d.get("name"), d.get("columns")) for d in _ds]
        assert _ds[0]["columns"] == ["会员ID", "会员等级", "手机号码"], _ds[0]["columns"]
        assert _ds[1]["columns"] == ["POS会员卡号", "开卡日期"], _ds[1]
        assert len(_ds[1]["rows"]) == 2 and _ds[2]["rows"][0].get("社群名称") == "群A", _ds[2]

        from finereport_mcp.analytics import _normalize_metrics, _pick_primary_numeric_col
        _cs2 = compute_full_dataset_summary(
            ["部门", "手机", "客单价", "销售额"],
            [{"部门": "A", "手机": 13800001111, "客单价": 20.0, "销售额": 100.0}, {"部门": "A", "手机": 13900002222, "客单价": 30.0, "销售额": 300.0}],
        )
        assert _cs2["column_profiles"]["客单价"]["non_additive"] is True
        assert "手机" not in _cs2["column_profiles"] or _cs2["column_profiles"]["手机"]["kind"] != "numeric"
        specs = _normalize_metrics(None, ["部门"], ["部门", "手机", "客单价", "销售额"], [{"部门": "A", "手机": 13800001111, "客单价": 20, "销售额": 100}], set(), set())
        s_map = {s["column"]: s["agg"] for s in specs}
        assert "手机" not in s_map and s_map.get("客单价") == "avg" and s_map.get("销售额") == "sum", s_map

        split_p, _ = await pipeline.resolve_biz_params(tok_info, srv, target, {"KSSJ": "2026-12-25~2026-12-27"})
        assert split_p.get("KSSJ") == "20261225" and split_p.get("JSSJ") == "20261227", split_p
        bad_raised = False
        try:
            await pipeline.resolve_biz_params(tok_info, srv, target, {"KSSJ": "2026/13/45"})
        except Exception as _e:
            bad_raised = getattr(_e, "status_code", None) == 400
        assert bad_raised, "非法日期未触发 400"

        from finereport_mcp.analytics import _compile_filter
        _op_msg = ""
        try:
            _compile_filter({"column": "总业绩", "op": "drop_table", "value": 1}, {"总业绩"}, ["总业绩"], set())
        except ValueError as _ve:
            _op_msg = str(_ve)
        assert "支持" in _op_msg and "eq" in _op_msg and "contains" in _op_msg, _op_msg

        _all_c = [{"name": "月返还报表"}, {"name": "企微社群"}, {"name": "企微社群转发"}]
        _fb, _kw = mcp_srv._fallback_report_candidates("帮我看看十二月份各个门店的月返还金额大概有多少", _all_c)
        assert _fb and _fb[0]["name"] == "月返还报表" and _kw == "月返还", (_fb, _kw)
        _fb2, _kw2 = mcp_srv._fallback_report_candidates("企微社裙", [{"name": "2_企微社群"}] + _all_c)
        assert _fb2 and _fb2[0]["name"] == "企微社群", (_fb2, _kw2)
        _fb3, _ = mcp_srv._fallback_report_candidates("火星殖民地人口统计表", _all_c)
        assert not _fb3

        native_p, _ = await pipeline.resolve_biz_params(tok_info, srv, target, {"KSSJ": "20261225", "JSSJ": "2026-12-25"})
        assert native_p.get("KSSJ") == "20261225", native_p

        cn_d = pipeline._format_date_str("2026年12月25日", "yyyyMMdd")
        assert cn_d == "20261225", cn_d
        for bad_s in ("2026-02-30", "20261232"):
            _b = False
            try:
                await pipeline.resolve_biz_params(tok_info, srv, target, {"KSSJ": bad_s})
            except Exception as _e2:
                _b = getattr(_e2, "status_code", None) == 400
            assert _b, f"{bad_s} 未拦截"

        summary_cols = ["城市区", "门店编码", "门店名称"] + [f"指标{i}" for i in range(7)]
        summary_row = {"城市区": None, "门店编码": None, "门店名称": None, **{f"指标{i}": i + 10 for i in range(7)}}
        assert pipeline._looks_like_empty_residual({"datasets": [{"columns": summary_cols, "rows": [summary_row]}]}) is False

        pipeline._tree_cache.clear()
        orig_fetch = pipeline.fetch_user_reports
        orig_q = pipeline.query_report_live
        called_q = {}

        async def _fake_fetch(base, ft):
            return [target]

        async def _fake_q(base, ft, tgt, params, max_parse_mb=20):
            called_q["params"] = params
            return {
                "datasets": [{"name": "s1", "columns": ["门店名称", "销售额"], "rows": [{"门店名称": "A店", "销售额": 100}], "total_rows": 1, "row_count": 1, "truncated": False}],
                "report_title": "门店-会员指标", "source": "FAKE_FR", "query_mode": "excel_export", "preview_url": "",
            }

        pipeline.fetch_user_reports = _fake_fetch
        pipeline.query_report_live = _fake_q
        try:
            ctx_tok = _request_ctx_token(mcp_srv, "frmcp_p17_user")
            out = await mcp_srv.query_report("cpt17", params={"门店": "横渎,8596", "KSSJ": "2026-12-28", "JSSJ": "2026-12-28"}, expand_all=None)
            assert called_q["params"]["SHOP_CODE"] == ["1001", "8596"], called_q
            assert called_q["params"]["KSSJ"] == "20261228", called_q
            assert "横渎" not in json.loads(out.split("```json")[1].rsplit("```", 1)[0])["applied_params"], out[-600:]

            exp_txt = await mcp_srv.export_report("cpt17", format="excel", expand_all=["门店"])
            assert "__expand_all__" in exp_txt and "ticket=" in exp_txt and "token=" not in exp_txt, exp_txt
        finally:
            pipeline.fetch_user_reports = orig_fetch
            pipeline.query_report_live = orig_q
    finally:
        pipeline._param_cache.pop(p_key, None)
        pipeline._param_options_cache.pop(p_key, None)
        pipeline._query_cache.clear()
        db.update_settings({"public_base_url": saved_pub if saved_pub is not None else ""})

        opts_month = [{"value": "202603", "text": "2026年3月"}, {"value": "202602", "text": "2026年2月"}]
        assert pipeline._match_option_codes("2026-03", opts_month) == ["202603"]
        assert pipeline._match_option_codes("2026年3月", opts_month) == ["202603"]
        assert pipeline._match_option_codes("2026/03", opts_month) == ["202603"]

        tree_norm, _ = fr_client._normalize_widget_options([
            {"value": "hq", "text": "总部", "children": [{"value": "d1", "text": "华东大区", "children": [{"value": "s9", "text": "门店A"}]}]}
        ])
        tvals = [x["value"] for x in tree_norm]
        assert "hq" in tvals and "d1" in tvals and "s9" in tvals, tree_norm
        assert any("总部" in x["text"] and "华东大区" in x["text"] for x in tree_norm if x["value"] == "s9"), tree_norm

    print("PASS: 中文标签映射、多店转数组、模糊匹配、空串覆盖、expand_all 逐行展开与原生数组请求构造全部通过")


async def test_18_audit_cn_export_and_filters():
    """审计中文映射导出 + 多维过滤（用户/报表/结果状态/慢请求/仅MCP/参数搜索）+ 权限边界。"""
    import finereport_mcp.main as gw_main
    from finereport_mcp.database import GatewayDB

    print("=== [18/18] Audit Chinese CSV Export & Multi-Dimension Behavior Filters ===")
    db = gw_main.db
    assert isinstance(db, GatewayDB)
    saved = db.get_settings().get("admin_users") or []
    db.update_settings({"admin_users": sorted(set(list(saved) + ["audit_adm18"])), "sync_fr_admin": False})

    marker = "AUD18标记门店9999"
    db.write_audit({
        "user_id": "audit_u18a", "user_name": "测试甲", "channel": "MCP", "action": "query",
        "target": "aaaaaaaa-1111-2222-3333-444444444444", "clicked_element": "UXV:销售日报查询",
        "raw_params": '{"params": {"门店": "' + marker + '"}}', "row_count": 42, "latency_ms": 15000,
        "risk_level": "NORMAL", "detail": "【销售日报查询】返回 42 行", "client_ip": "10.10.10.18",
    })
    db.write_audit({
        "user_id": "audit_u18b", "user_name": "测试乙", "channel": "WEB_VIEW", "action": "query_failed",
        "target": "bbbbbbbb-1111-2222-3333-444444444444", "raw_params": "{}",
        "row_count": 0, "latency_ms": 40500, "risk_level": "WARN",
        "detail": "【门店库存表】查询超时失败", "client_ip": "10.10.10.19",
    })

    adm_rows = db.query_audit_logs(user="audit_u18a", report="销售日报", result_status="ok_data", mcp_only=True, min_latency_ms=10000)
    assert any(r["user_id"] == "audit_u18a" for r in adm_rows), adm_rows
    kw_rows = db.query_audit_logs(keyword=marker)
    assert any(r["user_id"] == "audit_u18a" for r in kw_rows), f"keyword should search raw_params: {kw_rows}"
    prob = db.query_audit_logs(user="audit_u18b", result_status="problem")
    assert any(r["action"] == "query_failed" for r in prob), prob

    multi_a = db.query_audit_logs(user="audit_u18a", action="query,query_failed", result_status="ok_data")
    assert multi_a and all(r["action"] == "query" for r in multi_a), multi_a

    rank = db.get_user_behavior_summary(hours=1, limit=200)
    u_rank = [r for r in rank if r["user_id"] == "audit_u18a"]
    assert u_rank and u_rank[0]["slow_calls"] >= 1, u_rank

    orig_login = gw_main.login_finereport
    async def _fake_login18(*a, **kw):
        return {"fr_auth_token": "jwt_a18", "user_id": "audit_adm18", "user_name": "审计管理员"}
    gw_main.login_finereport = _fake_login18
    try:
        transport = httpx.ASGITransport(app=gw_main.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_lg = await client.post("/api/token/issue", json={"username": "audit_adm18", "password": "pw"})
            assert r_lg.status_code == 200, r_lg.text
            hdr = {"Authorization": f"Bearer {r_lg.json()['token']}"}
            r_mon = await client.get("/api/admin/mcp/monitor?hours=1", headers=hdr)
            assert r_mon.status_code == 200 and "user_rank" in r_mon.json(), r_mon.text
            r_csv = await client.get("/api/audit/export", params={"user": "audit_u18a"}, headers=hdr)
            assert r_csv.status_code == 200, r_csv.text
            txt = r_csv.content.decode("utf-8-sig")
            first_line = txt.splitlines()[0]
            assert "序号" in first_line and "报表名称" in first_line and "传入参数" in first_line and "风险等级" in first_line, first_line
            assert "MCP调用" in txt and "查询报表" in txt and "正常" in txt, txt[:800]
            assert "销售日报查询" in txt and marker in txt, txt[:1200]
            r_api = await client.get("/api/audit/logs", params={"result_status": "failed", "user": "audit_u18b"}, headers=hdr)
            assert r_api.status_code == 200 and isinstance(r_api.json(), list) and r_api.json(), r_api.text
    finally:
        gw_main.login_finereport = orig_login
        db.update_settings({"admin_users": saved})
    print("PASS: 审计中文 CSV 导出、多维行为过滤、参数关键词检索与权限隔离全部通过")


async def test_19_export_footer_watermark():
    """导出页脚水印：格式/内容零破坏、已有页码合并、zip 内多表、流式非对齐分块拼装与大文件性能。"""
    import io
    import time
    import zipfile
    from openpyxl import Workbook, load_workbook
    from openpyxl.styles import Font, PatternFill
    import finereport_mcp.main as gw_main
    import finereport_mcp.pipeline as pipeline
    from finereport_mcp.fr_client import stamp_export_watermark_bytes

    print("=== [19/19] Export Footer Watermark (format-safe, zip bundle, stream, perf) ===")

    wb = Workbook()
    ws1 = wb.active
    ws1.title = "明细一"
    ws1["A1"] = "商品名称"
    ws1["B1"] = "销售额"
    ws1["A1"].font = Font(bold=True, size=14, color="FFFFFF")
    ws1["A1"].fill = PatternFill("solid", fgColor="1F4E78")
    ws1.merge_cells("A1:B1")
    ws1["A2"] = "苹果&梨"
    ws1["B2"] = 1234.56
    ws1["B2"].number_format = "#,##0.00"
    ws1["B3"] = "=SUM(B2:B2)"
    ws1.column_dimensions["B"].width = 22.5
    ws1.freeze_panes = "A2"
    ws1.oddFooter.center.text = "第 &P 页，共 &N 页"

    ws2 = wb.create_sheet("汇总二")
    ws2.append(["指标", "值"])
    ws2.append(["总计", 999])

    buf = io.BytesIO()
    wb.save(buf)
    orig_bytes = buf.getvalue()
    ts = "2026-12-29 16:00:00"
    stamped = stamp_export_watermark_bytes(orig_bytes, "zhangsan", "张三&运营", ts=ts)
    assert stamped != orig_bytes

    ow = load_workbook(io.BytesIO(orig_bytes))
    sw = load_workbook(io.BytesIO(stamped))
    assert ow.sheetnames == sw.sheetnames
    def _hf_text(ws):
        return " ".join(str(x or "") for x in (
            ws.oddFooter.left.text, ws.oddFooter.center.text, ws.oddFooter.right.text,
            ws.oddHeader.left.text, ws.oddHeader.center.text, ws.oddHeader.right.text,
        ))
    for name in ow.sheetnames:
        a, b = ow[name], sw[name]
        assert b.page_margins.footer >= 0.3 and b.page_margins.bottom >= b.page_margins.footer + 0.24
        assert str(a.merged_cells.ranges) == str(b.merged_cells.ranges), f"merge mismatch {name}"
        assert a.freeze_panes == b.freeze_panes
        assert a.column_dimensions["B"].width == b.column_dimensions["B"].width
        for row_a, row_b in zip(a.iter_rows(), b.iter_rows()):
            for ca, cb in zip(row_a, row_b):
                assert ca.value == cb.value, f"cell mismatch {name}!{ca.coordinate}: {ca.value} vs {cb.value}"
                assert ca.font.bold == cb.font.bold and ca.font.color == cb.font.color
                assert ca.number_format == cb.number_format
        assert "zhangsan" in _hf_text(b), _hf_text(b)
        assert ts in _hf_text(b), _hf_text(b)

    assert "第 &P 页" in (sw["明细一"].oddFooter.center.text or ""), sw["明细一"].oddFooter.center.text
    assert "张三&&运营" in _hf_text(sw["明细一"]), _hf_text(sw["明细一"])
    assert "zhangsan" in _hf_text(sw["汇总二"])

    sw_dedup = load_workbook(io.BytesIO(stamp_export_watermark_bytes(orig_bytes, "zhangsan", "张三(zhangsan)", ts=ts)))
    assert "导出：zhangsan（张三） · " in _hf_text(sw_dedup["汇总二"]), _hf_text(sw_dedup["汇总二"])

    crowded_wb = Workbook()
    cw = crowded_wb.active
    cw["A1"] = 1
    cw.oddFooter.left.text = "内部资料"
    cw.oddFooter.center.text = "第 &P 页"
    cw.oddFooter.right.text = "机密"
    cb = io.BytesIO()
    crowded_wb.save(cb)
    csw = load_workbook(io.BytesIO(stamp_export_watermark_bytes(cb.getvalue(), "zhangsan", "张三(zhangsan)", ts=ts)))["Sheet"]
    assert "第 &P 页" in (csw.oddFooter.center.text or "")
    assert "内部资料" in (csw.oddFooter.left.text or "") and "机密" in (csw.oddFooter.right.text or "")
    assert "zhangsan" in (csw.oddHeader.right.text or "") or "zhangsan" in (csw.oddHeader.center.text or "")
    assert csw.page_margins.header >= 0.3 and csw.page_margins.top >= csw.page_margins.header + 0.24

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("第1页.xlsx", orig_bytes)
        zf.writestr("第2页.xlsx", orig_bytes)
        zf.writestr("说明.txt", b"hello raw")
    z_stamped = stamp_export_watermark_bytes(zbuf.getvalue(), "zhangsan", "张三", ts=ts)
    with zipfile.ZipFile(io.BytesIO(z_stamped)) as zf:
        assert zf.read("说明.txt") == b"hello raw"
        inner_wb = load_workbook(io.BytesIO(zf.read("第2页.xlsx")))
        assert "zhangsan" in _hf_text(inner_wb["明细一"])

    assert stamp_export_watermark_bytes(b"csv,data", "u", "n") == b"csv,data"
    bad_pk = b"PK\x03\x04broken-not-real-zip"
    assert stamp_export_watermark_bytes(bad_pk, "u", "n") == bad_pk

    t_build = time.time()
    wb_big = Workbook(write_only=True)
    ws_big = wb_big.create_sheet("大表数据")
    for r in range(200000):
        ws_big.append([f"门店{idx}" for idx in range(12)] if r == 0 else [f"S{r:06d}{c}" for c in range(11)] + [r * 1.5])
    big_buf = io.BytesIO()
    wb_big.save(big_buf)
    big_bytes = big_buf.getvalue()
    del wb_big
    t0 = time.time()
    big_stamped = stamp_export_watermark_bytes(big_bytes, "zhangsan", "张三", ts=ts)
    stamp_sec = time.time() - t0
    print(f"BIG PERF: input={len(big_bytes)/1048576:.2f}MB output={len(big_stamped)/1048576:.2f}MB stamp_time={stamp_sec:.3f}s")
    assert stamp_sec < 10.0, f"stamping too slow: {stamp_sec:.2f}s"

    rb = load_workbook(io.BytesIO(big_stamped), read_only=True)
    ws_rb = rb["大表数据"]
    ws_rb.reset_dimensions()
    rows_iter = ws_rb.iter_rows(values_only=True)
    first_row = next(rows_iter)
    last_row = first_row
    cnt = 1
    for row in rows_iter:
        last_row = row
        cnt += 1
    assert first_row[0] == "门店0" and cnt == 200000 and last_row[11] == 199999 * 1.5, (first_row, cnt, last_row)
    rb.close()
    with zipfile.ZipFile(io.BytesIO(big_stamped)) as zf_big:
        assert "导出：zhangsan" in zf_big.read("xl/worksheets/sheet1.xml").decode("utf-8")

    db = gw_main.db
    db.save_token("frmcp_export_wm_u19", {"user_id": "u19", "user_name": "用户十九", "roles": ["user"]},
                  server_id="default", ttl_hours=1, fr_auth_token="jwt_u19")
    fake_entry = "cpt_wm19"
    async def _fake_fetch19(*a, **kw):
        return [{"entry_id": fake_entry, "name": "水印测试报表", "path": "测试/水印.cpt", "report_type": "cpt"}]
    async def _fake_open19(**kw):
        async def _g():
            cuts = [0, 7, 333, 65539, len(orig_bytes)]
            for i in range(len(cuts) - 1):
                if cuts[i] < cuts[i + 1]:
                    yield orig_bytes[cuts[i]:cuts[i + 1]]
        return "水印测试报表.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", _g()
    async def _fake_resolve19(token_info, server, target, params, expand_all=None):
        return params, []

    orig_f, orig_o, orig_r = pipeline.fetch_user_reports, pipeline.open_native_excel_export_stream, pipeline.resolve_biz_params
    pipeline.fetch_user_reports, pipeline.open_native_excel_export_stream, pipeline.resolve_biz_params = _fake_fetch19, _fake_open19, _fake_resolve19
    pipeline._tree_cache.clear()
    try:
        transport = httpx.ASGITransport(app=gw_main.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp = await client.get(f"/api/v1/export/{fake_entry}?format=excel", headers={"Authorization": "Bearer frmcp_export_wm_u19"})
            assert resp.status_code == 200, resp.text
            assert resp.content != orig_bytes and resp.content.startswith(b"PK")
            ewb = load_workbook(io.BytesIO(resp.content))
            assert ewb["明细一"]["A2"].value == "苹果&梨"
            assert "u19" in _hf_text(ewb["明细一"])
            assert "用户十九" in _hf_text(ewb["明细一"])

            resp_csv = await client.get(f"/api/v1/export/{fake_entry}?format=csv", headers={"Authorization": "Bearer frmcp_export_wm_u19"})
            assert resp_csv.status_code == 200
            assert resp_csv.content == orig_bytes

            class _FakeProxyWm:
                async def request(self, method, url, headers=None, content=None):
                    return httpx.Response(
                        status_code=200, content=orig_bytes,
                        headers={"content-type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                 "content-disposition": "attachment; filename=demo.xlsx"},
                    )
            orig_proxy_wm = gw_main._proxy_client
            gw_main._proxy_client = _FakeProxyWm()
            try:
                rp_wm = await client.get("/webroot/decision/view/report?op=export&format=excel&viewlet=demo.cpt",
                                         headers={"Authorization": "Bearer frmcp_export_wm_u19"})
                assert rp_wm.status_code == 200
                wbm = load_workbook(io.BytesIO(rp_wm.content))
                assert wbm["明细一"]["B2"].value == 1234.56
                assert "u19" in _hf_text(wbm["明细一"])
            finally:
                gw_main._proxy_client = orig_proxy_wm
    finally:
        pipeline.fetch_user_reports, pipeline.open_native_excel_export_stream, pipeline.resolve_biz_params = orig_f, orig_o, orig_r
        pipeline._tree_cache.clear()
        db.revoke_token("frmcp_export_wm_u19")

    print("PASS: 页脚水印格式零破坏、多子表合并页码、zip 包注入、异常回退、流式分块拼装与大文件性能全部通过")


async def test_20_perf_round1_invariants():
    """性能 Round 1 语义不变量（新旧实现逐行等价）+ 缓存安全拷贝/即时失效 + 非冗余 MCP 文本报文。"""
    import copy, random, re, time
    import finereport_mcp.main as gw_main
    import finereport_mcp.pipeline as pipeline
    from finereport_mcp.analytics import _compute_safe_profiles, _DATE_ONLY_RE, _is_code_like_col, _is_empty, _to_float, Counter
    from collections import Counter as _C

    print("=== [20/20] Perf Round-1 Equivalence, Cache Safety & MCP Wire Format ===")

    def _ref_clean(ds_in):
        orig_rows = ds_in.get("rows") or []
        ds_cols = list(ds_in.get("columns") or [])
        if not ds_cols and orig_rows and isinstance(orig_rows[0], dict):
            ds_cols = list(orig_rows[0].keys())
        ds_rows = []
        idx_remap = {}
        tidx_set = set(i for i in (ds_in.get("total_row_indices") or []) if isinstance(i, int))
        for _oi, _r in enumerate(orig_rows):
            if not isinstance(_r, dict):
                continue
            _vals = [str(_v).strip() for _v in _r.values() if _v is not None and str(_v).strip() != ""]
            _col_names_set = {str(c).strip() for c in ds_cols if str(c).strip()}
            for _c in ds_cols:
                for _part in str(_c).split(" / "):
                    if _part.strip():
                        _col_names_set.add(_part.strip())
            _hits = sum(1 for _c in ds_cols if _r.get(_c) is not None and str(_r.get(_c)).strip() == str(_c).strip() and str(_c).strip() != "")
            _hdr_word_hits = sum(1 for _v in _vals if _v in _col_names_set)
            is_hdr = bool(_vals) and (
                (_hits >= 2 and _hits >= int(len(_vals) * 0.8))
                or (_hits >= 1 and _hits == len(_vals) and len(_vals) <= 4)
                or (_hdr_word_hits == len(_vals) and len(_vals) <= 4)
            )
            if is_hdr:
                continue
            if _oi not in tidx_set and _vals:
                has_text_label = any(re.search(r"[A-Za-z一-龥]", str(_v)) and not str(_v).strip().endswith("%") for _v in _r.values() if _v is not None)
                all_zero_num = all(isinstance(_v, (int, float)) and not isinstance(_v, bool) and float(_v) == 0.0 for _v in _r.values() if isinstance(_v, (int, float)) and not isinstance(_v, bool))
                non_num_vals = [_v for _v in _r.values() if _v is not None and str(_v).strip() != "" and not (isinstance(_v, (int, float)) and not isinstance(_v, bool))]
                all_str_zero_pct = all(str(_v).strip() in ("0", "0%", "0.0", "0.00%") for _v in non_num_vals)
                if not has_text_label and all_zero_num and all_str_zero_pct:
                    continue
            idx_remap[_oi] = len(ds_rows)
            ds_rows.append(_r)
        return ds_rows, sorted(idx_remap[i] for i in tidx_set if i in idx_remap), ds_cols

    def _ref_profiles(safe_columns, detail_rows):
        non_null_cnt = {c: 0 for c in safe_columns}
        num_cnt = {c: 0 for c in safe_columns}
        num_sum = {c: 0.0 for c in safe_columns}
        num_min, num_max = {}, {}
        str_counts = {c: Counter() for c in safe_columns}
        str_too_many, date_hits = set(), {c: 0 for c in safe_columns}
        code_like = {c: _is_code_like_col(c) for c in safe_columns}
        for row in detail_rows:
            for col in safe_columns:
                v = row.get(col)
                if _is_empty(v):
                    continue
                non_null_cnt[col] += 1
                if isinstance(v, (int, float)) and not isinstance(v, bool) and not code_like[col]:
                    fv = float(v)
                    if fv == fv and abs(fv) != float("inf"):
                        num_cnt[col] += 1; num_sum[col] += fv
                        if col not in num_min or fv < num_min[col]: num_min[col] = fv
                        if col not in num_max or fv > num_max[col]: num_max[col] = fv
                        continue
                elif isinstance(v, (int, float)) and not isinstance(v, bool) and code_like[col]:
                    pass
                else:
                    s_tmp = str(v).strip()
                    if not code_like[col] and not s_tmp.endswith("%"):
                        fv = _to_float(s_tmp)
                        if fv is not None:
                            num_cnt[col] += 1; num_sum[col] += fv
                            if col not in num_min or fv < num_min[col]: num_min[col] = fv
                            if col not in num_max or fv > num_max[col]: num_max[col] = fv
                            continue
                s = str(v).strip()
                if s.endswith("%"):
                    pass
                elif _DATE_ONLY_RE.match(s) or re.fullmatch(r"(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])", s):
                    date_hits[col] += 1
                if col not in str_too_many:
                    cnt = str_counts[col]
                    if s in cnt or len(cnt) < 501:
                        cnt[s] += 1
                    else:
                        str_too_many.add(col)
        profiles = {}
        for col in safe_columns:
            nn, nc = non_null_cnt[col], num_cnt[col]
            if nn == 0:
                continue
            if not code_like[col] and nc >= 1 and nc >= 0.5 * nn:
                from finereport_mcp.analytics import _format_num, _is_non_additive_col
                profiles[col] = {"kind": "numeric", "non_additive": _is_non_additive_col(col), "non_null": nc, "sum": _format_num(num_sum[col]), "min": _format_num(num_min[col]), "max": _format_num(num_max[col]), "avg": _format_num(num_sum[col] / nc)}
            elif col not in str_too_many and str_counts[col]:
                cnt = str_counts[col]
                if len(cnt) <= 15:
                    profiles[col] = {"kind": "category", "non_null": sum(cnt.values()), "distinct": len(cnt), "sample_values": [k for k, _ in cnt.most_common(8)]}
        dim_counts = {}
        for col in safe_columns:
            if col in profiles and profiles[col]["kind"] == "numeric" or col in str_too_many:
                continue
            cnt = str_counts[col]
            if not cnt:
                continue
            nn = non_null_cnt[col]
            if nn > 0 and date_hits[col] >= 0.8 * nn:
                continue
            dim_counts[col] = cnt
        return profiles, dim_counts, non_null_cnt

    rng = random.Random(20261229)
    cols = ["门店", "门店 / 编码", "城市", "销售额", "占比", "编码", "日期", "备注"]
    pool_vals = ["门店A", "门店 / 编码", "城市", "销售额", "0", 0, 0.0, "0%", "0.00%", "100%", "", "   ", None, True, False,
                 "1,234.5", "-3.25", 1e-5, 123, 45.6, "2026-12-29", "20261229", "2026-13-99", "id", "abc", "Y", "N"]
    rows_big = []
    for i in range(30000):
        if i % 250 == 0:
            rows_big.append({c: c for c in cols})
        elif i % 317 == 0:
            rows_big.append({c: 0 for c in cols})
        else:
            rows_big.append({c: rng.choice(pool_vals) for c in cols})
    t0 = time.perf_counter()
    r_old = _ref_clean({"rows": copy.deepcopy(rows_big), "columns": cols, "total_row_indices": [1, 5, 999999]})
    dt_ref_clean = (time.perf_counter() - t0) * 1000
    ds_new = {"rows": copy.deepcopy(rows_big), "columns": cols, "total_row_indices": [1, 5, 999999]}
    t0 = time.perf_counter()
    r_new = pipeline._clean_ds_rows_inplace(ds_new)
    dt_new_clean = (time.perf_counter() - t0) * 1000
    assert r_old[0] == r_new[0] and r_old[1] == r_new[1] and r_old[2] == r_new[2], f"clean mismatch: lens {len(r_old[0])} vs {len(r_new[0])}"

    assert pipeline._clean_ds_rows_inplace(ds_new)[0] == r_new[0]
    print(f"CLEAN EQUIV OK (30k rows): ref={dt_ref_clean:.1f}ms -> new={dt_new_clean:.1f}ms (cleaned output rows={len(r_new[0])})")

    safe_cols = cols
    detail_rows = rows_big[:10000]
    p_old = _ref_profiles(safe_cols, detail_rows)
    p_new = _compute_safe_profiles(safe_cols, detail_rows)
    assert p_old[0] == p_new[0] and p_old[2] == p_new[2] and {k: dict(v) for k, v in p_old[1].items()} == {k: dict(v) for k, v in p_new[1].items()}, "profiles mismatch"
    t0 = time.perf_counter()
    for _ in range(3):
        _ref_profiles(safe_cols, detail_rows)
    dt_ref_p = (time.perf_counter() - t0) / 3 * 1000
    t0 = time.perf_counter()
    for _ in range(3):
        _compute_safe_profiles(safe_cols, detail_rows)
    dt_new_p = (time.perf_counter() - t0) / 3 * 1000
    print(f"PROFILES EQUIV OK (10k rows): ref={dt_ref_p:.1f}ms -> new={dt_new_p:.1f}ms")

    from finereport_mcp.database import GatewayDB
    import tempfile, os as _os
    fd_tmp, p_tmp = tempfile.mkstemp(suffix=".db")
    _os.close(fd_tmp)
    tdb = GatewayDB(db_path=p_tmp)
    try:
        tdb.update_settings({"admin_users": ["alpha"]})
        s1 = tdb.get_settings()
        s1["admin_users"].append("HACK")
        assert "HACK" not in tdb.get_settings()["admin_users"], "settings cache polluted!"
        tdb.update_settings({"admin_users": ["beta"]})
        assert tdb.get_settings()["admin_users"] == ["beta"], "settings invalidation failed"

        tdb.save_token("frmcp_cache_test_tok1", {"user_id": "u_cache", "roles": ["user"], "is_admin": False}, "default", 2, fr_auth_token="fr_x")
        g1 = tdb.get_token("frmcp_cache_test_tok1")
        g1["roles"].append("admin")
        assert tdb.get_token("frmcp_cache_test_tok1")["roles"] == ["user"], "token roles cache polluted!"
        tdb.revoke_token("frmcp_cache_test_tok1")
        assert tdb.get_token("frmcp_cache_test_tok1")["revoked"] is True, "revoke cache invalidation failed"

        tdb.upsert_server({"id": "srv_c1", "name": "测试实例", "base_url": "http://127.0.0.1:18080/webroot/decision"})
        assert tdb.get_server("srv_c1")["base_url"] == "http://127.0.0.1:18080/webroot/decision"
        tdb.upsert_server({"id": "srv_c1", "name": "测试实例2", "base_url": "http://127.0.0.1:18081/webroot/decision"})
        assert tdb.get_server("srv_c1")["base_url"] == "http://127.0.0.1:18081/webroot/decision", "server cache invalidation failed"

        tdb.save_user_fr_session("default", "u_sess_c", fr_auth_token="jwt_A", password="pw1")
        assert tdb.get_user_fr_session("default", "u_sess_c")["fr_auth_token"] == "jwt_A"
        tdb.save_user_fr_session("default", "u_sess_c", fr_auth_token="jwt_B")
        assert tdb.get_user_fr_session("default", "u_sess_c")["fr_auth_token"] == "jwt_B", "session cache invalidation failed"
    finally:
        for suf in ("", "-wal", "-shm"):
            try:
                _os.remove(p_tmp + suf)
            except Exception:
                pass

    gw_main.db.update_settings({"sync_fr_admin": False, "admin_users": ["wire_u20"]})
    gw_main.db.save_token("frmcp_wire_u20_tok", {"user_id": "wire_u20", "user_name": "线测", "roles": ["admin"], "is_admin": True}, "default", 1, fr_auth_token="jwt_w20")
    from finereport_mcp.mcp_server import mcp_server as _mcp_srv20
    _mcp_srv20.session_manager._has_started = False
    transport = httpx.ASGITransport(app=gw_main.app)
    async with _mcp_srv20.session_manager.run(), httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        r = await client.post("/mcp", headers={"Authorization": "Bearer frmcp_wire_u20_tok", "Accept": "application/json, text/event-stream", "Content-Type": "application/json"},
                              json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "whoami", "arguments": {}}})
        assert r.status_code == 200, r.text
        res = r.json().get("result") or {}
        assert res.get("content") and res["content"][0].get("type") == "text" and '"user_id": "wire_u20"' in res["content"][0]["text"], r.text[:500]
        assert "structuredContent" not in res, f"unexpected structuredContent duplicate: keys={list(res.keys())}"
    gw_main.db.revoke_token("frmcp_wire_u20_tok")
    print("PASS: 新旧清洗/画像逐行等价、缓存深拷贝与写失效、structured_output=False 单份文本报文全部通过")


async def test_21_perf_round2_safety():
    """Round 2：下拉匹配新旧等价与提速、上游 sid 失败清理、OAuth 并发轮换原子性与并行登录、凭据缓存单飞。"""
    import time, random, re
    import finereport_mcp.pipeline as pipeline
    import finereport_mcp.fr_client as fc
    import finereport_mcp.mcp_server as ms

    print("=== [21/21] Option Match Equivalence, Session Cleanup, OAuth Atomic Rotation & Parallel Auth ===")

    def _ref_match(item, opts):
        s = str(item).strip()
        if not s:
            return []
        exact = [str(o.get("value")) for o in opts if pipeline._norm_code_str(o.get("value")) == pipeline._norm_code_str(s)]
        if exact:
            return list(dict.fromkeys(exact))
        ym = pipeline._ym_normalized(s)
        if ym:
            ym_hits = [str(o.get("value")) for o in opts if pipeline._ym_normalized(str(o.get("value"))) == ym]
            if ym_hits:
                return list(dict.fromkeys(ym_hits))
        sq = re.sub(r"[^0-9a-zA-Z一-龥]", "", s or "").lower()
        if sq:
            exact_sq = [str(o.get("value")) for o in opts if re.sub(r"[^0-9a-zA-Z一-龥]", "", str(o.get("value")) or "").lower() == sq or re.sub(r"[^0-9a-zA-Z一-龥]", "", str(o.get("text") or "") or "").lower() == sq]
            if exact_sq:
                return list(dict.fromkeys(exact_sq))
        fuzzy = [str(o.get("value")) for o in opts if s.lower() in str(o.get("text") or "").lower()]
        if fuzzy:
            return list(dict.fromkeys(fuzzy))
        if len(sq) >= 4:
            sq_fuzzy = [str(o.get("value")) for o in opts if sq in re.sub(r"[^0-9a-zA-Z一-龥]", "", str(o.get("text") or "") or "").lower()]
            if sq_fuzzy:
                return list(dict.fromkeys(sq_fuzzy))
            sq_core = re.sub(r"^\d{3,4}", "", sq, count=1)
            if len(sq_core) >= 4 and sq_core != sq:
                core_fuzzy = [str(o.get("value")) for o in opts if sq_core in re.sub(r"[^0-9a-zA-Z一-龥]", "", str(o.get("text") or "") or "").lower()]
                if core_fuzzy:
                    return list(dict.fromkeys(core_fuzzy))
        return []

    opts_pool = [
        {"value": "1001", "text": "温州横渎店"}, {"value": "8596", "text": "温州横渎万达店"},
        {"value": "202603", "text": "2026年3月"}, {"value": "2026-03", "text": "2026-03"},
        {"value": "1228-早餐随心配9折", "text": "20261228__1228-早餐随心配9折"},
        {"value": "001", "text": "编码001门店"}, {"value": "01.0", "text": "特殊值"},
        {"value": "", "text": "空编码"}, {"value": "A&B", "text": "联营A店"}, {"value": "202603", "text": "重复值3月"},
    ]
    rng = random.Random(7)
    queries = ["1001", "1001.0", "2026-03", "2026/3", "2026年3月", "202603", "横渎", "横渎店", "早餐随心配", "1228-早餐随心配", "---", " ", "8596", "a&b", "编码001", "202603x", "8596店"]
    queries += [rng.choice(["1001", "202603", "横渎", "早餐", "x"]) + rng.choice(["", "店", "-1", "月"]) for _ in range(300)]
    for q in queries:
        assert pipeline._match_option_codes(q, opts_pool) == _ref_match(q, opts_pool), f"mismatch on {q!r}"

    big_opts = [{"value": f"{10000+i}", "text": f"华东大区{i%20}事业部门店{i}号店"} for i in range(20000)]
    big_items = [f"门店{i}号" for i in range(0, 2000, 50)] + ["不存在门店XYZ", "横渎"]
    t0 = time.perf_counter()
    ref_res = [_ref_match(it, big_opts) for it in big_items]
    dt_ref_m = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter()
    new_codes, _ = pipeline._resolve_multi_codes(big_items, big_opts, "门店")
    dt_new_m = (time.perf_counter() - t0) * 1000

    exp_codes = []
    for m in ref_res:
        for c in m[:50]:
            if c not in exp_codes:
                exp_codes.append(c)

    exp_codes_full = []
    for it, m in zip(big_items, ref_res):
        if m:
            for c in m[:50]:
                if c not in exp_codes_full:
                    exp_codes_full.append(c)
        else:
            exp_codes_full.append(str(it))
    assert new_codes == exp_codes_full, "multi codes order/content mismatch"
    print(f"OPTION MATCH EQUIV OK: 20k opts x {len(big_items)} items: ref={dt_ref_m:.1f}ms -> new(resolve_multi_codes)={dt_new_m:.1f}ms")

    closed_sids = []
    orig_close_fn = fc._close_cpt_session_quiet
    async def fake_close_rec(client, base, sid, tok):
        closed_sids.append(sid)
    fc._close_cpt_session_quiet = fake_close_rec
    try:
        class _FakeCliTimeout:
            async def get(self, *a, **kw):
                class R:
                    status_code = 200
                    text = "FR.SessionMgr.register('abc123def4567890')"
                    headers = {}
                return R()
            async def post(self, *a, **kw):
                raise fc.httpx.ReadTimeout("mock timeout on parameters_d")
        try:
            await fc._open_cpt_session_and_submit(_FakeCliTimeout(), "http://fr.local", "demo.cpt", "tok", {})
            assert False, "should raise timeout"
        except fc.httpx.ReadTimeout:
            pass
        assert closed_sids == ["abc123def4567890"], f"sid not closed on timeout: {closed_sids}"

        closed_sids.clear()
        class _FakeCliCancel(_FakeCliTimeout):
            async def post(self, *a, **kw):
                raise asyncio.CancelledError()
        try:
            await fc._open_cpt_session_and_submit(_FakeCliCancel(), "http://fr.local", "demo.cpt", "tok", {})
            assert False, "should raise CancelledError"
        except asyncio.CancelledError:
            pass
        assert closed_sids == ["abc123def4567890"], f"sid not closed on cancel: {closed_sids}"
    finally:
        fc._close_cpt_session_quiet = orig_close_fn
    print("SESSION LEAK GUARD OK: parameters_d 超时与取消均触发 closesessionid")

    orig_login_issue = ms._login_and_issue_gateway_token
    inflight = {"cur": 0, "max": 0, "calls": 0}
    async def fake_login_issue(u, p, sid, ip, ua):
        inflight["calls"] += 1
        inflight["cur"] += 1
        inflight["max"] = max(inflight["max"], inflight["cur"])
        try:
            await asyncio.sleep(0.12)
            tok = f"frmcp_mock_{u}_{inflight['calls']}"
            return tok, None, 200
        finally:
            inflight["cur"] -= 1
    ms._login_and_issue_gateway_token = fake_login_issue
    try:

        r_all = await asyncio.gather(*[ms._resolve_gateway_token_from_credentials(f"user_p_{i}", "pw", "srv1", "127.0.0.1", "t") for i in range(8)])
        assert all(x[0] for x in r_all)
        assert inflight["max"] >= 8, f"credential logins still serialized, max={inflight['max']}"

        inflight["max"] = 0
        calls_before = inflight["calls"]
        r_same = await asyncio.gather(*[ms._resolve_gateway_token_from_credentials("same_u", "pw_s", "srv1", "127.0.0.1", "t") for _ in range(10)])
        assert len({x[0] for x in r_same}) == 1, f"same cred got different tokens: {r_same}"
        assert inflight["calls"] - calls_before == 1, f"same cred login not singleflight, calls={inflight['calls']-calls_before}"
    finally:
        ms._login_and_issue_gateway_token = orig_login_issue

        for k in list(ms._CRED_CACHE.keys()):
            pass
    print("CRED AUTH PARALLEL & SINGLEFLIGHT OK: 8 账号并行登录 max_inflight>=8，同账号 10 并发合并为 1 次登录")

    import finereport_mcp.main as gw_main
    from finereport_mcp.oauth import _new_refresh_token
    user_o = {"user_id": "oauth_conc_u21", "user_name": "并发测", "dept_id": "", "roles": ["user"], "role": "user", "is_admin": False, "server_id": "default"}
    rt_plain = _new_refresh_token("client_test_21", user_o, "jwt_fake_21")
    gw_main.db.save_token("frmcp_unused_dummy_check", {"user_id": "x", "roles": ["user"]}, "default", 1) if False else None
    transport = httpx.ASGITransport(app=gw_main.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:

        results_r = await asyncio.gather(*[
            client.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": rt_plain, "client_id": "client_test_21"})
            for _ in range(20)
        ])
        codes_cnt = [r.status_code for r in results_r]
        n200 = codes_cnt.count(200)
        assert n200 == 1, f"expected exactly 1 successful refresh, got {n200}: {codes_cnt}"

    with gw_main.db._conn() as conn:
        conn.execute("UPDATE mcp_tokens SET revoked=1 WHERE user_id='oauth_conc_u21'")
        conn.commit()
    print("OAUTH REFRESH ATOMIC ROTATION OK: 20 并发同 refresh_token 仅 1 次 200，其余全部拒绝")


async def test_22_r3_kpi_and_cache_hygiene():
    """R3：下载 KPI 口径含真实导出动作、告警时间索引 SQL 正确、parser 可跳过预画像、缓存清理与导出信号量级联。"""
    import datetime as _dt
    import tempfile, os as _os
    from finereport_mcp.database import GatewayDB
    import finereport_mcp.parser as parser
    import finereport_mcp.pipeline as pipeline
    from openpyxl import Workbook

    print("=== [22/22] Download KPI Accuracy, Alert SQL Range, Parser Skip & Export Semaphore Lifecycle ===")

    fd_t, p_t = tempfile.mkstemp(suffix='.db')
    _os.close(fd_t)
    tdb = GatewayDB(db_path=p_t)
    now_s = _dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    yest_s = (_dt.datetime.now() - _dt.timedelta(days=1)).strftime('%Y-%m-%d 10:00:00')
    try:
        for ch, act in [('EXPORT', 'export_excel_native_stream'), ('EXPORT', 'export_excel_native_stream'), ('EXPORT', 'export_csv_native_stream')]:
            tdb.write_audit({"user_id": "dl_u", "channel": ch, "action": act, "event_time": now_s, "row_count": 100, "detail": "真实下载"})
        for _ in range(5):
            tdb.write_audit({"user_id": "dl_u", "channel": "MCP_EXPORT", "action": "export_link_issued", "event_time": now_s, "detail": "仅生成链接"})
        tdb.write_audit({"user_id": "dl_u", "channel": "EXPORT", "action": "export_excel_native_stream", "event_time": yest_s, "detail": "昨日下载"})
        stats = tdb.get_dashboard_stats()
        assert stats["today_download_events"] == 3, f"download KPI mismatch: {stats['today_download_events']} != 3"

        tdb.update_settings({"alert_login_fail_threshold": 2, "alert_high_freq_per_5min": 9999})
        tdb.write_audit({"user_id": "risk_today_u", "user_name": "今日风险", "channel": "MCP", "action": "priv_escalation", "event_time": now_s, "risk_level": "HIGH", "client_ip": "1.1.1.1"})
        tdb.write_audit({"user_id": "risk_yest_u", "user_name": "昨日风险", "channel": "MCP", "action": "priv_escalation", "event_time": yest_s, "risk_level": "HIGH", "client_ip": "2.2.2.2"})
        for i in range(3):
            tdb.write_audit({"user_id": "bf_u", "channel": "AUTH", "action": "login_failed", "event_time": now_s, "client_ip": "3.3.3.3", "detail": f"第{i}次"})
        alerts = tdb.list_security_alerts()
        types = {a["type"] for a in alerts}
        assert "risk_event" in types and "login_bruteforce" in types, types
        risk_users = {a["user_id"] for a in alerts if a["type"] == "risk_event"}
        assert "risk_today_u" in risk_users and "risk_yest_u" not in risk_users, f"alert time range wrong: {risk_users}"

        wb = Workbook()
        ws = wb.active
        ws.append(["名称", "金额"])
        for i in range(50):
            ws.append([f"项{i}", i * 2.5])
        b = io.BytesIO()
        wb.save(b)
        raw_b = b.getvalue()
        orig_bcp = parser.build_column_profiles
        calls_bcp = []
        def _count_bcp(*a, **kw):
            calls_bcp.append(1)
            return orig_bcp(*a, **kw)
        parser.build_column_profiles = _count_bcp
        try:
            ds_def, _ = parser.parse_excel_datasets(raw_b, engine="auto")
            calls_def = len(calls_bcp)
            calls_bcp.clear()
            ds_np, _ = parser.parse_excel_datasets(raw_b, engine="auto", compute_profiles=False)
            calls_np = len(calls_bcp)
            ds_np_op, _ = parser.parse_excel_datasets(raw_b, engine="openpyxl", compute_profiles=False)
        finally:
            parser.build_column_profiles = orig_bcp
        assert calls_def >= 1 and calls_np == 0, (calls_def, calls_np)
        assert ds_def[0]["rows"] == ds_np[0]["rows"] == ds_np_op[0]["rows"]
        assert ds_np[0].get("column_profiles") == {} and ds_np_op[0].get("column_profiles") == {}

        from finereport_mcp.database import _TOKEN_INFO_CACHE
        fake_key = (tdb.db_path, "fake_expired_hash_key")
        _TOKEN_INFO_CACHE[fake_key] = (__import__('time').time() - 100, {"user_id": "stale"})
        _ = tdb.get_token("frmcp_missing_triggers_lazy_gc")
        assert fake_key not in _TOKEN_INFO_CACHE, "expired token cache entry not lazily purged"
    finally:
        for suf in ("", "-wal", "-shm"):
            try: _os.remove(p_t + suf)
            except Exception: pass

    inner_state = {"closed": 0, "chunks": 0}
    async def fake_inner_stream():
        try:
            for i in range(20):
                yield b"PK\x03\x04" + b"x" * 1000
        finally:
            inner_state["closed"] += 1

    async def fake_open_native(**kw):
        return "测试导出.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", fake_inner_stream()
    async def fake_fetch_tree(*a, **kw):
        return [{"entry_id": "exp_sem_t22", "name": "导出测试", "path": "测试/导出.cpt", "report_type": "cpt"}]
    async def fake_resolve_params(*a, **kw):
        return (kw.get("params") if isinstance(kw.get("params"), dict) else {}), [] if False else []

    async def fake_resolve2(token_info, server, target, params, expand_all=None):
        return params, []

    pipeline.db.save_token("frmcp_exp_sem_t22", {"user_id": "exp_u22", "user_name": "导出测", "roles": ["user"]}, "default", 1, fr_auth_token="jwt_exp22")
    orig_open, orig_fetch, orig_res = pipeline.open_native_excel_export_stream, pipeline.fetch_user_reports, pipeline.resolve_biz_params
    pipeline.open_native_excel_export_stream = fake_open_native
    pipeline.fetch_user_reports = fake_fetch_tree
    pipeline.resolve_biz_params = fake_resolve2
    pipeline._tree_cache.clear()
    info_t = {"user_id": "exp_u22", "user_name": "导出测", "roles": ["user"], "server_id": "default", "fr_auth_token": "jwt_exp22"}
    try:
        sem_obj = pipeline._get_export_semaphore(int(pipeline.db.get_settings().get("max_concurrent_exports", 12)))
        v_before = sem_obj._value
        fn_name, mt, stream_gen, aid = await pipeline.prepare_export_excel_stream_secure(
            token_info=info_t, entry_id="exp_sem_t22", raw_params={}, channel="EXPORT", fmt="excel"
        )

        assert sem_obj._value == v_before - 1

        out_chunks = []
        async for ch in stream_gen:
            out_chunks.append(ch)
        assert sem_obj._value == v_before, f"export semaphore leaked after completion: {sem_obj._value} vs {v_before}"
        assert inner_state["closed"] >= 1, "inner generator not closed after stream end"

        inner_state["closed"] = 0
        _, _, gen_csv, _ = await pipeline.prepare_export_excel_stream_secure(
            token_info=info_t, entry_id="exp_sem_t22", raw_params={}, channel="EXPORT", fmt="csv"
        )
        first_b = await gen_csv.__anext__()
        assert sem_obj._value == v_before - 1, "csv streaming should hold export sem while in-flight"
        await gen_csv.aclose()
        assert sem_obj._value == v_before, f"export sem not released on client disconnect aclose: {sem_obj._value} vs {v_before}"
        assert inner_state["closed"] == 1, f"inner upstream generator not closed on disconnect: {inner_state}"
    finally:
        pipeline.open_native_excel_export_stream, pipeline.fetch_user_reports, pipeline.resolve_biz_params = orig_open, orig_fetch, orig_res
        pipeline._tree_cache.clear()
        pipeline.db.revoke_token("frmcp_exp_sem_t22")
    print("PASS: 下载 KPI 口径准确、告警范围 SQL 正确、parser 跳过预画像、缓存清理与导出信号量级联全部通过")


async def test_23_audit_executor_and_group_commit():
    """R4：审计独立 4 线程执行器 + 微批量合并提交 + ContextVar 归因透传 + Fail-Closed 批次异常语义。"""
    import threading
    import time as _time
    from finereport_mcp.database import GatewayDB, set_audit_context, reset_audit_context, get_audit_context
    import finereport_mcp.pipeline as pipeline

    print("=== [23/23] Audit Dedicated 4-Thread Executor, Group Commit & Fail-Closed Batching ===")

    assert pipeline._AUDIT_EXECUTOR._max_workers == 4
    assert "fr-audit" in pipeline._AUDIT_EXECUTOR._thread_name_prefix

    seen_threads, seen_batches = [], []

    def fake_batch(recs, pfxs):
        _time.sleep(0.02)
        seen_threads.append(threading.current_thread().name)
        seen_batches.append(list(zip([r["user_id"] for r in recs], list(pfxs))))
        return [70000 + len(seen_threads) * 100 + i for i in range(len(recs))]

    orig_batch = pipeline.db.write_audit_batch
    pipeline.db.write_audit_batch = fake_batch
    try:
        expected_prefix = {f"ctx_u{i}": f"tok_prefix_{i:02d}" for i in range(12)}

        async def _one(idx: int):
            set_audit_context(prefix=f"tok_prefix_{idx:02d}")
            try:
                return await pipeline._write_audit_async({"user_id": f"ctx_u{idx}", "action": "query_cached"})
            finally:
                reset_audit_context()

        rids = await asyncio.gather(*[_one(i) for i in range(12)])
        assert len(rids) == 12 and len(set(rids)) == 12, f"batch ids not unique: {rids}"
        assert len(seen_batches) < 12, f"expected coalesced batches, got {len(seen_batches)} commits for 12 concurrent writes"
        assert seen_threads and all(t.startswith("fr-audit") for t in seen_threads), f"ran on wrong threads: {seen_threads}"
        flat_pairs = [pair for b in seen_batches for pair in b]
        assert len(flat_pairs) == 12
        for uid, pfx in flat_pairs:
            assert expected_prefix[uid] == pfx, f"ContextVar token_prefix cross-talk: {uid} got {pfx}"

        set_audit_context(prefix="detail_ctx_prefix")
        try:
            tname, got_pfx = await pipeline._run_audit_db(lambda: (threading.current_thread().name, get_audit_context().get("token_prefix")))
        finally:
            reset_audit_context()
        assert tname.startswith("fr-audit") and got_pfx == "detail_ctx_prefix", (tname, got_pfx)

        def failing_batch(recs, pfxs):
            raise RuntimeError("AUDIT_QUEUE_UNAVAILABLE")

        pipeline.db.write_audit_batch = failing_batch
        fc_err = None
        try:
            await pipeline._write_audit_async({"user_id": "fc_u", "action": "query_cached"})
        except RuntimeError as exc:
            fc_err = str(exc)
        assert fc_err == "AUDIT_QUEUE_UNAVAILABLE", f"expected RuntimeError fail-closed propagation, got {fc_err}"
        assert await pipeline._safe_write_audit({"user_id": "fc_u", "action": "query_cached"}) is None

        pipeline.db.write_audit_batch = orig_batch
        ok_after = await pipeline._write_audit_async({"user_id": "recover_u23", "action": "query_cached", "detail": "t23_recover"})
        assert isinstance(ok_after, int) and ok_after > 0
        with pipeline.db._conn() as conn:
            row_ok = conn.execute("SELECT detail FROM unified_report_audit WHERE id=?", (ok_after,)).fetchone()
            conn.execute("DELETE FROM unified_report_audit WHERE user_id IN ('recover_u23')")
        assert row_ok and row_ok[0] == "t23_recover"
    finally:
        pipeline.db.write_audit_batch = orig_batch

    fd2, p2 = tempfile.mkstemp(suffix=".db")
    os.close(fd2)
    tdb2 = GatewayDB(db_path=p2)
    try:
        recs = [
            {
                "user_id": f"gb_u{i}", "action": "query_cached", "row_count": 100 + i, "detail": f"row_{i}",
                **({} if i % 2 == 0 else {"token_prefix": f"rec_pfx_{i}"}),
            }
            for i in range(40)
        ]
        pfxs = [f"explicit_pfx_{i}" for i in range(40)]
        ids = tdb2.write_audit_batch(recs, pfxs)
        assert len(ids) == 40 and len(set(ids)) == 40 and ids == sorted(ids)
        assert tdb2.write_audit_batch([]) == []
        with tdb2._conn() as conn:
            got = conn.execute(
                "SELECT id, user_id, row_count, detail, token_prefix FROM unified_report_audit WHERE user_id LIKE 'gb_u%' ORDER BY id"
            ).fetchall()
        assert len(got) == 40
        for i, r in enumerate(got):
            assert r["id"] == ids[i] and r["user_id"] == f"gb_u{i}" and r["row_count"] == 100 + i and r["detail"] == f"row_{i}"
            assert r["token_prefix"] == (f"explicit_pfx_{i}" if i % 2 == 0 else f"rec_pfx_{i}")

        before_cnt = len(ids)
        tdb2.update_settings({"audit_queue_healthy": False})
        blocked = False
        try:
            tdb2.write_audit_batch([{"user_id": "gb_blocked", "action": "query_cached"}])
        except RuntimeError as exc:
            blocked = str(exc) == "AUDIT_QUEUE_UNAVAILABLE"
        finally:
            tdb2.update_settings({"audit_queue_healthy": True})
        assert blocked
        with tdb2._conn() as conn:
            cnt_after = conn.execute("SELECT COUNT(*) FROM unified_report_audit WHERE user_id LIKE 'gb_%'").fetchone()[0]
        assert cnt_after == before_cnt, f"unhealthy audit batch must write 0 rows: before={before_cnt} after={cnt_after}"
    finally:
        try:
            os.remove(p2)
        except OSError:
            pass
    print("PASS: 审计独立 4 线程池、微批量合并提交、ContextVar 归因、批次失败恢复与 Fail-Closed 全部通过")


def test_24_multiworker_coherence_and_limits() -> None:
    """R5：多 worker 阈值分摊、跨进程 epoch 缓存失效同步、SQLite 跨进程并发混合写与 CLI workers 透传。"""
    import argparse
    import subprocess
    import sys
    from finereport_mcp import cli as cli_mod
    from finereport_mcp.database import GatewayDB
    import finereport_mcp.pipeline as pipeline

    print("=== [24/24] Multi-Worker Limit Scaling, Cross-Process Cache Epoch & SQLite Write Race ===")
    orig_env = os.environ.get("FR_MCP_WORKERS")
    mw_dir = tempfile.mkdtemp(prefix="fr_mw_unit_")
    try:

        os.environ["FR_MCP_WORKERS"] = "2"
        assert pipeline._per_worker_limit(60) == 30
        assert pipeline._per_worker_limit(65) == 33
        assert pipeline._per_worker_limit(1) == 1
        assert pipeline._per_worker_limit(0) == 0

        uid = "mw_rl_u24"
        for _k in (uid,):
            pipeline._user_min_reqs.pop(_k, None)
            pipeline._user_day_reqs.pop(_k, None)
        for _ in range(30):
            ok, _ = pipeline._check_rate_limit(uid, 60, 2000)
            assert ok
        ok31, msg31 = pipeline._check_rate_limit(uid, 60, 2000)
        assert not ok31 and "每实例分摊 30" in msg31

        pipeline._user_min_reqs.pop(uid, None)
        for _ in range(30):
            ok, _ = pipeline._check_rate_limit(uid, 60, 2000)
            assert ok
        assert not pipeline._check_rate_limit(uid, 60, 2000)[0]
        pipeline._user_min_reqs.pop(uid, None)
        pipeline._user_day_reqs.pop(uid, None)

        pipeline._user_distinct_entries.pop(uid, None)
        assert pipeline._check_anti_scrape(uid, "e1", 4)[0]
        assert pipeline._check_anti_scrape(uid, "e2", 4)[0]
        assert not pipeline._check_anti_scrape(uid, "e3", 4)[0]
        assert pipeline._check_anti_scrape(uid, "e4", 0)[0]
        pipeline._user_distinct_entries.pop(uid, None)

        pipeline.clear_login_failure("mw_bf24")
        for _ in range(4):
            assert pipeline.check_login_bruteforce("mw_bf24", max_attempts=8)[0]
            pipeline.record_login_failure("mw_bf24")
        assert not pipeline.check_login_bruteforce("mw_bf24", max_attempts=8)[0]
        pipeline.clear_login_failure("mw_bf24")

        sem_q = pipeline._get_concurrency_semaphore(24)
        assert sem_q._value == 12, f"global query sem not scaled: {sem_q._value}"
        sem_ex = pipeline._get_export_semaphore(12)
        assert sem_ex._value == 6, f"export sem not scaled: {sem_ex._value}"
        sem_u = pipeline._get_user_semaphore("mw_sem_u24", 4)
        assert sem_u._value == 2, f"user sem not scaled: {sem_u._value}"

        os.environ["FR_MCP_WORKERS"] = "1"
        assert pipeline._get_concurrency_semaphore(24)._value == 24
        assert pipeline._get_export_semaphore(12)._value == 12

        captured = {}
        orig_uv_run = cli_mod.uvicorn.run
        cli_mod.uvicorn.run = lambda app_str, **kw: captured.update({"app": app_str, **kw})
        try:
            cli_mod._cmd_serve(argparse.Namespace(host="127.0.0.1", port=18099, reload=False, workers=2))
        finally:
            cli_mod.uvicorn.run = orig_uv_run
        assert captured["app"] == "finereport_mcp.main:app" and captured["workers"] == 2
        assert os.environ.get("FR_MCP_WORKERS") == "2"
        os.environ["FR_MCP_WORKERS"] = "1"

        mw_db = os.path.join(mw_dir, "epoch_shared.db")
        pdb = GatewayDB(db_path=mw_db)
        raw_tok = "frmcp_mw_epoch_test_token_24"
        pdb.save_token(raw_tok, {"user_id": "mw_epoch_u", "user_name": "E", "roles": ["user"], "is_admin": False}, "default", 1, fr_auth_token="fr_tok_before")

        assert pdb.get_token(raw_tok)["revoked"] is False
        old_min = pdb.get_settings()["rate_limit_per_min"]
        assert pdb.get_server("mw_new_srv") is None
        assert pdb.get_user_fr_session("default", "mw_sess_new") is None
        assert pdb.get_default_server() is not None

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        child_env = dict(os.environ, PYTHONPATH=repo_root, PYTHONUTF8="1")
        mutate_code = (
            "import sys\n"
            "from finereport_mcp.database import GatewayDB\n"
            "db = GatewayDB(db_path=sys.argv[1])\n"
            "tok = sys.argv[2]\n"
            "db.update_settings({'rate_limit_per_min': 777})\n"
            "db.revoke_token(tok)\n"
            "db.upsert_server({'id': 'mw_new_srv', 'name': 'MW New', 'base_url': 'http://mw-new.example.com', 'enabled': True, 'is_default': False})\n"
            "db.save_user_fr_session('default', 'mw_sess_new', fr_auth_token='jwt_from_other_proc')\n"
            "print('CHILD_MUTATE_OK')\n"
        )
        rc = subprocess.run(
            [sys.executable, "-X", "utf8", "-c", mutate_code, mw_db, raw_tok],
            env=child_env, capture_output=True, timeout=60,
        )
        assert rc.returncode == 0 and b"CHILD_MUTATE_OK" in rc.stdout, rc.stderr.decode("utf-8", "replace")[-1000:]

        assert pdb.get_token(raw_tok)["revoked"] is True, "cross-process token revoke did not invalidate local cache"
        assert pdb.get_settings()["rate_limit_per_min"] == 777, "cross-process settings update did not invalidate local cache"
        assert (pdb.get_server("mw_new_srv") or {}).get("name") == "MW New", "cross-process server negative-cache not invalidated"
        sess_new = pdb.get_user_fr_session("default", "mw_sess_new") or {}
        assert sess_new.get("fr_auth_token") == "jwt_from_other_proc", f"cross-process session cache stale: {sess_new}"

        pdb.update_settings({"rate_limit_per_min": old_min})
        assert pdb.get_settings()["rate_limit_per_min"] == old_min

        conc_db = os.path.join(mw_dir, "fresh_conc.db")
        writer_code = (
            "import sys\n"
            "from finereport_mcp.database import GatewayDB\n"
            "db = GatewayDB(db_path=sys.argv[1])\n"
            "tag = sys.argv[2]\n"
            "for i in range(10):\n"
            "    recs = [{'user_id': f'{tag}_b', 'action': 'query_cached', 'detail': f'{tag}_{i}_{j}'} for j in range(8)]\n"
            "    ids = db.write_audit_batch(recs)\n"
            "    assert len(ids) == 8 and all(x > 0 for x in ids)\n"
            "for i in range(20):\n"
            "    rid = db.write_audit({'user_id': f'{tag}_s', 'action': 'query_cached', 'detail': f'{tag}_s{i}'})\n"
            "    assert rid > 0\n"
            "print('WRITER_OK', tag)\n"
        )
        procs = [
            subprocess.Popen(
                [sys.executable, "-X", "utf8", "-c", writer_code, conc_db, tag],
                env=child_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            for tag in ("wA", "wB")
        ]
        for p in procs:
            out_b, err_b = p.communicate(timeout=120)
            assert p.returncode == 0 and b"WRITER_OK" in out_b, f"writer failed: {err_b.decode('utf-8', 'replace')[-1500:]}"
        with pdb.__class__(db_path=conc_db)._conn() as conn:
            n_b = conn.execute("SELECT COUNT(*) FROM unified_report_audit WHERE user_id LIKE 'w%_b'").fetchone()[0]
            n_s = conn.execute("SELECT COUNT(*) FROM unified_report_audit WHERE user_id LIKE 'w%_s'").fetchone()[0]
        assert n_b == 160 and n_s == 40, f"concurrent cross-process writes lost rows: batch={n_b}/160 single={n_s}/40"
        print(f"CROSS-PROCESS WRITE OK: 2 procs fresh init + 20 batch txns (160 rows) + 40 single writes, 0 lost, 0 locked errors")
        print("PASS: 限流/并发按 worker 分摊、CLI --workers 透传、4 域跨进程缓存立即失效、SQLite 多进程并发写全部通过")
    finally:
        if orig_env is None:
            os.environ.pop("FR_MCP_WORKERS", None)
        else:
            os.environ["FR_MCP_WORKERS"] = orig_env

        import finereport_mcp.pipeline as _p
        _p._semaphore = None
        _p._export_semaphore = None
        _p._user_semaphores.clear()
        shutil.rmtree(mw_dir, ignore_errors=True)


async def test_25_param_lazy_options_and_lru_cache() -> None:
    import time

    orig_params = pipeline.inspect_report_params
    orig_tree = pipeline.fetch_user_reports
    orig_q = pipeline.query_report_live
    opt_delay = {"sec": 3.0}

    async def fake_inspect_opts(fr_base_url, ft, target, include_options=True):
        if include_options:
            await asyncio.sleep(opt_delay["sec"])
            return {
                "entry_id": target["entry_id"], "name": target["name"], "options_pending_count": 0,
                "parameters": [
                    {"name": "SHOP_CODE", "label": "门店", "multi_select": True, "type": "string", "options": [{"value": "1001", "text": "望京店-1001"}], "_full_options": [{"value": "1001", "text": "望京店-1001"}]},
                    {"name": "KSSJ", "label": "开始时间", "type": "datetime", "date_format": "yyyyMMdd"},
                    {"name": "NY", "label": "年月", "type": "string"},
                ],
            }
        await asyncio.sleep(0.01)
        return {
            "entry_id": target["entry_id"], "name": target["name"], "options_pending_count": 1,
            "parameters": [
                {"name": "SHOP_CODE", "label": "门店", "multi_select": True, "type": "string"},
                {"name": "KSSJ", "label": "开始时间", "type": "datetime", "date_format": "yyyyMMdd"},
                {"name": "NY", "label": "年月", "type": "string"},
            ],
        }

    async def fake_tree25(ft, base=None):
        return [{"entry_id": "cpt25", "name": "参数懒加载测试表", "path": "/test/25.cpt", "report_type": "cpt", "query_mode": "excel_export"}]

    async def fake_query25(base, ft, target, params, max_parse_mb=20):
        return {"datasets": [{"name": "s", "columns": ["A"], "rows": [{"A": 1}]}], "row_count": 1}

    pipeline.inspect_report_params = fake_inspect_opts
    pipeline.fetch_user_reports = fake_tree25
    pipeline.query_report_live = fake_query25
    pipeline._param_cache.clear()
    pipeline._param_options_cache.clear()
    pipeline._param_cache_has_dropdown.clear()
    pipeline._inflight_param_probes.clear()
    pipeline._inflight_options_warm.clear()
    pipeline._query_cache.clear()
    pipeline._query_cache_lru.clear()
    pipeline._tree_cache.clear()
    pipeline._user_min_reqs.clear()
    pipeline._user_distinct_entries.clear()

    tok = {"user_id": "p25_u1", "user_name": "测25", "server_id": "default", "fr_auth_token": "fr_p25"}
    target = {"entry_id": "cpt25", "name": "参数懒加载测试表", "path": "/test/25.cpt", "report_type": "cpt", "query_mode": "excel_export"}
    srv = {"id": "default", "base_url": "http://127.0.0.1:9/webroot/decision"}
    try:
        t0 = time.perf_counter()
        res = await pipeline.execute_secure_query(tok, "cpt25", {"KSSJ": "2026-12-29", "NY": "202604"}, channel="MCP")
        dt_code = time.perf_counter() - t0
        assert res["row_count"] == 1, res
        assert dt_code < 1.5, f"日期/编码参数查询不应等待 3s 慢下拉选项，实际耗时 {dt_code:.2f}s"

        p_key = ("default", "p25_u1", "cpt25")
        bg_task = pipeline._inflight_options_warm.get(p_key)
        assert bg_task is not None, "存在下拉选项的参数应触发后台选项预热"
        await asyncio.wait_for(bg_task, timeout=5.0)
        assert "SHOP_CODE" in pipeline._param_options_cache.get(p_key, (0, {}))[1]
        assert p_key not in pipeline._param_cache_has_dropdown

        t1 = time.perf_counter()
        norm_w, _ = await pipeline.resolve_biz_params(tok, srv, target, {"SHOP_CODE": "望京店"})
        assert pipeline.time.perf_counter() - t1 < 0.2
        vals_w = norm_w["SHOP_CODE"] if isinstance(norm_w["SHOP_CODE"], list) else [norm_w["SHOP_CODE"]]
        assert vals_w == ["1001"], norm_w

        pipeline._param_cache.clear()
        pipeline._param_options_cache.clear()
        pipeline._param_cache_has_dropdown.clear()
        pipeline._inflight_param_probes.clear()
        pipeline._inflight_options_warm.clear()
        pipeline._query_cache.clear()
        opt_delay["sec"] = 6.0
        t2 = time.perf_counter()
        res_c = await pipeline.execute_secure_query(tok, "cpt25", {"SHOP_CODE": "望京店"}, channel="MCP")
        dt_slow_opt = time.perf_counter() - t2
        assert res_c["row_count"] == 1
        assert 3.5 < dt_slow_opt < 5.5, f"6s 慢下拉应被 4s 选项预算截断而非等满 20s+28s，实际总耗时 {dt_slow_opt:.2f}s"

        pipeline._param_cache.clear()
        pipeline._param_options_cache.clear()
        pipeline._param_cache_has_dropdown.clear()
        pipeline._inflight_param_probes.clear()
        pipeline._inflight_options_warm.clear()
        pipeline._query_cache.clear()
        t3 = time.perf_counter()
        res_d = await pipeline.execute_secure_query(tok, "cpt25", {"KSSJ": "2026-12-29"}, channel="MCP")
        dt_fast = time.perf_counter() - t3
        assert res_d["row_count"] == 1 and dt_fast < 1.0, f"日期参数冷慢下拉不应等待选项，实际 {dt_fast:.2f}s"

        for t in list(pipeline._inflight_options_warm.values()):
            t.cancel()
        for t in list(pipeline._inflight_param_probes.values()):
            t.cancel()
        await asyncio.sleep(0.05)

        pipeline._query_cache.clear()
        pipeline._query_cache_lru.clear()
        orig_budget = pipeline._MAX_QUERY_CACHE_EST_MB
        try:
            big_row = {f"c{j}": j for j in range(5)}
            fake_res = {"datasets": [{"columns": [f"c{j}" for j in range(5)], "rows": [big_row for _ in range(200)]}]}
            est_one = pipeline._est_cache_mb(fake_res)
            pipeline._MAX_QUERY_CACHE_EST_MB = est_one * 3.5
            for idx, name in enumerate(("A", "B", "C")):
                k = ("s", "u_lru", name, "{}")
                pipeline._put_query_cache(k, time.time(), fake_res, cache_ttl=300)
                await asyncio.sleep(0.01)

            _, hit = await pipeline._fetch_live_deduped(("s", "u_lru", "A", "{}"), 300, None, None)
            assert hit is True

            pipeline._put_query_cache(("s", "u_lru", "D", "{}"), time.time(), fake_res, cache_ttl=300)
            names_left = {k[2] for k in pipeline._query_cache}
            assert names_left == {"A", "C", "D"}, f"LRU 应淘汰最久未访问的 B，实际剩余 {names_left}"
            assert pipeline._MAX_QUERY_CACHE_EST_MB == est_one * 3.5
        finally:
            pipeline._MAX_QUERY_CACHE_EST_MB = orig_budget
        print("PASS: MCP层参数懒加载选项（不白耗20s预算/4s选项上限/后台预热）与 LRU 缓存淘汰通过")
    finally:
        pipeline.inspect_report_params = orig_params
        pipeline.fetch_user_reports = orig_tree
        pipeline.query_report_live = orig_q
        for t in list(pipeline._inflight_options_warm.values()):
            t.cancel()
        for t in list(pipeline._inflight_param_probes.values()):
            t.cancel()
        pipeline._param_cache.clear()
        pipeline._param_options_cache.clear()
        pipeline._param_cache_has_dropdown.clear()
        pipeline._inflight_options_warm.clear()
        pipeline._inflight_param_probes.clear()
        pipeline._query_cache.clear()
        pipeline._query_cache_lru.clear()


async def test_26_upstream_guardrail_and_circuit_breaker() -> None:
    import time
    from fastapi import HTTPException
    import finereport_mcp.database as db_mod

    sem = asyncio.Semaphore(50)
    orig_workers_env = os.environ.get("FR_MCP_WORKERS")
    pipeline._upstream_live_rate_events.clear()
    pipeline._local_cb_open_until = 0.0
    pipeline._query_cache.clear()
    pipeline._query_cache_lru.clear()
    pipeline._inflight_queries.clear()

    async def ok_fetch():
        return {"datasets": [], "row_count": 0}

    try:
        os.environ["FR_MCP_WORKERS"] = "2"
        pipeline.db.update_settings({
            "upstream_live_rate_per_min": 8,
            "upstream_cb_cooldown_seconds": 60,
            "upstream_cb_open_until": 0.0,
        })
        calls_a = 0

        async def counted_fetch():
            nonlocal calls_a
            calls_a += 1
            return {"datasets": [], "row_count": 0}

        for i in range(4):
            await asyncio.wait_for(
                pipeline._fetch_live_deduped(("rl26", str(i), "e", "p"), 0, sem, counted_fetch),
                timeout=5.0,
            )
        assert calls_a == 4, calls_a
        got_429 = None
        try:
            await pipeline._fetch_live_deduped(("rl26", "over", "e", "p"), 0, sem, counted_fetch)
        except HTTPException as exc:
            got_429 = exc
        assert got_429 is not None and got_429.status_code == 429, got_429
        assert "全局上游保护限速" in str(got_429.detail) and "120" not in str(got_429.detail)
        assert "8" in str(got_429.detail) and got_429.headers and "Retry-After" in got_429.headers
        assert calls_a == 4

        ck_hit = ("rl26", "cached", "e", "p")
        cached_payload = {"datasets": [], "row_count": 3, "marker": "from_cache"}
        pipeline._put_query_cache(ck_hit, time.time(), cached_payload, cache_ttl=300)
        pipeline._local_cb_open_until = time.time() + 120
        pipeline.db.update_settings({"upstream_cb_open_until": time.time() + 120})
        cache_calls = 0

        async def should_not_fetch():
            nonlocal cache_calls
            cache_calls += 1
            return {"datasets": [], "row_count": 1}

        t_c = time.perf_counter()
        res_c, hit_c = await pipeline._fetch_live_deduped(ck_hit, 300, sem, should_not_fetch)
        assert hit_c is True and res_c.get("marker") == "from_cache" and cache_calls == 0
        assert (time.perf_counter() - t_c) < 0.1

        pipeline._local_cb_open_until = 0.0
        pipeline._upstream_live_rate_events.clear()
        pipeline._query_cache.clear()
        pipeline._query_cache_lru.clear()
        pipeline.db.update_settings({"upstream_cb_open_until": 0.0, "upstream_live_rate_per_min": 120})
        anti_calls = 0

        async def anti_scrape_fetch():
            nonlocal anti_calls
            anti_calls += 1
            raise RuntimeError("UPSTREAM_BAD_RESPONSE: Fine-Dec_Default_Error_Tip 错误代码:11300015 访问频率过高被拦截")

        t_trip = time.perf_counter()
        got_503_first = None
        try:
            await pipeline._fetch_live_deduped(("cb26", "first", "e", "p"), 0, sem, anti_scrape_fetch)
        except HTTPException as exc:
            got_503_first = exc
        dt_trip = time.perf_counter() - t_trip
        assert got_503_first is not None and got_503_first.status_code == 503, got_503_first
        assert "11300015" in str(got_503_first.detail) and "熔断" in str(got_503_first.detail)
        assert got_503_first.headers and int(got_503_first.headers["Retry-After"]) >= 55
        assert anti_calls == 1 and dt_trip < 5.0
        stored_until = float(pipeline.db.get_settings().get("upstream_cb_open_until") or 0.0)
        assert stored_until > time.time() + 40, stored_until

        pipeline._local_cb_open_until = 0.0
        db_mod._SETTINGS_CACHE.pop(pipeline.db.db_path, None)
        other_worker_fetch_calls = 0

        async def other_worker_fetch():
            nonlocal other_worker_fetch_calls
            other_worker_fetch_calls += 1
            return {"datasets": [], "row_count": 1}

        t_cb2 = time.perf_counter()
        got_503_other = None
        try:
            await pipeline._fetch_live_deduped(("cb26", "second_worker", "e", "p"), 0, sem, other_worker_fetch)
        except HTTPException as exc:
            got_503_other = exc
        dt_cb2 = time.perf_counter() - t_cb2
        assert got_503_other is not None and got_503_other.status_code == 503
        assert other_worker_fetch_calls == 0 and dt_cb2 < 0.1, (other_worker_fetch_calls, dt_cb2)

        pipeline.db.update_settings({"upstream_cb_open_until": time.time() - 5})
        pipeline._local_cb_open_until = 0.0
        db_mod._SETTINGS_CACHE.pop(pipeline.db.db_path, None)
        res_after = await pipeline._fetch_live_deduped(("cb26", "after_cooldown", "e", "p"), 0, sem, ok_fetch)
        assert res_after[1] is False and res_after[0] == {"datasets": [], "row_count": 0}

        print("PASS: 26 upstream global rate limit (per-worker) + cross-worker 11300015 circuit breaker")
    finally:
        if orig_workers_env is None:
            os.environ.pop("FR_MCP_WORKERS", None)
        else:
            os.environ["FR_MCP_WORKERS"] = orig_workers_env
        pipeline.db.update_settings({
            "upstream_live_rate_per_min": 120,
            "upstream_cb_cooldown_seconds": 300,
            "upstream_cb_open_until": 0.0,
        })
        pipeline._upstream_live_rate_events.clear()
        pipeline._local_cb_open_until = 0.0
        pipeline._query_cache.clear()
        pipeline._query_cache_lru.clear()
        pipeline._inflight_queries.clear()


async def test_27_profile_mask_and_mcp_param_cache_safety() -> None:
    import time
    from finereport_mcp.analytics import compute_full_dataset_summary, analyze_dataset

    phone = "13812345678"
    idcard = "110105199003071234"
    rows = [{"备注": f"联系 {phone} / {idcard}", "手机": phone} for _ in range(4)]
    cols = ["备注", "手机"]
    summary = compute_full_dataset_summary(cols, rows, sensitive_columns={"手机"}, mask_inline_values=True)
    s_text = str(summary)
    assert phone not in s_text and idcard not in s_text, f"summary profile leaked unmasked phone/id: {s_text[:400]}"
    assert "138****5678" in s_text

    detail = analyze_dataset({"name": "t", "columns": cols, "rows": rows}, mask_enabled=True, mask_rules=list(DEFAULT_MASK_RULES))
    assert phone not in str(detail["matched_column_profiles"]) and idcard not in str(detail["matched_column_profiles"])
    assert phone not in str(detail["rows"])

    target = {"entry_id": "cpt27", "name": "参数缓存污染测试表", "path": "/cpt27.cpt", "report_type": "cpt", "query_mode": "excel_export"}
    orig_params_fn = pipeline.inspect_report_params
    orig_fetch_fn = pipeline.fetch_user_reports

    async def fake_tree(*_a, **_k):
        return [target]

    async def fake_params(*_a, **_kw):
        return {
            "entry_id": "cpt27", "name": target["name"],
            "parameters": [{"name": "P1", "label": "参数1", "required": True, "watermark": "", "options": [{"value": "1", "text": "选项1"}]}],
            "options_pending_count": 0,
        }

    pipeline.fetch_user_reports = fake_tree
    pipeline.inspect_report_params = fake_params
    pipeline._param_cache.clear()
    pipeline._param_options_cache.clear()
    pipeline._inflight_param_probes.clear()
    pipeline._inflight_options_warm.clear()
    pipeline.db.update_settings({"sync_fr_admin": False, "admin_users": ["admin"]})
    pipeline.db.save_token("frmcp_t27_cache_tok", {"user_id": "u27_admin", "user_name": "测试27", "roles": ["admin"], "is_admin": True}, "default", 1, fr_auth_token="jwt_t27")

    try:
        p_info_once = await pipeline._get_report_params_cached({"user_id": "u27_admin", "fr_auth_token": "jwt_t27"}, pipeline.db.get_server("default") or {"id": "default", "base_url": "http://mock"}, target)
        assert p_info_once["parameters"][0]["required"] is True
        p_key = next(iter(pipeline._param_cache.keys()))
        pipeline._param_cache[p_key] = (time.time(), p_info_once)

        from finereport_mcp.mcp_server import mcp_server as _mcp27
        _mcp27.session_manager._has_started = False
        transport = httpx.ASGITransport(app=gw_main.app)
        async with _mcp27.session_manager.run(), httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r = await client.post(
                "/mcp",
                headers={"Authorization": "Bearer frmcp_t27_cache_tok", "Accept": "application/json, text/event-stream", "Content-Type": "application/json"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "inspect_report_params", "arguments": {"entry_id": "cpt27"}}},
            )
            assert r.status_code == 200, r.text[:400]
            payload = _parse_mcp_response(r)
            res = payload.get("result") or {}
            content = res.get("content") or []
            assert content and not res.get("isError"), r.text[:600]

        for ck in list(pipeline._param_cache.keys()):
            for cp in pipeline._param_cache[ck][1].get("parameters") or []:
                assert "value_guide" not in cp, "MCP tool must not write value_guide into shared cached param dicts"
                assert cp.get("required") is not False or "必输" not in str(cp.get("watermark") or "")
        cached_c = pipeline._param_cache[p_key][1]["parameters"][0]
        assert cached_c.get("required") is True, f"cached allowBlank required got corrupted: {cached_c}"
        pipeline.db.revoke_token("frmcp_t27_cache_tok")
    finally:
        pipeline.inspect_report_params = orig_params_fn
        pipeline.fetch_user_reports = orig_fetch_fn
        pipeline._param_cache.clear()
        pipeline._param_options_cache.clear()
        pipeline._inflight_param_probes.clear()
        pipeline._inflight_options_warm.clear()
    print("PASS: 27 列画像手机号/身份证内联脱敏与 MCP 参数工具不改写共享缓存通过")


async def test_28_cross_worker_shared_cache_and_swr() -> None:
    import time
    sem = asyncio.Semaphore(20)
    ck = ("s28", "u28_shared", "entry28", '{"P":"1"}')
    pipeline.db.clear_shared_query_cache()
    pipeline._query_cache.clear()
    pipeline._query_cache_lru.clear()
    pipeline._inflight_queries.clear()
    pipeline._upstream_live_rate_events.clear()
    pipeline._local_cb_open_until = 0.0
    pipeline.db.update_settings({"upstream_live_rate_per_min": 0, "upstream_cb_open_until": 0.0, "stale_cache_serve_seconds": 600})

    async def drain_bg():
        for _ in range(60):
            all_t = [t for t in list(pipeline._inflight_queries.values()) if not t.done()] + [t for t in list(pipeline._SHARED_CACHE_TASKS) if not t.done()]
            if not all_t:
                return
            await asyncio.wait(all_t, timeout=2.0)

    calls_a = 0

    async def fetch_a():
        nonlocal calls_a
        calls_a += 1
        return {"report_title": "共享缓存测试", "datasets": [{"name": "d", "columns": ["编码"], "rows": [{"编码": "secret_val_28_A"}]}], "rows": [{"编码": "secret_val_28_A"}]}

    try:
        r1, hit1 = await pipeline._fetch_live_deduped(ck, 300, sem, fetch_a, use_shared_cache=True, stale_ttl=600)
        assert hit1 is False and calls_a == 1
        await drain_bg()
        key_hex = pipeline._shared_cache_key_hex(ck)
        with pipeline.db._conn() as conn:
            row = conn.execute("SELECT payload FROM shared_query_cache WHERE cache_key=?", (key_hex,)).fetchone()
        assert row is not None, "shared cache blob was not persisted to SQLite"
        raw_blob = bytes(row[0])
        assert b"secret_val_28_A" not in raw_blob, "shared cache stored plaintext business data in DB!"

        pipeline._query_cache.clear()
        pipeline._query_cache_lru.clear()
        calls_other_worker = 0

        async def fetch_other():
            nonlocal calls_other_worker
            calls_other_worker += 1
            return {"datasets": [], "rows": []}

        r2, hit2 = await pipeline._fetch_live_deduped(ck, 300, sem, fetch_other, use_shared_cache=True, stale_ttl=600)
        assert hit2 is True and calls_other_worker == 0, "expected cross-worker shared cache hit without calling upstream"
        assert r2["datasets"][0]["rows"][0]["编码"] == "secret_val_28_A"

        stale_ts = time.time() - 420
        pipeline._query_cache[ck] = (stale_ts, r1)
        swr_calls = 0

        async def fetch_new_b():
            nonlocal swr_calls
            swr_calls += 1
            await asyncio.sleep(0.4)
            return {"report_title": "刷新后B", "datasets": [{"name": "d", "columns": ["编码"], "rows": [{"编码": "fresh_val_B"}]}], "rows": [{"编码": "fresh_val_B"}]}

        t_s = time.perf_counter()
        r_stale, hit_s = await pipeline._fetch_live_deduped(ck, 300, sem, fetch_new_b, use_shared_cache=False, stale_ttl=600)
        dt_stale = time.perf_counter() - t_s
        assert hit_s is True and r_stale.get("_stale_served") is True and dt_stale < 0.15, (hit_s, dt_stale)
        await drain_bg()
        assert swr_calls == 1, f"SWR background refresh should run exactly once, got {swr_calls}"
        assert pipeline._query_cache[ck][1]["datasets"][0]["rows"][0]["编码"] == "fresh_val_B"

        r_force, hit_force = await pipeline._fetch_live_deduped(ck, 300, sem, fetch_new_b, use_shared_cache=False, stale_ttl=600, skip_cache_read=True)
        assert hit_force is False and swr_calls == 2
    finally:
        pipeline.db.clear_shared_query_cache()
        pipeline._query_cache.clear()
        pipeline._query_cache_lru.clear()
        pipeline._inflight_queries.clear()
        pipeline.db.update_settings({"upstream_live_rate_per_min": 120, "stale_cache_serve_seconds": 600})
        await drain_bg()
    print("PASS: 28 跨 worker 加密共享结果缓存（不落明文）+ SWR 陈旧秒回后台单飞刷新 + skip_cache_read 通过")


def test_29_crypto_settings_identity_ssl_hardening() -> None:
    import concurrent.futures
    import tempfile
    import time
    from finereport_mcp.crypto import TokenCipher
    from finereport_mcp import fr_client as fc

    with tempfile.TemporaryDirectory() as td:
        key_db = os.path.join(td, "nested", "finereport_mcp.db")
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            ciphers = list(ex.map(lambda _: TokenCipher(db_path=key_db), range(8)))
        cipher_tokens = [c.encrypt_secret("cross_worker_secret") for c in ciphers]
        for c in ciphers:
            for ct in cipher_tokens:
                assert c.decrypt_secret(ct) == "cross_worker_secret", "concurrent O_EXCL key creation produced mismatched keys"

    orig_min = pipeline.db.get_settings().get("max_concurrent_queries", 24)
    for bad_patch in ({"max_concurrent_queries": -3}, {"max_concurrent_queries": "abc"}, {"max_concurrent_queries": True}, {"rate_limit_per_min": -10}):
        try:
            pipeline.db.update_settings(bad_patch)
            raise AssertionError(f"update_settings should have rejected {bad_patch}")
        except ValueError:
            pass
    pipeline.db.update_settings({"max_concurrent_queries": orig_min})
    try:
        pipeline.db.update_settings({"upstream_live_rate_per_min": -1})
        raise AssertionError("negative upstream_live_rate_per_min must raise ValueError")
    except ValueError:
        pass

    pipeline._user_day_reqs.pop("u29_noday", None)
    ok_rl, _ = pipeline._check_rate_limit("u29_noday", 100, 0)
    assert ok_rl and "u29_noday" not in pipeline._user_day_reqs, "per_day<=0 must not accumulate day deques"
    pipeline._user_min_reqs.pop("u29_noday", None)

    async def _t():
        target = {"entry_id": "e29", "name": "身份参数测试", "path": "/29.cpt", "report_type": "cpt"}
        pkey = ("default", "u29", "e29")
        info = {"parameters": [{"name": "login_name", "label": "登录人", "identity_param": True, "default_value": "zhangsan", "type": "string"}]}
        pipeline._param_cache[pkey] = (time.time(), info)
        pipeline._param_options_cache[pkey] = (time.time(), {})
        pipeline._param_cache_has_dropdown.discard(pkey)
        try:
            norm, notes = await pipeline.resolve_biz_params({"user_id": "u29"}, {"id": "default", "base_url": "http://mock"}, target, {"login_name": "evil_admin"})
            assert norm.get("login_name") == "zhangsan", norm
            assert any("身份参数" in n for n in notes), notes
        finally:
            pipeline._param_cache.pop(pkey, None)
            pipeline._param_options_cache.pop(pkey, None)

    asyncio.run(_t())

    ctx1 = fc._get_shared_ssl_context()
    ctx2 = fc._get_shared_ssl_context()
    assert ctx1 is ctx2
    _ = fc._new_fr_async_client(timeout=5.0)
    t0 = time.perf_counter()
    clients = [fc._new_fr_async_client(timeout=5.0) for _ in range(20)]
    dt_ms = (time.perf_counter() - t0) * 1000.0
    async def _close_clients():
        for c in clients:
            await c.aclose()
    asyncio.run(_close_clients())
    assert dt_ms < 200.0, f"warm client creation too slow: {dt_ms:.1f}ms for 20 clients"
    import gc
    clients.clear()
    gc.collect()
    print(f"PASS: 29 并发原子建 Fernet 密钥 + 设置范围校验 + 身份参数强制绑定 + 关日限不攒内存 + 预建SSLContext构造20个client仅 {dt_ms:.2f}ms")


async def test_30_mcp_tool_protocol_and_compactness() -> None:
    print("=== [30/30] MCP 注解/字段描述、紧凑报文、口径与越权审计、多选与 SKU 修复 ===")
    import time
    from mcp.server.mcpserver.exceptions import ToolError
    import finereport_mcp.mcp_server as mcp_srv
    from finereport_mcp import pipeline

    db = gw_main.db
    tok30 = "frmcp_test30_tok"
    db.save_token(tok30, {"user_id": "u30", "user_name": "测试30", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_t30")
    fake_tree30 = [{"entry_id": "cpt_30_valid", "path": "sales/30.cpt", "name": "测试30报表", "report_type": "cpt", "folder": "销售"}]

    orig_fetch = pipeline.fetch_user_reports
    orig_insp = mcp_srv.inspect_report_params_secure
    orig_query = mcp_srv.execute_secure_query
    orig_analysis = mcp_srv.execute_secure_analysis

    async def _fake_tree(*_a, **_kw):
        return fake_tree30

    pipeline.fetch_user_reports = _fake_tree
    pipeline._tree_cache.clear()

    try:
        transport = httpx.ASGITransport(app=gw_main.app)
        mcp_srv.mcp_server.session_manager._has_started = False
        async with mcp_srv.mcp_server.session_manager.run(), httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            hdr = {"Authorization": f"Bearer {tok30}", "Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
            await client.post("/mcp", headers=hdr, json={"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t30", "version": "1"}}})
            r_tl = await client.post("/mcp", headers=hdr, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
            assert r_tl.status_code == 200, r_tl.text[:400]
            tools = _parse_mcp_response(r_tl)["result"]["tools"]
        mcp_srv.mcp_server.session_manager._has_started = False

        assert [t["name"] for t in tools] == ["whoami", "list_my_reports", "ask_report", "inspect_report_params", "query_report", "analyze_report", "export_report"]
        tl_chars = len(json.dumps(tools, ensure_ascii=False))
        for t in tools:
            assert t.get("title"), f"缺 title: {t['name']}"
            ann = t.get("annotations") or {}
            assert ann.get("idempotentHint") is True and ann.get("destructiveHint") is False, ann
            if t["name"] == "export_report":
                assert ann.get("readOnlyHint") is False, ann
            else:
                assert ann.get("readOnlyHint") is True, ann
            props = (t.get("inputSchema") or {}).get("properties") or {}
            for pk, pv in props.items():
                assert pv.get("description"), f"{t['name']}.{pk} 缺参数 description"
        assert tl_chars < 9000, f"tools/list 仍过大: {tl_chars}"
        assert len(mcp_srv.mcp_server.instructions or "") < 1000, len(mcp_srv.mcp_server.instructions or "")
        print(f"tools/list 体积: {tl_chars} chars（原 10725），7 工具注解与全参数 description 齐全")

        def _params_20():
            plist = [
                {"name": "SKU", "label": "商品编码", "type": "text", "options": [{"value": "300952", "text": "速冻牛肉"}, {"value": "300953", "text": "香辣鸡腿"}], "options_count": 128, "multi_select": True},
                {"name": "KSSJ", "label": "开始时间", "type": "date", "date_format": "yyyyMMdd", "default_value": "2026-12-28"},
                {"name": "JSSJ", "label": "结束时间", "type": "date", "date_format": "yyyyMMdd", "default_value": "2026-12-28"},
                {"name": "CITY", "label": "城市", "options": [{"value": "北京", "text": "北京"}, {"value": "上海", "text": "上海"}]},
                {"name": "FINE_USERNAME", "identity_param": True, "default_value": "u30"},
            ]
            for i in range(15):
                plist.append({"name": f"DIM{i}", "label": f"维度{i}", "multi_select": True, "options": [{"value": f"C{i}{j}", "text": f"选项{j}"} for j in range(10)]})
            return {"entry_id": "cpt_30_valid", "report_name": "测试30报表", "parameters": plist}

        async def _fake_insp(**kwargs):
            return _params_20()

        mcp_srv.inspect_report_params_secure = _fake_insp
        tok_ctx = _request_ctx_token(mcp_srv, tok30, public_base_url="http://testserver")
        try:
            insp_txt = await mcp_srv.inspect_report_params("cpt_30_valid")
            assert "\n" not in insp_txt, "inspect 输出仍含缩进换行"
            assert "6位年月" not in insp_txt and "2026-03" not in insp_txt, "6 位 SKU 仍被误判为年月"
            assert "value_guide" not in insp_txt and "call_templates" not in insp_txt
            p_json = json.loads(insp_txt)
            assert "北京" in p_json["parameters"][3]["options"], "value==text 未压缩为字符串"
            sku_p = p_json["parameters"][0]
            assert isinstance(sku_p["options"][0], dict) and sku_p["options"][0]["value"] == "300952"
            assert len(insp_txt) < 8000, f"20 参数精简输出过大: {len(insp_txt)}"

            now_ts = time.time()
            audit_captured = []
            orig_safe_audit = mcp_srv._safe_write_audit

            async def _spy_audit(rec):
                audit_captured.append(rec)
                return 1

            mcp_srv._safe_write_audit = _spy_audit
            try:
                try:
                    await mcp_srv.query_report("nonexistent_30_probe")
                    raise AssertionError("非法 entry_id 未拦截")
                except ToolError as te:
                    assert "[403]" in str(te) and "list_my_reports" in str(te), str(te)
                assert audit_captured and any(a["action"] == "priv_escalation" for a in audit_captured), audit_captured
                assert audit_captured[-1]["action"] == "tool_error" and "query_report" in (audit_captured[-1].get("detail") or ""), audit_captured
            finally:
                mcp_srv._safe_write_audit = orig_safe_audit

            wide_rows = [["1,234.5", "华东", 99, 88, 77, 66, 55, 44, 33, 22, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2][:39]]
            wide_cols = [f"列{i}" for i in range(len(wide_rows[0]))]

            async def _fake_q(**kwargs):
                return {
                    "entry_id": "cpt_30_valid", "report_name": "测试30报表", "row_count": 1, "total_original_rows": 1,
                    "truncated": False, "oversized": False, "cache_hit": False, "latency_ms": 12,
                    "applied_params": {"KSSJ": "20261228", "JSSJ": "20261228", "HBKSSJ": "20261129", "HBJSSJ": "20261228", "FINE_USERNAME": "u30", "SKU": ""},
                    "summary": "整体概况", "markdown": "| a | b |\n|---|---|\n| 1 | 2 |", "param_notes": [],
                    "datasets": [{"name": "主表", "columns": wide_cols, "rows": wide_rows, "row_count": 1}],
                    "export_links": {}, "multi_block": False,
                }

            mcp_srv.execute_secure_query = _fake_q
            q_txt = await mcp_srv.query_report("cpt_30_valid", params={"KSSJ": "2026-12-28", "JSSJ": "2026-12-28"})
            assert "对比期口径强提醒" in q_txt and "30天" in q_txt, q_txt[:500]
            assert "token=" not in q_txt, "普通 query 输出不应带明文 token"
            assert "| 指标 | 值 |" in q_txt, "1 行宽表未转 KV"
            q_meta = json.loads(q_txt.split("```json\n", 1)[1].rsplit("\n```", 1)[0])
            assert "FINE_USERNAME" not in q_meta["applied_params"] and "SKU" not in q_meta["applied_params"]
            assert q_meta["preview_url"] and "token=" not in q_meta["preview_url"]

            async def _fake_a(**kwargs):
                return {
                    "entry_id": "cpt_30_valid", "report_name": "测试30报表", "mode": "group", "source_total_rows": 1,
                    "matched_rows": 1, "returned_rows": 1, "truncated": False, "cache_hit": True, "latency_ms": 2,
                    "summary": "分组汇总完成", "markdown": "| 大区 | 总业绩 |\n|---|---|\n| 华东 | 100 |",
                    "rows": [{f"指标{i}": f"值{i}" for i in range(12)}],
                    "applied_params": {"KSSJ": "20261228", "JSSJ": "20261228"}, "param_notes": ["缓存复用提示"],
                }

            mcp_srv.execute_secure_analysis = _fake_a
            a_txt = await mcp_srv.analyze_report("cpt_30_valid", group_by=["大区"], metrics={"总业绩": "sum"})
            assert "| 指标 | 值 |" in a_txt, a_txt
            assert len(a_txt) < 900, f"analyze 紧凑输出过大: {len(a_txt)} -> {a_txt}"
            assert "token=" not in a_txt and "缓存复用提示" not in a_txt

            async def _fake_q_multi(**kwargs):
                return {
                    "entry_id": "cpt_30_valid", "report_name": "多区块表", "row_count": 5, "total_original_rows": 5,
                    "truncated": False, "cache_hit": True, "latency_ms": 3, "applied_params": {},
                    "summary": "多块概况", "markdown": "错位拼接表_MUST_NOT_APPEAR",
                    "datasets": [{"name": "块A", "columns": ["X"], "rows": [], "multi_block": True}], "export_links": {},
                }

            mcp_srv.execute_secure_query = _fake_q_multi
            mq_txt = await mcp_srv.query_report("cpt_30_valid")
            assert "错位拼接表_MUST_NOT_APPEAR" not in mq_txt and "多区块复杂排版" in mq_txt

            p_txt = mcp_srv.analyze_finereport("会员")
            assert "非中文 label" not in p_txt and "ask_report" in p_txt and "name 或中文 label" in p_txt
            r_txt = await mcp_srv.read_report_resource("cpt_30_valid")
            assert "元信息资源" in json.loads(r_txt)["note"]
        finally:
            try:
                mcp_srv._request_ctx.reset(tok_ctx)
            except Exception:
                pass
    finally:
        pipeline.fetch_user_reports = orig_fetch
        mcp_srv.inspect_report_params_secure = orig_insp
        mcp_srv.execute_secure_query = orig_query
        mcp_srv.execute_secure_analysis = orig_analysis
        pipeline._tree_cache.clear()
        db.revoke_token(tok30)

    print("PASS: 30 MCP 注解/参数描述/紧凑输出/口径提醒/越权审计/SKU 与宽表修复全部通过")



async def test_31_slow_empty_guard_and_monitor_test_filter() -> None:
    print("=== [31/31] 参数值反查找表、空参超时冷却拦截(缓存优先)、监控过滤测试身份 ===")
    import time
    from datetime import datetime
    import finereport_mcp.mcp_server as mcp_srv
    from finereport_mcp import pipeline, database
    from fastapi import HTTPException

    db = gw_main.db
    tok31 = "frmcp_test31_tok"
    db.save_token(tok31, {"user_id": "u31", "user_name": "测试31", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_t31")

    vis31 = [
        {"entry_id": "eid_t31_a", "path": "qw/a.cpt", "name": "3_企微社群转发数据", "report_type": "cpt", "folder": "企微"},
        {"entry_id": "eid_t31_b", "path": "qw/b.cpt", "name": "4_朋友圈转发数据", "report_type": "cpt", "folder": "企微"},
    ]

    orig_list_secure = mcp_srv.list_user_reports_secure
    orig_search = mcp_srv._search_cpt_reports
    orig_pv = pipeline.find_reports_by_param_value

    async def _fake_list_secure(**_kw):
        return list(vis31)

    async def _fake_search(_ctx, _kw, **_kw2):
        return [], ""

    def _fake_pv(_sid, _uid, _kw, limit=8):
        if "满赠" in _kw or "1229" in _kw:
            return [("eid_t31_a", "PLAN", "1229-满赠活动"), ("eid_t31_noauth", "PLAN", "1229-满赠活动")]
        return []

    mcp_srv.list_user_reports_secure = _fake_list_secure
    mcp_srv._search_cpt_reports = _fake_search
    pipeline.find_reports_by_param_value = _fake_pv

    try:
        transport = httpx.ASGITransport(app=gw_main.app)
        mcp_srv.mcp_server.session_manager._has_started = False
        async with mcp_srv.mcp_server.session_manager.run(), httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            hdr = {"Authorization": f"Bearer {tok31}", "Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
            await client.post("/mcp", headers=hdr, json={"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t31", "version": "1"}}})
            r_tc = await client.post("/mcp", headers=hdr, json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_my_reports", "arguments": {"keyword": "1229满赠活动"}}})
            assert r_tc.status_code == 200, r_tc.text[:300]
            sc = _parse_mcp_response(r_tc)
            content = sc["result"]["content"]
            txt = "".join(c.get("text", "") for c in content if c.get("type") == "text")
            payload = json.loads(txt)
        mcp_srv.mcp_server.session_manager._has_started = False

        assert payload["reports"] and payload["reports"][0]["entry_id"] == "eid_t31_a", payload
        assert payload["reports"][0].get("matched_param") == "PLAN" and payload["reports"][0].get("matched_value") == "1229-满赠活动"
        ids_out = [r["entry_id"] for r in payload["reports"]]
        assert "eid_t31_noauth" not in ids_out, f"参数值反查泄露了无权限报表: {ids_out}"
        assert "matched_param" in payload.get("hint", "") or "参数值匹配" in payload.get("hint", ""), payload.get("hint")

        pipeline.find_reports_by_param_value = orig_pv
        pk_test = ("srv_t31", "u_t31_pv", "eid_pv_local")
        pipeline._param_options_cache[pk_test] = (time.time(), {"PLAN": [{"value": "P01", "text": "1229-满赠活动"}]})
        try:
            hits_local = pipeline.find_reports_by_param_value("srv_t31", "u_t31_pv", "满赠活动")
            assert hits_local and hits_local[0][0] == "eid_pv_local" and hits_local[0][1] == "PLAN", hits_local
            assert pipeline.find_reports_by_param_value("srv_t31", "u_other", "满赠活动") == [], "用户间参数缓存未隔离"
        finally:
            pipeline._param_options_cache.pop(pk_test, None)

        calls31 = {"n": 0}

        async def _fake_live_fetch():
            calls31["n"] += 1
            return {"datasets": [{"columns": ["a"], "rows": [{"a": 1}]}], "rows": [{"a": 1}]}

        sem31 = asyncio.Semaphore(4)
        ck_hot = ("s31", "u31", "hot", "{}")
        ck_cold = ("s31", "u31", "cold", "{}")
        res_hot, hit_hot = await pipeline._fetch_live_deduped(cache_key=ck_hot, cache_ttl=300, sem=sem31, fetch_fn=_fake_live_fetch)
        assert hit_hot is False and calls31["n"] == 1
        res_hot2, hit_hot2 = await pipeline._fetch_live_deduped(
            cache_key=ck_hot, cache_ttl=300, sem=sem31, fetch_fn=_fake_live_fetch, live_block_reason="冷却拦截测试",
        )
        assert hit_hot2 is True and calls31["n"] == 1 and res_hot2["rows"] == [{"a": 1}], "空参冷却误拦了本可秒回的缓存"

        blocked_ok = False
        try:
            await pipeline._fetch_live_deduped(
                cache_key=ck_cold, cache_ttl=300, sem=sem31, fetch_fn=_fake_live_fetch, live_block_reason="空参冷却拦截测试",
            )
        except HTTPException as exc_b:
            assert exc_b.status_code == 400 and "空参冷却拦截测试" in str(exc_b.detail)
            blocked_ok = True
        assert blocked_ok and calls31["n"] == 1, f"冷缓存空参未拦截或打到了上游: calls={calls31['n']}"
        pipeline._query_cache.pop(ck_hot, None)

        now_s = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        test_rows31 = [
            {"server_id": "default", "user_id": "real_u31", "user_name": "真实用户甲", "channel": "MCP", "action": "query", "target": "r1", "row_count": 5, "latency_ms": 120, "risk_level": "NORMAL", "detail": "ok", "token_prefix": "frmcp_real31.."},
            {"server_id": "default", "user_id": "sales01", "user_name": "张伟2", "channel": "MCP", "action": "query", "target": "r1", "row_count": 3, "latency_ms": 110, "risk_level": "NORMAL", "detail": "ok", "token_prefix": "frmcp_sales01."},
            {"server_id": "default", "user_id": "fcb_99999", "user_name": "钉住压测99", "channel": "MCP", "action": "query_failed", "target": "r1", "row_count": 0, "latency_ms": 400, "risk_level": "NORMAL", "detail": "fail", "token_prefix": "frmcp_fcb31..."},
            {"server_id": "default", "user_id": "smoke_test_31", "user_name": "部署冒烟", "channel": "MCP", "action": "query", "target": "r1", "row_count": 1, "latency_ms": 100, "risk_level": "NORMAL", "detail": "ok", "token_prefix": "frmcp_smoke31."},
            {"server_id": "default", "user_id": "shake_1", "user_name": "抖动0", "channel": "MCP", "action": "query", "target": "r1", "row_count": 1, "latency_ms": 100, "risk_level": "NORMAL", "detail": "ok", "token_prefix": "frmcp_shake31."},
        ]
        db.save_user_fr_session('default', 'real_u31', fr_auth_token='jwt_real31')
        for tr in test_rows31:
            db.write_audit(tr)

        rk_no_test = db.get_user_behavior_summary(hours=24, include_test=False)
        uids_no_test = [r["user_id"] for r in rk_no_test]
        assert "real_u31" in uids_no_test and "sales01" in uids_no_test and "fcb_99999" not in uids_no_test and "smoke_test_31" not in uids_no_test and "shake_1" not in uids_no_test, uids_no_test

        rk_with_test = db.get_user_behavior_summary(hours=24, include_test=True)
        uids_with_test = [r["user_id"] for r in rk_with_test]
        assert "fcb_99999" in uids_with_test and "real_u31" in uids_with_test

        act_no_test = db.get_mcp_activity(hours=24, include_test=False)
        assert all(r["user_id"] != "fcb_99999" for r in act_no_test)

        raw_cnt = 0
        with db._conn() as conn:
            raw_cnt = conn.execute("SELECT COUNT(*) FROM unified_report_audit WHERE user_id = ?", ("fcb_99999",)).fetchone()[0]
        assert raw_cnt >= 1, "监控过滤误删了原始审计日志！"

        assert "_TEST_IDENTITY_EXCL_SQL" in open(database.__file__, encoding="utf-8").read()
    finally:
        mcp_srv.list_user_reports_secure = orig_list_secure
        mcp_srv._search_cpt_reports = orig_search
        pipeline.find_reports_by_param_value = orig_pv
        db.revoke_token(tok31)

    print("PASS: 31 参数值反查与权限隔离/空参拦截缓存优先/监控过滤测试且不删审计 全部通过")



async def test_32_updater_module_and_api_guards() -> None:
    from pathlib import Path
    print("=== [32/32] 更新管理：版本比较/SSRF与压缩包安全/语法预检/离线包识别/API权限与版本号 ===")
    import io as _io
    import tarfile as _tf
    import tempfile as _tf2
    import zipfile as _zf
    from finereport_mcp import updater

    assert updater.is_newer_version("1.10", "1.2") is True
    assert updater.is_newer_version("v1.1", "1.0") is True
    assert updater.is_newer_version("1.0", "1.0") is False

    ok_local, _ = updater.is_safe_manifest_url("http://127.0.0.1:8000/m.json")
    assert ok_local is False
    ok_loc2, _ = updater.is_safe_manifest_url("http://localhost/m.json")
    assert ok_loc2 is False
    ok_pub, _ = updater.is_safe_manifest_url("https://example.com/releases/manifest.json")
    assert ok_pub is True

    tmp_root = Path(_tf2.mkdtemp(prefix="fr_updater_test_"))
    orig_data_dir = updater.DATA_DIR
    updater.DATA_DIR = tmp_root / "data"
    updater.DATA_DIR.mkdir(parents=True, exist_ok=True)

    orig_http_get = updater._http_get_json
    try:
        assert updater.get_current_version() == updater.APP_VERSION
        saved_cfg = updater.save_update_config("https://example.com/rel/manifest.json")
        assert saved_cfg["manifest_url"] == "https://example.com/rel/manifest.json"
        try:
            updater.save_update_config("ftp://example.com/m.json")
            assert False, "ftp:// 应被拒绝"
        except ValueError:
            pass

        def _fake_get_json(_url):
            return {"version": "1.1", "download_url": "/rel/p.tar.gz", "sha256": "a" * 64, "notes": "新增导出优化\n修复慢查询"}
        updater._http_get_json = _fake_get_json
        chk = await updater.check_for_updates("https://example.com/rel/manifest.json")
        assert chk["has_update"] is True and chk["latest_version"] == "1.1"
        assert chk["download_url"] == "https://example.com/rel/p.tar.gz", chk["download_url"]
        assert chk["notes"] == ["新增导出优化", "修复慢查询"]

        pkg_zip = tmp_root / "good_pkg.zip"
        with _zf.ZipFile(pkg_zip, "w") as zf:
            zf.writestr("finereport-mcp-1.1/finereport_mcp/__init__.py", "")
            zf.writestr("finereport-mcp-1.1/finereport_mcp/main.py", "APP = 1\n")
            zf.writestr("finereport-mcp-1.1/finereport_mcp/updater.py", 'APP_VERSION = "1.1"\n')
            zf.writestr("finereport-mcp-1.1/static/index.html", "<html>1.1</html>")
        info = updater.inspect_package(pkg_zip, tmp_root / "work_good")
        assert info["py_count"] == 3 and info["package_version"] == "1.1", info
        assert str(info["src_root"]).endswith("finereport-mcp-1.1")

        evil_zip = tmp_root / "evil_pkg.zip"
        with _zf.ZipFile(evil_zip, "w") as zf:
            zf.writestr("../evil_escape.py", "print('bad')")
        try:
            updater.inspect_package(evil_zip, tmp_root / "work_evil")
            assert False, "Zip Slip 路径穿越应被拒绝"
        except ValueError as exc:
            assert "不安全路径" in str(exc)
        assert not (tmp_root / "evil_escape.py").exists()

        bad_py_zip = tmp_root / "bad_syntax.zip"
        with _zf.ZipFile(bad_py_zip, "w") as zf:
            zf.writestr("finereport_mcp/__init__.py", "")
            zf.writestr("finereport_mcp/main.py", "def broken(:\n")
            zf.writestr("finereport_mcp/updater.py", 'APP_VERSION = "1.2"\n')
        try:
            updater.inspect_package(bad_py_zip, tmp_root / "work_badpy")
            assert False, "语法错误包应被预检拒绝"
        except ValueError as exc:
            assert "语法错误" in str(exc)

        tar_symlink = tmp_root / "sym_pkg.tar.gz"
        with _tf.open(tar_symlink, "w:gz") as tf:
            ti = _tf.TarInfo("link_passwd")
            ti.type = _tf.SYMTYPE
            ti.linkname = "/etc/passwd"
            tf.addfile(ti)
        try:
            updater._safe_extract(tar_symlink, tmp_root / "work_tar")
            assert False, "tar 软链接应被拒绝"
        except ValueError as exc:
            assert "链接" in str(exc)
        updater._http_get_json = orig_http_get
    finally:
        updater.DATA_DIR = orig_data_dir

    updater.DATA_DIR = tmp_root / "data_api"
    updater.DATA_DIR.mkdir(parents=True, exist_ok=True)
    db = gw_main.db
    tok_adm = "frmcp_test32_admin"
    tok_usr = "frmcp_test32_user"
    db.save_token(tok_adm, {"user_id": "u32_adm", "user_name": "管理员32", "roles": ["admin"], "is_admin": True}, server_id="default", ttl_hours=1, fr_auth_token="jwt_t32a")
    db.save_token(tok_usr, {"user_id": "u32_usr", "user_name": "普通用户32", "roles": ["user"], "is_admin": False}, server_id="default", ttl_hours=1, fr_auth_token="jwt_t32u")
    try:
        transport = httpx.ASGITransport(app=gw_main.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_ver = await client.get("/api/version")
            assert r_ver.status_code == 200 and r_ver.json().get("version"), r_ver.text

            r_noauth = await client.get("/api/admin/updates/status")
            assert r_noauth.status_code == 401, r_noauth.status_code

            h_usr = {"Authorization": f"Bearer {tok_usr}"}
            r_u_status = await client.get("/api/admin/updates/status", headers=h_usr)
            assert r_u_status.status_code == 403, r_u_status.status_code
            r_u_up = await client.post("/api/admin/updates/apply-upload", headers=h_usr, content=b"not-a-pkg")
            assert r_u_up.status_code == 403, r_u_up.status_code
            r_u_online = await client.post("/api/admin/updates/apply-online", headers=h_usr, json={"version": "9.9", "download_url": "https://example.com/x.tar.gz"})
            assert r_u_online.status_code == 403, r_u_online.status_code

            h_adm = {"Authorization": f"Bearer {tok_adm}"}
            r_a_status = await client.get("/api/admin/updates/status", headers=h_adm)
            assert r_a_status.status_code == 200 and "current_version" in r_a_status.json(), r_a_status.text

            bad_up = await client.post("/api/admin/updates/apply-upload", headers=h_adm, content=b"x" * 100)
            assert bad_up.status_code == 400, f"坏安装包应在预检阶段返回400，而不是启动更新: {bad_up.status_code}"
    finally:
        updater.DATA_DIR = orig_data_dir
        db.revoke_token(tok_adm)
        db.revoke_token(tok_usr)

    print("PASS: 32 更新模块安全预检/SSRF防护/防穿越/离线识别/API权限与版本号 全部通过")



async def test_33_single_table_confirm_guard() -> None:
    print("=== [33/33] 单表确认规则：多候选先确认、8秒窗口防跨表连查、user_requested_multi 放行 ===")
    import finereport_mcp.mcp_server as mcp_srv
    from finereport_mcp import pipeline

    db = gw_main.db
    tok33 = "frmcp_test33_tok"
    tok33b = "frmcp_test33b_tok"
    db.save_token(tok33, {"user_id": "u33", "user_name": "用户33", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_t33")
    db.save_token(tok33b, {"user_id": "u33b", "user_name": "用户33b", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_t33b")

    tree33 = [
        {"entry_id": "eid_33_a", "path": "sales/a.cpt", "name": "销售日报", "report_type": "cpt", "folder": "销售"},
        {"entry_id": "eid_33_b", "path": "sales/b.cpt", "name": "销售月报", "report_type": "cpt", "folder": "销售"},
        {"entry_id": "eid_33_c", "path": "sales/c.cpt", "name": "销售业绩分析", "report_type": "cpt", "folder": "销售"},
    ]
    orig_fetch = pipeline.fetch_user_reports
    orig_eq = mcp_srv.execute_secure_query
    orig_ea = mcp_srv.execute_secure_analysis
    q_calls = []

    async def _fake_fetch(*_a, **_kw):
        return tree33

    async def _fake_q(**kw):
        q_calls.append(kw.get("entry_id"))
        return {
            "entry_id": kw.get("entry_id"), "report_name": "测试表", "row_count": 2, "total_original_rows": 2,
            "truncated": False, "cache_hit": False, "latency_ms": 10, "applied_params": kw.get("raw_params") or {},
            "summary": "2行", "markdown": "|A|B|\n|---|---|\n|1|2|", "datasets": [{"columns": ["A", "B"], "rows": [{"A": 1, "B": 2}]}],
            "export_links": {},
        }

    async def _fake_a(**kw):
        return await _fake_q(**kw)

    pipeline.fetch_user_reports = _fake_fetch
    pipeline._tree_cache.clear()
    mcp_srv.execute_secure_query = _fake_q
    mcp_srv.execute_secure_analysis = _fake_a

    try:
        transport = httpx.ASGITransport(app=gw_main.app)
        mcp_srv.mcp_server.session_manager._has_started = False
        async with mcp_srv.mcp_server.session_manager.run(), httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            def _hdr(tok):
                return {"Authorization": f"Bearer {tok}", "Accept": "application/json, text/event-stream", "Content-Type": "application/json"}

            async def _call(tok, rid, name, args):
                hdr = _hdr(tok)
                await client.post("/mcp", headers=hdr, json={"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t33", "version": "1"}}})
                r = await client.post("/mcp", headers=hdr, json={"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": name, "arguments": args}})
                assert r.status_code == 200, r.text[:300]
                j = _parse_mcp_response(r)
                res = j.get("result") or {}
                content = res.get("content") or []
                txt = "".join(c.get("text", "") for c in content if c.get("type") == "text")
                return txt, bool(res.get("isError"))

            txt_multi, err_m = await _call(tok33, 1, "ask_report", {"keyword": "销售"})
            assert not err_m and "请先向用户确认目标报表" in txt_multi, txt_multi[:400]
            assert "eid_33_a" in txt_multi and "eid_33_b" in txt_multi, "确认列表应包含候选 entry_id"
            assert q_calls == [], f"多候选确认阶段不应调用查询核心: {q_calls}"

            txt_conf, err_c = await _call(tok33, 2, "ask_report", {"keyword": "销售", "user_confirmed": True})
            assert not err_c and "已自动匹配报表" in txt_conf and q_calls == ["eid_33_a"], (txt_conf[:200], q_calls)

            txt_block, err_b = await _call(tok33, 3, "query_report", {"entry_id": "eid_33_b"})
            assert not err_b and "本次未执行查询" in txt_block and q_calls == ["eid_33_a"], (txt_block[:200], q_calls)

            txt_same, err_s = await _call(tok33, 4, "query_report", {"entry_id": "eid_33_a"})
            assert not err_s and "本次未执行查询" not in txt_same and q_calls[-1] == "eid_33_a", q_calls

            txt_an_block, _ = await _call(tok33, 5, "analyze_report", {"entry_id": "eid_33_b", "group_by": ["A"], "metrics": {"A": "sum"}})
            assert "本次未执行查询" in txt_an_block and q_calls.count("eid_33_b") == 0, (txt_an_block[:200], q_calls)

            txt_ok_multi, _ = await _call(tok33, 6, "query_report", {"entry_id": "eid_33_b", "user_requested_multi": True})
            assert "本次未执行查询" not in txt_ok_multi and q_calls[-1] == "eid_33_b", q_calls

            is_err_bad, _ = await _call(tok33b, 7, "query_report", {"entry_id": "nonexistent_33"})
            assert is_err_bad
            txt_fresh, _ = await _call(tok33b, 8, "query_report", {"entry_id": "eid_33_c"})
            assert "本次未执行查询" not in txt_fresh and q_calls[-1] == "eid_33_c", "非法 id 不应污染 8 秒窗口"
        mcp_srv.mcp_server.session_manager._has_started = False

        ins = mcp_srv.mcp_server.instructions or ""
        assert "user_requested_multi" in ins and "确认" in ins and len(ins) < 1000, len(ins)
    finally:
        pipeline.fetch_user_reports = orig_fetch
        mcp_srv.execute_secure_query = orig_eq
        mcp_srv.execute_secure_analysis = orig_ea
        pipeline._tree_cache.clear()
        db.revoke_token(tok33)
        db.revoke_token(tok33b)

    print("PASS: 33 多候选确认不查表/8秒跨表拦截/同表放行/user_requested_multi放行/非法id不污染窗口 全部通过")



async def test_34_portal_view_decision_entry() -> None:
    print("=== [34/34] 报表中心画面预览方式与决策系统官方入口一致 ===")
    from finereport_mcp import pipeline

    db = gw_main.db
    tok34 = "frmcp_test34_view"
    db.save_token(tok34, {"user_id": "u34", "user_name": "用户34", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_t34")
    tree34 = [
        {"entry_id": "cpt_34_normal", "path": "dir/sub/销售日报.cpt", "name": "销售日报", "report_type": "cpt", "folder": "dir"},
        {"entry_id": "fvs_34_board", "path": "dir/board.fvs", "name": "大屏", "report_type": "fvs", "folder": "dir"},
    ]
    orig_fetch = pipeline.fetch_user_reports

    async def _fake_fetch(*_a, **_kw):
        return tree34

    pipeline.fetch_user_reports = _fake_fetch
    pipeline._tree_cache.clear()
    try:
        transport = httpx.ASGITransport(app=gw_main.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=False) as client:
            hdr = {"Authorization": f"Bearer {tok34}"}
            r1 = await client.get("/api/v1/view/cpt_34_normal", headers=hdr)
            assert r1.status_code == 302, r1.status_code
            loc1 = r1.headers.get("location", "")
            assert loc1 == "/webroot/decision/v10/entry/access/cpt_34_normal", loc1
            assert "viewlet=" not in loc1 and "preview=true" not in loc1, loc1

            r2 = await client.get(f"/api/v1/view/cpt_34_normal?token={tok34}&KSSJ=20261229&JSSJ=2026-12-29", headers={})
            assert r2.status_code == 302, r2.status_code
            loc2 = r2.headers.get("location", "")
            assert loc2.startswith("/webroot/decision/v10/entry/access/cpt_34_normal?"), loc2
            assert "KSSJ=20261229" in loc2 and "JSSJ=" in loc2 and "token=" not in loc2, loc2

            r3 = await client.get("/api/v1/view/fvs_34_board", headers=hdr)
            assert r3.status_code == 302 and r3.headers.get("location", "").startswith("/webroot/decision/view/duchamp?viewlet="), r3.headers.get("location")

            client.cookies.clear()
            r4 = await client.get("/api/v1/view/cpt_34_normal")
            assert r4.status_code == 401, r4.status_code
    finally:
        pipeline.fetch_user_reports = orig_fetch
        pipeline._tree_cache.clear()
        db.revoke_token(tok34)

        import finereport_mcp.mcp_server as mcp_srv
        pv_plain = mcp_srv._make_preview_url("cpt_34_normal", None, {"public_base_url": "http://gateway.example.com:8000"})
        assert pv_plain == "http://gateway.example.com:8000/webroot/decision/v10/entry/access/cpt_34_normal", pv_plain
        pv_params = mcp_srv._make_preview_url(
            "cpt_34_normal", {"KSSJ": "20261228", "FINE_USERNAME": "someone", "EMPTY": ""},
            {"public_base_url": "http://gateway.example.com:8000"},
        )
        assert "/webroot/decision/v10/entry/access/cpt_34_normal?" in pv_params, pv_params
        assert "KSSJ=20261228" in pv_params and "FINE_USERNAME" not in pv_params and "viewlet" not in pv_params and "token=" not in pv_params, pv_params

    print("PASS: 34 报表中心与 MCP 原生查看链接统一走决策系统官方入口（按 entry_id 分发，无 viewlet/token），FVS 不变 全部通过")


async def test_35_shared_guard_ticket_and_option_search() -> None:
    print("=== [35/35] 跨worker护栏/空参冷却共享、导出短期ticket、inspect选项关键词搜索 ===")
    import time
    import urllib.parse
    from fastapi import HTTPException
    import finereport_mcp.mcp_server as mcp_srv
    from finereport_mcp import pipeline
    from finereport_mcp.database import GatewayDB

    db = gw_main.db
    peer = GatewayDB(db_path=db.db_path, cipher=db.cipher)

    key35 = "t35_mt_" + os.urandom(4).hex()
    assert peer.check_and_touch_multi_table_guard(key35, "eid_35_a", 8.0) is None
    hit35 = db.check_and_touch_multi_table_guard(key35, "eid_35_b", 8.0)
    assert hit35 and hit35[0] == "eid_35_a" and hit35[1] >= 0.0, hit35
    assert peer.check_and_touch_multi_table_guard(key35, "eid_35_a", 8.0) is None
    db.set_guard_state(f"efz:{key35}", "1")
    g35 = peer.get_guard_state(f"efz:{key35}")
    assert g35 and g35[0] == "1" and abs(time.time() - g35[1]) < 30.0, g35

    gate_info = {"token_info": {"token_hash": key35}}
    assert mcp_srv._check_multi_table_gate(gate_info, "eid_35_a", False) is None
    blk35 = mcp_srv._check_multi_table_gate(gate_info, "eid_35_b", False)
    assert blk35 and "本次未执行查询" in blk35 and "1 张报表" in blk35, blk35
    assert mcp_srv._check_multi_table_gate(gate_info, "eid_35_b", True) is None

    tok35 = "frmcp_test35_ticket"
    db.save_token(tok35, {"user_id": "u35", "user_name": "用户35", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="t35_fake")
    info35 = db.get_token(tok35)
    ctx35 = {"public_base_url": "http://testserver", "token_info": info35}
    dl35 = mcp_srv._make_download_url("cpt_35", "excel", {"KS1": "2026-12-28", "AREA": ["华东", "华北"], "EMPTY": "", "FINE_SKIP": "x"}, ctx35)
    assert dl35.startswith("http://testserver/api/v1/export/cpt_35?format=excel&"), dl35
    assert "token=" not in dl35 and "ticket=" in dl35, dl35
    parsed35 = urllib.parse.urlparse(dl35)
    q35 = dict(urllib.parse.parse_qsl(parsed35.query))
    ticket35 = q35.get("ticket") or ""
    payload35 = db.cipher.verify_ticket(ticket35)
    assert payload35 and payload35["e"] == "cpt_35" and payload35["f"] == "excel", payload35
    assert payload35["h"] == info35["token_hash"] and payload35["p"] == {"KS1": "2026-12-28", "AREA": ["华东", "华北"]}, payload35
    assert db.cipher.verify_ticket(ticket35[:-1] + ("0" if ticket35[-1] != "0" else "1")) is None
    assert db.cipher.verify_ticket("not-a-ticket") is None
    expired35 = db.cipher.sign_ticket({"e": "cpt_35", "f": "excel", "h": info35["token_hash"], "p": {}}, ttl_seconds=-1)
    assert db.cipher.verify_ticket(expired35) is None
    ok_raw = {"KS1": "2026-12-28", "AREA": ["华东", "华北"]}
    ok_info = gw_main._require_download_ticket(ticket35, "cpt_35", "excel", ok_raw)
    assert ok_info["token_hash"] == info35["token_hash"]
    for bad_args in (
        (ticket35, "cpt_36", "excel", ok_raw),
        (ticket35, "cpt_35", "csv", ok_raw),
        (ticket35, "cpt_35", "excel", {"KS1": "2026-12-29", "AREA": ["华东", "华北"]}),
    ):
        try:
            gw_main._require_download_ticket(*bad_args)
            raise AssertionError("ticket 篡改未拦截")
        except HTTPException as he:
            assert he.status_code == 403, he.status_code
    try:
        gw_main._require_download_ticket("bad.ticket", "cpt_35", "excel", ok_raw)
        raise AssertionError("非法 ticket 未拦截")
    except HTTPException as he:
        assert he.status_code == 401, he.status_code

    orig_prep = gw_main.prepare_export_excel_stream_secure

    async def _fake_prep(**kwargs):
        async def _gen():
            yield b"PK\x03\x04fake-xlsx"

        assert kwargs["token_info"]["token_hash"] == info35["token_hash"]
        assert kwargs["raw_params"] == ok_raw, kwargs["raw_params"]
        return "t35.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", _gen(), 3501

    gw_main.prepare_export_excel_stream_secure = _fake_prep
    t35_q_tail = "KS1=2026-12-28&AREA=%E5%8D%8E%E4%B8%9C&AREA=%E5%8D%8E%E5%8C%97"
    try:
        transport = httpx.ASGITransport(app=gw_main.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_ok = await client.get(f"/api/v1/export/cpt_35?format=excel&{t35_q_tail}&ticket={urllib.parse.quote(ticket35)}")
            assert r_ok.status_code == 200 and r_ok.content == b"PK\x03\x04fake-xlsx", (r_ok.status_code, r_ok.text[:200])
            r_401 = await client.get(f"/api/v1/export/cpt_35?format=excel&{t35_q_tail}&ticket=bad%2Eticket")
            assert r_401.status_code == 401, r_401.status_code
            r_403 = await client.get(f"/api/v1/export/cpt_35?format=excel&KS1=2026-12-29&AREA=%E5%8D%8E%E4%B8%9C&AREA=%E5%8D%8E%E5%8C%97&ticket={urllib.parse.quote(ticket35)}")
            assert r_403.status_code == 403, r_403.status_code
    finally:
        gw_main.prepare_export_excel_stream_secure = orig_prep
    db.revoke_token(tok35)
    try:
        gw_main._require_download_ticket(ticket35, "cpt_35", "excel", ok_raw)
        raise AssertionError("吊销后 ticket 仍可用")
    except HTTPException as he:
        assert he.status_code == 401, he.status_code

    tok35b = "frmcp_test35_opt"
    db.save_token(tok35b, {"user_id": "u35opt", "user_name": "选项35", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="t35b_fake")
    tree35 = [{"entry_id": "cpt_35_valid", "path": "sales/35.cpt", "name": "测试35报表", "report_type": "cpt", "folder": "销售"}]
    orig_fetch = pipeline.fetch_user_reports
    orig_insp = mcp_srv.inspect_report_params_secure

    async def _fake_tree35(*_a, **_kw):
        return tree35

    async def _fake_insp35(**kwargs):
        return {
            "entry_id": "cpt_35_valid", "report_name": "测试35报表",
            "parameters": [
                {"name": "SKU", "label": "商品编码", "multi_select": True,
                 "options": [{"value": f"S{i}", "text": f"预览商品{i}"} for i in range(20)], "options_count": 128},
                {"name": "CITY", "label": "城市", "options": ["北京", "上海", "广州"]},
            ],
        }

    full35 = {
        "SKU": [{"value": f"S{i}", "text": f"预览商品{i}"} for i in range(20)] + [
            {"value": "300952", "text": "速冻牛肉300952全称"},
            {"value": "300999", "text": "速冻牛肉丸"},
        ],
        "CITY": [{"value": "北京", "text": "北京"}, {"value": "上海", "text": "上海"}],
    }
    pkey35 = ("default", "u35opt", "cpt_35_valid")
    pipeline.fetch_user_reports = _fake_tree35
    pipeline._tree_cache.clear()
    pipeline._param_options_cache[pkey35] = (time.time(), full35)
    mcp_srv.inspect_report_params_secure = _fake_insp35
    tok35b_ctx = _request_ctx_token(mcp_srv, tok35b, public_base_url="http://testserver")
    try:
        plain35 = await mcp_srv.inspect_report_params("cpt_35_valid")
        assert "\n" not in plain35 and "300952" not in plain35, "不传 option_keyword 时不应改变原输出"
        srch35 = await mcp_srv.inspect_report_params("cpt_35_valid", option_keyword="300952")
        assert "\n" not in srch35
        s35 = json.loads(srch35)
        assert s35["matched_params"] == 1 and s35["matches"][0]["param"] == "SKU", s35
        assert s35["matches"][0]["options"] == [{"value": "300952", "text": "速冻牛肉300952全称"}], s35
        s35b = json.loads(await mcp_srv.inspect_report_params("cpt_35_valid", option_keyword="速冻牛肉"))
        assert s35b["matched_params"] == 1 and [o["value"] for o in s35b["matches"][0]["options"]] == ["300952", "300999"], s35b
        s35c = json.loads(await mcp_srv.inspect_report_params("cpt_35_valid", option_keyword="北京", param="CITY"))
        assert s35c["matched_params"] == 1 and s35c["matches"][0]["param"] == "CITY" and s35c["matches"][0]["options"] == ["北京"], s35c
        s35d = json.loads(await mcp_srv.inspect_report_params("cpt_35_valid", option_keyword="不存在xyz"))
        assert s35d["matched_params"] == 0 and s35d.get("hint"), s35d
    finally:
        pipeline.fetch_user_reports = orig_fetch
        mcp_srv.inspect_report_params_secure = orig_insp
        pipeline._tree_cache.clear()
        pipeline._param_options_cache.pop(pkey35, None)
        try:
            mcp_srv._request_ctx.reset(tok35b_ctx)
        except Exception:
            pass
        db.revoke_token(tok35b)

    print("PASS: 35 跨 worker 护栏与空参冷却共享、短期下载 ticket 签发/校验/吊销、inspect 选项关键词搜索全部通过")


async def test_36_mcp_round6_tool_consistency() -> None:
    print("=== [36/36] ask_report refresh 透传/超大分析引导、export 格式收紧、inspect 预览回退提示、preview_url 字段一致 ===")
    import inspect as _inspect
    from fastapi import HTTPException
    from mcp.server.mcpserver.exceptions import ToolError
    import finereport_mcp.mcp_server as mcp_srv
    from finereport_mcp import pipeline

    db = gw_main.db
    tok36 = "frmcp_test36_mcp"
    db.save_token(tok36, {"user_id": "u36", "user_name": "测试36", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="t36_fake")
    tree36 = [
        {"entry_id": "cpt_36_sales", "name": "销售日报", "path": "sales/d36.cpt", "report_type": "cpt", "folder": "销售管理", "description": ""},
        {"entry_id": "cpt_36_big", "name": "库存明细表", "path": "sc/stock36.cpt", "report_type": "cpt", "folder": "供应链", "description": ""},
    ]
    orig_fetch = pipeline.fetch_user_reports
    orig_full = pipeline.get_full_param_options
    orig_insp = mcp_srv.inspect_report_params_secure
    orig_query = mcp_srv.execute_secure_query
    orig_analysis = mcp_srv.execute_secure_analysis
    called = []

    async def _fake_tree36(*_a, **_kw):
        return tree36

    async def _fake_q36(**kwargs):
        called.append(("query", kwargs))
        return {
            "entry_id": kwargs["entry_id"], "report_name": "销售日报", "row_count": 2, "total_original_rows": 2,
            "truncated": False, "oversized": False, "cache_hit": False, "latency_ms": 4,
            "applied_params": {"KS1": "2026-12-28"}, "summary": "概况", "markdown": "| A |\n|---|\n| 1 |",
            "param_notes": [], "datasets": [{"name": "主表", "columns": ["A"], "rows": [["1"]], "row_count": 1}],
            "export_links": {}, "multi_block": False,
        }

    async def _fake_a36(**kwargs):
        called.append(("analysis", kwargs))
        if kwargs["entry_id"] == "cpt_36_big":
            raise HTTPException(status_code=413, detail="原始数据 120 MB 超过 AI 解析上限 50 MB")
        return {
            "entry_id": kwargs["entry_id"], "report_name": "销售日报", "mode": "group", "source_total_rows": 20,
            "matched_rows": 20, "returned_rows": 1, "truncated": False, "cache_hit": False, "latency_ms": 5,
            "summary": "分组汇总完成", "markdown": "| 大区 | 销售额 |\n|---|---|\n| 华东 | 100 |",
            "rows": [{"大区": "华东", "销售额_sum": 100}], "applied_params": {"KS1": "2026-12-28"}, "param_notes": [],
        }

    async def _fake_full36(*_a, **_kw):
        return {}

    async def _fake_insp36(**kwargs):
        return {
            "entry_id": "cpt_36_big", "report_name": "库存明细表",
            "parameters": [
                {"name": "SKU", "label": "商品编码", "multi_select": True,
                 "options": [{"value": f"S{i}", "text": f"预览商品{i}"} for i in range(20)], "options_count": 128},
                {"name": "CITY", "label": "城市", "options": ["北京", "上海"]},
            ],
        }

    pipeline.fetch_user_reports = _fake_tree36
    pipeline._tree_cache.clear()
    mcp_srv.execute_secure_query = _fake_q36
    mcp_srv.execute_secure_analysis = _fake_a36
    tok36_ctx = _request_ctx_token(mcp_srv, tok36, public_base_url="http://testserver")
    try:
        q_fresh = await mcp_srv.ask_report(keyword="销售日报", refresh=True)
        assert "已自动匹配报表：《销售日报》" in q_fresh
        assert called[-1][0] == "query" and called[-1][1].get("force_refresh") is True, called[-1]
        await mcp_srv.ask_report(keyword="销售日报")
        assert called[-1][1].get("force_refresh") is False, called[-1]
        a_fresh = await mcp_srv.ask_report(keyword="销售日报", group_by=["大区"], metrics={"销售额": "sum"}, refresh=True, user_requested_multi=True)
        assert "分组汇总完成" in a_fresh
        assert called[-1][0] == "analysis" and called[-1][1].get("force_refresh") is True, called[-1]
        meta36 = json.loads(a_fresh.split("```json\n", 1)[1].rsplit("\n```", 1)[0])
        assert meta36["preview_url"].startswith("http://testserver/api/v1/view/cpt_36_sales?vt="), meta36
        assert "token=" not in meta36["preview_url"] and "KS1=2026-12-28" in meta36["preview_url"], meta36

        big_ask = await mcp_srv.ask_report(keyword="库存明细表", group_by=["大区"], metrics={"销售额": "sum"}, user_requested_multi=True)
        assert "已自动匹配报表：《库存明细表》" in big_ask and "全量 Excel" in big_ask, big_ask[:300]
        assert "ticket=" in big_ask and "token=" not in big_ask, big_ask[:400]

        for bad_fmt in ("json", "markdown"):
            try:
                await mcp_srv.export_report("cpt_36_sales", format=bad_fmt)
                raise AssertionError(f"export_report 未拦截非 excel/csv 格式: {bad_fmt}")
            except ToolError as te:
                assert "[400]" in str(te) and "excel" in str(te), str(te)

        pipeline.get_full_param_options = _fake_full36
        mcp_srv.inspect_report_params_secure = _fake_insp36
        fb36 = json.loads(await mcp_srv.inspect_report_params("cpt_36_big", option_keyword="预览商品"))
        assert fb36["preview_only_params"] == ["SKU"] and fb36["matches"][0].get("preview_only") is True, fb36
        assert "仅搜索了预览前几项" in fb36.get("hint", ""), fb36
        fb36b = json.loads(await mcp_srv.inspect_report_params("cpt_36_big", param="不存在参数", option_keyword="预览"))
        assert fb36b["matched_params"] == 0 and "可用参数名" in fb36b.get("hint", "") and "SKU" in fb36b.get("hint", ""), fb36b

        src_pipeline = _inspect.getsource(pipeline)
        assert "native_preview_url" not in src_pipeline and "preview_url 发给用户" in src_pipeline
    finally:
        pipeline.fetch_user_reports = orig_fetch
        pipeline.get_full_param_options = orig_full
        mcp_srv.inspect_report_params_secure = orig_insp
        mcp_srv.execute_secure_query = orig_query
        mcp_srv.execute_secure_analysis = orig_analysis
        pipeline._tree_cache.clear()
        try:
            mcp_srv._request_ctx.reset(tok36_ctx)
        except Exception:
            pass
        db.revoke_token(tok36)

    print("PASS: 36 ask_report refresh/超大引导、export 格式收紧、inspect 预览回退提示与 preview_url 字段一致全部通过")


async def test_37_mcp_round7_call_friction() -> None:
    print("=== [37/37] 必填参数报错自动带定义、清默认值提示、慢表历史统计 perf_hint、模板缺失错误细分 ===")
    import time
    from datetime import datetime
    from fastapi import HTTPException
    import finereport_mcp.mcp_server as mcp_srv
    from finereport_mcp import pipeline, fr_client

    db = gw_main.db
    tok37 = "frmcp_test37_mcp"
    db.save_token(tok37, {"user_id": "u37", "user_name": "测试37", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="t37_fake")
    tok37_info = db.get_token(tok37)
    assert tok37_info, "测试令牌写入失败"

    server37 = {"id": "default", "base_url": "http://fr.invalid"}
    pk37a = ("default", "u37", "eid37_clear")
    pipeline._param_cache[pk37a] = (
        time.time(),
        {
            "entry_id": "eid37_clear", "report_name": "清默认值测试表",
            "parameters": [
                {"name": "PLAN", "label": "计划", "multi_select": False, "default_value": "1229-满赠活动", "options": []},
            ],
        },
    )
    try:
        p_clear, notes_clear = await pipeline.resolve_biz_params(tok37_info, server37, {"entry_id": "eid37_clear", "name": "清默认值测试表", "path": "t37/clear.cpt"}, {"PLAN": ""})
        assert p_clear.get("PLAN") == "", p_clear
        assert any("已清除模板默认值" in str(n) and "1229-满赠活动" in str(n) and "省略该参数" in str(n) for n in notes_clear), notes_clear
        p_omit, notes_omit = await pipeline.resolve_biz_params(tok37_info, server37, {"entry_id": "eid37_clear", "name": "清默认值测试表", "path": "t37/clear.cpt"}, {})
        assert p_omit.get("PLAN") == "1229-满赠活动", p_omit
        assert not any("已清除模板默认值" in str(n) for n in notes_omit), notes_omit
    finally:
        pipeline._param_cache.pop(pk37a, None)

    tree37 = [
        {"entry_id": "eid37_req", "path": "t37/req.cpt", "name": "周报测试表", "report_type": "cpt", "folder": "测试", "description": ""},
        {"entry_id": "eid37_perf", "path": "t37/perf.cpt", "name": "慢表测试", "report_type": "cpt", "folder": "测试", "description": ""},
    ]
    pk37b = ("default", "u37", "eid37_req")
    pipeline._param_cache[pk37b] = (
        time.time(),
        {
            "entry_id": "eid37_req", "report_name": "周报测试表",
            "parameters": [
                {
                    "name": "WK", "label": "周", "watermark": "必输",
                    "options": [{"value": "2026-52", "text": "2026年第52周"}, {"value": "2026-51", "text": "2026年第51周"}],
                    "options_count": 20,
                },
                {"name": "CITY", "label": "城市", "options": [{"value": "BJ", "text": "北京"}]},
            ],
        },
    )
    orig_fetch37 = pipeline.fetch_user_reports

    async def _fake_tree37(*_a, **_kw):
        return tree37

    pipeline.fetch_user_reports = _fake_tree37
    pipeline._tree_cache.clear()
    try:
        req_err = None
        try:
            await pipeline.execute_secure_query(token_info=tok37_info, entry_id="eid37_req", raw_params={}, channel="MCP")
        except HTTPException as exc37:
            req_err = str(exc37.detail)
        assert req_err and req_err.startswith("缺少模板必填筛选参数：周（WK）"), req_err
        assert "请直接补传后重查" in req_err and "无需再单独 inspect" in req_err, req_err
        assert "可选value示例=2026-52 / 2026-51" in req_err and "共20项" in req_err and "option_keyword" in req_err, req_err
    finally:
        pipeline._param_cache.pop(pk37b, None)

    now_s = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for act, ms, uid in (
        ("query", 9000, "real_u37"), ("query", 16000, "real_u37"),
        ("query", 12000, "real_u37"), ("query_failed", 36000, "real_u37"),
        ("query_failed", 36000, "fcb_loadtest_1"), ("query_failed", 36000, "mcp_eval"),
    ):
        db.write_audit({
            "server_id": "default", "user_id": uid, "user_name": uid, "channel": "MCP",
            "action": act, "target": "eid37_perf", "event_time": now_s, "latency_ms": ms,
            "row_count": 0, "detail": "t37",
        })
    st37 = db.get_report_query_stats("eid37_perf", 14)
    assert st37 and st37["runs"] == 4 and st37["fails"] == 1 and st37["max_ms"] == 36000 and st37["avg_ms"] == 18250, st37
    assert db.get_report_query_stats("eid37_no_such_report", 14) is None

    orig_insp37 = mcp_srv.inspect_report_params_secure

    async def _fake_insp37(**_kw):
        return {
            "entry_id": "eid37_perf", "report_name": "慢表测试",
            "parameters": [{"name": "PLAN", "label": "计划", "options": ["A", "B"]}],
        }

    mcp_srv.inspect_report_params_secure = _fake_insp37
    ctx37 = _request_ctx_token(mcp_srv, tok37, public_base_url="http://testserver")
    try:
        perf_payload = json.loads(await mcp_srv.inspect_report_params("eid37_perf"))
        assert perf_payload.get("query_stats_14d") == {"runs": 4, "timeouts": 1, "avg_s": 18.2, "max_s": 36.0}, perf_payload
        assert "近14天该报表被查询 4 次" in perf_payload.get("perf_hint", "") and "平均 18.2 秒" in perf_payload.get("perf_hint", ""), perf_payload.get("perf_hint")
    finally:
        mcp_srv.inspect_report_params_secure = orig_insp37
        pipeline.fetch_user_reports = orig_fetch37
        pipeline._tree_cache.clear()
        try:
            mcp_srv._request_ctx.reset(ctx37)
        except Exception:
            pass
        db.revoke_token(tok37)

    miss_exc = fr_client._html_failure_exception(
        "<html><body>出错页面 Oops!!! 非常抱歉，出错啦。 错误代码:11300004 没有找到模板文件:reportlets/DorisReport/供应链/进销存_库位级.cpt</body></html>",
        non_login_as_auth=True,
    )
    assert "模板文件缺失" in str(miss_exc) and "11300004" in str(miss_exc) and "重试无用" in str(miss_exc), str(miss_exc)
    normal_exc = fr_client._html_failure_exception("<html><body>出错页面 Oops!!! 错误代码:11300001 数据集 [x] 配置错误 SAP DBTech JDBC</body></html>", non_login_as_auth=True)
    assert "UPSTREAM_TEMPLATE_ERROR" in str(normal_exc) and "模板文件缺失" not in str(normal_exc), str(normal_exc)
    print("PASS: 37 必填参数报错富化、清默认值提示、慢表 perf_hint、模板缺失细分全部通过")


async def test_38_preview_view_ticket_flow() -> None:
    print("=== [38/38] MCP 原生查看链接短期票据：无需网关登录即可打开原生报表 + 查看 Cookie 代理鉴权 + 过期/篡改/跨表/吊销拒绝 ===")
    import time
    import urllib.parse
    import finereport_mcp.mcp_server as mcp_srv
    from finereport_mcp import pipeline

    db = gw_main.db
    tok38 = "frmcp_test38_viewticket"
    db.save_token(tok38, {"user_id": "u38", "user_name": "用户38", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_t38")
    info38 = db.get_token(tok38)
    assert info38 and info38.get("token_hash"), "测试令牌缺少 token_hash"
    tree38 = [
        {"entry_id": "cpt_38_normal", "path": "dir/a.cpt", "name": "销售日报", "report_type": "cpt", "folder": "dir", "description": ""},
    ]
    orig_fetch38 = pipeline.fetch_user_reports

    async def _fake_fetch38(*_a, **_kw):
        return tree38

    pipeline.fetch_user_reports = _fake_fetch38
    pipeline._tree_cache.clear()

    class _FakeProxy38:
        def __init__(self):
            self.calls = []

        async def request(self, method, url, headers=None, content=None):
            self.calls.append((method, url, dict(headers or {})))
            return httpx.Response(status_code=200, content=b"<html>report</html>", headers={"content-type": "text/html"})

    orig_proxy38 = gw_main._proxy_client
    fake38 = _FakeProxy38()
    try:
        ctx38 = {"public_base_url": "http://testserver", "token_info": info38}
        pv38 = mcp_srv._make_preview_url("cpt_38_normal", {"KSSJ": "20261228", "EMPTY": "", "FINE_USERNAME": "x"}, ctx38)
        assert pv38.startswith("http://testserver/api/v1/view/cpt_38_normal?vt="), pv38
        assert "KSSJ=20261228" in pv38 and "token=" not in pv38 and "viewlet=" not in pv38, pv38
        parsed38 = urllib.parse.urlsplit(pv38)
        vt38 = urllib.parse.parse_qs(parsed38.query)["vt"][0]
        payload38 = db.cipher.verify_ticket(vt38)
        assert payload38 and payload38.get("k") == "view" and payload38.get("e") == "cpt_38_normal" and payload38.get("h") == info38.get("token_hash"), payload38
        assert payload38["exp"] - int(time.time()) > 7000, payload38

        transport = httpx.ASGITransport(app=gw_main.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=False) as client:
            r_no38 = await client.get("/api/v1/view/cpt_38_normal")
            assert r_no38.status_code == 401, r_no38.status_code

            r_vt38 = await client.get(parsed38.path + "?" + parsed38.query)
            assert r_vt38.status_code == 302, (r_vt38.status_code, r_vt38.text[:200])
            loc38 = r_vt38.headers.get("location", "")
            assert loc38 == "/webroot/decision/v10/entry/access/cpt_38_normal?KSSJ=20261228", loc38
            set_cookies38 = "; ".join(r_vt38.headers.get_list("set-cookie"))
            assert "fr_gw_view=" in set_cookies38 and "httponly" in set_cookies38.lower(), set_cookies38
            assert "fr_gw_session=" not in set_cookies38, f"票据流程不应写空会话 cookie: {set_cookies38}"

            client.cookies.clear()
            r_tamper38 = await client.get(parsed38.path + "?vt=" + urllib.parse.quote(vt38[:-4] + "AAAA") + "&KSSJ=20261228")
            assert r_tamper38.status_code == 401 and "无效或已过期" in r_tamper38.text and "去登录 MCP 网关" in r_tamper38.text, r_tamper38.text
            client.cookies.clear()
            r_cross38 = await client.get("/api/v1/view/cpt_38_other?vt=" + urllib.parse.quote(vt38))
            assert r_cross38.status_code == 401 and "无效或已过期" in r_cross38.text and "去登录 MCP 网关" in r_cross38.text, r_cross38.text

            gw_main._proxy_client = fake38
            r_px_no = await client.get("/webroot/decision/v10/entry/access/cpt_38_normal")
            assert r_px_no.status_code == 401 and "请先登录网关" in r_px_no.text, r_px_no.text

            r_px38 = await client.get("/webroot/decision/v10/entry/access/cpt_38_normal", cookies={"fr_gw_view": vt38})
            assert r_px38.status_code == 200 and b"report" in r_px38.content, (r_px38.status_code, r_px38.text[:200])
            fwd_hdr38 = fake38.calls[-1][2]
            assert "Bearer jwt_t38" in str(fwd_hdr38.get("Authorization") or ""), fwd_hdr38
            assert "fr_gw_view" not in str(fwd_hdr38.get("Cookie") or ""), fwd_hdr38
            assert "fine_auth_token=jwt_t38" in str(fwd_hdr38.get("Cookie") or ""), fwd_hdr38

            client.cookies.clear()
            db.revoke_token(tok38)
            r_rev38 = await client.get(parsed38.path + "?" + parsed38.query)
            assert r_rev38.status_code == 401 and "已失效" in r_rev38.text and "重新登录 MCP 网关" in r_rev38.text and "去登录 MCP 网关" in r_rev38.text, r_rev38.text

            r_px_after = await client.get("/webroot/decision/v10/entry/access/cpt_38_normal", cookies={"fr_gw_view": vt38})
            assert r_px_after.status_code == 401, f"吊销后查看 Cookie 仍可访问: {r_px_after.status_code}"
    finally:
        pipeline.fetch_user_reports = orig_fetch38
        pipeline._tree_cache.clear()
        gw_main._proxy_client = orig_proxy38
        db.revoke_token(tok38)
    print("PASS: 38 MCP 原生查看链接短期票据免登录打开、查看 Cookie 代理鉴权、篡改/跨表/吊销均拒绝 全部通过")


async def test_39_mcp_audit_coverage() -> None:
    print("=== [39/39] MCP 调用审计全覆盖：whoami、找表未命中/待确认、跨表拦截、工具失败、资源读取均落审计 ===")
    from mcp.server.mcpserver.exceptions import ToolError
    import finereport_mcp.mcp_server as mcp_srv
    from finereport_mcp import pipeline

    db = gw_main.db
    tok39 = "frmcp_test39_auditcov"
    db.save_token(tok39, {"user_id": "u39", "user_name": "测试39", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="t39_fake")
    tree39 = [
        {"entry_id": "eid39_a", "path": "t39/a.cpt", "name": "销售分析A表", "report_type": "cpt", "folder": "销售", "description": ""},
        {"entry_id": "eid39_b", "path": "t39/b.cpt", "name": "销售分析B表", "report_type": "cpt", "folder": "销售", "description": ""},
    ]
    orig_fetch39 = pipeline.fetch_user_reports

    async def _fake_tree39(*_a, **_kw):
        return tree39

    async def _wait_audit39(action: str, channel: str = "MCP"):
        for _ in range(60):
            rows = db.query_audit_logs(channel=channel, action=action, limit=20)
            hit = [r for r in rows if r.get("user_id") == "u39"]
            if hit:
                return hit
            await asyncio.sleep(0.05)
        return []

    pipeline.fetch_user_reports = _fake_tree39
    pipeline._tree_cache.clear()
    ctx39 = _request_ctx_token(mcp_srv, tok39, public_base_url="http://testserver")
    try:
        who_txt = await mcp_srv.whoami()
        who_obj = json.loads(who_txt)
        assert who_obj.get("user_id") == "u39", who_obj
        rows_who = await _wait_audit39("whoami")
        assert rows_who and "身份校验" in (rows_who[0].get("detail") or ""), rows_who

        no_txt = await mcp_srv.ask_report(keyword="绝对不存在的报表词汇zzz")
        assert "未找到匹配" in no_txt, no_txt[:120]
        rows_nf = await _wait_audit39("ask_not_found")
        assert rows_nf and "绝对不存在的报表词汇zzz" in (rows_nf[0].get("detail") or ""), rows_nf

        confirm_txt = await mcp_srv.ask_report(keyword="销售分析")
        assert "请先向用户确认目标报表" in confirm_txt, confirm_txt[:160]
        rows_cf = await _wait_audit39("ask_confirm")
        assert rows_cf and "销售分析" in (rows_cf[0].get("detail") or ""), rows_cf

        gate_ctx39 = {"token_info": db.get_token(tok39), "client_ip": "1.2.3.4", "user_agent": "t39"}
        assert mcp_srv._check_multi_table_gate(gate_ctx39, "eid39_a", False) is None
        blocked39 = mcp_srv._check_multi_table_gate(gate_ctx39, "eid39_b", False)
        assert blocked39 and "已拦截" in blocked39, blocked39
        rows_mt = await _wait_audit39("multi_table_blocked")
        assert rows_mt and "eid39_b" in (rows_mt[0].get("detail") or ""), rows_mt

        got_tool_err = False
        try:
            await mcp_srv.list_my_reports(report_type="fvs")
        except ToolError:
            got_tool_err = True
        assert got_tool_err, "list_my_reports(report_type='fvs') 应抛 ToolError"
        rows_te = await _wait_audit39("tool_error")
        assert rows_te and "list_my_reports" in (rows_te[0].get("detail") or "") and rows_te[0].get("risk_level") == "WARN", rows_te

        meta_txt = await mcp_srv.read_report_resource("eid39_a")
        assert json.loads(meta_txt)["entry_id"] == "eid39_a"
        rows_rm = await _wait_audit39("read_meta", channel="MCP_RESOURCE")
        assert rows_rm and "销售分析A表" in (rows_rm[0].get("detail") or ""), rows_rm
    finally:
        pipeline.fetch_user_reports = orig_fetch39
        pipeline._tree_cache.clear()
        try:
            mcp_srv._request_ctx.reset(ctx39)
        except Exception:
            pass
        db.revoke_token(tok39)
    print("PASS: 39 MCP 审计全覆盖（whoami/找表未命中/找表待确认/跨表拦截/工具失败/资源读取）全部通过")


async def test_40_export_perf_cache_prefetch_and_timings() -> None:
    print("=== [40/40] 导出提速：结果短期缓存、链接签发后台预生成、在途导出合并（不重复跑帆软）、阶段耗时审计、超限保护 ===")
    from finereport_mcp import pipeline

    db = gw_main.db
    tok40 = "frmcp_test40_exportperf"
    db.save_token(tok40, {"user_id": "u40", "user_name": "测试40", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_p40")
    info40 = db.get_token(tok40)
    target40 = {"entry_id": "eid40_exp", "name": "导出提速测试表", "path": "t40/exp.cpt", "report_type": "cpt", "folder": "测试"}
    tree40 = [target40]
    opened = []
    payload40 = b"PK\x03\x04" + b"exported-bytes-40" * 10

    async def _fake_fetch40(*_a, **_kw):
        return tree40

    async def _fake_resolve40(token_info, server, target, params, expand_all=None):
        return dict(params or {}), []

    async def _fake_open40(**kw):
        opened.append(kw)
        t = kw.get("timings")
        if isinstance(t, dict):
            t["view_ms"] = 11
            t["dialog_ms"] = 22
            t["check_ms"] = 33
            t["first_byte_ms"] = 444

        async def _gen():
            yield payload40[:100]
            yield payload40[100:]

        return "导出提速测试表.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", _gen()

    orig_fetch40, orig_res40, orig_open40 = pipeline.fetch_user_reports, pipeline.resolve_biz_params, pipeline.open_native_excel_export_stream
    pipeline.fetch_user_reports, pipeline.resolve_biz_params, pipeline.open_native_excel_export_stream = _fake_fetch40, _fake_resolve40, _fake_open40
    pipeline._tree_cache.clear()
    pipeline._export_cache_clear()
    try:
        fn1, mt1, gen1, aid1 = await pipeline.prepare_export_excel_stream_secure(token_info=info40, entry_id="eid40_exp", raw_params={}, channel="EXPORT", fmt="excel")
        out1 = b""
        async for ch in gen1:
            out1 += ch
        assert out1 == payload40, (len(out1), len(payload40))
        assert len(opened) == 1 and opened[0].get("timings") is not None

        fn2, mt2, gen2, aid2 = await pipeline.prepare_export_excel_stream_secure(token_info=info40, entry_id="eid40_exp", raw_params={}, channel="EXPORT", fmt="excel")
        out2 = b""
        async for ch in gen2:
            out2 += ch
        assert out2 == payload40 and len(opened) == 1, f"第二次导出未命中缓存: opened={len(opened)}"
        await asyncio.sleep(0.2)
        rows40 = db.query_audit_logs(channel="EXPORT", action="export_excel_native_stream", limit=10)
        details40 = [str(r.get("detail") or "") for r in rows40]
        assert any("命中导出结果缓存" in d for d in details40), details40[:3]
        assert any("阶段耗时" in d and "首字节444ms" in d for d in details40), details40[:3]

        tok40b = "frmcp_test40_exportperf_b"
        db.save_token(tok40b, {"user_id": "u40b", "user_name": "测试40B", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_p40b")
        info40b = db.get_token(tok40b)
        k_a = pipeline._export_cache_key(info40, "eid40_exp", "excel", "", {})
        k_b = pipeline._export_cache_key(info40b, "eid40_exp", "excel", "", {})
        k_fmt = pipeline._export_cache_key(info40, "eid40_exp", "csv", "", {})
        assert k_a != k_b and k_a != k_fmt
        db.revoke_token(tok40b)
        pipeline._export_cache_clear()

        gate40 = asyncio.Event()
        started40 = asyncio.Event()

        async def _slow_open40(**kw):
            opened.append(kw)
            started40.set()
            await gate40.wait()

            async def _gen2():
                yield payload40

            return "预生成表.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", _gen2()

        opened.clear()
        pipeline.open_native_excel_export_stream = _slow_open40
        pipeline._schedule_export_prefetch(info40, target40, {}, "excel")
        await asyncio.wait_for(started40.wait(), timeout=3.0)
        prep_task = asyncio.create_task(pipeline.prepare_export_excel_stream_secure(token_info=info40, entry_id="eid40_exp", raw_params={}, channel="EXPORT", fmt="excel"))
        await asyncio.sleep(0.05)
        gate40.set()
        fn3, mt3, gen3, aid3 = await asyncio.wait_for(prep_task, timeout=3.0)
        out3 = b""
        async for ch in gen3:
            out3 += ch
        assert out3 == payload40, len(out3)
        assert len(opened) == 1, f"预生成+下载重复启动了帆软导出: {len(opened)}"
        for t in list(pipeline._EXPORT_PREFETCH_TASKS):
            try:
                await t
            except Exception:
                pass
        assert pipeline._export_cache_get(k_a) is not None

        async def _huge_gen():
            yield b"x" * 50
            yield b"y" * 80

        got_too_large = False
        try:
            await pipeline._consume_export_stream_capped(_huge_gen(), "csv", "u40", "测试40", 100)
        except pipeline._ExportTooLarge:
            got_too_large = True
        assert got_too_large
    finally:
        pipeline.fetch_user_reports, pipeline.resolve_biz_params, pipeline.open_native_excel_export_stream = orig_fetch40, orig_res40, orig_open40
        pipeline._tree_cache.clear()
        pipeline._export_cache_clear()
        pipeline._EXPORT_INFLIGHT.clear()
        for t in list(pipeline._EXPORT_PREFETCH_TASKS):
            if not t.done():
                t.cancel()
        pipeline._EXPORT_PREFETCH_TASKS.clear()
        db.revoke_token(tok40)
    print("PASS: 40 导出结果缓存/预生成合并/超限保护/阶段耗时审计 全部通过")


async def test_41_native_session_reuse_export() -> None:
    print("=== [41/41] 原生最快导出：先查后导复用帆软已算会话（跨 worker sid 共享）、失效回退、query 会话保留语义 ===")
    from finereport_mcp import pipeline, fr_client

    db = gw_main.db
    tok41 = "frmcp_test41_sessreuse"
    db.save_token(tok41, {"user_id": "u41", "user_name": "测试41", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_u41")
    info41 = db.get_token(tok41)
    target41 = {"entry_id": "eid41_sess", "name": "会话复用导出表", "path": "t41/s.cpt", "report_type": "cpt", "folder": "测试"}
    payload41 = b"PK\x03\x04" + b"reused-native-session-bytes"

    assert pipeline._load_reusable_fr_session("default", "u41", "eid41_sess", {}) is None
    pipeline._save_reusable_fr_session("default", "u41", "eid41_sess", {}, "SID_T41")
    assert pipeline._load_reusable_fr_session("default", "u41", "eid41_sess", {}) == "SID_T41"
    assert pipeline._load_reusable_fr_session("default", "other_user", "eid41_sess", {}) is None
    assert pipeline._load_reusable_fr_session("default", "u41", "eid41_sess", {"A": "1"}) is None

    orig_fetch, orig_res, orig_open_new, orig_open_old = (
        pipeline.fetch_user_reports, pipeline.resolve_biz_params,
        pipeline.open_export_in_existing_session, pipeline.open_native_excel_export_stream,
    )
    reuse_calls, new_calls = [], []

    async def _fetch41(*_a, **_kw):
        return [target41]

    async def _res41(token_info, server, target, params, expand_all=None):
        return dict(params or {}), []

    async def _reuse41(**kw):
        reuse_calls.append(kw)
        assert kw.get("sid") == "SID_T41", kw

        async def _g():
            yield payload41[:20]
            yield payload41[20:]

        return "会话复用导出表.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", _g()

    async def _new41(**kw):
        new_calls.append(kw)
        t = kw.get("timings")
        if isinstance(t, dict):
            t["first_byte_ms"] = 500

        async def _g():
            yield payload41

        return "会话复用导出表.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", _g()

    pipeline.fetch_user_reports, pipeline.resolve_biz_params = _fetch41, _res41
    pipeline.open_export_in_existing_session, pipeline.open_native_excel_export_stream = _reuse41, _new41
    pipeline._tree_cache.clear()
    pipeline._export_cache_clear()
    pipeline._EXPORT_INFLIGHT.clear()
    try:
        _, _, gen1, _ = await pipeline.prepare_export_excel_stream_secure(token_info=info41, entry_id="eid41_sess", raw_params={}, channel="EXPORT", fmt="excel")
        out1 = b""
        async for ch in gen1:
            out1 += ch
        assert out1 == payload41 and len(reuse_calls) == 1 and len(new_calls) == 0, (len(reuse_calls), len(new_calls), out1)
        await asyncio.sleep(0.15)
        logs41 = [str(r.get("detail") or "") for r in db.query_audit_logs(channel="EXPORT", action="export_excel_native_stream", limit=5)]
        assert any("复用帆软已算会话免重跑SQL" in d for d in logs41), logs41[:3]

        pipeline._export_cache_clear()
        reuse_calls.clear()
        new_calls.clear()

        async def _bad_reuse41(**kw):
            reuse_calls.append(kw)
            raise fr_client.FRClientError("复用帆软会话导出失败 HTTP 404")

        pipeline.open_export_in_existing_session = _bad_reuse41
        _, _, gen2, _ = await pipeline.prepare_export_excel_stream_secure(token_info=info41, entry_id="eid41_sess", raw_params={}, channel="EXPORT", fmt="excel")
        out2 = b""
        async for ch in gen2:
            out2 += ch
        assert out2 == payload41 and len(reuse_calls) == 1 and len(new_calls) == 1, (len(reuse_calls), len(new_calls))
        assert pipeline._load_reusable_fr_session("default", "u41", "eid41_sess", {}) is None, "失效会话句柄未清理"

        closed41 = []

        async def _fake_close(client, base, sid, fr_tok):
            closed41.append(sid)

        class _FakeResp41:
            status_code = 200
            headers = {"content-type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}

            async def aiter_bytes(self, _n):
                yield b"PK\x03\x04fake"

        class _FakeStreamCM41:
            async def __aenter__(self):
                return _FakeResp41()

            async def __aexit__(self, *a):
                return False

        class _FakeClient41:
            def __init__(self, **_kw):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            def stream(self, *_a, **_kw):
                return _FakeStreamCM41()

        async def _fake_open_sess(*_a, **_kw):
            return "SID_FAKE_QUERY"

        async def _fake_parse(*_a, **_kw):
            return ([{"name": "s", "kind": "table", "columns": ["A"], "rows": [{"A": 1}], "row_count": 1}], False)

        orig_oc, orig_cc, orig_nc, orig_prt = (
            fr_client._open_cpt_session_and_submit, fr_client._close_cpt_session_quiet,
            fr_client._new_fr_async_client, fr_client._run_excel_parse_thread,
        )
        fr_client._open_cpt_session_and_submit = _fake_open_sess
        fr_client._close_cpt_session_quiet = _fake_close
        fr_client._new_fr_async_client = lambda **kw: _FakeClient41(**kw)
        fr_client._run_excel_parse_thread = _fake_parse
        try:
            so = {}
            r_keep = await fr_client.query_report_live("http://fr.invalid/webroot/decision", "jwt", target41, {}, session_out=so)
            assert so.get("sid") == "SID_FAKE_QUERY" and closed41 == [] and "_fr_session_id" not in r_keep, (so, closed41)
            await fr_client.query_report_live("http://fr.invalid/webroot/decision", "jwt", target41, {})
            assert closed41 == ["SID_FAKE_QUERY"], closed41
        finally:
            fr_client._open_cpt_session_and_submit, fr_client._close_cpt_session_quiet = orig_oc, orig_cc
            fr_client._new_fr_async_client, fr_client._run_excel_parse_thread = orig_nc, orig_prt

        call_cnt = [0]

        async def _legacy_q(base, ft, tgt, params=None, max_parse_mb=20):
            call_cnt[0] += 1
            return {"datasets": [{"rows": [1]}]}

        orig_p_qrl = pipeline.query_report_live
        pipeline.query_report_live = _legacy_q
        try:
            _o: dict = {}
            r_legacy = await pipeline._query_live_keep_session("b", "t", target41, {}, max_parse_mb=20, _session_out=_o)
            assert r_legacy and call_cnt[0] == 1 and _o == {}, (call_cnt[0], _o)
        finally:
            pipeline.query_report_live = orig_p_qrl
    finally:
        pipeline.fetch_user_reports, pipeline.resolve_biz_params = orig_fetch, orig_res
        pipeline.open_export_in_existing_session, pipeline.open_native_excel_export_stream = orig_open_new, orig_open_old
        pipeline._tree_cache.clear()
        pipeline._export_cache_clear()
        pipeline._drop_reusable_fr_session("default", "u41", "eid41_sess", {})
        db.revoke_token(tok41)
    print("PASS: 41 先查后导复用帆软会话/跨worker键隔离/失效回退/query保留会话/旧桩兼容 全部通过")


async def test_42_field_mask_rules_and_export() -> None:
    print("=== [42/42] 字段级脱敏规则 + 导出 xlsx/CSV 脱敏（共享串不串列/样式保留/流式引号换行/缓存签名联动/预览API） ===")
    import csv
    import io
    import zipfile
    import xml.etree.ElementTree as ET
    import openpyxl
    from finereport_mcp import sanitizer, pipeline

    db = gw_main.db
    rules = sanitizer.DEFAULT_MASK_RULES
    pv = sanitizer.preview_mask_rules(rules, {
        "手机号": "13812345678", "身份证": "110101199003077777", "银行卡号": "6222021234567890123",
        "姓名": "张伟明", "成本": "888.00",
    })
    r_map = pv["results"]
    assert r_map["手机号"] == "138****5678", r_map
    assert r_map["身份证"] == "110101****7777", r_map
    assert r_map["银行卡号"].endswith("0123") and "6222" not in r_map["银行卡号"], r_map
    assert r_map["姓名"] == "张**", r_map
    assert r_map["成本"] == "888.00", r_map

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "明细"
    ws.append(["某某明细标题", ""])
    ws.append(["姓名", "手机号", "金额"])
    ws.append(["张伟明", "13812345678", 12345.67])
    ws.append(["李娜", "13900001111", 888.0])
    ws["A2"].font = openpyxl.styles.Font(bold=True)
    b_buf = io.BytesIO()
    wb.save(b_buf)
    raw_xlsx = b_buf.getvalue()

    masked_bytes, n_mask = sanitizer.mask_xlsx_bytes(raw_xlsx, rules)
    assert n_mask == 4 and masked_bytes != raw_xlsx, n_mask
    wb2 = openpyxl.load_workbook(io.BytesIO(masked_bytes))
    ws2 = wb2["明细"]
    assert ws2["A1"].value == "某某明细标题", ws2["A1"].value
    assert ws2["A2"].value == "姓名" and ws2["B2"].value == "手机号", (ws2["A2"].value, ws2["B2"].value)
    assert ws2["A3"].value == "张**" and ws2["B3"].value == "138****5678", (ws2["A3"].value, ws2["B3"].value)
    assert ws2["C3"].value == 12345.67, ws2["C3"].value
    assert ws2["A2"].font.bold is True, "原单元格样式字体丢失"
    same_bytes, zero_n = sanitizer.mask_xlsx_bytes(raw_xlsx, [])
    assert same_bytes == raw_xlsx and zero_n == 0

    NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    sst_xml = f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="{NS}" count="1" uniqueCount="1">' \
              '<si><t>13812345678</t></si></sst>'
    sheet_xml = f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="{NS}"><sheetData>' \
                '<row r="1"><c r="A1" t="inlineStr"><is><t>手机号</t></is></c><c r="B1" t="inlineStr"><is><t>备注</t></is></c><c r="C1" t="inlineStr"><is><t>联系电话</t></is></c></row>' \
                '<row r="2"><c r="A2" t="s"><v>0</v></c><c r="B2" t="s"><v>0</v></c><c r="C2"><f>123</f><v>13812345678</v></c></row></sheetData></worksheet>'
    custom_rules = [{"enabled": True, "name": "手机号", "keywords": ["手机号", "电话"], "mode": "phone", "keep_head": 3, "keep_tail": 4}]
    zin_b = io.BytesIO()
    with zipfile.ZipFile(zin_b, "w") as zf:
        zf.writestr("xl/sharedStrings.xml", sst_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    zin_b.seek(0)
    m_b, m_cnt = sanitizer.mask_xlsx_bytes(zin_b.getvalue(), custom_rules)
    assert m_cnt == 2, m_cnt
    with zipfile.ZipFile(io.BytesIO(m_b)) as zf2:
        sh2 = zf2.read("xl/worksheets/sheet1.xml").decode("utf-8")
    r2 = ET.fromstring(sh2)
    cells2 = r2.findall(f".//{{{NS}}}c")
    by_ref = {c.get("r"): c for c in cells2}
    assert by_ref["B2"].get("t") == "s", "共享字符串被其它列误改"
    assert by_ref["B2"].find(f"{{{NS}}}v").text == "0"
    assert by_ref["A2"].get("t") == "inlineStr" and by_ref["A2"].find(f".//{{{NS}}}t").text == "138****5678", by_ref["A2"].find(f".//{{{NS}}}t").text
    assert by_ref["C2"].find(f"{{{NS}}}f") is None and by_ref["C2"].find(f".//{{{NS}}}t").text == "138****5678", "公式未剔除会导致重算覆盖脱敏值"

    csv_text = "手机号,金额,备注\r\n13812345678,99,\"第一行\n第二行13812345678\"\r\n13911112222,88,普通备注\r\n"
    m_csv, cm_cnt = sanitizer.mask_csv_text(csv_text, rules)
    assert "138****5678" in m_csv and "139****2222" in m_csv and "99" in m_csv, m_csv

    raw_csv_b = ("\ufeff" + csv_text).encode("utf-8")

    async def _chunked_csv():
        for i in range(0, len(raw_csv_b), 7):
            yield raw_csv_b[i:i + 7]

    out_parts = []
    async for part in sanitizer.mask_csv_chunks_stream(_chunked_csv(), rules, True):
        out_parts.append(part)
    out_csv_s = b"".join(out_parts).decode("utf-8")
    parsed_rows = list(csv.reader(io.StringIO(out_csv_s.lstrip("\ufeff"))))
    assert parsed_rows[0] == ["手机号", "金额", "备注"], parsed_rows[0]
    assert parsed_rows[1][0] == "138****5678" and "第一行\n第二行13812345678" in parsed_rows[1][2], parsed_rows[1]

    orig_st = db.get_settings()
    saved_mask_st = {k: orig_st.get(k) for k in ("field_mask_enabled", "mask_field_rules")}
    tok42 = "frmcp_test42_mask"
    db.save_token(tok42, {"user_id": "u42_mask", "user_name": "测试42", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_42m")
    info42 = db.get_token(tok42)
    target42 = {"entry_id": "eid42_mask", "name": "导出脱敏测试表", "path": "t42/m.cpt", "report_type": "cpt", "folder": "测试"}
    orig_fetch42, orig_res42, orig_open42 = pipeline.fetch_user_reports, pipeline.resolve_biz_params, pipeline.open_native_excel_export_stream

    async def _fetch42(*_a, **_kw):
        return [target42]

    async def _res42(token_info, server, target, params, expand_all=None):
        return dict(params or {}), []

    async def _open42(**kw):
        async def _g():
            yield raw_xlsx
        return "导出脱敏测试表.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", _g()

    pipeline.fetch_user_reports, pipeline.resolve_biz_params, pipeline.open_native_excel_export_stream = _fetch42, _res42, _open42
    pipeline._tree_cache.clear()
    pipeline._export_cache_clear()
    try:
        db.update_settings({"field_mask_enabled": True, "mask_field_rules": rules})
        k_on = pipeline._export_cache_key(info42, "eid42_mask", "excel", "", {})
        _, _, gen_on, _ = await pipeline.prepare_export_excel_stream_secure(token_info=info42, entry_id="eid42_mask", raw_params={"A": "1"}, channel="EXPORT", fmt="excel")
        got_on = b""
        async for ch in gen_on:
            got_on += ch
        wb_on = openpyxl.load_workbook(io.BytesIO(got_on))
        assert wb_on["明细"]["B3"].value == "138****5678", wb_on["明细"]["B3"].value

        db.update_settings({"field_mask_enabled": False})
        k_off = pipeline._export_cache_key(info42, "eid42_mask", "excel", "", {})
        assert k_off != k_on, "导出缓存键未随脱敏开关变化"
        _, _, gen_off, _ = await pipeline.prepare_export_excel_stream_secure(token_info=info42, entry_id="eid42_mask", raw_params={"A": "1"}, channel="EXPORT", fmt="excel")
        got_off = b""
        async for ch in gen_off:
            got_off += ch
        wb_off = openpyxl.load_workbook(io.BytesIO(got_off))
        assert wb_off["明细"]["B3"].value == "13812345678", wb_off["明细"]["B3"].value

        saved_norm = db.update_settings({"field_mask_enabled": True, "mask_field_rules": [{"enabled": True, "name": "自定义电话", "keywords": "座机,固话", "mode": "bad_mode"}]})
        assert saved_norm["mask_field_rules"][0]["keywords"] == ["座机", "固话"] and saved_norm["mask_field_rules"][0]["mode"] == "full", saved_norm["mask_field_rules"]

        tok42_adm = "frmcp_test42_admin"
        db.save_token(tok42_adm, {"user_id": "adm42", "user_name": "管理42", "roles": ["admin"], "is_admin": True}, server_id="default", ttl_hours=1, fr_auth_token="jwt_42a")
        transport = httpx.ASGITransport(app=gw_main.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_forbid = await client.post("/api/admin/mask/preview", json={"rules": rules, "samples": {"手机号": "13812345678"}}, headers={"Authorization": "Bearer " + tok42})
            assert r_forbid.status_code == 403, r_forbid.status_code
            r_ok = await client.post("/api/admin/mask/preview", json={"rules": rules, "samples": {"手机号": "13812345678"}}, headers={"Authorization": "Bearer " + tok42_adm})
            assert r_ok.status_code == 200 and r_ok.json()["results"]["手机号"] == "138****5678", r_ok.text
        db.revoke_token(tok42_adm)
    finally:
        pipeline.fetch_user_reports, pipeline.resolve_biz_params, pipeline.open_native_excel_export_stream = orig_fetch42, orig_res42, orig_open42
        pipeline._tree_cache.clear()
        pipeline._export_cache_clear()
        db.update_settings(saved_mask_st)
        db.revoke_token(tok42)
    print("PASS: 42 规则试算/xlsx不串列保留样式/CSV流式跨块换行/设置校验/缓存签名联动/预览权限 全部通过")


async def test_43_mcp_reauth_and_secret_security() -> None:
    print("=== [43/44] MCP 令牌独立不互顶、上游失效强制重新登录(401 WWW-Authenticate)、OAuth 拒绝失效刷新、密钥权限与缓存过期 ===")
    import os
    import stat
    import tempfile
    import time
    import base64
    from datetime import datetime, timedelta
    from fastapi import HTTPException
    import finereport_mcp.crypto as crypto_mod
    import finereport_mcp.database as db_mod
    from finereport_mcp import fr_client, oauth as oauth_mod, pipeline
    import finereport_mcp.mcp_server as mcp_srv

    db = gw_main.db
    with tempfile.TemporaryDirectory(prefix="fr_key43_") as td:
        dbp = os.path.join(td, "data", "t.db")
        kp = os.path.join(td, "data", ".secret.key")
        os.makedirs(os.path.dirname(kp), exist_ok=True)
        good_key = crypto_mod.Fernet.generate_key() if hasattr(crypto_mod, "Fernet") else None
        if good_key is None:
            from cryptography.fernet import Fernet as _F
            good_key = _F.generate_key()
        with open(kp, "wb") as f:
            f.write(good_key)
        if os.name == "posix":
            os.chmod(kp, 0o644)
        k1 = crypto_mod.TokenCipher._load_or_create_key_file(dbp)
        assert k1 == good_key
        if os.name == "posix":
            assert stat.S_IMODE(os.stat(kp).st_mode) == 0o600, oct(stat.S_IMODE(os.stat(kp).st_mode))

    sid = (db.get_default_server() or {}).get("id", "default")
    ta, tb = "frmcp_test43_tokA_iso", "frmcp_test43_tokB_iso"
    db.save_token(ta, {"user_id": "u43_iso", "user_name": "隔离43", "roles": ["user"]}, server_id=sid, ttl_hours=1, fr_auth_token="jwtA43")
    db.save_token(tb, {"user_id": "u43_iso", "user_name": "隔离43", "roles": ["user"]}, server_id=sid, ttl_hours=1, fr_auth_token="jwtB43")
    db.save_user_fr_session(sid, "u43_iso", fr_auth_token="jwtShared43", password="pw43", username="u43_iso")
    assert db.get_token(ta)["fr_auth_token"] == "jwtA43", "新登录覆盖已有令牌的独立上游 Token"
    assert db.get_token(tb)["fr_auth_token"] == "jwtB43"
    assert pipeline._get_fr_token(db.get_token(ta)) == "jwtA43"

    texp = "frmcp_test43_exp_cache"
    db.save_token(texp, {"user_id": "u43_exp", "user_name": "过期43", "roles": ["user"]}, server_id=sid, ttl_hours=1, fr_auth_token="jwtExp43")
    th_exp = hash_token(texp)
    past_s = (datetime.now() - timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S")
    with db._conn() as conn:
        conn.execute("UPDATE mcp_tokens SET expires_at=? WHERE token_hash=?", (past_s, th_exp))
        conn.commit()
    db._invalidate_token_cache(th_exp)
    real_row = db.get_token_by_hash(th_exp)
    fake_cached = dict(real_row, _stale_marker=True)
    db_mod._TOKEN_INFO_CACHE[(db.db_path, th_exp)] = (time.time(), fake_cached)
    fresh = db.get_token_by_hash(th_exp)
    assert "_stale_marker" not in fresh and fresh["expires_at"] == past_s, "过期 token 缓存未被拦截刷新"
    assert mcp_srv._validate_bearer_token("Bearer " + texp) is None

    tok_m = "frmcp_test43_mcp_kicked_token"
    db.save_token(tok_m, {"user_id": "u43_mcp", "user_name": "被顶43", "roles": ["user"]}, server_id=sid, ttl_hours=1, fr_auth_token="fr_kicked_43")
    db.save_user_fr_session(sid, "u43_mcp", fr_auth_token="fr_kicked_43", password="pw43_never_autologin", username="u43_mcp")

    orig_fetch = pipeline.fetch_user_reports
    orig_q_live = pipeline.query_report_live
    orig_login_pl = pipeline.login_finereport
    orig_login_oauth = oauth_mod.login_finereport

    async def _kicked(*_a, **_kw):
        raise fr_client.FRAuthExpiredError("UPSTREAM_AUTH_EXPIRED: mock 被其他登录顶出")

    async def _forbid_login(*_a, **_kw):
        raise AssertionError("MCP/OAuth 在登录态失效后不应使用密码自动重登")

    pipeline.fetch_user_reports = _kicked
    pipeline.query_report_live = _kicked
    pipeline.login_finereport = _forbid_login
    oauth_mod.login_finereport = _forbid_login
    pipeline._tree_cache.clear()
    try:
        info_m = db.get_token(tok_m)
        mcp_ctx_tok = mcp_srv.mcp_request_ctx.set(True)
        try:
            try:
                await pipeline.list_user_reports_secure(info_m, channel="MCP")
                raise AssertionError("上游被顶出应抛出 UpstreamReauthRequiredError")
            except pipeline.UpstreamReauthRequiredError:
                pass
        finally:
            mcp_srv.mcp_request_ctx.reset(mcp_ctx_tok)

        th_m = info_m["token_hash"]
        assert db.is_token_reauth_required(th_m) is True, "reauth 标记未写入"
        assert db.get_token(tok_m)["fr_auth_token"] == "", "失效上游 token 未清空"

        transport = httpx.ASGITransport(app=gw_main.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_rej = await client.post("/mcp", headers={"Authorization": "Bearer " + tok_m, "Content-Type": "application/json"},
                                      json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "whoami", "arguments": {}}})
            assert r_rej.status_code == 401, (r_rej.status_code, r_rej.text[:200])
            assert "oauth-protected-resource" in r_rej.headers.get("www-authenticate", ""), r_rej.headers
            assert r_rej.json().get("error") == "invalid_token", r_rej.text

            info43_reauth = {"user_id": "u43_oauth", "user_name": "授权43", "roles": ["user"], "server_id": sid}
            db.save_token("frmcp_test43_oauth_parent", info43_reauth, server_id=sid, ttl_hours=1, fr_auth_token="jwt_p43")
            p_th = hash_token("frmcp_test43_oauth_parent")
            db.mark_token_reauth_required(p_th, "test parent kicked")
            rt1 = oauth_mod._new_refresh_token("cid43", info43_reauth, "jwt_valid_43", src_token_hash=p_th)
            r_rt1 = await client.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": rt1, "client_id": "cid43"})
            assert r_rt1.status_code == 400 and r_rt1.json().get("error") == "invalid_grant", r_rt1.text

            hdr64 = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
            pay64 = base64.urlsafe_b64encode(json.dumps({"exp": 1}).encode()).rstrip(b"=").decode()
            dead_jwt = f"{hdr64}.{pay64}.sig"
            rt2 = oauth_mod._new_refresh_token("cid43", info43_reauth, dead_jwt, src_token_hash="")
            r_rt2 = await client.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": rt2, "client_id": "cid43"})
            assert r_rt2.status_code == 400 and r_rt2.json().get("error") == "invalid_grant", r_rt2.text

        tok_live43 = "frmcp_test43_live_wrapper_tok"
        db.save_token(tok_live43, {"user_id": "u43_wrap", "user_name": "包装43", "roles": ["user"]}, server_id=sid, ttl_hours=1, fr_auth_token="jwt_wrap43")

        async def _raise_tool_boundary(*_a, **_kw):
            raise pipeline.UpstreamReauthRequiredError("UPSTREAM_AUTH_EXPIRED: wrapper test")

        wrapped = mcp_srv._tool_boundary(_raise_tool_boundary)

        async def _dummy_inner(scope, receive, send):
            try:
                await wrapped()
            except Exception:
                pass
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": b'{"jsonrpc":"2.0","id":1,"result":{}}'})

        app_wrap = mcp_srv._MCPAuthASGIApp(_dummy_inner)
        sent_msgs = []
        scope43 = {
            "type": "http", "method": "POST", "path": "/",
            "headers": [(b"authorization", ("Bearer " + tok_live43).encode("ascii")), (b"host", b"testserver")],
            "client": ("127.0.0.1", 43210),
        }

        async def _recv43():
            return {"type": "http.request", "body": b"{}", "more_body": False}

        async def _send43(msg):
            sent_msgs.append(msg)

        await app_wrap(scope43, _recv43, _send43)
        starts = [m for m in sent_msgs if m["type"] == "http.response.start"]
        bodies = [m for m in sent_msgs if m["type"] == "http.response.body"]
        assert len(starts) == 1 and starts[0]["status"] == 401, sent_msgs
        hdrs_d = {k.decode("latin-1"): v.decode("latin-1") for k, v in starts[0]["headers"]}
        assert "www-authenticate" in hdrs_d and "oauth-protected-resource" in hdrs_d["www-authenticate"], hdrs_d
        assert b"UPSTREAM_AUTH_EXPIRED" in bodies[0]["body"], bodies
        db.revoke_token(tok_live43)
        db.clear_token_reauth_required(p_th)
    finally:
        pipeline.fetch_user_reports = orig_fetch
        pipeline.query_report_live = orig_q_live
        pipeline.login_finereport = orig_login_pl
        oauth_mod.login_finereport = orig_login_oauth
        pipeline._tree_cache.clear()
        for raw_t in (ta, tb, texp, tok_m, "frmcp_test43_oauth_parent"):
            info_r = db.get_token(raw_t)
            if info_r:
                db.clear_token_reauth_required(info_r["token_hash"])
            db.revoke_token(raw_t)
        with db._conn() as conn:
            conn.execute("DELETE FROM user_fr_sessions WHERE user_id IN ('u43_iso', 'u43_mcp')")
            conn.commit()
    print("PASS: 43 令牌隔离/reauth标记/401 WWW-Authenticate/OAuth拒绝失效刷新/密钥0600/缓存过期保护 全部通过")


async def test_44_mcp_audit_origin_and_mask_tab() -> None:
    print("=== [44/44] 审计归属（ticket下载/vt查看/原生页工具栏归MCP）与噪声过滤、单开关统一脱敏与独立Tab静态结构 ===")
    import io
    import urllib.parse
    import openpyxl
    from pathlib import Path
    from finereport_mcp import pipeline

    db = gw_main.db
    orig_st44 = {k: db.get_settings().get(k) for k in ("field_mask_enabled", "mask_field_rules", "upstream_cb_open_until")}
    db.update_settings({})

    for legacy_k in ("auto_mask_enabled", "export_mask_enabled", "mask_rules_for_ai", "custom_mask_keywords"):
        assert legacy_k not in db.default_settings, f"旧脱敏配置键未下架: {legacy_k}"
        assert legacy_k not in db.get_settings(), f"get_settings 仍返回旧脱敏键: {legacy_k}"

    html_path = Path(gw_main.__file__).resolve().parent.parent / "static" / "index.html"
    if html_path.is_file():
        html_txt = html_path.read_text(encoding="utf-8")
        assert 'data-settings-tab="mask"' in html_txt and 'data-spane="mask"' in html_txt
        assert 'id="cfg-field-mask"' in html_txt
        assert 'id="cfg-auto-mask"' not in html_txt and 'id="cfg-mask-keywords"' not in html_txt and 'id="cfg-export-mask"' not in html_txt
        assert 'id="audit-hide-noise"' in html_txt and 'value="MCP_ALL"' in html_txt

    tok44 = "frmcp_test44_mcp_origin"
    eid44 = "cpt_44_origin"
    db.save_token(tok44, {"user_id": "u44_origin", "user_name": "来源44", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_44")
    info44 = db.get_token(tok44)
    target44 = {"entry_id": eid44, "name": "来源测试44报表", "path": "t44/o.cpt", "report_type": "cpt", "folder": "测试", "query_mode": "excel_export"}
    orig_fetch = pipeline.fetch_user_reports
    orig_res = pipeline.resolve_biz_params
    orig_open = pipeline.open_native_excel_export_stream
    orig_query = pipeline.query_report_live
    orig_proxy = gw_main._proxy_client

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "明细"
    ws.append(["序号", "客户手机", "金额"])
    ws.append([1, "13812345678", 500])
    buf44 = io.BytesIO()
    wb.save(buf44)
    xlsx_bytes44 = buf44.getvalue()

    async def _fetch44(*_a, **_kw):
        return [target44]

    async def _res44(token_info, server, target, params, expand_all=None, **_kw):
        return dict(params or {}), []

    async def _open44(**kw):
        async def _g():
            yield xlsx_bytes44
        return "来源测试44报表.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", _g()

    async def _q44(*_a, **_kw):
        return {
            "report_title": "来源测试44报表", "query_mode": "live",
            "datasets": [{"name": "来源测试44报表", "kind": "table", "columns": ["客户手机", "金额"], "rows": [{"客户手机": "13812345678", "金额": 500}]}],
        }

    class _Proxy44:
        async def request(self, method, url, headers=None, content=None):
            return httpx.Response(status_code=200, content=b"PK-export", headers={"content-type": "application/octet-stream", "content-disposition": "attachment; filename=t44.xlsx"})

    pipeline.fetch_user_reports = _fetch44
    pipeline.resolve_biz_params = _res44
    pipeline.open_native_excel_export_stream = _open44
    pipeline.query_report_live = _q44
    gw_main._proxy_client = _Proxy44()
    pipeline._tree_cache.clear()
    pipeline._query_cache.clear()
    pipeline._export_cache_clear()

    try:
        db.update_settings({"field_mask_enabled": True, "mask_field_rules": list(DEFAULT_MASK_RULES), "upstream_cb_open_until": 0.0})
        q_on = await pipeline.execute_secure_query(token_info=info44, entry_id=eid44, raw_params={}, channel="MCP")
        assert q_on["datasets"][0]["rows"][0]["客户手机"] == "138****5678", q_on["datasets"][0]["rows"][0]
        db.update_settings({"field_mask_enabled": False})
        pipeline._query_cache.clear()
        q_off = await pipeline.execute_secure_query(token_info=info44, entry_id=eid44, raw_params={}, channel="MCP")
        assert q_off["datasets"][0]["rows"][0]["客户手机"] == "13812345678", q_off["datasets"][0]["rows"][0]
        db.update_settings({"field_mask_enabled": True})

        th44 = info44["token_hash"]
        dl_ticket = db.cipher.sign_ticket({"e": eid44, "f": "excel", "p": {}, "h": th44}, ttl_seconds=600)
        vt_ticket = db.cipher.sign_ticket({"k": "view", "e": eid44, "h": th44}, ttl_seconds=3600)

        transport = httpx.ASGITransport(app=gw_main.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=False) as client:
            r_dl = await client.get(f"/api/v1/export/{eid44}?format=excel&ticket={urllib.parse.quote(dl_ticket)}")
            assert r_dl.status_code == 200 and len(r_dl.content) > 100, (r_dl.status_code, r_dl.text[:150])

            r_vt = await client.get(f"/api/v1/view/{eid44}?vt={urllib.parse.quote(vt_ticket)}")
            assert r_vt.status_code == 302, (r_vt.status_code, r_vt.text[:150])

            r_tb = await client.get("/webroot/decision/view/report?op=export&format=xlsx&sessionID=sess44", cookies={"fr_gw_view": vt_ticket})
            assert r_tb.status_code == 200, r_tb.status_code

            adm_tok = "frmcp_test44_admin"
            db.save_token(adm_tok, {"user_id": "adm44", "user_name": "审计管理员44", "roles": ["admin"], "is_admin": True}, server_id="default", ttl_hours=1, fr_auth_token="jwt_adm44")
            r_logs = await client.get("/api/audit/logs", headers={"Authorization": "Bearer " + adm_tok}, params={"user": "u44_origin", "channel": "MCP_ALL", "limit": 50})
            db.revoke_token(adm_tok)
            assert r_logs.status_code == 200, r_logs.text
            mcp_rows = r_logs.json()
            actions44 = {(r["channel"], r["action"]) for r in mcp_rows}
            assert ("MCP_EXPORT", "export_excel_native_stream") in actions44, actions44
            assert ("MCP", "view_link_opened") in actions44, actions44
            assert ("MCP_EXPORT", "fr_toolbar_export") in actions44, actions44
            assert not any(r["action"] == "list_reports" for r in mcp_rows), "打开 MCP 查看链接不应产生目录查询噪声审计"
            assert all(r["channel"].startswith("MCP") for r in mcp_rows), mcp_rows

        db.write_audit({"user_id": "u44_noise", "user_name": "噪声44", "channel": "WEB_VIEW", "action": "report_dwell", "target": "x", "detail": "停留"})
        db.write_audit({"user_id": "u44_noise", "user_name": "噪声44", "channel": "MCP", "action": "query", "target": eid44, "detail": "查询"})
        quiet = db.query_audit_logs(user="u44_noise", hide_noise=True)
        assert quiet and all(r["action"] != "report_dwell" for r in quiet), quiet
        all_n = db.query_audit_logs(user="u44_noise", hide_noise=False)
        assert any(r["action"] == "report_dwell" for r in all_n), all_n
    finally:
        pipeline.fetch_user_reports = orig_fetch
        pipeline.resolve_biz_params = orig_res
        pipeline.open_native_excel_export_stream = orig_open
        pipeline.query_report_live = orig_query
        gw_main._proxy_client = orig_proxy
        pipeline._tree_cache.clear()
        pipeline._query_cache.clear()
        pipeline._export_cache_clear()
        db.update_settings(orig_st44)
        db.revoke_token(tok44)
    print("PASS: 44 下载/查看/原生页工具栏归MCP、噪声过滤、统一脱敏开关与独立Tab结构 全部通过")


async def test_45_round3_pool_json_cache_and_budget() -> None:
    import http.cookiejar
    import pathlib
    import time
    import zlib
    import httpx
    from finereport_mcp import fr_client as fc

    await fc.aclose_shared_fr_clients()
    c1 = fc._get_pooled_fr_client(follow_redirects=False)
    c2 = fc._get_pooled_fr_client(follow_redirects=False)
    assert c1 is c2, "pooled client should be reused within the same event loop"
    c3 = fc._get_pooled_fr_client(follow_redirects=True)
    assert c3 is not c1, "follow_redirects=True should use its own pooled client"
    assert isinstance(c1.cookies.jar, fc._NoOpCookieJar)

    jar = fc._NoOpCookieJar()
    req = http.cookiejar.DefaultCookiePolicy()
    cookie_a = http.cookiejar.Cookie(
        version=0, name="fine_auth_token", value="userA_secret",
        port=None, port_specified=False, domain="fr.local", domain_specified=True,
        domain_initial_dot=False, path="/", path_specified=True, secure=False,
        expires=None, discard=True, comment=None, comment_url=None, rest={},
    )
    jar.set_cookie(cookie_a)
    assert len(list(jar)) == 0, "NoOpCookieJar must drop cookies set directly"

    class _FakeResp:
        headers = {"set-cookie": "JSESSIONID=USER_A_SID; Path=/"}

    jar.extract_cookies(_FakeResp(), req)
    assert len(list(jar)) == 0, "NoOpCookieJar must drop Set-Cookie headers"

    seen_timeouts = []

    async def _fake_get(*args, **kwargs):
        seen_timeouts.append(kwargs.get("timeout"))
        return httpx.Response(200, json={"ok": True})

    async with fc._acquire_fr_client(timeout=12.5) as proxied:
        orig_get = proxied._client.get
        proxied._client.get = _fake_get
        try:
            r = await proxied.get("http://fr.local/ping")
            assert r.status_code == 200
        finally:
            proxied._client.get = orig_get
    assert seen_timeouts == [12.5], seen_timeouts

    await fc.aclose_shared_fr_clients()
    assert c1.is_closed and c3.is_closed and not fc._POOLED_FR_CLIENTS

    pkg_dir = pathlib.Path(fc.__file__).resolve().parent
    pickle_hits = []
    for p in pkg_dir.rglob("*.py"):
        txt = p.read_text(encoding="utf-8")
        if "import pickle" in txt or "pickle." in txt:
            pickle_hits.append(str(p.name))
    assert not pickle_hits, f"pickle still found in: {pickle_hits}"

    key_hex = pipeline._shared_cache_key_hex(("s45", "u45", "e45", "{}"))
    pipeline.db.clear_shared_query_cache()
    orig_res = {
        "report_title": "JSON共享缓存45",
        "datasets": [
            {
                "name": "d1",
                "columns": ["k", "v"],
                "rows": [{"k": "a", "v": 1}],
                "_fs_cache": {"ephemeral": True},
                "_view_cache": {"ephemeral": True},
                "_analysis_cache": {"ephemeral": True},
            }
        ],
        "rows": [{"k": "a", "v": 1}],
    }
    snap = pipeline._snapshot_for_shared_cache(orig_res)
    assert "_fs_cache" not in snap["datasets"][0]
    assert "_view_cache" not in snap["datasets"][0]
    assert "_analysis_cache" not in snap["datasets"][0]
    orig_res["datasets"][0]["rows"].append({"k": "mut", "v": 2})
    assert len(snap["datasets"][0]["rows"]) == 1, "snapshot rows must be isolated"

    now_ts = time.time()
    pipeline._shared_cache_write_sync(key_hex, now_ts, 300.0, snap)
    loaded = pipeline._shared_cache_read_sync(key_hex, now_ts + 1.0)
    assert loaded is not None and loaded[1]["report_title"] == "JSON共享缓存45"
    assert loaded[1]["datasets"][0]["rows"] == [{"k": "a", "v": 1}]

    bad_blob = pipeline.db.cipher.encrypt_bytes(zlib.compress(b"\x80\x04\x95legacy_pickle_bytes", 1))
    pipeline.db.put_shared_cache_blob(key_hex + "_bad", now_ts, 300.0, bad_blob)
    assert pipeline._shared_cache_read_sync(key_hex + "_bad", now_ts + 1.0) is None

    orig_cap = pipeline._MAX_SHARED_CACHE_BLOB_BYTES
    try:
        pipeline._MAX_SHARED_CACHE_BLOB_BYTES = 16
        pipeline._shared_cache_write_sync(key_hex + "_big", now_ts, 300.0, snap)
        assert pipeline._shared_cache_read_sync(key_hex + "_big", now_ts + 1.0) is None
    finally:
        pipeline._MAX_SHARED_CACHE_BLOB_BYTES = orig_cap
        pipeline.db.clear_shared_query_cache()

    orig_env_rows = os.environ.get("FR_MCP_CACHE_MAX_ROWS")
    pipeline._query_cache.clear()
    pipeline._query_cache_lru.clear()
    pipeline._query_cache_meta.clear()
    try:
        os.environ["FR_MCP_CACHE_MAX_ROWS"] = "90000"
        row_stub = {"x": 1}
        for name in ("R1", "R2", "R3"):
            fake = {"datasets": [{"columns": ["x"], "rows": [row_stub] * 40000}]}
            pipeline._put_query_cache(("s45", "u45", name, "{}"), time.time(), fake, cache_ttl=300)
            await asyncio.sleep(0.01)
        left = {k[2] for k in pipeline._query_cache}
        total_rows = sum(m[1] for m in pipeline._query_cache_meta.values())
        assert left == {"R2", "R3"}, f"expected oldest 40k entry evicted under 90k cap, got {left}"
        assert total_rows <= 90000, f"total_rows {total_rows} exceeded 90000"
    finally:
        if orig_env_rows is None:
            os.environ.pop("FR_MCP_CACHE_MAX_ROWS", None)
        else:
            os.environ["FR_MCP_CACHE_MAX_ROWS"] = orig_env_rows
        pipeline._query_cache.clear()
        pipeline._query_cache_lru.clear()
        pipeline._query_cache_meta.clear()

    print("PASS: 45 无状态Keep-Alive连接池(_NoOpCookieJar隔离) + JSON安全共享缓存(快照/上限) + 行预算LRU 通过")


async def test_46_masking_and_audit_categories() -> None:
    """数据脱敏增强（排除词/邮箱地址金额模式/内嵌打码/多级表头/沙箱预览）与审计场景分类筛选。"""
    import io
    import time
    import httpx
    import openpyxl
    from finereport_mcp import sanitizer

    rules = [
        {
            "enabled": True,
            "name": "手机号/电话",
            "keywords": ["手机号", "手机", "电话", "联系方式"],
            "exclude_keywords": ["销量", "品类"],
            "mode": "phone",
            "keep_head": 3,
            "keep_tail": 4,
        },
        {
            "enabled": True,
            "name": "邮箱",
            "keywords": ["邮箱", "email"],
            "exclude_keywords": [],
            "mode": "email",
            "keep_head": 2,
            "keep_tail": 0,
        },
        {
            "enabled": True,
            "name": "详细地址",
            "keywords": ["地址", "住址"],
            "exclude_keywords": ["IP"],
            "mode": "address",
            "keep_head": 6,
            "keep_tail": 0,
        },
        {
            "enabled": True,
            "name": "薪资/成本",
            "keywords": ["薪资", "成本", "底价"],
            "exclude_keywords": [],
            "mode": "amount",
            "keep_head": 0,
            "keep_tail": 0,
        },
    ]

    pv = sanitizer.preview_mask_rules(
        rules,
        {
            "客户手机号": "13812345678",
            "手机销量": "2500",
            "联系邮箱": "zhangsan@company.com",
            "短邮箱": "a@b.com",
            "收货地址": "上海市浦东新区张江路88号",
            "薪资": "128500.5",
            "备注": "邮箱zhangsan@company.com 卡号6222021234567890123",
        },
        include_inline=True,
    )
    res = pv["results"]
    assert res["客户手机号"] == "138****5678", res
    assert res["手机销量"] == "2500", res
    assert "销量" in pv["excluded_reasons"]["手机销量"], pv["excluded_reasons"]
    assert res["联系邮箱"] == "zh***@company.com", res
    assert res["短邮箱"] == "a***@b.com", res
    assert res["收货地址"] == "上海市浦东新区******", res
    assert res["薪资"] == "***[已脱敏]***", res
    assert "zh***@company.com" in res["备注"] and "6222****0123" in res["备注"], res
    assert pv["matched_rules"]["备注"] == "文本内嵌敏感信息打码", pv["matched_rules"]

    inline_out = sanitizer.mask_inline_text("请勿外传 zhangsan@corp.com 或 6222021234567890123")
    assert "zh***@corp.com" in inline_out and "6222****0123" in inline_out, inline_out

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "多级表头"
    ws.append(["报表标题", "", ""])
    ws.append(["基础信息", "联系方式", "联系方式"])
    ws.append(["部门", "手机号", "邮箱"])
    ws.append(["研发部", "13812345678", "dev@corp.com"])
    ws.append(["市场部", "13900001111", "mkt@corp.com"])
    buf = io.BytesIO()
    wb.save(buf)
    masked_xlsx, n_masked = sanitizer.mask_xlsx_bytes(buf.getvalue(), rules)
    assert n_masked == 4, n_masked
    wb2 = openpyxl.load_workbook(io.BytesIO(masked_xlsx))
    ws2 = wb2["多级表头"]
    assert ws2["B3"].value == "手机号" and ws2["C3"].value == "邮箱", (ws2["B3"].value, ws2["C3"].value)
    assert ws2["B4"].value == "138****5678" and ws2["C4"].value == "de***@corp.com", (ws2["B4"].value, ws2["C4"].value)
    assert ws2["B5"].value == "139****1111" and ws2["C5"].value == "mk***@corp.com", (ws2["B5"].value, ws2["C5"].value)

    db = gw_main.db
    tag = f"cat46_{int(time.time() * 1000)}"
    entries = [
        ("MCP", "query", "NORMAL"),
        ("MCP_EXPORT", "export_excel_native_stream", "NORMAL"),
        ("WEB_VIEW", "view", "NORMAL"),
        ("REST", "query_failed", "WARN"),
        ("AUTH", "login", "NORMAL"),
    ]
    for ch, act, risk in entries:
        db.write_audit({
            "user_id": tag,
            "user_name": "分类测试",
            "channel": ch,
            "action": act,
            "target": f"rep_{act}",
            "detail": f"detail_{ch}_{act}",
            "risk_level": risk,
        })

    assert len(db.query_audit_logs(user=tag, category="ai")) == 2
    assert len(db.query_audit_logs(user=tag, category="export")) == 1
    assert len(db.query_audit_logs(user=tag, category="web")) == 1
    assert len(db.query_audit_logs(user=tag, category="security")) == 1
    assert len(db.query_audit_logs(user=tag, category="auth_admin")) == 1

    admin_tok = f"frmcp_unit_admin46_{tag}"
    db.save_token(
        admin_tok,
        {"user_id": "admin46", "user_name": "超管46", "roles": ["admin"], "is_admin": True, "admin_source": "allowlist"},
        server_id="default",
        ttl_hours=1,
        fr_auth_token="fr_jwt_admin46",
    )
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=gw_main.app), base_url="http://test") as cli:
            r_ai = await cli.get(
                f"/api/audit/logs?user={tag}&category=ai",
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert r_ai.status_code == 200 and len(r_ai.json()) == 2, (r_ai.status_code, r_ai.text)
            r_sec = await cli.get(
                f"/api/audit/logs?user={tag}&category=security",
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert r_sec.status_code == 200 and len(r_sec.json()) == 1, (r_sec.status_code, r_sec.text)
            r_pv = await cli.post(
                "/api/admin/mask/preview",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"rules": rules, "samples": {"手机销量": "2500", "备注": "a@b.com"}, "include_inline": True},
            )
            assert r_pv.status_code == 200, r_pv.text
            pv_json = r_pv.json()
            assert pv_json["results"]["手机销量"] == "2500"
            assert pv_json["results"]["备注"] == "a***@b.com"
    finally:
        db.revoke_token(admin_tok)

    print("PASS: 46 脱敏增强(排除词/邮箱地址金额/内嵌打码/多级表头/沙箱预览) + 审计6场景分类筛选 全部通过")


async def test_47_round4_p0_mask_perf() -> None:
    """Round 4：多 Worker token/settings 实时 epoch 校验、sharedStrings 明文擦除、单遍 XLSX 流水线、工具栏导出脱敏 Fail-Closed、审计入库脱敏与复合索引、正则/流式 CSV 优化。"""
    import sqlite3
    import subprocess
    import sys
    import time
    import zipfile
    from finereport_mcp import fr_client, sanitizer
    from finereport_mcp.database import GatewayDB

    print("=== [47/47] Round 4 P0 Coherency, SharedStrings Scrub, Single-Pass XLSX, Toolbar Mask & Audit Redact ===")

    def _build_sst_xlsx(rows: list) -> bytes:
        import xml.etree.ElementTree as ET
        sst_list = []
        sst_idx = {}

        def _intern(s: str) -> int:
            if s not in sst_idx:
                sst_idx[s] = len(sst_list)
                sst_list.append(s)
            return sst_idx[s]

        ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        ET.register_namespace("", ns)
        ws = ET.Element(f"{{{ns}}}worksheet")
        sd = ET.SubElement(ws, f"{{{ns}}}sheetData")
        for r_i, row in enumerate(rows, start=1):
            row_el = ET.SubElement(sd, f"{{{ns}}}row", {"r": str(r_i)})
            for c_i, val in enumerate(row):
                col = chr(ord("A") + c_i)
                idx = _intern(str(val))
                c_el = ET.SubElement(row_el, f"{{{ns}}}c", {"r": f"{col}{r_i}", "t": "s"})
                v_el = ET.SubElement(c_el, f"{{{ns}}}v")
                v_el.text = str(idx)
        sst_root = ET.Element(f"{{{ns}}}sst", {"count": str(len(sst_list)), "uniqueCount": str(len(sst_list))})
        for s in sst_list:
            si = ET.SubElement(sst_root, f"{{{ns}}}si")
            t = ET.SubElement(si, f"{{{ns}}}t")
            t.text = s
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "[Content_Types].xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                '<Default Extension="xml" ContentType="application/xml"/>'
                '</Types>',
            )
            zf.writestr(
                "xl/workbook.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                f'<workbook xmlns="{ns}"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>',
            )
            zf.writestr("xl/sharedStrings.xml", ET.tostring(sst_root, encoding="utf-8", xml_declaration=True))
            zf.writestr("xl/worksheets/sheet1.xml", ET.tostring(ws, encoding="utf-8", xml_declaration=True))
        return buf.getvalue()

    tmp_dir = tempfile.mkdtemp(prefix="fr_r4_unit_")
    db_path = os.path.join(tmp_dir, "r4.db")
    old_pool = os.environ.get("FR_MCP_SQLITE_POOL")
    os.environ["FR_MCP_SQLITE_POOL"] = "1"
    try:
        tdb = GatewayDB(db_path=db_path)
        tdb.save_token("frmcp_r4_cross_tok", {"user_id": "u47", "user_name": "测试47", "roles": ["user"]}, "default", 1, fr_auth_token="jwt47")
        g_before = tdb.get_token("frmcp_r4_cross_tok")
        assert g_before is not None and not g_before["revoked"]
        proc_code = (
            "from finereport_mcp.database import GatewayDB; "
            f"d = GatewayDB(db_path={db_path!r}); "
            "d.revoke_token('frmcp_r4_cross_tok'); "
            "d.update_settings({'max_rows_limit': 321})"
        )
        res_p = subprocess.run([sys.executable, "-B", "-c", proc_code], capture_output=True, text=True, timeout=15)
        assert res_p.returncode == 0, res_p.stderr
        g_after = tdb.get_token("frmcp_r4_cross_tok")
        assert g_after is not None and g_after["revoked"] is True, f"cross-process revoke not visible immediately: {g_after}"
        assert tdb.get_settings()["max_rows_limit"] == 321, "cross-process settings update not visible immediately"

        con = sqlite3.connect(db_path)
        try:
            idx_names = {r[1] for r in con.execute("PRAGMA index_list(unified_report_audit)").fetchall()}
            assert "idx_audit_channel_id" in idx_names, idx_names
            assert "idx_audit_user_id" in idx_names, idx_names
        finally:
            con.close()

        tdb.write_audit({
            "user_id": "u47_aud",
            "user_name": "脱敏审计测试",
            "channel": "MCP",
            "action": "query",
            "target": "门店销售表",
            "raw_params": {
                "store": "S001",
                "password": "my_secret_password",
                "api_secret": "sk-123456",
                "access_token": "tok_abc",
                "user_pwd": "p@ss",
                "phone": "13812345678",
                "note": "联系 zhangsan@corp.com 身份证 110101199001011234",
            },
            "detail": "排查客户 13900001111 邮箱 admin@corp.com 正常门店S001",
            "token_prefix": "pfx47",
        })
        con = sqlite3.connect(db_path)
        try:
            row = con.execute(
                "SELECT raw_params, detail FROM unified_report_audit WHERE user_id = ? ORDER BY id DESC LIMIT 1",
                ("u47_aud",),
            ).fetchone()
        finally:
            con.close()
        raw_saved = json.loads(row[0])
        detail_saved = row[1]
        assert raw_saved["store"] == "S001", raw_saved
        assert raw_saved["password"] == "***" and raw_saved["api_secret"] == "***", raw_saved
        assert raw_saved["access_token"] == "***" and raw_saved["user_pwd"] == "***", raw_saved
        assert "13812345678" not in raw_saved["phone"] and "138****5678" in raw_saved["phone"], raw_saved
        assert "110101199001011234" not in raw_saved["note"] and "zh***@corp.com" in raw_saved["note"], raw_saved
        assert "13900001111" not in detail_saved and "139****1111" in detail_saved, detail_saved
        assert "admin@corp.com" not in detail_saved and "ad***@corp.com" in detail_saved, detail_saved
        assert "正常门店S001" in detail_saved, detail_saved

        dash = tdb.get_dashboard_stats()
        assert dash["today_active_tokens"] >= 1, dash
    finally:
        if old_pool is None:
            os.environ.pop("FR_MCP_SQLITE_POOL", None)
        else:
            os.environ["FR_MCP_SQLITE_POOL"] = old_pool
        import shutil as _sh
        _sh.rmtree(tmp_dir, ignore_errors=True)

    rules = [
        {"enabled": True, "name": "手机号", "keywords": ["手机号"], "mode": "phone"},
        {"enabled": True, "name": "身份证号", "keywords": ["身份证号"], "mode": "idcard"},
        {"enabled": True, "name": "姓名", "keywords": ["姓名"], "mode": "name"},
    ]
    raw_xlsx = _build_sst_xlsx([
        ["部门", "姓名", "手机号", "身份证号"],
        ["研发部", "张三丰", "13812345678", "110101199001011234"],
        ["市场部", "李四", "13987654321", "310101199202022345"],
    ])
    with zipfile.ZipFile(io.BytesIO(raw_xlsx), "r") as zin0:
        sst0 = zin0.read("xl/sharedStrings.xml").decode("utf-8")
        assert "13812345678" in sst0 and "110101199001011234" in sst0 and "张三丰" in sst0

    wm_text = fr_client.build_export_watermark_text("u47", "测试员", ts="2026-12-31 12:00:00")
    out_xlsx, mc = sanitizer.transform_xlsx_bytes(
        raw_xlsx,
        rules=rules,
        mask_enabled=True,
        watermark_text=wm_text,
        watermark_sheet_fn=fr_client._stamp_worksheet_xml,
    )
    assert mc == 6, mc
    with zipfile.ZipFile(io.BytesIO(out_xlsx), "r") as zout:
        sst_after = zout.read("xl/sharedStrings.xml").decode("utf-8")
        ws_after = zout.read("xl/worksheets/sheet1.xml").decode("utf-8")
    for secret in ("13812345678", "13987654321", "110101199001011234", "310101199202022345", "张三丰", "李四"):
        assert secret not in sst_after, f"plaintext leaked in sharedStrings.xml: {secret}"
        assert secret not in ws_after, f"plaintext leaked in sheet1.xml: {secret}"
    assert "研发部" in sst_after and "市场部" in sst_after, "non-sensitive sharedStrings damaged"
    assert "138****5678" in ws_after and "110101****1234" in ws_after
    assert "<oddFooter>" in ws_after and "u47" in ws_after

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("sub_report.xlsx", raw_xlsx)
        zf.writestr("readme.txt", "keep me")
    out_zip, zmc = sanitizer.transform_xlsx_bytes(
        zip_buf.getvalue(),
        rules=rules,
        mask_enabled=True,
        watermark_text=wm_text,
        watermark_sheet_fn=fr_client._stamp_worksheet_xml,
    )
    assert zmc == 6, zmc
    with zipfile.ZipFile(io.BytesIO(out_zip), "r") as zouter:
        assert zouter.read("readme.txt") == b"keep me"
        sub_bytes = zouter.read("sub_report.xlsx")
    with zipfile.ZipFile(io.BytesIO(sub_bytes), "r") as zsub:
        sub_sst = zsub.read("xl/sharedStrings.xml").decode("utf-8")
        sub_ws = zsub.read("xl/worksheets/sheet1.xml").decode("utf-8")
    assert "13812345678" not in sub_sst and "<oddFooter>" in sub_ws

    assert sanitizer.mask_inline_text("") == ""
    assert sanitizer.mask_inline_text("abc") == "abc"
    assert sanitizer.mask_inline_text("普通中文门店2026") == "普通中文门店2026"
    assert sanitizer.mask_inline_text("a@b.co") == "a***@b.co"
    assert sanitizer.mask_inline_text("电话13812345678") == "电话138****5678"

    csv_src = "\ufeff部门,手机号,备注\r\n研发部,13812345678,\"第一行\r\n第二行\"\"引号\"\"\"\r\n市场部,13900001111,正常\n".encode("utf-8")

    async def _tiny_chunks(data_b: bytes):
        for i in range(0, len(data_b), 7):
            yield data_b[i:i + 7]

    out_chunks = []
    async for ch in sanitizer.mask_csv_chunks_stream(_tiny_chunks(csv_src), rules, True):
        out_chunks.append(ch)
    stream_csv = b"".join(out_chunks).decode("utf-8")
    batch_csv, _ = sanitizer.mask_csv_text(csv_src.decode("utf-8"), rules)
    assert stream_csv.startswith("\ufeff")
    assert "138****5678" in stream_csv and "13812345678" not in stream_csv
    assert "第一行\r\n第二行\"\"引号\"\"" in stream_csv, repr(stream_csv)
    assert "139****1111" in stream_csv and "13900001111" not in stream_csv
    assert "138****5678" in batch_csv

    db = gw_main.db
    orig_client = gw_main._proxy_client
    orig_settings = db.get_settings()
    tb_tok = f"frmcp_unit_tb47_{int(time.time() * 1000)}"
    db.save_token(tb_tok, {"user_id": "u47_tb", "user_name": "工具栏47", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="fr_jwt_tb47")
    db.update_settings({"field_mask_enabled": True, "mask_field_rules": rules})

    class _FakeToolbarResp:
        def __init__(self, content: bytes, headers: dict, status_code: int = 200):
            self.content = content
            self.status_code = status_code
            self.headers = httpx.Headers(headers)

    class _FakeToolbarClient:
        def __init__(self, resp_fn):
            self._resp_fn = resp_fn

        async def request(self, method, url, headers=None, content=None):
            return self._resp_fn(url)

    try:
        gw_main._proxy_client = _FakeToolbarClient(
            lambda url: _FakeToolbarResp(
                raw_xlsx,
                {"content-type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "content-disposition": "attachment; filename=tb.xlsx"},
            ) if "format=excel" in url else _FakeToolbarResp(
                "部门,手机号\r\n研发部,13812345678\r\n".encode("utf-8"),
                {"content-type": "text/csv; charset=utf-8", "content-disposition": "attachment; filename=tb.csv"},
            )
        )
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=gw_main.app), base_url="http://test") as cli:
            r_xls = await cli.get("/webroot/decision/view/report?op=export&format=excel&viewlet=demo.cpt", headers={"Authorization": f"Bearer {tb_tok}"})
            assert r_xls.status_code == 200, r_xls.text
            with zipfile.ZipFile(io.BytesIO(r_xls.content), "r") as zxls:
                tb_sst = zxls.read("xl/sharedStrings.xml").decode("utf-8")
                tb_ws = zxls.read("xl/worksheets/sheet1.xml").decode("utf-8")
            assert "13812345678" not in tb_sst and "138****5678" in tb_ws and "<oddFooter>" in tb_ws

            r_csv = await cli.get("/webroot/decision/view/report?op=export&format=csv&viewlet=demo.cpt", headers={"Authorization": f"Bearer {tb_tok}"})
            assert r_csv.status_code == 200, r_csv.text
            csv_body = r_csv.content.decode("utf-8-sig")
            assert "13812345678" not in csv_body and "138****5678" in csv_body

            orig_tx = gw_main.transform_xlsx_bytes
            orig_mc = gw_main.mask_csv_text
            try:
                def _boom(*a, **kw):
                    raise RuntimeError("mock mask boom")

                gw_main.transform_xlsx_bytes = _boom
                r_xls_fail = await cli.get("/webroot/decision/view/report?op=export&format=excel&viewlet=demo.cpt", headers={"Authorization": f"Bearer {tb_tok}"})
                assert r_xls_fail.status_code == 500, (r_xls_fail.status_code, r_xls_fail.text)

                gw_main.mask_csv_text = _boom
                r_csv_fail = await cli.get("/webroot/decision/view/report?op=export&format=csv&viewlet=demo.cpt", headers={"Authorization": f"Bearer {tb_tok}"})
                assert r_csv_fail.status_code == 500, (r_csv_fail.status_code, r_csv_fail.text)
            finally:
                gw_main.transform_xlsx_bytes = orig_tx
                gw_main.mask_csv_text = orig_mc
    finally:
        gw_main._proxy_client = orig_client
        db.update_settings({"field_mask_enabled": orig_settings.get("field_mask_enabled", True), "mask_field_rules": orig_settings.get("mask_field_rules", [])})
        db.revoke_token(tb_tok)

    web_tok = "frmcp_test47_web_proxy_renew"
    sid = (db.get_default_server() or {}).get("id", "default")
    iso_tok = "frmcp_test47_other_mcp_iso"
    db.save_token(web_tok, {"user_id": "u47_web", "user_name": "门户47", "roles": ["user"]}, server_id=sid, ttl_hours=1, fr_auth_token="fr_expired_47")
    db.save_token(iso_tok, {"user_id": "u47_web", "user_name": "门户47", "roles": ["user"]}, server_id=sid, ttl_hours=1, fr_auth_token="fr_other_iso_47")
    db.save_user_fr_session(sid, "u47_web", fr_auth_token="fr_fresh_47", password="pw47", username="u47_web")

    class _MockRenewProxyClient:
        def __init__(self):
            self.seen_tokens = []

        async def request(self, method, url, headers=None, content=None):
            auth = (headers or {}).get("Authorization", "")
            self.seen_tokens.append(auth)
            if "fr_expired_47" in auth:
                return httpx.Response(302, headers={"location": "http://127.0.0.1:8075/webroot/decision/login?origin=abc"})
            return httpx.Response(200, content=b"<html>REPORT_OK_47</html>", headers={"content-type": "text/html; charset=utf-8"})

    mock_renew_cli = _MockRenewProxyClient()
    orig_client2 = gw_main._proxy_client
    gw_main._proxy_client = mock_renew_cli
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=gw_main.app), base_url="http://test") as cli:
            r_view = await cli.get("/webroot/decision/v10/entry/access/cpt_47_ok", cookies={"fr_gw_session": web_tok})
            assert r_view.status_code == 200 and b"REPORT_OK_47" in r_view.content, (r_view.status_code, r_view.text[:200])
            assert len(mock_renew_cli.seen_tokens) == 2
            assert db.get_token(web_tok)["fr_auth_token"] == "fr_fresh_47", "门户令牌未同步回写最新帆软票据"
            assert db.get_token(iso_tok)["fr_auth_token"] == "fr_other_iso_47", "不应串改同账号其他独立令牌"
    finally:
        gw_main._proxy_client = orig_client2
        db.revoke_token(web_tok)
        db.revoke_token(iso_tok)

    print("PASS: 47 Round4 P0多Worker实时一致性/sharedStrings擦除/单遍XLSX/工具栏脱敏Fail-Closed/审计脱敏与索引/正则流式CSV/门户反代自动续期 全部通过")


async def test_48_audit_perf_and_new_settings() -> None:
    print("=== [48/48] 审计与性能修复：跨任务401重登/reauth全入口一致/CSV Fail-Closed与BOM/长数字精度/5个新设置真实生效 ===")
    import csv
    import time
    import urllib.parse
    from fastapi import HTTPException
    from finereport_mcp import pipeline, sanitizer, analytics
    from finereport_mcp.database import _validate_settings_patch
    import finereport_mcp.mcp_server as mcp_srv

    db = gw_main.db
    orig_st48 = {k: db.get_settings().get(k) for k in ("export_prefetch_enabled", "fr_session_reuse_ttl_seconds", "view_ticket_ttl_minutes")}
    orig_fetch48 = pipeline.fetch_user_reports
    orig_sched = pipeline._schedule_export_prefetch

    for bad in (
        {"query_total_timeout_seconds": float("nan")},
        {"query_total_timeout_seconds": float("inf")},
        {"field_mask_enabled": "false"},
        {"rate_limit_per_min": 1.5},
        {"alert_high_freq_per_5min": "abc"},
        {"alert_daily_export_rows": -1},
        {"alert_work_hours": [9]},
        {"mask_field_rules": "bad"},
        {"mask_field_rules": [{"enabled": True, "name": "空规则", "keywords": []}]},
        {"fr_session_reuse_ttl_seconds": 10},
        {"view_ticket_ttl_minutes": 5},
    ):
        try:
            _validate_settings_patch(bad)
            raise AssertionError(f"非法配置未被拦截: {bad!r}")
        except ValueError:
            pass
    assert _validate_settings_patch({"mask_field_rules": []}) == {"mask_field_rules": []}
    ok_v = _validate_settings_patch({"export_prefetch_enabled": False, "fr_session_reuse_ttl_seconds": 120, "view_ticket_ttl_minutes": 90})
    assert ok_v == {"export_prefetch_enabled": False, "fr_session_reuse_ttl_seconds": 120, "view_ticket_ttl_minutes": 90}

    tok48 = "frmcp_test48_mcp_token"
    eid48 = "cpt_48_reauth_test"
    db.save_token(tok48, {"user_id": "u48_audit", "user_name": "审计48", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_48")
    info48 = db.get_token(tok48)
    try:
        db.update_settings({"export_prefetch_enabled": True, "fr_session_reuse_ttl_seconds": 120, "view_ticket_ttl_minutes": 90})

        tok_live48 = "frmcp_test48_wrapper_live_tok"
        db.save_token(tok_live48, {"user_id": "u48_wrap", "user_name": "子任务48", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_w48")
        try:
            async def _raise_child(*_a, **_kw):
                raise pipeline.UpstreamReauthRequiredError("UPSTREAM_AUTH_EXPIRED: child task reauth test")

            wrapped = mcp_srv._tool_boundary(_raise_child)

            async def _dummy_inner48(scope, receive, send):
                async def _child_call():
                    try:
                        await wrapped()
                    except Exception:
                        pass
                t = asyncio.create_task(_child_call())
                await t
                await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
                await send({"type": "http.response.body", "body": b'{"jsonrpc":"2.0","id":1,"result":{}}'})

            app48 = mcp_srv._MCPAuthASGIApp(_dummy_inner48)
            sent48 = []
            scope48 = {"type": "http", "method": "POST", "path": "/", "headers": [(b"authorization", ("Bearer " + tok_live48).encode()), (b"host", b"testserver")], "client": ("127.0.0.1", 48001)}

            async def _recv48():
                return {"type": "http.request", "body": b"{}", "more_body": False}

            async def _send48(msg):
                sent48.append(msg)

            await app48(scope48, _recv48, _send48)
            st48_list = [m for m in sent48 if m["type"] == "http.response.start"]
            hd48 = {k.decode(): v.decode() for k, v in st48_list[0]["headers"]}
            assert st48_list[0]["status"] == 401 and "oauth-protected-resource" in hd48.get("www-authenticate", ""), sent48
        finally:
            db.revoke_token(tok_live48)

        transport = httpx.ASGITransport(app=gw_main.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_me = await client.get("/api/auth/me", headers={"Authorization": "Bearer " + tok48})
            assert r_me.status_code == 200, r_me.text

        th48 = info48["token_hash"]
        dl_tk48 = db.cipher.sign_ticket({"e": eid48, "f": "excel", "p": {}, "h": th48}, ttl_seconds=600)
        db.mark_token_reauth_required(th48, "test48 reauth")
        try:
            assert db.is_token_reauth_required(th48) is True
            try:
                gw_main._require_download_ticket(dl_tk48, eid48, "excel", {})
                raise AssertionError("reauth 令牌不应能使用下载 ticket")
            except HTTPException as exc48:
                assert exc48.status_code == 401
            vt48 = db.cipher.sign_ticket({"k": "view", "e": eid48, "h": th48}, ttl_seconds=3600)
            assert gw_main._resolve_view_ticket_identity(vt48) is None
            transport = httpx.ASGITransport(app=gw_main.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                r_me2 = await client.get("/api/auth/me", headers={"Authorization": "Bearer " + tok48})
                assert r_me2.status_code == 401, r_me2.status_code
        finally:
            db.clear_token_reauth_required(th48)

        pv_url48 = mcp_srv._make_preview_url(eid48, {}, {"public_base_url": "http://testserver", "token_info": info48})
        qs48 = urllib.parse.parse_qs(urllib.parse.urlsplit(pv_url48).query)
        pay48 = db.cipher.verify_ticket(qs48["vt"][0])
        exp_left48 = pay48["exp"] - int(time.time())
        assert 89 * 60 <= exp_left48 <= 91 * 60, exp_left48

        pipeline._save_reusable_fr_session("default", "u48_sess", eid48, {}, "SID48_X")
        key_sess48 = pipeline._fr_session_state_key("default", "u48_sess", eid48, {})
        with db._conn() as conn:
            conn.execute("UPDATE runtime_guard_state SET updated_at=? WHERE guard_key=?", (time.time() - 180, key_sess48))
            conn.commit()
        assert pipeline._load_reusable_fr_session("default", "u48_sess", eid48, {}) is None, "180秒前会话在TTL=120下不应再复用"
        with db._conn() as conn:
            conn.execute("UPDATE runtime_guard_state SET updated_at=? WHERE guard_key=?", (time.time(), key_sess48))
            conn.commit()
        assert pipeline._load_reusable_fr_session("default", "u48_sess", eid48, {}) == "SID48_X"
        pipeline._drop_reusable_fr_session("default", "u48_sess", eid48, {})

        sched_calls = []

        def _fake_sched48(*_a, **_kw):
            sched_calls.append(1)

        async def _fetch48(*_a, **_kw):
            return [{"entry_id": eid48, "name": "设置测试48表", "path": "t48/a.cpt", "report_type": "cpt", "folder": "测试"}]

        pipeline._schedule_export_prefetch = _fake_sched48
        pipeline.fetch_user_reports = _fetch48
        pipeline._tree_cache.clear()
        db.update_settings({"export_prefetch_enabled": True})
        await pipeline.authorize_export_link_secure(info48, eid48, {}, prefetch=True)
        assert len(sched_calls) == 1, f"预生成开启时签发链接应调度预生成: {len(sched_calls)}"
        db.update_settings({"export_prefetch_enabled": False})
        await pipeline.authorize_export_link_secure(info48, eid48, {}, prefetch=True)
        assert len(sched_calls) == 1, f"预生成关闭时签发链接不应调度预生成: {len(sched_calls)}"
        pipeline._schedule_export_prefetch = orig_sched

        raw_csv48 = b"\xef\xbb\xbf" + "手机号,备注\n13812345678,测试\n".encode("utf-8")
        chunks48 = [raw_csv48[i:i + 1] for i in range(len(raw_csv48))]

        async def _aiter48():
            for part in chunks48:
                yield part

        out_csv48 = b"".join([b async for b in sanitizer.mask_csv_chunks_stream(_aiter48(), DEFAULT_MASK_RULES, True)])
        assert out_csv48.startswith(b"\xef\xbb\xbf") and "138****5678".encode() in out_csv48, out_csv48

        orig_reader48 = csv.reader
        call_cnt48 = [0]

        def _bad_reader48(*_a, **_kw):
            call_cnt48[0] += 1
            if call_cnt48[0] == 2:
                raise ValueError("mock csv parse failure")
            return iter([["手机号"]])

        async def _one_csv_chunk():
            yield "手机号\n13812345678\n".encode("utf-8")

        csv.reader = _bad_reader48
        leaked_out = []
        try:
            try:
                async for part in sanitizer.mask_csv_chunks_stream(_one_csv_chunk(), DEFAULT_MASK_RULES, True):
                    leaked_out.append(part)
                raise AssertionError("CSV 解析异常应 Fail-Closed 抛错")
            except RuntimeError:
                pass
        finally:
            csv.reader = orig_reader48
        assert b"13812345678" not in b"".join(leaked_out), "CSV 异常时泄露了未脱敏原文行"

        z_no_xlsx = io.BytesIO()
        import zipfile as _zf48
        with _zf48.ZipFile(z_no_xlsx, "w") as zf:
            zf.writestr("legacy.xls", b"fake-xls-binary")
        try:
            sanitizer.transform_xlsx_bytes(z_no_xlsx.getvalue(), DEFAULT_MASK_RULES, True)
            raise AssertionError("无 xlsx 伪装 zip 应 Fail-Closed 抛错")
        except ValueError:
            pass

        id_rows = [{"编号": "110105199003071234"}, {"编号": "110105199003071235"}]
        d_eq = analytics.analyze_dataset({"name": "id", "columns": ["编号"], "rows": id_rows}, filters=[{"column": "编号", "op": "eq", "value": "110105199003071234"}], mask_enabled=False)
        assert d_eq["matched_rows"] == 1, d_eq["matched_rows"]
        d_in = analytics.analyze_dataset({"name": "id", "columns": ["编号"], "rows": id_rows}, filters=[{"column": "编号", "op": "in", "value": ["110105199003071235"]}], mask_enabled=False)
        assert d_in["matched_rows"] == 1, d_in["matched_rows"]

        db.write_audit({"user_id": "u48_csv_f", "user_name": "公式48", "channel": "MCP", "action": "query", "target": eid48, "detail": "=HYPERLINK(\"http://evil.example\")"})
        rows_exp = db.query_audit_logs(user="u48_csv_f", limit=10)
        assert rows_exp, "审计测试行未找到"
        adm_tok48 = "frmcp_test48_admin_csv"
        db.save_token(adm_tok48, {"user_id": "adm48csv", "user_name": "管理员48", "roles": ["admin"], "is_admin": True}, server_id="default", ttl_hours=1, fr_auth_token="jwt_a48")
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=gw_main.app), base_url="http://testserver") as client:
            r_csv48 = await client.get("/api/audit/export", params={"user": "u48_csv_f"}, headers={"Authorization": "Bearer " + adm_tok48})
            assert r_csv48.status_code == 200
            txt48 = r_csv48.content.decode("utf-8-sig")
            assert "'=HYPERLINK" in txt48 and "\n=HYPERLINK" not in txt48, txt48[-500:]
        db.revoke_token(adm_tok48)
    finally:
        pipeline.fetch_user_reports = orig_fetch48
        pipeline._schedule_export_prefetch = orig_sched
        pipeline._tree_cache.clear()
        db.update_settings(orig_st48)
        db.revoke_token(tok48)
    print("PASS: 48 跨任务401重登/REST与票据reauth拦截/CSV Fail-Closed与BOM/长编号精确匹配/5个新设置真实生效/审计CSV防公式 全部通过")


async def test_49_all_deferred_security_perf_hardening() -> None:
    print("=== [49/49] 遗留项全落地：OAuth确认/白名单/client_id/吊销联动、参数fail-closed、会话回收/跨worker缓存租约/FVS关闭、updater强校验、代理去token与CSRF ===")
    import time
    from pathlib import Path
    from fastapi import HTTPException
    from finereport_mcp import pipeline, fr_client, updater, oauth as oauth_mod
    from finereport_mcp.crypto import hash_token
    from finereport_mcp.database import _validate_settings_patch

    db = gw_main.db
    orig_st49 = {k: db.get_settings().get(k) for k in ("oauth_allowed_redirect_origins", "param_probe_fail_closed_enabled", "update_allow_http")}
    orig_fetch49 = pipeline.fetch_user_reports
    orig_insp49 = pipeline.inspect_report_params
    orig_q49 = pipeline.query_report_live
    orig_close49 = pipeline._close_fr_session_best_effort
    orig_proxy49 = gw_main._proxy_client
    orig_acq49 = fr_client._acquire_fr_client

    try:
        try:
            _validate_settings_patch({"oauth_allowed_redirect_origins": ["http://evil.example.com"]})
            raise AssertionError("非本机 http OAuth 来源不应允许")
        except ValueError:
            pass
        assert _validate_settings_patch({"oauth_allowed_redirect_origins": ["http://127.0.0.1:8080/"]})["oauth_allowed_redirect_origins"] == ["http://127.0.0.1:8080"]
        assert db.default_settings.get("param_probe_fail_closed_enabled") is True

        transport = httpx.ASGITransport(app=gw_main.app)
        db.update_settings({"oauth_allowed_redirect_origins": ["https://allowed.example.com"]})
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_reg_bad = await client.post("/oauth/register", json={"redirect_uris": ["https://evil.example.com/cb"], "client_name": "bad_oauth_49"})
            assert r_reg_bad.status_code == 400 and r_reg_bad.json().get("error") == "invalid_redirect_uri", r_reg_bad.text
            r_reg_ok = await client.post("/oauth/register", json={"redirect_uris": ["https://allowed.example.com/cb"], "client_name": "good_oauth_49"})
            assert r_reg_ok.status_code in (200, 201), r_reg_ok.text
            cid49 = r_reg_ok.json()["client_id"]
            r_plain = await client.get("/oauth/authorize", params={
                "response_type": "code", "client_id": cid49, "redirect_uri": "https://allowed.example.com/cb",
                "code_challenge": "x" * 43, "code_challenge_method": "plain", "state": "s49",
            })
            assert r_plain.status_code == 400 or (r_plain.status_code == 302 and "code=" not in r_plain.headers.get("location", "")), (r_plain.status_code, r_plain.headers.get("location"))
        db.update_settings({"oauth_allowed_redirect_origins": []})

        tok49_at = "frmcp_test49_at_for_refresh_revoke"
        db.save_token(tok49_at, {"user_id": "u49_o", "user_name": "令牌49", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_49")
        th49_at = hash_token(tok49_at)
        rt_missing_cid = oauth_mod._new_refresh_token("cid49_mc", {"user_id": "u49_o", "user_name": "令牌49", "roles": ["user"]}, "jwt_fr_49a", src_token_hash=th49_at)
        rt_for_revoke = oauth_mod._new_refresh_token("cid49_mc", {"user_id": "u49_o", "user_name": "令牌49", "roles": ["user"]}, "jwt_fr_49b", src_token_hash=th49_at)
        with db._conn() as conn:
            conn.execute("UPDATE oauth_refresh SET revoked=0 WHERE token_hash=?", (hash_token(rt_for_revoke),))
            conn.commit()
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_mc = await client.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": rt_missing_cid})
            assert r_mc.status_code == 400 and r_mc.json().get("error") == "invalid_grant", r_mc.text
            with db._conn() as conn:
                assert conn.execute("SELECT revoked FROM oauth_refresh WHERE token_hash=?", (hash_token(rt_missing_cid),)).fetchone()[0] == 1
            r_rv = await client.post("/api/token/revoke", headers={"Authorization": "Bearer " + tok49_at})
            assert r_rv.status_code == 200 and r_rv.json().get("revoked") is True and r_rv.json().get("revoked_refresh", 0) >= 1, r_rv.text
            with db._conn() as conn:
                assert conn.execute("SELECT revoked FROM oauth_refresh WHERE token_hash=?", (hash_token(rt_for_revoke),)).fetchone()[0] == 1

        eid49 = "cpt_49_probe"
        info49 = db.get_token(tok49_at)
        info49["revoked"] = False
        db.save_token(tok49_at, {"user_id": "u49_o", "user_name": "令牌49", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_49")
        info49 = db.get_token(tok49_at)
        t49 = {"entry_id": eid49, "name": "参数failclosed49", "path": "t49/p.cpt", "report_type": "cpt", "query_mode": "excel_export", "folder": "测试"}

        async def _fetch49(*_a, **_kw):
            return [t49]

        async def _insp49_fail(*_a, **_kw):
            raise fr_client.FRClientError("UPSTREAM_TIMEOUT: mock 参数探测超时")

        q_calls49 = [0]

        async def _q49_ok(*_a, **_kw):
            q_calls49[0] += 1
            return {"report_title": "t49", "query_mode": "live", "datasets": [{"name": "t49", "columns": ["a"], "rows": [{"a": 1}]}]}

        pipeline.fetch_user_reports = _fetch49
        pipeline.inspect_report_params = _insp49_fail
        pipeline.query_report_live = _q49_ok
        db.update_settings({"param_probe_fail_closed_enabled": True, "rate_limit_per_min": 0})
        for _ in range(2):
            pipeline._param_cache.clear()
            pipeline._inflight_param_probes.clear()
        pipeline._tree_cache.clear()
        pipeline._query_cache.clear()
        try:
            await pipeline.execute_secure_query(token_info=info49, entry_id=eid49, raw_params={"area": "华东"}, channel="MCP")
            raise AssertionError("参数探测失败时 fail-closed 应阻断裸查全量")
        except HTTPException as exc:
            assert exc.status_code == 504, exc.status_code
        assert q_calls49[0] == 0, f"fail-closed 下不应发起上游数据查询: {q_calls49}"

        try:
            raw_res = await pipeline.execute_secure_query(token_info=info49, entry_id=eid49, raw_params={"area": "华东"}, channel="MCP", raw_passthrough=True)
            assert raw_res and q_calls49[0] == 1, (bool(raw_res), q_calls49[0])
        except HTTPException:
            pipeline._param_cache.clear()
            pipeline._query_cache.clear()
            raise

        pipeline._param_cache.clear()
        pipeline._query_cache.clear()
        db.update_settings({"param_probe_fail_closed_enabled": False})
        res_fb = await pipeline.execute_secure_query(token_info=info49, entry_id=eid49, raw_params={"area": "华南"}, channel="MCP")
        assert res_fb and q_calls49[0] == 2, q_calls49
        db.update_settings({"param_probe_fail_closed_enabled": True})
        pipeline.fetch_user_reports = orig_fetch49
        pipeline.inspect_report_params = orig_insp49
        pipeline.query_report_live = orig_q49

        closed49 = []

        async def _rec_close(fr_base_url, fr_auth_token, sid, timeout_s=2.0):
            closed49.append(sid)

        pipeline._close_fr_session_best_effort = _rec_close
        pipeline._save_reusable_fr_session("default", "u49_s", "eid_s49", {}, "SID_OLD_49", server_base="http://127.0.0.1:9", fr_token="t")
        pipeline._save_reusable_fr_session("default", "u49_s", "eid_s49", {}, "SID_NEW_49", server_base="http://127.0.0.1:9", fr_token="t")
        await asyncio.sleep(0.05)
        assert "SID_OLD_49" in closed49 and "SID_NEW_49" not in closed49, closed49
        assert pipeline._load_reusable_fr_session("default", "u49_s", "eid_s49", {}) == "SID_NEW_49"
        pipeline._drop_reusable_fr_session("default", "u49_s", "eid_s49", {})
        pipeline._close_fr_session_best_effort = orig_close49

        pipeline._export_cache_clear()
        pipeline._export_cache_put("k49_disk_test", "f49.xlsx", "application/test", b"BYTES49")
        pipeline._EXPORT_RESULT_CACHE.clear()
        got49 = pipeline._export_cache_get("k49_disk_test")
        assert got49 is not None and got49[2] == b"BYTES49", "磁盘共享缓存未命中"
        pipeline._export_cache_clear()
        assert pipeline._export_cache_get("k49_disk_test") is None, "清理后磁盘缓存仍残留"

        lk49 = pipeline._export_lease_key("lease_k49")
        lease_t1 = pipeline._export_lease_acquire_sync(lk49)
        assert lease_t1, "首次租约应获取成功"
        assert pipeline._export_lease_acquire_sync(lk49) == "", "持有中的租约不应被第二方重复获取"
        pipeline._export_lease_release_sync(lk49, "wrong-token")
        assert pipeline._export_lease_acquire_sync(lk49) == "", "错误 token 不应释放他人租约"
        pipeline._export_lease_release_sync(lk49, lease_t1)
        lease_t2 = pipeline._export_lease_acquire_sync(lk49)
        assert lease_t2 and lease_t2 != lease_t1
        pipeline._export_lease_release_sync(lk49, lease_t2)

        closed_fvs49 = []
        fvs_sid = "abcdef12-3456-7890-abcd-ef1234567890"
        fail_fvs_names = [False]

        class _FakeFVSCli49:
            async def get(self, url, params=None, headers=None, **_kw):
                params = params or {}
                if params.get("op") == "closesessionid":
                    closed_fvs49.append(str(params.get("sessionID")))
                    return httpx.Response(200, text="ok")
                if url.endswith("/view/duchamp"):
                    return httpx.Response(200, text=f'<script>FR.SessionMgr.register("{fvs_sid}");</script>')
                if url.endswith("/parameters/names"):
                    if fail_fvs_names[0]:
                        raise RuntimeError("mock fvs names failure")
                    return httpx.Response(200, json=["P1"])
                if url.endswith("/widgets"):
                    return httpx.Response(200, json={})
                return httpx.Response(200, json={})

        from contextlib import asynccontextmanager

        @asynccontextmanager
        async def _fake_acq49(*_a, **_kw):
            yield _FakeFVSCli49()

        fr_client._acquire_fr_client = _fake_acq49
        entry_fvs49 = {"entry_id": "fvs49", "name": "FVS测试49", "path": "fvs/a.fvs", "report_type": "fvs"}
        r_fvs = await fr_client.inspect_report_params("http://127.0.0.1:9/webroot/decision", "tok", entry_fvs49)
        assert r_fvs["parameters"][0]["name"] == "P1" and closed_fvs49 == [fvs_sid], (r_fvs.get("parameters"), closed_fvs49)
        fail_fvs_names[0] = True
        try:
            await fr_client.inspect_report_params("http://127.0.0.1:9/webroot/decision", "tok", entry_fvs49)
            raise AssertionError("FVS 异常路径应抛出原异常")
        except RuntimeError:
            pass
        assert closed_fvs49.count(fvs_sid) == 2, f"FVS 异常退出也应关闭会话: {closed_fvs49}"
        fr_client._acquire_fr_client = orig_acq49

        assert updater._validate_sha256("A" * 64) == "a" * 64
        try:
            updater._validate_sha256("bad-sha")
            raise AssertionError("非法 sha256 未拒绝")
        except ValueError:
            pass
        assert updater._validate_fetch_url("http://127.0.0.1:8080/a.tar.gz").startswith("http://127.0.0.1")
        for bad_u in ("http://evil.example.com/a.tar.gz", "http://10.1.2.3/a.tar.gz", "ftp://example.com/a.tar.gz"):
            try:
                updater._validate_fetch_url(bad_u)
                raise AssertionError(f"不安全下载地址未拒绝: {bad_u}")
            except ValueError:
                pass
        cur_ver49 = updater.get_current_version()
        try:
            updater.start_update_job("online", target_version=cur_ver49, download_url="https://example.com/p.tar.gz", expected_sha="b" * 64)
            raise AssertionError("同版本/非更新版本默认应拒绝")
        except ValueError:
            pass

        tok49_px = "frmcp_test49_proxy_token"
        db.save_token(tok49_px, {"user_id": "u49_px", "user_name": "代理49", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_px49")
        proxy_seen49 = []

        class _Proxy49:
            async def request(self, method, url, headers=None, content=None):
                proxy_seen49.append((method, url, dict(headers or {})))
                return httpx.Response(200, content=b"<html>ok49</html>", headers={"content-type": "text/html"})

        gw_main._proxy_client = _Proxy49()
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=False) as client:
            r_px_ok = await client.get(
                f"/webroot/decision/view/report?viewlet=a.cpt&op=view&token={tok49_px}&month=7",
                headers={"Referer": f"http://testserver/api/v1/view/cpt?token={tok49_px}&month=7", "Origin": "http://testserver"},
            )
            assert r_px_ok.status_code == 200, (r_px_ok.status_code, r_px_ok.text[:120])
            assert proxy_seen49, "代理未转发请求"
            seen_url = proxy_seen49[-1][1]
            seen_ref = proxy_seen49[-1][2].get("referer") or proxy_seen49[-1][2].get("Referer") or ""
            assert "month=7" in seen_url and "token=" not in seen_url and "ticket=" not in seen_url, seen_url
            assert "month=7" in seen_ref and "token=" not in seen_ref, seen_ref

            n_before_csrf = len(proxy_seen49)
            r_csrf49 = await client.post("/webroot/decision/view/report?op=fr_write", data="x=1", headers={"Origin": "http://evil.example.com", "Cookie": f"fr_gw_session={tok49_px}"})
            assert r_csrf49.status_code == 403 and len(proxy_seen49) == n_before_csrf, r_csrf49.status_code

            vt49 = db.cipher.sign_ticket({"k": "view", "e": "eid_vt49", "h": hash_token(tok49_px)}, ttl_seconds=600)
            r_vt_post = await client.post("/webroot/decision/view/report?op=fr_write", headers={"Origin": "http://testserver"}, cookies={"fr_gw_view": vt49})
            assert r_vt_post.status_code == 403, r_vt_post.status_code
            r_vt_get = await client.get("/webroot/decision/view/report?op=export&format=xlsx", cookies={"fr_gw_view": vt49})
            assert r_vt_get.status_code == 200, r_vt_get.status_code

        html_path = Path(gw_main.__file__).resolve().parent.parent / "static" / "index.html"
        if html_path.is_file():
            h_txt = html_path.read_text(encoding="utf-8")
            for fid in ("audit-page-size", "btn-audit-prev", "btn-audit-next", "cfg-param-probe-fc", "cfg-oauth-redirect-origins", "cfg-update-allow-http"):
                assert fid in h_txt, fid
    finally:
        pipeline.fetch_user_reports = orig_fetch49
        pipeline.inspect_report_params = orig_insp49
        pipeline.query_report_live = orig_q49
        pipeline._close_fr_session_best_effort = orig_close49
        gw_main._proxy_client = orig_proxy49
        fr_client._acquire_fr_client = orig_acq49
        pipeline._export_cache_clear()
        db.update_settings(orig_st49)
        db.revoke_token(tok49_at)
        try:
            db.revoke_token("frmcp_test49_proxy_token")
        except Exception:
            pass
        pipeline._param_cache.clear()
        pipeline._query_cache.clear()
        pipeline._tree_cache.clear()
    print("PASS: 49 全部遗留安全与性能加固项真实生效验证通过")


async def test_50_deep_concurrency_and_contract_regressions() -> None:
    print("=== [50/50] 深挖回归：未启动流零漏槽/租约心跳/peer不裸跑/LRU与CAS防误杀/非默认server刷新/延迟重放整链吊销/consent跨进程原子/非ASCII防500/代理参数与Cookie ===")
    import base64
    import hashlib
    import io
    import re
    import secrets
    import threading
    import time
    import urllib.parse
    from fastapi import HTTPException
    from openpyxl import Workbook
    from finereport_mcp import pipeline, oauth as oauth_mod, updater
    from finereport_mcp.crypto import hash_token

    db = gw_main.db
    transport = httpx.ASGITransport(app=gw_main.app)

    tok50 = "frmcp_test50_stream_tok"
    db.save_token(tok50, {"user_id": "u50_exp", "user_name": "导出50", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_50_exp")
    info50 = db.get_token(tok50)
    t50 = {"entry_id": "eid50_sem", "name": "导出流50表", "path": "t50/sem.cpt", "report_type": "cpt", "query_mode": "excel_export", "folder": "测试"}

    orig_target50 = pipeline._require_visible_target
    orig_gates50 = pipeline._enforce_query_gates
    orig_res50 = pipeline.resolve_biz_params
    orig_open50 = pipeline.open_native_excel_export_stream
    orig_tfr50 = pipeline.transform_xlsx_bytes
    orig_wait_w50 = pipeline._EXPORT_LEASE_WAIT_TIMEOUT
    orig_wait_t50 = pipeline._EXPORT_PEER_TOTAL_WAIT
    orig_poll50 = pipeline._EXPORT_LEASE_POLL_INTERVAL

    try:
        pipeline._require_visible_target = lambda *a, **kw: asyncio.sleep(0, result=t50)
        pipeline._enforce_query_gates = lambda *a, **kw: asyncio.sleep(0)
        pipeline.resolve_biz_params = lambda *a, **kw: asyncio.sleep(0, result=(dict(a[3] or {}), []))
        pipeline.transform_xlsx_bytes = lambda data, *a, **kw: (data, 0)
        pipeline._export_cache_clear()

        max_exp50 = int(db.get_settings().get("max_concurrent_exports", 12))
        sem50 = pipeline._get_export_semaphore(max_exp50)
        v0 = sem50._value

        async def _fast_open50(**kw):
            async def _g():
                yield b"PK\x03\x04" + b"stream50bytes"
            return "s50.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", _g()

        pipeline.open_native_excel_export_stream = _fast_open50
        streams50 = []
        for i_u in range(3):
            _, _, s_u, _ = await pipeline.prepare_export_excel_stream_secure(
                token_info=info50, entry_id=t50["entry_id"], raw_params={"unstarted": str(i_u)}, channel="EXPORT", fmt="excel"
            )
            streams50.append(s_u)
        assert all(isinstance(s, pipeline._ManagedExportStream) for s in streams50), "导出流应返回可显式释放资源的包装器"
        assert sem50._value == v0 - 3, (sem50._value, v0)
        await streams50[0].aclose()
        await streams50[0].aclose()
        assert sem50._value == v0 - 2, "未启动流 aclose 必须释放信号量且幂等"
        for s in streams50[1:]:
            await s.aclose()
        assert sem50._value == v0, f"未启动流全部关闭后信号量应完全恢复: {sem50._value} vs {v0}"
        with db._conn() as conn:
            left_lk = conn.execute("SELECT COUNT(*) FROM runtime_guard_state WHERE guard_key LIKE 'exlease:%'").fetchone()[0]
        assert left_lk == 0, f"未启动流关闭后不应残留租约行: {left_lk}"

        pipeline._EXPORT_LEASE_WAIT_TIMEOUT = 0.2
        pipeline._EXPORT_PEER_TOTAL_WAIT = 0.5
        pipeline._EXPORT_LEASE_POLL_INTERVAL = 0.05
        pipeline._export_cache_clear()
        k_peer50 = pipeline._export_cache_key(info50, t50["entry_id"], "excel", "", {"peer": "p50"})
        lk_peer50 = pipeline._export_lease_key(k_peer50)
        held50 = pipeline._export_lease_acquire_sync(lk_peer50)
        assert held50
        bare_open50 = [0]
        orig_smart50 = pipeline._open_export_stream_smart

        async def _smart_should_not_bare(*_a, **_kw):
            bare_open50[0] += 1
            raise AssertionError("peer 租约忙时不应无租约裸跑上游导出")

        pipeline._open_export_stream_smart = _smart_should_not_bare
        got503 = False
        try:
            await pipeline.prepare_export_excel_stream_secure(
                token_info=info50, entry_id=t50["entry_id"], raw_params={"peer": "p50"}, channel="EXPORT", fmt="excel"
            )
        except HTTPException as exc50:
            got503 = exc50.status_code == 503
        finally:
            pipeline._export_lease_release_sync(lk_peer50, held50)
            pipeline._open_export_stream_smart = orig_smart50
        assert got503 and bare_open50[0] == 0, (got503, bare_open50[0])

        k_hb50 = "hb_k50"
        lk_hb50 = pipeline._export_lease_key(k_hb50)
        orig_ttl50 = pipeline._EXPORT_LEASE_TTL
        pipeline._EXPORT_LEASE_TTL = 0.6
        hb_tok50 = pipeline._export_lease_acquire_sync(lk_hb50)
        assert hb_tok50
        try:
            async with pipeline._export_lease_heartbeat(lk_hb50, hb_tok50):
                await asyncio.sleep(1.25)
                assert pipeline._export_lease_acquire_sync(lk_hb50) == "", "心跳保活期间超过初始 TTL 租约不应被抢占"
        finally:
            pipeline._export_lease_release_sync(lk_hb50, hb_tok50)
            pipeline._EXPORT_LEASE_TTL = orig_ttl50

        cas_k50 = pipeline._fr_session_state_key("default", "u50_cas", "eid_cas", {})
        db.set_guard_state(cas_k50, "SID_NEW_CAS")
        dropped_cas = pipeline._drop_reusable_fr_session("default", "u50_cas", "eid_cas", {}, expected_sid="SID_OLD_CAS")
        assert dropped_cas is False and pipeline._load_reusable_fr_session("default", "u50_cas", "eid_cas", {}) == "SID_NEW_CAS", "旧快照 CAS 删除绝不能误删新 sid"
        pipeline._drop_reusable_fr_session("default", "u50_cas", "eid_cas", {}, expected_sid="SID_NEW_CAS")
        pipeline._export_cache_clear()
        await pipeline._export_cache_put_async("k50_async_cache", "a50.xlsx", "application/test", b"ASYNC50")
        pipeline._EXPORT_RESULT_CACHE.clear()
        got_ac50 = await pipeline._export_cache_get_async("k50_async_cache")
        assert got_ac50 and got_ac50[2] == b"ASYNC50", "异步磁盘缓存读写往返失败"
        pipeline._export_cache_clear()

        db.save_token("frmcp_test50_no_backfill_tok", {"user_id": "u50_nb", "user_name": "回填50", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_old_nb")
        db.mark_token_reauth_required(hash_token("frmcp_test50_no_backfill_tok"), "nb_test")
        db.save_user_fr_session("default", "u50_nb", fr_auth_token="jwt_fresh_shared_nb", password="pw_nb", username="u50_nb")
        assert db.get_token("frmcp_test50_no_backfill_tok")["fr_auth_token"] == "", "save_user_fr_session 不应把会话回填进被清空的令牌"
        assert db.is_token_reauth_required(hash_token("frmcp_test50_no_backfill_tok")) is True
        db.clear_token_reauth_required(hash_token("frmcp_test50_no_backfill_tok"))
        db.revoke_token("frmcp_test50_no_backfill_tok")
    finally:
        pipeline._require_visible_target = orig_target50
        pipeline._enforce_query_gates = orig_gates50
        pipeline.resolve_biz_params = orig_res50
        pipeline.open_native_excel_export_stream = orig_open50
        pipeline.transform_xlsx_bytes = orig_tfr50
        pipeline._EXPORT_LEASE_WAIT_TIMEOUT = orig_wait_w50
        pipeline._EXPORT_PEER_TOTAL_WAIT = orig_wait_t50
        pipeline._EXPORT_LEASE_POLL_INTERVAL = orig_poll50
        pipeline._export_cache_clear()
        db.revoke_token(tok50)

    nondef50 = "srv_nondef_50_test"
    db.upsert_server({"id": nondef50, "name": "非默认50", "base_url": "http://nondef50.invalid/webroot/decision", "auth_mode": "auto", "enabled": True, "is_default": False})
    ru50 = "http://127.0.0.1:54450/oauth/cb"
    orig_oauth_login50 = oauth_mod.login_finereport
    orig_mcp_login50 = gw_main.login_finereport
    orig_resolve_roles50 = getattr(oauth_mod, "_resolve_roles", None)

    async def _login50(fr_base_url, username, password, auth_mode="auto"):
        return {"fr_auth_token": f"fr_jwt_50_{username}_{secrets.token_hex(3)}", "user_id": username, "user_name": username}

    oauth_mod.login_finereport = _login50
    if orig_resolve_roles50 is not None:
        async def _roles50(*_a, **_kw):
            return "user", ["user"], False, ""
        oauth_mod._resolve_roles = _roles50

    async def _mk_code_and_ct(client, cid, verifier):
        ch = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode()
        form = {"client_id": cid, "redirect_uri": ru50, "response_type": "code", "code_challenge": ch, "code_challenge_method": "S256", "state": "st50", "username": "u50oa", "password": "pw50ok", "server_id": nondef50}
        rp = await client.post("/oauth/authorize", data=form)
        assert rp.status_code == 200 and 'name="consent_token"' in rp.text, (rp.status_code, rp.text[:150])
        ct = re.search(r'name="consent_token"\s+value="([^"]+)"', rp.text).group(1)
        ra = await client.post("/oauth/consent", data={"consent_token": ct, "action": "approve"})
        assert ra.status_code == 302, ra.status_code
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(ra.headers["location"]).query)["code"][0]
        return ct, code

    def _rt_row50(rt):
        with db._conn() as conn:
            r = conn.execute("SELECT * FROM oauth_refresh WHERE token_hash=?", (hash_token(rt),)).fetchone()
        return dict(r) if r else None

    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            reg50 = await client.post("/oauth/register", json={"client_name": "Regress50", "redirect_uris": [ru50]})
            assert reg50.status_code in (200, 201), reg50.text
            cid50 = reg50.json()["client_id"]

            v1 = "v" + secrets.token_urlsafe(40)
            ct_a, code_a = await _mk_code_and_ct(client, cid50, v1)
            ex_a = await client.post("/oauth/token", data={"grant_type": "authorization_code", "code": code_a, "client_id": cid50, "redirect_uri": ru50, "code_verifier": v1})
            assert ex_a.status_code == 200, ex_a.text
            at1, rt1 = ex_a.json()["access_token"], ex_a.json()["refresh_token"]
            assert db.get_token(at1)["server_id"] == nondef50

            rf1 = await client.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": rt1, "client_id": cid50})
            assert rf1.status_code == 200, rf1.text
            at2, rt2 = rf1.json()["access_token"], rf1.json()["refresh_token"]
            assert db.get_token(at2)["server_id"] == nondef50 and db.get_token(at2)["fr_auth_token"].startswith("fr_jwt_50_u50oa")

            immed_replay = await client.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": rt1, "client_id": cid50})
            assert immed_replay.status_code == 400, immed_replay.status_code
            assert db.get_token(at2)["revoked"] is False and _rt_row50(rt2)["revoked"] == 0, "30秒内并发/立即重放不应连坐吊销新令牌"

            with db._conn() as conn:
                conn.execute("UPDATE oauth_refresh SET revoked_ts=? WHERE token_hash=?", (time.time() - 60, hash_token(rt1)))
                conn.commit()
            late_replay = await client.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": rt1, "client_id": cid50})
            assert late_replay.status_code == 400
            assert db.get_token(at2)["revoked"] is True and _rt_row50(rt2)["revoked"] == 1, "超过30秒延迟重放应吊销整链 access+refresh"
            rf_dead = await client.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": rt2, "client_id": cid50})
            assert rf_dead.status_code == 400, "链被吊销后旧 RT2 绝不能再换票"

            v_bad50 = "v" + secrets.token_urlsafe(40)
            ct_bad, code_bad = await _mk_code_and_ct(client, cid50, v_bad50)
            bad_ex = await client.post("/oauth/token", data={"grant_type": "authorization_code", "code": code_bad, "client_id": cid50, "redirect_uri": ru50, "code_verifier": "非ASCIIverifier" + "a" * 45})
            assert bad_ex.status_code == 400, f"非 ASCII verifier 必须返回 400 而非 500: {bad_ex.status_code}"
            good_after_bad = await client.post("/oauth/token", data={"grant_type": "authorization_code", "code": code_bad, "client_id": cid50, "redirect_uri": ru50, "code_verifier": v_bad50})
            assert good_after_bad.status_code == 200, "格式校验失败不应误消费有效授权码"

        ct_conc = [0]
        conc_results = []

        def _thread_approve():
            import asyncio as _aio
            async def _run_one():
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=gw_main.app), base_url="http://testserver", follow_redirects=False) as c:
                    r = await c.post("/oauth/consent", data={"consent_token": ct_conc[0], "action": "approve"})
                    return r.status_code, r.headers.get("location") or ""
            try:
                conc_results.append(_aio.run(_run_one()))
            except BaseException as e:
                conc_results.append((0, repr(e)))

        v_c50 = "v" + secrets.token_urlsafe(40)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=False) as client:
            ch_c = base64.urlsafe_b64encode(hashlib.sha256(v_c50.encode()).digest()).rstrip(b"=").decode()
            rp_c = await client.post("/oauth/authorize", data={"client_id": cid50, "redirect_uri": ru50, "response_type": "code", "code_challenge": ch_c, "code_challenge_method": "S256", "state": "sc", "username": "u50conc", "password": "pw50ok", "server_id": nondef50})
            ct_conc[0] = re.search(r'name="consent_token"\s+value="([^"]+)"', rp_c.text).group(1)
        ths = [threading.Thread(target=_thread_approve) for _ in range(2)]
        for t in ths: t.start()
        for t in ths: t.join(timeout=20)
        assert len(conc_results) == 2 and all(x[0] == 302 for x in conc_results), conc_results
        codes_conc = [urllib.parse.parse_qs(urllib.parse.urlsplit(x[1]).query)["code"][0] for x in conc_results]
        assert codes_conc[0] == codes_conc[1], f"跨 worker 并发 approve 同一票据应幂等返回同一张有效 code: {codes_conc}"

        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=False) as client:
            ex_c = await client.post("/oauth/token", data={"grant_type": "authorization_code", "code": codes_conc[0], "client_id": cid50, "redirect_uri": ru50, "code_verifier": v_c50})
            assert ex_c.status_code == 200, ex_c.text
            r_reapprove = await client.post("/oauth/consent", data={"consent_token": ct_conc[0], "action": "approve"})
            assert r_reapprove.status_code == 302
            code_after_used = urllib.parse.parse_qs(urllib.parse.urlsplit(r_reapprove.headers["location"]).query)["code"][0]
            assert code_after_used != codes_conc[0], "已兑换的旧 code 重提应签发新 code 而非返回废码"
            ex_after_used = await client.post("/oauth/token", data={"grant_type": "authorization_code", "code": code_after_used, "client_id": cid50, "redirect_uri": ru50, "code_verifier": v_c50})
            assert ex_after_used.status_code == 200, "重提签发的新 code 应可正常换 token"
            rt_used = ex_after_used.json()["refresh_token"]
            at_used = ex_after_used.json()["access_token"]
            db.mark_token_reauth_required(hash_token(at_used), "reauth_refresh_no_burn")
            rf_reauth = await client.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": rt_used, "client_id": cid50})
            assert rf_reauth.status_code == 400 and _rt_row50(rt_used)["revoked"] == 0, "父令牌 reauth 校验失败不应烧毁未使用的 refresh token"
            db.clear_token_reauth_required(hash_token(at_used))
    finally:
        oauth_mod.login_finereport = orig_oauth_login50
        if orig_resolve_roles50 is not None:
            oauth_mod._resolve_roles = orig_resolve_roles50
        with db._conn() as conn:
            conn.execute("DELETE FROM fr_servers WHERE id=?", (nondef50,))
            conn.commit()

    tok50_px = "frmcp_test50_proxy_cookie_tok"
    db.save_token(tok50_px, {"user_id": "u50_px", "user_name": "代理50", "roles": ["user"]}, server_id="default", ttl_hours=1, fr_auth_token="jwt_px50")
    fake_calls50 = []

    class _FP50:
        async def request(self, method, url, headers=None, content=None):
            fake_calls50.append((method, url, dict(headers or {})))
            return httpx.Response(200, content=b"<html>ok50</html>", headers={"content-type": "text/html"})

    orig_proxy50 = gw_main._proxy_client
    gw_main._proxy_client = _FP50()
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=False) as client:
            r_biz = await client.get("/webroot/decision/view/report?token=biz_param_50&ticket=WO50&month=7", cookies={"fr_gw_session": tok50_px})
            assert r_biz.status_code == 200, r_biz.status_code
            u_biz = fake_calls50[-1][1]
            assert "ticket=WO50" in u_biz and "token=biz_param_50" in u_biz, u_biz

            r_me_c = await client.get("/api/auth/me", headers={"Authorization": "Bearer " + tok50_px})
            assert r_me_c.status_code == 200 and "fr_gw_session=" in r_me_c.headers.get("set-cookie", ""), r_me_c.headers.get("set-cookie")

            vt50 = db.cipher.sign_ticket({"k": "view", "e": "eid_vt50", "h": hash_token(tok50_px)}, ttl_seconds=600)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver", follow_redirects=False) as vt_client:
                r_pc = await vt_client.post("/webroot/decision/view/report?op=fr_dialog&cmd=parameter_commit", cookies={"fr_gw_view": vt50}, headers={"Origin": "http://testserver"})
                assert r_pc.status_code == 200, ("parameter_commit 不应被误拦", r_pc.status_code)
                r_fw = await vt_client.post("/webroot/decision/view/report?op=view", data={"op": "fr_write", "cmd": "submit_w_report"}, cookies={"fr_gw_view": vt50}, headers={"Origin": "http://testserver", "Content-Type": "application/x-www-form-urlencoded"})
                assert r_fw.status_code == 403, "form body 里的写操作也必须被拦截"
    finally:
        gw_main._proxy_client = orig_proxy50
        db.revoke_token(tok50_px)

    for bad_ip in ("http://2130706433/", "http://0x7f000001/", "http://0177.0.0.1/"):
        try:
            updater._validate_fetch_url(bad_ip + "p.tar.gz")
            raise AssertionError(f"非标准 IP 未拦截: {bad_ip}")
        except ValueError:
            pass
    try:
        updater._validate_fetch_url("https://user:pw@example.com/p.tar.gz")
        raise AssertionError("userinfo URL 未拒绝")
    except ValueError:
        pass

    st_path50 = updater._state_path()
    orig_state_bytes50 = st_path50.read_bytes() if st_path50.is_file() else None
    orig_popen50 = updater.subprocess.Popen
    try:
        def _boom_popen(*_a, **_kw):
            raise OSError("mock popen boom 50")

        updater.subprocess.Popen = _boom_popen
        try:
            updater.start_update_job("online", target_version="99.0.0", download_url="https://example.com/p.tar.gz", expected_sha="a" * 64, allow_downgrade=False)
            raise AssertionError("Popen 异常应上抛")
        except OSError:
            pass
        assert updater.get_state().get("job", {}).get("status") == "failed", updater.get_state().get("job")

        class _FakeProc50:
            pid = 424250

        updater.subprocess.Popen = lambda *a, **kw: _FakeProc50()
        jid50 = updater.start_update_job("online", target_version="99.0.0", download_url="https://example.com/p2.tar.gz", expected_sha="b" * 64, allow_downgrade=False)
        assert jid50, "Popen 失败后应立即能发起新更新任务而不被 queued 锁死 10 分钟"
    finally:
        updater.subprocess.Popen = orig_popen50
        if orig_state_bytes50 is not None:
            st_path50.write_bytes(orig_state_bytes50)
        else:
            try:
                st_path50.unlink(missing_ok=True)
            except Exception:
                pass

    print("PASS: 50 全部深挖回归点（并发/租约/会话/令牌/确认/反代/更新器）离线验证通过")


async def test_51_audit_page_and_perf_regressions() -> None:
    print("=== [51/51] 审计与监控页全链路修复 + 角色撤销/CSRF/脱敏 + 热路径性能回归 ===")
    import base64
    import json
    import os
    import random
    import tempfile
    import uuid
    from pathlib import Path

    import httpx
    import finereport_mcp.main as gw_main
    import finereport_mcp.pipeline as pipeline
    import finereport_mcp.sanitizer as sanitizer
    from finereport_mcp.database import GatewayDB

    db = gw_main.db
    orig_admins = list(db.get_settings().get("admin_users") or [])
    orig_auditors = list(db.get_settings().get("auditor_users") or [])
    orig_sync = bool(db.get_settings().get("sync_fr_admin"))
    tok51_admin = "frmcp_test51_admin_" + uuid.uuid4().hex[:12]
    tok51_role = "frmcp_test51_role_" + uuid.uuid4().hex[:12]
    tok51_rl = "frmcp_test51_rl_" + uuid.uuid4().hex[:12]
    db.save_token(tok51_admin, {"user_id": "adm51", "user_name": "管理51", "roles": ["admin"], "is_admin": True}, server_id="default", ttl_hours=1)
    adm_hdr = {"Authorization": f"Bearer {tok51_admin}"}

    transport = httpx.ASGITransport(app=gw_main.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        try:
            uid_page = "u51_pager"
            now_rows = []
            for i in range(360):
                now_rows.append({
                    "user_id": uid_page, "user_name": "分页用户51", "channel": "MCP", "action": "query",
                    "target": f"eid_51_{i}", "clicked_element": f"UX:报表{i}",
                    "raw_params": {"region": "华东"}, "row_count": 10,
                    "latency_ms": 12000 if i == 0 else 200,
                    "detail": f"【报表{i}】返回 10 行",
                })
            now_rows[1]["injected_params"] = {"password": "TopSecretP51", "phone": "13812345678", "region": "华东"}
            rids51 = db.write_audit_batch(now_rows)
            assert len(rids51) == 360
            dwell_recs = [
                {
                    "user_id": uid_page, "user_name": "分页用户51", "channel": "WEB_ACTION", "action": "report_dwell",
                    "target": "eid_dwell_51", "clicked_element": "portal", "latency_ms": 90000,
                    "detail": f"报表页面停留 {90} 秒 [报表51]",
                }
                for _ in range(5)
            ]
            db.write_audit_batch(dwell_recs)
            uuid51 = "51515151-1111-4222-8333-444444444444"
            db.write_audit({
                "user_id": uid_page, "user_name": "分页用户51", "channel": "MCP", "action": "query",
                "target": uuid51, "clicked_element": "portal", "latency_ms": 300,
                "detail": "查询完成", "row_count": 5,
            })
            expected_total = 366

            r_p1 = await client.get("/api/audit/page", params={"user": uid_page, "limit": 50, "offset": 0}, headers=adm_hdr)
            assert r_p1.status_code == 200, r_p1.text
            d1 = r_p1.json()
            assert d1["total"] == expected_total and len(d1["items"]) == 50, (d1["total"], len(d1["items"]))
            assert d1["summary"]["slow"] == 1, d1["summary"]
            r_last = await client.get("/api/audit/page", params={"user": uid_page, "limit": 50, "offset": 350}, headers=adm_hdr)
            d_last = r_last.json()
            assert len(d_last["items"]) == expected_total - 350 and all(r["user_id"] == uid_page for r in d_last["items"])
            r_old_list = await client.get("/api/audit/logs", params={"user": uid_page, "limit": 10}, headers=adm_hdr)
            assert r_old_list.status_code == 200 and isinstance(r_old_list.json(), list)

            r_slow = await client.get("/api/audit/page", params={"user": uid_page, "min_latency_ms": 10000, "limit": 50}, headers=adm_hdr)
            slow_items = r_slow.json()["items"]
            assert slow_items and all(r["action"] != "report_dwell" for r in slow_items), slow_items[:2]

            r_uuid = await client.get("/api/audit/page", params={"report": uuid51, "hide_noise": "false", "limit": 50}, headers=adm_hdr)
            assert r_uuid.json()["total"] == 1 and r_uuid.json()["items"][0]["target"] == uuid51
            assert r_uuid.json()["items"][0]["report_filter"] == uuid51, r_uuid.json()["items"][0]["report_filter"]

            r_secret = await client.get("/api/audit/page", params={"user": uid_page, "keyword": "TopSecretP51"}, headers=adm_hdr)
            assert r_secret.json()["total"] == 0, "injected_params 密码未脱敏导致可搜出"
            r_csv = await client.get("/api/audit/export", params={"user": uid_page}, headers=adm_hdr)
            assert r_csv.status_code == 200 and r_csv.content.startswith(b"\xef\xbb\xbf")
            csv_txt = r_csv.content.decode("utf-8-sig")
            assert "TopSecretP51" not in csv_txt and "13812345678" not in csv_txt and "138****5678" in csv_txt
            with db._conn() as conn:
                raw_inj_stored = conn.execute("SELECT injected_params FROM unified_report_audit WHERE id=?", (rids51[1],)).fetchone()[0]
            assert "TopSecretP51" not in raw_inj_stored and "13812345678" not in raw_inj_stored, raw_inj_stored
            inj_parsed = json.loads(raw_inj_stored)
            assert inj_parsed["password"] == "***" and inj_parsed["region"] == "华东", inj_parsed

            r_dw_inf = await client.post(
                "/api/v1/audit/client-event",
                content='{"event_type":"dwell","target":"eid_inf51","report_name":"销售51表","source":"portal","meta":{"duration_sec":1e999}}',
                headers={**adm_hdr, "Content-Type": "application/json"},
            )
            assert r_dw_inf.status_code == 200, r_dw_inf.text
            r_dw_big = await client.post(
                "/api/v1/audit/client-event",
                json={"event_type": "dwell", "target": "eid_big51", "report_name": "销售51表", "meta": {"duration_sec": 10**30}},
                headers=adm_hdr,
            )
            assert r_dw_big.status_code == 200
            r_dw_real = await client.post(
                "/api/v1/audit/client-event",
                json={"event_type": "dwell", "target": uuid51, "report_name": "销售51表", "source": "portal", "meta": {"duration_sec": 42}},
                headers=adm_hdr,
            )
            assert r_dw_real.status_code == 200
            dw_list = await client.get("/api/audit/page", params={"user": "adm51", "keyword": "销售51表", "hide_noise": "false", "limit": 20}, headers=adm_hdr)
            dw_items = dw_list.json()["items"]
            assert any(r["target"] == "eid_inf51" and r["latency_ms"] == 0 for r in dw_items), dw_items
            assert any(r["target"] == "eid_big51" and r["latency_ms"] == 3600000 for r in dw_items)
            dw_real_row = next(r for r in dw_items if r["target"] == uuid51 and r["latency_ms"] == 42000)
            assert dw_real_row["report_name"] == "销售51表" and dw_real_row["report_filter"] == "销售51表"

            r_cp_if = await client.post(
                "/api/v1/audit/client-event",
                json={"event_type": "copy", "target": uuid51, "report_name": "iframe表51", "source": "iframe", "meta": {"char_count": 9}},
                headers=adm_hdr,
            )
            assert r_cp_if.status_code == 200
            cp_list = await client.get("/api/audit/page", params={"keyword": "iframe表51", "hide_noise": "false", "limit": 10}, headers=adm_hdr)
            assert cp_list.json()["total"] >= 1 and all(r["report_name"] == "iframe表51" for r in cp_list.json()["items"]), cp_list.json()

            rl_hdr = {"Authorization": f"Bearer {tok51_rl}"}
            db.save_token(tok51_rl, {"user_id": "u51_rl", "user_name": "限流51", "roles": ["user"]}, server_id="default", ttl_hours=1)
            codes_rl = []
            for _i in range(65):
                rr = await client.post("/api/v1/audit/client-event", json={"event_type": "copy", "meta": {"char_count": 3}}, headers=rl_hdr)
                codes_rl.append(rr.status_code)
            assert all(c == 200 for c in codes_rl[:60]) and 429 in codes_rl[60:], codes_rl

            orig_list_fn = gw_main.list_user_reports_secure
            seen_ch = []

            async def _fake_list51(*_a, **kw):
                seen_ch.append(kw.get("channel"))
                return []

            gw_main.list_user_reports_secure = _fake_list51
            try:
                r_rp = await client.get("/api/v1/reports", headers={**adm_hdr, "X-FR-Client": "portal"})
                r_rs = await client.get("/api/v1/reports", headers=adm_hdr)
                assert r_rp.status_code == 200 and r_rs.status_code == 200
                assert seen_ch == ["WEB_VIEW", "REST"], seen_ch
            finally:
                gw_main.list_user_reports_secure = orig_list_fn

            db.update_settings({"auditor_users": sorted(set(orig_auditors + ["auditor51"])), "sync_fr_admin": False})
            db.save_token(tok51_role, {"user_id": "auditor51", "user_name": "审计51", "roles": ["auditor"], "is_admin": False}, server_id="default", ttl_hours=1)
            role_hdr = {"Authorization": f"Bearer {tok51_role}"}
            assert (await client.get("/api/audit/page", headers=role_hdr)).status_code == 200
            r_rev_set = await client.post("/api/settings", json={"auditor_users": orig_auditors}, headers=adm_hdr)
            assert r_rev_set.status_code == 200, r_rev_set.text
            assert (await client.get("/api/audit/page", headers=role_hdr)).status_code in (401, 403)

            ttl_before = db.get_settings().get("token_ttl_hours")
            r_csrf = await client.post("/api/settings", json={"token_ttl_hours": ttl_before}, headers={**adm_hdr, "Origin": "https://evil.example.com"})
            assert r_csrf.status_code == 403 and db.get_settings().get("token_ttl_hours") == ttl_before
            r_csrf_same = await client.post("/api/settings", json={"token_ttl_hours": ttl_before}, headers={**adm_hdr, "Origin": "http://testserver"})
            assert r_csrf_same.status_code == 200
            r_csrf_up = await client.post("/api/admin/updates/apply-upload", content=b"PK\x03\x04fake", headers={**adm_hdr, "Origin": "https://evil.example.com"})
            assert r_csrf_up.status_code == 403
            r_csrf_rev = await client.post("/api/token/revoke", headers={**adm_hdr, "Sec-Fetch-Site": "cross-site"})
            assert r_csrf_rev.status_code == 403 and not db.get_token(tok51_admin)["revoked"]
        finally:
            db.update_settings({"admin_users": orig_admins, "auditor_users": orig_auditors, "sync_fr_admin": orig_sync})
            with db._conn() as conn:
                conn.execute("DELETE FROM unified_report_audit WHERE user_id IN ('u51_pager', 'adm51', 'u51_rl')")

    fd_t, p_t = tempfile.mkstemp(suffix=".db")
    os.close(fd_t)
    tdb = GatewayDB(db_path=p_t)
    try:
        tdb.write_audit({"user_id": "u51_stat", "channel": "MCP", "action": "query", "latency_ms": 15000, "row_count": 5})
        tdb.write_audit({"user_id": "u51_stat", "channel": "WEB_ACTION", "action": "report_dwell", "latency_ms": 600000, "row_count": 0})
        tdb.write_audit({"user_id": "u51_stat", "channel": "WEB_VIEW", "action": "view", "latency_ms": 0, "row_count": 0})
        st = [r for r in tdb.get_user_behavior_summary(hours=1, limit=50) if r["user_id"] == "u51_stat"][0]
        assert st["slow_calls"] == 1 and st["avg_ms"] == 15000, st

        tdb.update_settings({"alert_login_fail_threshold": 3, "alert_high_freq_per_5min": 99999, "alert_daily_export_rows": 1})
        for _ in range(4):
            tdb.write_audit({"user_id": "mcp_eval", "channel": "AUTH", "action": "login_failed", "client_ip": "9.9.9.9"})
            tdb.write_audit({"user_id": "real_user_51", "user_name": "压测专用", "channel": "AUTH", "action": "login_failed", "client_ip": "8.8.8.8"})
        al_no_test = tdb.list_security_alerts()
        assert not any(a["type"] == "login_bruteforce" for a in al_no_test), al_no_test
        al_with_test = tdb.list_security_alerts(include_test=True)
        assert any(a["type"] == "login_bruteforce" for a in al_with_test)
        for _ in range(12):
            tdb.write_audit({"user_id": "exp51_u", "channel": "EXPORT", "action": "export_excel_native_stream", "row_count": 0})
        al_exp = tdb.list_security_alerts()
        assert any(a["type"] == "bulk_export" and a["user_id"] == "exp51_u" for a in al_exp), al_exp
    finally:
        try:
            Path(p_t).unlink(missing_ok=True)
        except Exception:
            pass

    csv_src = ("备注,手机号\r\n\"第一段备注文字\n第二段 \"\"\"引号\"\"\",13812345678\r\n普通行文字,13812345678\r\n").encode("utf-8") * 120
    rules51 = [{"enabled": True, "name": "手机", "keywords": ["手机号"], "mode": "phone"}]

    async def _collect_csv(chunks):
        async def _it():
            for c in chunks:
                yield c
        return b"".join([part async for part in sanitizer.mask_csv_chunks_stream(_it(), rules51, True)])

    full_out = await _collect_csv([csv_src])
    assert b"13812345678" not in full_out
    for seed in range(12):
        rnd = random.Random(seed)
        chunks = []
        pos = 0
        while pos < len(csv_src):
            step = rnd.choice([1, 2, 3, 17, 64, 4096])
            chunks.append(csv_src[pos:pos + step])
            pos += step
        got = await _collect_csv(chunks)
        assert got == full_out, f"CSV 分块脱敏输出不一致 seed={seed}"

    orig_shared_read = pipeline._shared_cache_read_sync
    shared_calls = {"n": 0}

    def _counting_shared(_hex, _now_ts):
        shared_calls["n"] += 1
        return None

    pipeline._shared_cache_read_sync = _counting_shared
    try:
        fetch_calls = {"n": 0}

        async def _fetch_once51():
            fetch_calls["n"] += 1
            return {"datasets": [{"columns": ["a"], "rows": [{"a": 1}]}], "title": "51"}

        ck51 = ("test51_singleflight", uuid.uuid4().hex)
        sem51 = asyncio.Semaphore(8)
        res = await asyncio.gather(*[
            pipeline._fetch_live_deduped(ck51, 300, sem51, _fetch_once51, use_shared_cache=True)
            for _ in range(20)
        ])
        assert fetch_calls["n"] == 1 and shared_calls["n"] == 1, (fetch_calls, shared_calls)
        assert all(r[1] is False for r in res[:1]) and all(r[0] == res[0][0] for r in res)
    finally:
        pipeline._shared_cache_read_sync = orig_shared_read
        pipeline._query_cache.pop(("test51_singleflight", ck51[1]), None)

    print("PASS: 51 审计与监控页全链路/权限撤销/CSRF/脱敏/性能回归全部通过")


async def test_52_settings_lock_retention_tz_and_csv_lease() -> None:
    print("=== [52/52] 设置乐观锁409 + 审计保留天数分批清理 + 时区安全筛选 + CSV跨worker租约去重 ===")
    import os
    import tempfile
    import time
    import uuid
    from datetime import datetime, timedelta
    from pathlib import Path

    import httpx
    import finereport_mcp.main as gw_main
    import finereport_mcp.pipeline as pipeline
    from finereport_mcp.database import GatewayDB, SettingsVersionConflictError, _norm_audit_time

    fd_t, p_t = tempfile.mkstemp(suffix=".db")
    os.close(fd_t)
    tdb = GatewayDB(db_path=p_t)
    try:
        v0 = tdb.get_settings_version()
        assert isinstance(v0, int)
        tdb.update_settings({"cache_ttl_seconds": 301}, expected_version=v0)
        assert tdb.get_settings_version() == v0 + 1
        conflict_caught = False
        try:
            tdb.update_settings({"cache_ttl_seconds": 399}, expected_version=v0)
        except SettingsVersionConflictError:
            conflict_caught = True
        assert conflict_caught and tdb.get_settings().get("cache_ttl_seconds") == 301 and tdb.get_settings_version() == v0 + 1
        tdb.update_settings({"cache_ttl_seconds": 302})
        assert tdb.get_settings_version() == v0 + 2 and "_settings_version" not in tdb.get_settings()

        assert tdb.get_settings().get("audit_retention_days") == 90
        now_dt = datetime.now()
        old_s = (now_dt - timedelta(days=100)).strftime("%Y-%m-%d %H:%M:%S")
        recent_s = (now_dt - timedelta(days=10)).strftime("%Y-%m-%d %H:%M:%S")
        tdb.write_audit_batch([
            {"user_id": "ret_old52", "action": "query", "event_time": old_s, "detail": f"old{i}"}
            for i in range(7)
        ] + [
            {"user_id": "ret_new52", "action": "query", "event_time": recent_s, "detail": f"new{i}"}
            for i in range(5)
        ])
        tdb.update_settings({"audit_retention_days": 0})
        assert tdb.cleanup_old_audit_logs() == 0
        tdb.update_settings({"audit_retention_days": 30})
        deleted_n = tdb.cleanup_old_audit_logs(batch_size=2)
        assert deleted_n == 7, deleted_n
        with tdb._conn() as conn:
            cnt_old = conn.execute("SELECT COUNT(*) FROM unified_report_audit WHERE user_id='ret_old52'").fetchone()[0]
            cnt_new = conn.execute("SELECT COUNT(*) FROM unified_report_audit WHERE user_id='ret_new52'").fetchone()[0]
        assert cnt_old == 0 and cnt_new == 5, (cnt_old, cnt_new)
        bad_ret_ok = False
        try:
            tdb.update_settings({"audit_retention_days": -1})
        except ValueError:
            bad_ret_ok = True
        assert bad_ret_ok

        naive_a = _norm_audit_time("2026-12-31T10:00", False)
        naive_b = _norm_audit_time("2026-12-31T10:00", True)
        assert naive_a == "2026-12-31 10:00:00" and naive_b == "2026-12-31 10:00:59", (naive_a, naive_b)
        orig_tz_env = os.environ.get("TZ")
        try:
            if hasattr(time, "tzset"):
                os.environ["TZ"] = "UTC"
                time.tzset()
                conv_a = _norm_audit_time("2026-12-31T10:00:00+08:00", False)
                conv_b = _norm_audit_time("2026-12-31T10:00+08:00", True)
                conv_z = _norm_audit_time("2026-12-31T02:00:00.000Z", False)
                assert conv_a == "2026-12-31 02:00:00", conv_a
                assert conv_b == "2026-12-31 02:00:59", conv_b
                assert conv_z == "2026-12-31 02:00:00", conv_z
        finally:
            if orig_tz_env is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = orig_tz_env
            if hasattr(time, "tzset"):
                time.tzset()
    finally:
        try:
            Path(p_t).unlink(missing_ok=True)
        except Exception:
            pass

    db = gw_main.db
    tok52 = "frmcp_test52_adm_" + uuid.uuid4().hex[:10]
    db.save_token(tok52, {"user_id": "adm52", "user_name": "管理52", "roles": ["admin"], "is_admin": True}, server_id="default", ttl_hours=1)
    ah = {"Authorization": f"Bearer {tok52}"}
    orig_cache_ttl = db.get_settings().get("cache_ttl_seconds")
    transport = httpx.ASGITransport(app=gw_main.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        try:
            r_g = await client.get("/api/settings", headers=ah)
            assert r_g.status_code == 200
            ver1 = r_g.json()["settings_version"]
            assert isinstance(ver1, int) and "settings_version" not in (db.get_settings() or {})
            r_p = await client.post("/api/settings", json={"cache_ttl_seconds": orig_cache_ttl}, headers={**ah, "X-Settings-Version": str(ver1)})
            assert r_p.status_code == 200 and r_p.json()["settings_version"] == ver1 + 1, r_p.text
            r_stale = await client.post("/api/settings", json={"cache_ttl_seconds": orig_cache_ttl}, headers={**ah, "X-Settings-Version": str(ver1)})
            assert r_stale.status_code == 409, r_stale.text
            r_body_ver = await client.post("/api/settings", json={"_settings_version": ver1, "cache_ttl_seconds": orig_cache_ttl}, headers=ah)
            assert r_body_ver.status_code == 409, r_body_ver.text
            r_bad_ver = await client.post("/api/settings", json={"cache_ttl_seconds": orig_cache_ttl}, headers={**ah, "X-Settings-Version": "abc"})
            assert r_bad_ver.status_code == 400
            r_no_ver = await client.post("/api/settings", json={"cache_ttl_seconds": orig_cache_ttl}, headers=ah)
            assert r_no_ver.status_code == 200
        finally:
            db.update_settings({"cache_ttl_seconds": orig_cache_ttl})

    info52 = {"user_id": "csv_u52", "user_name": "CSV租约52", "roles": ["user"], "server_id": "default", "fr_auth_token": "jwt_csv52"}
    entry52 = "cpt_csv_lease_test52"
    target52 = {"entry_id": entry52, "name": "CSV租约52表", "path": "test/csv52.cpt", "report_type": "cpt", "folder": "测试", "query_mode": "excel_export"}
    csv_bytes52 = ("地区,金额\n" + "".join(f"华东{i},{i}\n" for i in range(2000))).encode("utf-8")
    st52 = {"open": 0, "pace": 0.0, "slices": None}

    async def _fake_fetch52(*_a, **_kw):
        return [target52]

    async def _fake_res52(_ti, _srv, _tgt, params, expand_all=None):
        return dict(params or {}), []

    async def _fake_open52(**kw):
        assert kw.get("fmt") == "csv"
        st52["open"] += 1

        async def _g():
            try:
                if st52["slices"]:
                    for s in st52["slices"]:
                        yield csv_bytes52[s[0]:s[1]]
                        if st52["pace"]:
                            await asyncio.sleep(st52["pace"])
                else:
                    yield csv_bytes52
            finally:
                pass

        return "test52.csv", "text/csv; charset=utf-8", _g()

    orig_f52 = pipeline.fetch_user_reports
    orig_o52 = pipeline.open_native_excel_export_stream
    orig_r52 = pipeline.resolve_biz_params
    pipeline.fetch_user_reports = _fake_fetch52
    pipeline.open_native_excel_export_stream = _fake_open52
    pipeline.resolve_biz_params = _fake_res52
    pipeline._tree_cache.clear()
    pipeline._export_cache_clear()

    async def _drain52(g):
        return b"".join([c async for c in g])

    try:
        max_exp52 = int(db.get_settings().get("max_concurrent_exports", 12))
        sem52 = pipeline._get_export_semaphore(max_exp52)
        sv0 = sem52._value
        st52["slices"] = [(i, min(i + 8192, len(csv_bytes52))) for i in range(0, len(csv_bytes52), 8192)]
        st52["pace"] = 0.004
        st52["open"] = 0
        pipeline._export_cache_clear()

        _, _, g1, _ = await pipeline.prepare_export_excel_stream_secure(
            token_info=info52, entry_id=entry52, raw_params={"case": "conc"}, channel="EXPORT", fmt="csv"
        )
        p1 = b""
        for _ in range(3):
            p1 += await g1.__anext__()
        assert p1 and sem52._value == sv0 - 1

        t2 = asyncio.create_task(pipeline.prepare_export_excel_stream_secure(
            token_info=info52, entry_id=entry52, raw_params={"case": "conc"}, channel="EXPORT", fmt="csv"
        ))
        await asyncio.sleep(0.3)
        assert not t2.done() and st52["open"] == 1, (t2.done(), st52["open"])
        rest1 = await _drain52(g1)
        r1_all = p1 + rest1
        await g1.aclose()
        _, _, g2_inner, _ = await t2
        r2_all = await _drain52(g2_inner)
        await g2_inner.aclose()
        assert r1_all == csv_bytes52 and r2_all == csv_bytes52 and st52["open"] == 1, (len(r1_all), len(r2_all), st52["open"])
        assert sem52._value == sv0

        pipeline._export_cache_clear()
        st52["pace"] = 0.0
        st52["slices"] = [(i, min(i + 4096, len(csv_bytes52))) for i in range(0, len(csv_bytes52), 4096)]
        st52["open"] = 0
        _, _, ga, _ = await pipeline.prepare_export_excel_stream_secure(
            token_info=info52, entry_id=entry52, raw_params={"case": "abort"}, channel="EXPORT", fmt="csv"
        )
        first_c = await ga.__anext__()
        assert first_c
        await ga.aclose()
        assert sem52._value == sv0, (sem52._value, sv0)
        with db._conn() as conn:
            lease_left52 = conn.execute("SELECT COUNT(*) FROM runtime_guard_state WHERE guard_key LIKE 'exlease:%'").fetchone()[0]
        assert lease_left52 == 0, lease_left52

        _, _, gb, _ = await pipeline.prepare_export_excel_stream_secure(
            token_info=info52, entry_id=entry52, raw_params={"case": "abort"}, channel="EXPORT", fmt="csv"
        )
        full_b = await _drain52(gb)
        await gb.aclose()
        assert full_b == csv_bytes52 and st52["open"] == 2, (len(full_b), st52["open"])
    finally:
        pipeline.fetch_user_reports = orig_f52
        pipeline.open_native_excel_export_stream = orig_o52
        pipeline.resolve_biz_params = orig_r52
        pipeline._export_cache_clear()
        pipeline._tree_cache.clear()

    print("PASS: 52 乐观锁/审计保留清理/时区偏移/CSV跨进程租约去重全部离线验证通过")


async def test_53_bug_sweep_r6() -> None:
    print("=== [53/53] 1.0.1 综合 bug 清扫回归（加密/校验/版本/精度/脱敏/协议） ===")
    import uuid

    from finereport_mcp import __version__ as pkg_ver
    from finereport_mcp import analytics, cli, parser, sanitizer, updater
    from finereport_mcp.database import GatewayDB

    assert pkg_ver == updater.APP_VERSION, (pkg_ver, updater.APP_VERSION)
    db = gw_main.db

    fd53, p53 = tempfile.mkstemp(suffix=".db")
    os.close(fd53)
    tdb = GatewayDB(db_path=p53)
    try:
        enc53 = tdb.cipher.encrypt_secret("enc:pw123")
        assert enc53 != "enc:pw123" and tdb.cipher.decrypt_secret(enc53) == "enc:pw123"
        for bad_patch in (
            {"admin_users": 123},
            {"auditor_users": None},
            {"alert_work_hours": [22, 6]},
            {"alert_work_hours": [9, 9]},
            {"alert_work_hours": [9.5, 19]},
            {"visible_watermark_template": "{user_name.__class__}"},
            {"visible_watermark_template": "{nonexistent}"},
            {"visible_watermark_template": "{broken"},
        ):
            raised = False
            try:
                tdb.update_settings(bad_patch)
            except ValueError:
                raised = True
            assert raised, bad_patch
        norm_list = tdb._validate_settings_patch({"admin_users": [" Alice ", "Alice", "Bob"]}) if hasattr(tdb, "_validate_settings_patch") else None
        if norm_list is not None:
            assert norm_list["admin_users"] == ["Alice", "Bob"], norm_list

        s_before, v_before = tdb.get_settings_with_version()
        s_after, v_after = tdb.update_settings_with_version({"cache_ttl_seconds": s_before["cache_ttl_seconds"] + 7}, expected_version=v_before)
        assert v_after == v_before + 1 and s_after["cache_ttl_seconds"] == s_before["cache_ttl_seconds"] + 7
        assert tdb.get_settings_with_version()[1] == v_after

        tdb.save_token("frmcp_t53_name", {"user_id": "fr_internal_999", "user_name": "Alice53", "roles": ["user"]}, server_id="default", ttl_hours=1)
        tdb.save_token("frmcp_t53_case", {"user_id": "alice53case", "user_name": "Other", "roles": ["user"]}, server_id="default", ttl_hours=1)
        tdb.revoke_user_tokens("ALICE53")
        tdb.revoke_user_tokens("ALICE53CASE")
        with tdb._conn() as conn:
            rv53 = [r[0] for r in conn.execute("SELECT revoked FROM mcp_tokens WHERE user_id IN ('fr_internal_999','alice53case')").fetchall()]
        assert rv53 == [1, 1], rv53
    finally:
        try:
            os.unlink(p53)
        except OSError:
            pass

    tok53 = "frmcp_test53_adm_" + uuid.uuid4().hex[:10]
    db.save_token(tok53, {"user_id": "adm53", "user_name": "管理53", "roles": ["admin"], "is_admin": True}, server_id="default", ttl_hours=1)
    ah = {"Authorization": f"Bearer {tok53}"}
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=gw_main.app), base_url="http://testserver") as client:
            ver_cur = db.get_settings_version()
            r_inf = await client.post("/api/settings", content=b'{"_settings_version": Infinity, "cache_ttl_seconds": 300}', headers={**ah, "Content-Type": "application/json"})
            assert r_inf.status_code == 400, (r_inf.status_code, r_inf.text)
            r_bool = await client.post("/api/settings", json={"_settings_version": True, "cache_ttl_seconds": 300}, headers=ah)
            assert r_bool.status_code == 400, (r_bool.status_code, r_bool.text)
            r_adm_bad = await client.post("/api/settings", json={"admin_users": 123}, headers={**ah, "X-Settings-Version": str(ver_cur)})
            assert r_adm_bad.status_code == 400, (r_adm_bad.status_code, r_adm_bad.text)
            r_unknown = await client.post("/api/settings", json={"unknown_key_xyz53": 1}, headers={**ah, "X-Settings-Version": str(ver_cur)})
            assert r_unknown.status_code == 200 and r_unknown.json()["settings_version"] == ver_cur, r_unknown.text
            assert db.get_settings_version() == ver_cur
            r_wm = await client.get("/api/v1/watermark-config", headers=ah)
            assert r_wm.status_code == 200
    finally:
        db.revoke_token(tok53)

    assert updater.is_newer_version("1.0.1", "1.0.1-rc1") is True
    assert updater.is_newer_version("1.0.1-rc1", "1.0.1") is False
    assert updater.is_newer_version("1.0.0+build2", "1.0.0") is False
    assert updater.is_newer_version("1.0.1-rc2", "1.0.1-rc1") is True

    wb53 = Workbook()
    ws_price = wb53.active
    ws_price.title = "价格表"
    ws_price.append(["数量", "币种"])
    ws_price.append([5, "CNY"])
    ws_price.append([10, "CNY"])
    ws_pct = wb53.create_sheet("占比表")
    ws_pct.append(["占比", "备注"])
    for v, m in ((0.2, "甲"), (0.3, "乙")):
        ws_pct.cell(row=ws_pct.max_row + 1, column=2, value=m)
        c = ws_pct.cell(row=ws_pct.max_row, column=1, value=v)
        c.number_format = "0%"
    wb53._sheets = [ws_pct, ws_price]
    bio53 = io.BytesIO()
    wb53.save(bio53)
    ds53, _ = parser.parse_excel_datasets(bio53.getvalue(), engine="calamine", compute_profiles=False)
    price_ds = next(d for d in ds53 if d.get("name") == "价格表")
    qty_vals = [r.get("数量") for r in price_ds["rows"]]
    assert all(not (isinstance(v, str) and v.endswith("%")) for v in qty_vals), qty_vals
    assert [float(v) for v in qty_vals] == [5.0, 10.0], qty_vals

    r_num = analytics.analyze_dataset(
        {"name": "订单", "columns": ["订单号"], "rows": [{"订单号": "9007199254740992"}, {"订单号": "9007199254740993"}, {"订单号": "9007199254740994"}]},
        filters=[{"column": "订单号", "op": "gt", "value": "9007199254740992"}],
        mask_enabled=False,
    )
    ids_got = sorted(str(r["订单号"]) for r in r_num["rows"])
    assert ids_got == ["9007199254740993", "9007199254740994"], ids_got
    r_txt = analytics.analyze_dataset(
        {"name": "销售", "columns": ["销售额"], "rows": [{"销售额": 80}, {"销售额": 120}, {"销售额": "暂无"}, {"销售额": "N/A"}]},
        filters=[{"column": "销售额", "op": "gt", "value": 100}],
        mask_enabled=False,
    )
    assert len(r_txt["rows"]) == 1, r_txt["rows"]
    r_ovf = analytics.analyze_dataset({"name": "溢出", "columns": ["金额"], "rows": [{"金额": 1e308}, {"金额": 1e308}]}, metrics={"金额": "sum"}, mask_enabled=False)
    json.dumps(r_ovf, allow_nan=False)

    old_w_env = os.environ.get("FR_MCP_WORKERS")
    try:
        os.environ["FR_MCP_WORKERS"] = "abc"
        assert cli._default_workers() == 1
    finally:
        if old_w_env is None:
            os.environ.pop("FR_MCP_WORKERS", None)
        else:
            os.environ["FR_MCP_WORKERS"] = old_w_env

    ole_err = False
    try:
        sanitizer.transform_xlsx_bytes(b"\xd0\xcf\x11\xe0" + b"\x00" * 512, rules=DEFAULT_MASK_RULES, mask_enabled=True)
    except ValueError:
        ole_err = True
    assert ole_err

    async def _gbk_src():
        raw_gbk = "手机号,备注\r\n13812345678,北京海淀\r\n".encode("gbk")
        for i in range(0, len(raw_gbk), 5):
            yield raw_gbk[i:i + 5]

    out_gbk = b"".join([c async for c in sanitizer.mask_csv_chunks_stream(_gbk_src(), rules=DEFAULT_MASK_RULES, enabled=True)])
    out_txt = out_gbk.decode("utf-8-sig")
    assert "13812345678" not in out_txt and "北京海淀" in out_txt, out_txt

    async def _nul_src():
        yield b"mobile\x00,memo\r\n13812345678,x\r\n"

    nul_err = False
    try:
        _ = [c async for c in sanitizer.mask_csv_chunks_stream(_nul_src(), rules=DEFAULT_MASK_RULES, enabled=True)]
    except RuntimeError:
        nul_err = True
    assert nul_err

    print("PASS: 53 1.0.1 综合 bug 清扫回归全部离线验证通过")


if __name__ == "__main__":
    run()
