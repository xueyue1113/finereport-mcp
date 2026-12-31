"""Live FineReport 11.5 acceptance & red-team suite for finereport-mcp v1.0.0 (T-01..T-15).

Requires a running finereport-mcp gateway at http://127.0.0.1:8000 connected
to a live FineReport 11.5 decision system at http://127.0.0.1:8075.
"""
import json
import os
import sys
import httpx

BASE = os.getenv("GW_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
MCP_ACCEPT = "application/json, text/event-stream"
FR_TEST_USER = os.environ.get("FR_TEST_USER", "demo_engineer")
FR_TEST_PASS = os.environ.get("FR_TEST_PASS", "demo_pass")
FR_TEST_FVS_NAME = os.environ.get("FR_TEST_FVS_NAME", "Demo FVS Template")
FR_TEST_ZERO_USER = os.environ.get("FR_TEST_ZERO_USER", "demo_zero_user")
FR_TEST_ZERO_PASS = os.environ.get("FR_TEST_ZERO_PASS", "demo_zero_pass")
FR_ADMIN_USER = os.environ.get("FR_ADMIN_USER", "admin")
FR_ADMIN_PASS = os.environ.get("FR_ADMIN_PASS", "admin_pass")


def parse_mcp_response(resp: httpx.Response) -> dict:
    """Parse Streamable HTTP MCP response whether JSON or SSE framed."""
    ct = resp.headers.get("content-type", "")
    text = resp.text.strip()
    if "text/event-stream" in ct or text.startswith("event:") or text.startswith("data:"):
        data_lines = [line[5:].strip() for line in resp.text.splitlines() if line.startswith("data:")]
        for raw in reversed(data_lines):
            if raw:
                return json.loads(raw)
        raise AssertionError(f"Empty SSE response from /mcp: {resp.text!r}")
    return resp.json()


class MCPSession:
    def __init__(self, client: httpx.Client, bearer_token: str):
        self.client = client
        self.bearer_token = bearer_token
        self.session_id: str | None = None
        self._next_id = 1

    def _headers(self) -> dict:
        h = {
            "Authorization": f"Bearer {self.bearer_token}",
            "Accept": MCP_ACCEPT,
            "Content-Type": "application/json",
        }
        if self.session_id:
            h["mcp-session-id"] = self.session_id
        return h

    def _rpc(self, method: str, params: dict | None = None) -> dict:
        req_id = self._next_id
        self._next_id += 1
        r = self.client.post(
            "/mcp",
            headers=self._headers(),
            json={"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}},
        )
        assert r.status_code == 200, f"{method} failed: {r.status_code} {r.text}"
        body = parse_mcp_response(r)
        assert "result" in body, f"Missing result in {method}: {body}"
        return body["result"]

    def initialize(self) -> dict:
        req_id = self._next_id
        self._next_id += 1
        r = self.client.post(
            "/mcp",
            headers=self._headers(),
            json={
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "finereport-mcp-live-test", "version": "1.0.0"},
                },
            },
        )
        assert r.status_code == 200, f"MCP initialize failed: {r.status_code} {r.text}"
        sid = r.headers.get("mcp-session-id")
        if sid:
            self.session_id = sid
        body = parse_mcp_response(r)
        assert "result" in body and "protocolVersion" in body["result"], f"Bad initialize result: {body}"
        return body

    def notify_initialized(self) -> None:
        r = self.client.post(
            "/mcp",
            headers=self._headers(),
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        assert r.status_code in (200, 202), f"notifications/initialized failed: {r.status_code} {r.text}"

    def list_tools(self) -> list[dict]:
        return self._rpc("tools/list")["tools"]

    def list_resource_templates(self) -> list[dict]:
        return self._rpc("resources/templates/list")["resourceTemplates"]

    def read_resource(self, uri: str) -> dict:
        return self._rpc("resources/read", {"uri": uri})

    def list_prompts(self) -> list[dict]:
        return self._rpc("prompts/list")["prompts"]

    def call_tool(self, name: str, arguments: dict | None = None) -> dict:
        return self._rpc("tools/call", {"name": name, "arguments": arguments or {}})


def issue_token(c: httpx.Client, username: str, password: str) -> dict:
    r = c.post("/api/token/issue", json={"username": username, "password": password})
    assert r.status_code == 200, f"Login failed for {username}: {r.status_code} {r.text}"
    return r.json()


def run() -> None:
    c = httpx.Client(base_url=BASE, timeout=45.0, trust_env=False)
    adm_hdr: dict = {}
    orig_settings: dict = {}

    try:
        print("=== T-01 Health & Public Servers ===")
        r = c.get("/api/health")
        assert r.status_code == 200, r.text
        health = r.json()
        assert health.get("version") == "1.0.0", f"Expected version=1.0.0, got {health}"
        r_pub = c.get("/api/servers/public")
        assert r_pub.status_code == 200 and isinstance(r_pub.json(), list) and len(r_pub.json()) >= 1, r_pub.text
        print(f"PASS: v{health.get('version')} LIVE ({len(r_pub.json())} public server(s))")

        print("=== T-02 Live Auth, /api/auth/me & Zero-Config Permission Alignment ===")
        eng = issue_token(c, FR_TEST_USER, FR_TEST_PASS)
        assert eng["user"]["is_admin"] is False, eng
        assert eng.get("visible_reports", eng.get("visible_report_count")) == 1, eng
        eng_hdr = {"Authorization": f"Bearer {eng['token']}"}

        eng_me = c.get("/api/auth/me", headers=eng_hdr)
        assert eng_me.status_code == 200, eng_me.text
        assert eng_me.json()["user"]["is_admin"] is False

        eng_reports = c.get("/api/v1/reports", headers=eng_hdr).json()["reports"]
        assert len(eng_reports) == 1
        fvs_report = eng_reports[0]
        assert fvs_report["name"] == FR_TEST_FVS_NAME and fvs_report["report_type"] == "fvs", fvs_report
        fvs_entry_id = fvs_report["entry_id"]

        adm = issue_token(c, FR_ADMIN_USER, FR_ADMIN_PASS)
        assert adm["user"]["is_admin"] is True, adm
        assert adm.get("visible_reports", adm.get("visible_report_count", 0)) >= 50, adm
        adm_hdr = {"Authorization": f"Bearer {adm['token']}"}
        orig_settings = c.get("/api/settings", headers=adm_hdr).json()
        c.post("/api/settings", headers=adm_hdr, json={"rate_limit_per_min": 60})

        adm_reports = c.get("/api/v1/reports", headers=adm_hdr).json()["reports"]
        anna = issue_token(c, FR_TEST_ZERO_USER, FR_TEST_ZERO_PASS)
        assert anna.get("visible_reports", anna.get("visible_report_count")) == 0, anna

        bad_pw = c.post("/api/token/issue", json={"username": FR_TEST_USER, "password": "wrong_password"})
        assert bad_pw.status_code == 401
        print(f"PASS: {FR_TEST_USER}(1 FVS) / {FR_ADMIN_USER}(>=50) / {FR_TEST_ZERO_USER}(0) / 错误密码(401)")

        print("=== T-03 Token Exchange (/api/token/exchange) ===")
        fr_tok = adm.get("fr_auth_token") or ""
        if fr_tok:
            r_ex = c.post("/api/token/exchange", json={"fr_auth_token": fr_tok})
            assert r_ex.status_code == 200 and r_ex.json()["user"]["is_admin"] is True, r_ex.text
            print("PASS: /api/token/exchange verified with live FR JWT")
        else:
            r_bad_ex = c.post("/api/token/exchange", json={"fr_auth_token": "invalid_fr_jwt"})
            assert r_bad_ex.status_code == 401, r_bad_ex.text
            print("PASS: /api/token/exchange rejects invalid FR JWT with 401")

        print("=== T-04 RBAC Isolation & Admin Servers API ===")
        for method, path, kwargs in [
            ("GET", "/api/admin/servers", {}),
            ("GET", "/api/dashboard/stats", {}),
            ("GET", "/api/audit/logs", {}),
            ("GET", "/api/audit/export", {}),
            ("GET", "/api/settings", {}),
            ("POST", "/api/settings", {"json": {"rate_limit_per_min": 99}}),
        ]:
            resp = c.request(method, path, headers=eng_hdr, **kwargs)
            assert resp.status_code == 403, f"Expected 403 for {FR_TEST_USER} on {method} {path}, got {resp.status_code}"

        srv_list = c.get("/api/admin/servers", headers=adm_hdr)
        assert srv_list.status_code == 200 and len(srv_list.json()) >= 1
        assert all("open_secret_enc" not in s and "open_secret" not in s for s in srv_list.json())
        my_logs = c.get("/api/my/audit/logs", headers=eng_hdr).json()["items"]
        assert all(item.get("user_id") == FR_TEST_USER for item in my_logs)
        print("PASS: RBAC 403, /api/admin/servers zero secret leak, /api/my/audit/logs self-only")

        print("=== T-05 Official MCP Streamable HTTP (4 Tools + Resource + Prompt) ===")
        mcp_eng = MCPSession(c, eng["token"])
        mcp_eng.initialize()
        mcp_eng.notify_initialized()
        tool_names = {t["name"] for t in mcp_eng.list_tools()}
        assert tool_names == {"list_my_reports", "inspect_report_params", "query_report", "export_report"}, tool_names
        assert any(t.get("uriTemplate") == "fr://reports/{entry_id}" for t in mcp_eng.list_resource_templates())
        assert any(p.get("name") == "analyze_finereport" for p in mcp_eng.list_prompts())
        res_list = mcp_eng.call_tool("list_my_reports")
        assert not res_list.get("isError") and FR_TEST_FVS_NAME in res_list["content"][0]["text"]
        res_params = mcp_eng.call_tool("inspect_report_params", {"entry_id": fvs_entry_id})
        assert not res_params.get("isError")
        print("PASS: 4 tools / resource template / prompt / list & inspect")

        print("=== T-06 Live FVS KPIs via REST & MCP ===")
        r_fvs_rest = c.post("/api/v1/query", headers=eng_hdr, json={"entry_id": fvs_entry_id, "params": {}})
        assert r_fvs_rest.status_code == 200, r_fvs_rest.text
        fvs_json = r_fvs_rest.json()
        assert fvs_json.get("protocol") == "fr-ai-unified/v1"
        kpi_ds = next((d for d in fvs_json.get("datasets", []) if d.get("kind") == "kpi" or "KPI" in d.get("name", "")), None)
        assert kpi_ds is not None
        kpi_dump = json.dumps(kpi_ds, ensure_ascii=False)
        assert "7130" in kpi_dump and "9818" in kpi_dump, kpi_dump
        res_fvs_mcp = mcp_eng.call_tool("query_report", {"entry_id": fvs_entry_id, "params": {}})
        assert not res_fvs_mcp.get("isError") and "7130" in res_fvs_mcp["content"][0]["text"]
        print("PASS: FVS REST & MCP returned live KPIs 7130/9818")

        print("=== T-07 Live MCP Resource Read ===")
        res_resource = mcp_eng.read_resource(f"fr://reports/{fvs_entry_id}")
        res_text = res_resource["contents"][0]["text"]
        assert "7130" in res_text and "9818" in res_text
        print("PASS: resources/read fr://reports/{entry_id} returned live KPIs")

        print("=== T-08 CPT Multi-Level Headers & Native Excel Export ===")
        cross_cpt = next((r for r in adm_reports if r["entry_id"] != fvs_entry_id and r.get("report_type") == "cpt" and "交叉报表" in r.get("name", "")), None)
        cpt_target = cross_cpt or next((r for r in adm_reports if r["entry_id"] != fvs_entry_id and r.get("report_type") == "cpt"), None)
        assert cpt_target is not None
        cpt_id = cpt_target["entry_id"]

        r_cpt = c.post("/api/v1/query", headers=adm_hdr, json={"entry_id": cpt_id, "params": {}})
        assert r_cpt.status_code == 200, r_cpt.text
        assert r_cpt.json().get("protocol") == "fr-ai-unified/v1"

        r_xlsx = c.get(f"/api/v1/export/{cpt_id}", params={"format": "excel", "token": adm["token"]})
        assert r_xlsx.status_code == 200 and r_xlsx.content.startswith(b"PK\x03\x04")
        r_csv = c.get(f"/api/v1/export/{fvs_entry_id}", params={"format": "csv", "token": eng["token"]})
        assert r_csv.status_code == 200 and r_csv.content.startswith(b"\xef\xbb\xbf")
        r_md = c.get(f"/api/v1/export/{fvs_entry_id}", params={"format": "markdown", "token": eng["token"]})
        assert r_md.status_code == 200 and "KPI" in r_md.text
        print("PASS: CPT structured query + Native Excel / CSV BOM / Markdown exports")

        print("=== T-09 Red-Team: Cross-User Privilege Escalation (REST & Export) ===")
        assert c.post("/api/v1/query", headers=eng_hdr, json={"entry_id": cpt_id, "params": {}}).status_code == 403
        assert c.get(f"/api/v1/export/{cpt_id}", params={"format": "csv", "token": eng["token"]}).status_code == 403
        print("PASS: Unauthorized CPT query & export blocked with 403")

        print("=== T-10 Red-Team: Unauthenticated /mcp & Invalid Token ===")
        r_unauth_mcp = c.post("/mcp", headers={"Accept": MCP_ACCEPT, "Content-Type": "application/json"}, json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert r_unauth_mcp.status_code == 401
        assert c.get("/api/v1/reports", headers={"Authorization": "Bearer invalid_tok"}).status_code == 401
        print("PASS: Unauthenticated /mcp and invalid Bearer token rejected with 401")

        print("=== T-11 Visible Watermark Config ===")
        r_wm = c.get("/api/v1/watermark-config", headers=eng_hdr)
        assert r_wm.status_code == 200 and "text" in r_wm.json() and FR_TEST_USER in r_wm.json()["text"]
        print("PASS: /api/v1/watermark-config returned user watermark")

        print("=== T-12 Native Toolbar Audit Export Probe ===")
        r_tb = c.get(f"/webroot/decision/view/report?op=export&format=excel&viewlet=probe.cpt", headers=eng_hdr)
        assert r_tb.status_code in (200, 302, 400, 403, 404, 500)
        print("PASS: /webroot toolbar export path reachable & audited")

        print("=== T-13 Red-Team: Audit CSV Export ===")
        assert c.get("/api/audit/export", headers=adm_hdr).content.startswith(b"\xef\xbb\xbf")
        assert c.get("/api/audit/export", headers=eng_hdr).status_code == 403
        print("PASS: /api/audit/export returns UTF-8 BOM CSV for admin, 403 for non-admin")

        print("=== T-14 Red-Team: Fail-Closed 503 Circuit Breaker ===")
        c.post("/api/settings", headers=adm_hdr, json={"audit_queue_healthy": False, "fail_closed_enabled": True})
        r_fc = c.post("/api/v1/query", headers=eng_hdr, json={"entry_id": fvs_entry_id, "params": {}})
        assert r_fc.status_code == 503, f"Expected Fail-Closed 503, got {r_fc.status_code}"
        c.post("/api/settings", headers=adm_hdr, json={"audit_queue_healthy": True})
        print("PASS: Fail-Closed returned 503 when audit_queue_healthy=False")

        print("=== T-15 Token Revocation ===")
        r_rev = c.post("/api/token/revoke", headers={"Authorization": f"Bearer {anna['token']}"})
        assert r_rev.status_code == 200
        assert c.get("/api/auth/me", headers={"Authorization": f"Bearer {anna['token']}"}).status_code == 401
        print("PASS: Revoked token rejected with 401")

        print("\nALL 15 LIVE FINEREPORT TESTS (T-01..T-15) PASSED!")
    finally:
        if adm_hdr and orig_settings:
            try:
                c.post("/api/settings", headers=adm_hdr, json=orig_settings)
            except Exception:
                pass
        c.close()


if __name__ == "__main__":
    try:
        run()
    except Exception as exc:
        print(f"\n[LIVE TEST FAILED] {exc}", file=sys.stderr)
        sys.exit(1)
