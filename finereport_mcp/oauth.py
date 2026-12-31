"""OAuth 2.1 (Authorization Code + PKCE) 服务端，供 WorkBuddy 等桌面 MCP 客户端原生授权登录。

设计要点：
- access_token 直接签发标准网关 Token（frmcp_...），/mcp 现有鉴权、权限、限流、脱敏、审计链路零改动复用。
- 授权码与 refresh_token 只存哈希；授权码明文用网关 cipher 加密保存以支持幂等重定向，不存明文网关 token。
- request_key = sha256(client_id + redirect_uri + state + code_challenge)，防双击/并发重复提交生成多份授权码。
- 回调地址白名单：HTTPS、http loopback(127.0.0.1/localhost/::1)、workbuddy:// 精确 scheme；且必须与注册值逐字一致。
"""
import asyncio
import base64
import hashlib
import html
import json
import secrets
import urllib.parse
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional


from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse


from .crypto import hash_token
from .fr_client import FRAuthError, login_finereport, verify_fr_token
from .pipeline import (
    check_login_bruteforce,
    clear_login_failure,
    db,
    record_login_failure,
)


CODE_TTL_MINUTES = 10
REFRESH_TTL_DAYS = 30
MAX_CLIENTS = 2000


_auth_lock = asyncio.Lock()
_req_locks: Dict[str, asyncio.Lock] = {}


def _get_req_lock(key: str) -> asyncio.Lock:
    if len(_req_locks) > 2000:
        for k in [k for k, v in list(_req_locks.items()) if not v.locked()][:1000]:
            _req_locks.pop(k, None)
    lk = _req_locks.get(key)
    if lk is None:
        lk = asyncio.Lock()
        _req_locks[key] = lk
    return lk


def _base_url(request: Request) -> str:
    settings = db.get_settings()
    configured = str(settings.get("public_base_url") or "").strip().rstrip("/")
    if configured:
        return configured
    fwd_proto = request.headers.get("x-forwarded-proto")
    scheme = (fwd_proto or request.url.scheme or "http").split(",")[0].strip()
    host = request.headers.get("host") or request.url.netloc
    return f"{scheme}://{host}"


def _now_str(dt: Optional[datetime] = None) -> str:
    return (dt or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")


def _valid_redirect_uri(uri: str) -> bool:
    if not uri or "#" in uri or len(uri) > 1024:
        return False
    try:
        p = urllib.parse.urlparse(uri)
    except Exception:
        return False
    if p.username or p.password:
        return False
    scheme = p.scheme.lower()
    if scheme == "https":
        return bool(p.hostname)
    if scheme == "http":
        return p.hostname in ("127.0.0.1", "localhost", "::1")
    if scheme == "workbuddy":
        return uri.startswith("workbuddy://")
    return False


def _build_redirect(uri: str, params: Dict[str, str]) -> str:
    sep = "&" if urllib.parse.urlparse(uri).query else "?"
    return uri + sep + urllib.parse.urlencode(params)


async def _read_params(request: Request) -> Dict[str, str]:
    ctype = (request.headers.get("content-type") or "").lower()
    if "application/json" in ctype:
        try:
            data = await request.json()
            return {k: str(v) for k, v in data.items() if v is not None}
        except Exception:
            return {}
    body = (await request.body()).decode("utf-8", errors="replace")
    qs = urllib.parse.parse_qs(body, keep_blank_values=True)
    return {k: v[0] for k, v in qs.items() if v}


def _oauth_error(desc: str, status: int = 400) -> JSONResponse:
    return JSONResponse({"error": "invalid_request", "error_description": desc}, status_code=status)


def _render_login_page(
    params: Dict[str, str],
    client_name: str,
    error: str = "",
    status_code: int = 200,
) -> HTMLResponse:
    servers = db.list_servers(only_enabled=True, include_secret_status=False)
    opts = []
    for s in servers:
        sel = " selected" if s.get("is_default") else ""
        tag = "（仅 Token）" if (s.get("auth_mode") == "token_only") else ""
        opts.append(f'<option value="{html.escape(s["id"])}"{sel}>{html.escape(s["name"] + tag)}</option>')
    hidden = "".join(
        f'<input type="hidden" name="{k}" value="{html.escape(params.get(k, ""))}">'
        for k in ("client_id", "redirect_uri", "response_type", "state", "code_challenge", "code_challenge_method", "scope")
    )
    err_html = f'<div class="err" role="alert">{html.escape(error)}</div>' if error else ""
    open_tok = " open" if (error and "token" in error.lower()) else ""
    page = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>帆软报表 · AI 访问授权</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f8fafc;padding:24px 16px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;color:#0f172a}}
.card{{width:100%;max-width:400px;background:#fff;border:1px solid #e2e8f0;border-radius:12px;box-shadow:0 4px 16px rgba(15,23,42,.06);padding:28px 28px 24px}}
.badge{{display:inline-block;padding:2px 8px;border-radius:999px;background:#eff6ff;color:#1d4ed8;font-size:12px;font-weight:500;margin-bottom:12px}}
h1{{font-size:20px;font-weight:600;margin:0 0 8px;letter-spacing:-0.01em}}.sub{{font-size:13px;color:#475569;margin-bottom:18px;line-height:1.6}}
label{{display:block;font-size:13px;font-weight:500;margin:12px 0 4px;color:#334155}}input,select{{width:100%;height:38px;padding:0 12px;border:1px solid #cbd5e1;border-radius:6px;font-size:14px;background:#fff;color:#0f172a;outline:none}}
input:focus-visible,select:focus-visible{{border-color:#2563eb;box-shadow:0 0 0 3px rgba(37,99,235,.16)}}input::placeholder{{color:#94a3b8}}
button{{width:100%;margin-top:20px;height:40px;background:#2563eb;color:#fff;border:1px solid #2563eb;border-radius:6px;font-size:14px;font-weight:500;cursor:pointer;transition:background .14s}}
button:hover{{background:#1d4ed8}}button:focus-visible{{outline:2px solid #1d4ed8;outline-offset:2px}}
.err{{margin-top:14px;padding:10px 12px;background:#fef2f2;border:1px solid #fecaca;color:#b91c1c;border-radius:6px;font-size:13px;line-height:1.5}}
.tok-box{{margin-top:12px;padding:10px 12px;border:1px solid #e2e8f0;border-radius:6px;background:#f8fafc}}
.tok-box summary{{font-size:13px;font-weight:500;color:#334155;cursor:pointer}}.tok-hint{{font-size:12px;color:#64748b;margin-top:4px;line-height:1.5}}
.note{{margin-top:16px;font-size:12px;color:#64748b;line-height:1.6}}
</style></head><body>
<div class="card">
  <span class="badge">安全 OAuth 授权</span>
  <h1>授权 AI 助手访问你的帆软报表</h1>
  <div class="sub"><strong>{html.escape(client_name or 'WorkBuddy')}</strong> 正在请求连接帆软数据网关。请使用帆软账号密码登录（或改用 FineReport Token）。凭据仅用于网关向帆软验证，不提供给 AI 对话。</div>
  {err_html}
  <form method="post" action="/oauth/authorize">
    {hidden}
    <label for="oauth-srv">目标帆软服务器</label>
    <select id="oauth-srv" name="server_id">{''.join(opts)}</select>
    <label for="oauth-user">帆软账号</label>
    <input id="oauth-user" type="text" name="username" autocomplete="username" autofocus placeholder="请输入帆软账号">
    <label for="oauth-pwd">帆软密码</label>
    <input id="oauth-pwd" type="password" name="password" autocomplete="current-password" placeholder="请输入帆软密码（填写 Token 时可留空）">
    <details class="tok-box"{open_tok}>
      <summary>使用 FineReport Token 登录（仅 Token 实例必选）</summary>
      <div class="tok-hint">填入有效的帆软 access token 后将优先使用 Token 验证，上方密码可留空。</div>
      <label for="oauth-tok">FineReport Token</label>
      <input id="oauth-tok" type="password" name="fr_token" autocomplete="off" placeholder="粘贴 FineReport access token">
    </details>
    <button type="submit">登录并授权</button>
  </form>
  <div class="note">授权后仅能以你本人的帆软权限查看报表，所有查询与导出均记录审计。授权码 10 分钟内有效。</div>
</div>
</body></html>"""
    return HTMLResponse(page, status_code=status_code)


def _issue_gateway_token(user: Dict[str, Any], server_id: str, fr_token: str) -> Dict[str, Any]:
    settings = db.get_settings()
    ttl_hours = int(settings.get("token_ttl_hours", 168))
    raw_token = f"frmcp_{secrets.token_urlsafe(32)}"
    saved = db.save_token(raw_token, user, server_id=server_id, ttl_hours=ttl_hours, fr_auth_token=fr_token)
    exp_dt = datetime.strptime(saved["expires_at"], "%Y-%m-%d %H:%M:%S")
    expires_in = max(60, int((exp_dt - datetime.now()).total_seconds()))
    return {"access_token": raw_token, "expires_in": expires_in}


def _new_refresh_token(client_id: str, user: Dict[str, Any], fr_token: str, src_token_hash: str = "") -> str:
    raw_rt = f"frmrt_{secrets.token_urlsafe(40)}"
    exp = _now_str(datetime.now() + timedelta(days=REFRESH_TTL_DAYS))
    enc = db.cipher.encrypt_secret(fr_token) if fr_token else ""
    u_payload = dict(user)
    if src_token_hash:
        u_payload["_src_th"] = src_token_hash
    with db._conn() as conn:
        conn.execute(
            "INSERT INTO oauth_refresh(token_hash, client_id, user_json, fr_token_enc, expires_at, revoked) VALUES (?,?,?,?,?,0)",
            (hash_token(raw_rt), client_id, json.dumps(u_payload, ensure_ascii=False), enc, exp),
        )
    return raw_rt


def create_oauth_router() -> APIRouter:
    router = APIRouter(tags=["OAuth"])

    @router.get("/.well-known/oauth-protected-resource")
    @router.get("/.well-known/oauth-protected-resource/mcp")
    async def protected_resource_metadata(request: Request):
        base = _base_url(request)
        return {
            "resource": f"{base}/mcp",
            "authorization_servers": [base],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["mcp"],
        }

    @router.get("/.well-known/oauth-authorization-server")
    @router.get("/.well-known/oauth-authorization-server/mcp")
    async def auth_server_metadata(request: Request):
        base = _base_url(request)
        return {
            "issuer": base,
            "authorization_endpoint": f"{base}/oauth/authorize",
            "token_endpoint": f"{base}/oauth/token",
            "registration_endpoint": f"{base}/oauth/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": ["mcp"],
        }

    @router.post("/oauth/register")
    @router.post("/register")
    async def register_client(request: Request):
        try:
            body = await request.json()
        except Exception:
            return _oauth_error("注册请求必须是 JSON")
        redirect_uris: List[str] = body.get("redirect_uris") or []
        if not isinstance(redirect_uris, list) or not redirect_uris or len(redirect_uris) > 20:
            return _oauth_error("redirect_uris 必须是非空数组")
        bad = [u for u in redirect_uris if not isinstance(u, str) or not _valid_redirect_uri(u)]
        if bad:
            return _oauth_error(f"存在不允许的回调地址（仅允许 HTTPS、本机 loopback 或 workbuddy://）：{bad[0]}", 400)

        sorted_uris = sorted(redirect_uris)
        client_id = None
        with db._conn() as conn:
            rows = conn.execute("SELECT client_id, redirect_uris FROM oauth_clients").fetchall()
            for r in rows:
                try:
                    if sorted(json.loads(r["redirect_uris"])) == sorted_uris:
                        client_id = r["client_id"]
                        break
                except Exception:
                    continue
            if not client_id:
                client_id = f"mcpclient_{secrets.token_urlsafe(24)}"
                conn.execute(
                    "INSERT INTO oauth_clients(client_id, client_name, redirect_uris, created_at) VALUES (?,?,?,?)",
                    (client_id, str(body.get("client_name") or "")[:200], json.dumps(redirect_uris), _now_str()),
                )
                conn.execute(
                    "DELETE FROM oauth_clients WHERE client_id NOT IN (SELECT client_id FROM oauth_clients ORDER BY created_at DESC LIMIT ?)",
                    (MAX_CLIENTS,),
                )

        return JSONResponse({
            "client_id": client_id,
            "client_name": str(body.get("client_name") or "")[:200],
            "redirect_uris": redirect_uris,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        }, status_code=201)

    def _validate_auth_params(p: Dict[str, str]):
        if p.get("response_type") != "code":
            return None, "仅支持 response_type=code"
        cid = p.get("client_id") or ""
        ru = p.get("redirect_uri") or ""
        with db._conn() as conn:
            row = conn.execute("SELECT client_name, redirect_uris FROM oauth_clients WHERE client_id=?", (cid,)).fetchone()
        if not row:
            return None, "client_id 未注册，请重新在 WorkBuddy 中发起连接"
        try:
            registered = json.loads(row["redirect_uris"])
        except Exception:
            registered = []
        if ru not in registered:
            return None, "redirect_uri 与客户端注册值不一致"
        if not p.get("code_challenge"):
            return None, "缺少 PKCE code_challenge"
        if p.get("code_challenge_method") and p.get("code_challenge_method") != "S256":
            return None, "仅支持 code_challenge_method=S256"
        return (cid, ru, row["client_name"]), None

    @router.get("/oauth/authorize")
    async def authorize_page(request: Request):
        p = dict(request.query_params)
        info, err = _validate_auth_params(p)
        if err:
            return HTMLResponse(f"<meta charset='utf-8'><h3>授权请求无效：{html.escape(err)}</h3>", status_code=400)
        return _render_login_page(p, info[2])

    @router.post("/oauth/authorize")
    async def authorize_submit(request: Request):
        p = await _read_params(request)
        info, err = _validate_auth_params(p)
        if err:
            return _oauth_error(err, 400)
        cid, ru, client_name = info
        client_ip = request.client.host if request.client else "127.0.0.1"
        user_agent = request.headers.get("user-agent", "WorkBuddy-OAuth")

        state = p.get("state") or ""

        req_key = hashlib.sha256(f"{cid}\n{ru}\n{state}\n{p.get('code_challenge')}".encode()).hexdigest()

        async with _get_req_lock(req_key):

            with db._conn() as conn:
                exist = conn.execute(
                    "SELECT code_enc, expires_at, used FROM oauth_codes WHERE request_key=? ORDER BY created_at DESC LIMIT 1",
                    (req_key,),
                ).fetchone()
            if exist and not exist["used"] and exist["expires_at"] > _now_str():
                code = db.cipher.decrypt_secret(exist["code_enc"])
                return RedirectResponse(_build_redirect(ru, {"code": code, "state": state}), status_code=302)

            username = (p.get("username") or "").strip()
            password = p.get("password") or ""
            fr_token_input = (p.get("fr_token") or "").strip()
            server_id = (p.get("server_id") or "").strip()
            server = db.get_server(server_id) if server_id else db.get_default_server()
            if not server or not server.get("enabled", True):
                return _render_login_page(p, client_name, "所选帆软服务不可用", status_code=400)
            if fr_token_input:
                username = username or "token_user"
            elif not username or not password:
                msg = "该实例仅支持 FineReport Token 登录，请展开下方 Token 登录框填入 Token" if server.get("auth_mode") == "token_only" else "请输入帆软账号和密码（或填写 FineReport Token）"
                return _render_login_page(p, client_name, msg, status_code=400)

            bf_key = f"{client_ip}:{username.lower()}"
            ok, msg = check_login_bruteforce(bf_key)
            if not ok:
                return _render_login_page(p, client_name, msg, status_code=429)

            try:
                if fr_token_input:
                    verified = await verify_fr_token(server["base_url"], fr_token_input)
                    fr_tok_v = verified["fr_auth_token"]
                    login_res = {
                        "user_id": verified["user_id"],
                        "user_name": verified["user_name"],
                        "fr_auth_token": fr_tok_v,
                    }
                    username = str(verified.get("user_id") or username)
                else:
                    login_res = await login_finereport(
                        fr_base_url=server["base_url"],
                        username=username,
                        password=password,
                        auth_mode=server.get("auth_mode", "auto"),
                    )
            except FRAuthError as exc:
                record_login_failure(bf_key)
                db.write_audit({
                    "server_id": server["id"], "user_id": username, "channel": "OAUTH_AUTH",
                    "action": "login_failed", "target": client_name or server["name"],
                    "client_ip": client_ip, "user_agent": user_agent, "risk_level": "WARN",
                    "detail": f"OAuth 授权页登录失败: {exc}",
                })
                return _render_login_page(p, client_name, f"帆软账号或密码错误：{exc}", status_code=401)
            except Exception as exc:
                return _render_login_page(p, client_name, f"连接帆软服务失败：{exc}", status_code=502)

            clear_login_failure(bf_key)
            from .main import _resolve_roles
            settings = db.get_settings()
            fr_tok = login_res["fr_auth_token"]
            db.save_user_fr_session(
                server["id"], login_res["user_id"],
                fr_auth_token=fr_tok, password=(password if not fr_token_input else ""), username=username,
            )
            role, roles, is_admin, admin_source = await _resolve_roles(
                server["base_url"], fr_tok,
                [username, login_res.get("user_id"), login_res.get("user_name")],
                settings,
            )
            user = {
                "user_id": login_res["user_id"], "user_name": login_res["user_name"], "dept_id": "",
                "roles": roles, "role": role, "is_admin": is_admin, "admin_source": admin_source,
                "server_id": server["id"],
            }

            code = secrets.token_urlsafe(32)
            code_hash = hash_token(code)
            code_enc = db.cipher.encrypt_secret(code)
            exp = _now_str(datetime.now() + timedelta(minutes=CODE_TTL_MINUTES))
            fr_enc = db.cipher.encrypt_secret(fr_tok) if fr_tok else ""
            with db._conn() as conn:

                conn.execute("DELETE FROM oauth_codes WHERE request_key=? OR expires_at < ?", (req_key, _now_str()))
                conn.execute(
                    "INSERT INTO oauth_codes(code_hash, code_enc, request_key, client_id, redirect_uri, code_challenge, user_json, fr_token_enc, expires_at, used, created_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,0,?)",
                    (code_hash, code_enc, req_key, cid, ru, p.get("code_challenge"), json.dumps(user, ensure_ascii=False), fr_enc, exp, _now_str()),
                )
            db.write_audit({
                "server_id": server["id"], "user_id": user["user_id"], "user_name": user["user_name"],
                "channel": "OAUTH_AUTH", "action": "authorize", "target": client_name or server["name"],
                "client_ip": client_ip, "user_agent": user_agent, "risk_level": "NORMAL",
                "detail": f"OAuth 网页授权成功（role={role}, client_id={cid}）",
            })

        return RedirectResponse(_build_redirect(ru, {"code": code, "state": state}), status_code=302)

    @router.post("/oauth/token")
    @router.post("/token")
    async def token_endpoint(request: Request):
        p = await _read_params(request)
        grant = p.get("grant_type") or ""

        if grant == "authorization_code":
            code = p.get("code") or ""
            verifier = p.get("code_verifier") or ""
            cid = p.get("client_id") or ""
            ru = p.get("redirect_uri") or ""
            with db._conn() as conn:
                row = conn.execute("SELECT * FROM oauth_codes WHERE code_hash=?", (hash_token(code),)).fetchone()
                if not row:
                    return JSONResponse({"error": "invalid_grant", "error_description": "授权码不存在"}, status_code=400)
                if row["used"]:
                    return JSONResponse({"error": "invalid_grant", "error_description": "授权码已使用"}, status_code=400)
                if row["expires_at"] < _now_str():
                    return JSONResponse({"error": "invalid_grant", "error_description": "授权码已过期"}, status_code=400)
                if row["client_id"] != cid or row["redirect_uri"] != ru:
                    return JSONResponse({"error": "invalid_grant", "error_description": "client_id 或 redirect_uri 不匹配"}, status_code=400)
                calc = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
                if not secrets.compare_digest(calc, row["code_challenge"]):
                    return JSONResponse({"error": "invalid_grant", "error_description": "PKCE code_verifier 校验失败"}, status_code=400)

                cur = conn.execute("UPDATE oauth_codes SET used=1 WHERE code_hash=? AND used=0", (hash_token(code),))
                if cur.rowcount != 1:
                    return JSONResponse({"error": "invalid_grant", "error_description": "授权码已被并发消费"}, status_code=400)
            user = json.loads(row["user_json"])
            server_id = user.pop("server_id", "") or (db.get_default_server() or {}).get("id", "")
            fr_tok = db.cipher.decrypt_secret(row["fr_token_enc"]) if row["fr_token_enc"] else ""
            issued = _issue_gateway_token(user, server_id, fr_tok)
            rt = _new_refresh_token(cid, user, fr_tok, src_token_hash=hash_token(issued["access_token"]))
            return JSONResponse({
                **issued, "token_type": "Bearer", "expires_in": issued["expires_in"],
                "refresh_token": rt, "scope": "mcp",
            })

        if grant == "refresh_token":
            rt = p.get("refresh_token") or ""
            cid = p.get("client_id") or ""
            with db._conn() as conn:
                row = conn.execute("SELECT * FROM oauth_refresh WHERE token_hash=?", (hash_token(rt),)).fetchone()
                if not row or row["revoked"] or row["expires_at"] < _now_str():
                    return JSONResponse({"error": "invalid_grant", "error_description": "refresh_token 无效或已过期"}, status_code=400)
                if cid and row["client_id"] != cid:
                    return JSONResponse({"error": "invalid_grant", "error_description": "client_id 不匹配"}, status_code=400)
                cur_rt = conn.execute("UPDATE oauth_refresh SET revoked=1 WHERE token_hash=? AND revoked=0", (hash_token(rt),))
                if cur_rt.rowcount != 1:
                    return JSONResponse({"error": "invalid_grant", "error_description": "refresh_token 已被并发使用"}, status_code=400)
            user = json.loads(row["user_json"])
            parent_th = str(user.pop("_src_th", "") or "")
            server_id = user.get("server_id", "") or (db.get_default_server() or {}).get("id", "")
            fr_tok = db.cipher.decrypt_secret(row["fr_token_enc"]) if row["fr_token_enc"] else ""

            if parent_th and await asyncio.to_thread(db.is_token_reauth_required, parent_th):
                return JSONResponse(
                    {"error": "invalid_grant", "error_description": "上游登录态已失效或被顶出，请重新登录授权"},
                    status_code=400,
                )

            try:
                from .pipeline import _is_fr_token_jwt_expired
                if not fr_tok:
                    sess = db.get_user_fr_session(server_id, str(user.get("user_id") or ""))
                    if sess and sess.get("fr_auth_token"):
                        fr_tok = sess["fr_auth_token"]
            except Exception:
                pass

            if not fr_tok or _is_fr_token_jwt_expired(fr_tok):
                return JSONResponse(
                    {"error": "invalid_grant", "error_description": "帆软登录态已过期，请重新登录授权"},
                    status_code=400,
                )

            settings = db.get_settings()
            try:
                from .main import _resolve_roles
                srv = db.get_server(server_id) or {}
                role, roles, is_admin, admin_source = await _resolve_roles(
                    srv.get("base_url") or "", fr_tok,
                    [str(user.get("user_name") or ""), str(user.get("user_id") or "")],
                    settings,
                )
                user.update({"role": role, "roles": roles, "is_admin": is_admin, "admin_source": admin_source})
            except Exception:
                pass
            issued = _issue_gateway_token(user, server_id, fr_tok)
            new_rt = _new_refresh_token(row["client_id"], user, fr_tok, src_token_hash=hash_token(issued["access_token"]))
            return JSONResponse({
                **issued, "token_type": "Bearer", "refresh_token": new_rt, "scope": "mcp",
            })

        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)

    return router
