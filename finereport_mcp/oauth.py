"""OAuth 2.1 (Authorization Code + PKCE S256) 服务端，供 WorkBuddy 等桌面 MCP 客户端原生授权登录。

设计要点：
- access_token 直接签发标准网关 Token（frmcp_...），/mcp 现有鉴权、权限、限流、脱敏、审计链路零改动复用。
- 授权码与 refresh_token 只存哈希；授权码明文用网关 cipher 加密保存以支持幂等重定向，不存明文网关 token。
- 授权确认票据 consent_token 绑定登录态与用户确认（5 分钟 HMAC 签名，jti 作为 request_key 幂等签发）。
- 强制 PKCE S256（code_challenge_method 必须显式为 S256），回调 origin 可配置白名单，防开放重定向。
- 回调地址规则：HTTPS、http loopback(127.0.0.1/localhost/::1)、workbuddy:// 精确 scheme；且必须与注册值逐字一致。
"""
import asyncio
import base64
import hashlib
import html
import json
import re
import secrets
import time
import urllib.parse
import uuid
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple


from fastapi import APIRouter, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse


from .crypto import hash_token
from .fr_client import FRAuthError, login_finereport, verify_fr_token
from .pipeline import (
    _is_fr_token_jwt_expired,
    check_login_bruteforce,
    clear_login_failure,
    db,
    record_login_failure,
)


CODE_TTL_MINUTES = 10
CONSENT_TTL_SECONDS = 300
REFRESH_TTL_DAYS = 30
MAX_CLIENTS = 2000


_auth_lock = asyncio.Lock()
_req_locks: Dict[str, asyncio.Lock] = {}
_VERIFIER_RE = re.compile(r"[A-Za-z0-9._~-]{43,128}")
_CHALLENGE_RE = re.compile(r"[A-Za-z0-9_-]{43,128}")
_REPLAY_GRACE_SECONDS = 30.0
_REG_RATE_LIMIT = 30
_REG_RATE_WINDOW = 60.0
_reg_rate_hits: Dict[str, List[float]] = {}
_SAFE_SCHEME = ("http", "https")
_HOST_SAFE_RE = re.compile(r"[A-Za-z0-9._\-:\[\]]+")


class _RefreshCASConflict(Exception):
    pass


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
    req_scheme = str(request.url.scheme or "http").split(",")[0].strip().lower()
    if req_scheme not in _SAFE_SCHEME:
        req_scheme = "http"
    scheme = (fwd_proto or req_scheme).split(",")[0].strip().lower()
    if scheme not in _SAFE_SCHEME:
        scheme = req_scheme
    host = (request.headers.get("host") or "").strip()
    if not host or not _HOST_SAFE_RE.fullmatch(host):
        candidate = str(request.url.netloc or "").strip()
        host = candidate if candidate and _HOST_SAFE_RE.fullmatch(candidate) else "localhost"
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


def _origin_of(uri: str) -> str:
    try:
        p = urllib.parse.urlparse(str(uri or "").strip())
        if not p.scheme or not p.netloc:
            return ""
        return f"{p.scheme.lower()}://{p.netloc.lower()}".rstrip("/")
    except Exception:
        return ""


def _allowed_redirect_origins() -> Set[str]:
    raw = db.get_settings().get("oauth_allowed_redirect_origins") or []
    out: Set[str] = set()
    if isinstance(raw, list):
        for item in raw:
            s = str(item or "").strip().lower().rstrip("/")
            if s:
                out.add(s)
    return out


def _redirect_origin_allowed(uri: str) -> bool:
    allowed = _allowed_redirect_origins()
    if not allowed:
        return True
    return _origin_of(uri) in allowed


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


def _oauth_error(desc: str, status: int = 400, code: str = "invalid_request") -> JSONResponse:
    return JSONResponse({"error": code, "error_description": desc}, status_code=status)


def _authz_param_error(p: Dict[str, str], ru: str, desc: str, ru_trusted: bool) -> Response:
    if ru_trusted and ru:
        params = {"error": "invalid_request", "error_description": desc}
        if p.get("state"):
            params["state"] = str(p.get("state") or "")
        return RedirectResponse(_build_redirect(ru, params), status_code=302)
    return HTMLResponse(f"<meta charset='utf-8'><h3>授权请求无效：{html.escape(desc)}</h3>", status_code=400)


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
  <div class="note">登录后需确认授权才会签发授权码。授权后仅能以你本人的帆软权限查看报表，所有查询与导出均记录审计。</div>
</div>
</body></html>"""
    return HTMLResponse(page, status_code=status_code, headers={"Cache-Control": "no-store"})


def _render_consent_page(consent_token: str, client_name: str, redirect_uri: str, scope: str) -> HTMLResponse:
    try:
        redirect_host = urllib.parse.urlparse(redirect_uri).netloc.lower() or redirect_uri
    except Exception:
        redirect_host = redirect_uri
    shown_client = client_name or "未命名客户端"
    scope_text = scope or "mcp"
    page = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>帆软报表 · 授权确认</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f8fafc;padding:24px 16px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;color:#0f172a}}
.card{{width:100%;max-width:440px;background:#fff;border:1px solid #e2e8f0;border-radius:12px;box-shadow:0 4px 16px rgba(15,23,42,.06);padding:28px}}
.badge{{display:inline-block;padding:2px 8px;border-radius:999px;background:#eff6ff;color:#1d4ed8;font-size:12px;font-weight:500;margin-bottom:12px}}
h1{{font-size:20px;font-weight:600;margin:0 0 10px}}.sub{{font-size:14px;color:#334155;line-height:1.6;margin-bottom:16px}}
.box{{padding:12px 14px;border:1px solid #cbd5e1;border-radius:8px;background:#f8fafc;font-size:13px;line-height:1.7}}
.host{{font-size:16px;color:#0f172a}}.uri{{color:#64748b;word-break:break-all;font-size:12px}}
.perms{{font-size:14px;color:#1e293b;line-height:1.9;padding-left:20px;margin:14px 0 8px}}
.scope,.note{{font-size:12px;color:#64748b;line-height:1.6}}
.btns{{display:flex;gap:12px;margin-top:20px}}
button{{flex:1;height:40px;border-radius:6px;font-size:14px;font-weight:500;cursor:pointer;border:1px solid transparent}}
.ok{{background:#2563eb;color:#fff;border-color:#2563eb}}.ok:hover{{background:#1d4ed8}}
.no{{background:#fff;color:#334155;border-color:#cbd5e1}}.no:hover{{background:#f1f5f9}}
</style></head><body>
<div class="card">
  <span class="badge">OAuth 授权确认</span>
  <h1>确认授权访问你的帆软报表</h1>
  <div class="sub">应用 <strong>{html.escape(shown_client)}</strong> 正在请求访问权限。<br>注意：该名称来自客户端自报、不可全信，请务必核对下方回调域名。</div>
  <div class="box">
    <div>回调域名：<strong class="host">{html.escape(redirect_host)}</strong></div>
    <div class="uri">完整回调地址：{html.escape(redirect_uri)}</div>
  </div>
  <ul class="perms">
    <li>读取你有权限访问的报表目录</li>
    <li>查询与分析报表数据</li>
    <li>按你的帆软权限导出报表数据</li>
  </ul>
  <div class="scope">权限范围（scope）：{html.escape(scope_text)}</div>
  <div class="note">本确认凭证 5 分钟内有效，点击同意后签发的授权码 10 分钟内有效且仅能使用一次。授权后所有查询与导出均记录审计。</div>
  <form method="post" action="/oauth/consent">
    <input type="hidden" name="consent_token" value="{html.escape(consent_token)}">
    <div class="btns">
      <button type="submit" name="action" value="approve">同意授权</button>
      <button type="submit" name="action" value="deny">拒绝</button>
    </div>
  </form>
</div>
</body></html>"""
    return HTMLResponse(page, status_code=200, headers={"Cache-Control": "no-store"})


def _issue_gateway_token(user: Dict[str, Any], server_id: str, fr_token: str, raw_token: str = "") -> Dict[str, Any]:
    settings = db.get_settings()
    ttl_hours = int(settings.get("token_ttl_hours", 168))
    raw_token = raw_token or f"frmcp_{secrets.token_urlsafe(32)}"
    saved = db.save_token(raw_token, user, server_id=server_id, ttl_hours=ttl_hours, fr_auth_token=fr_token)
    exp_dt = datetime.strptime(saved["expires_at"], "%Y-%m-%d %H:%M:%S")
    expires_in = max(60, int((exp_dt - datetime.now()).total_seconds()))
    return {"access_token": raw_token, "expires_in": expires_in}


def _new_refresh_token(
    client_id: str,
    user: Dict[str, Any],
    fr_token: str,
    src_token_hash: str = "",
    chain_id: str = "",
    conn: Any = None,
) -> str:
    raw_rt = f"frmrt_{secrets.token_urlsafe(40)}"
    exp = _now_str(datetime.now() + timedelta(days=REFRESH_TTL_DAYS))
    enc = db.cipher.encrypt_secret(fr_token) if fr_token else ""
    u_payload = dict(user)
    if src_token_hash:
        u_payload["_src_th"] = src_token_hash
    else:
        u_payload.pop("_src_th", None)
    cid_chain = str(chain_id or "") or uuid.uuid4().hex
    sql = (
        "INSERT INTO oauth_refresh(token_hash, client_id, user_json, fr_token_enc, expires_at, revoked, src_token_hash, chain_id) "
        "VALUES (?,?,?,?,?,0,?,?)"
    )
    params = (
        hash_token(raw_rt), str(client_id or ""), json.dumps(u_payload, ensure_ascii=False),
        enc, exp, str(src_token_hash or ""), cid_chain,
    )
    if conn is not None:
        conn.execute(sql, params)
    else:
        with db._conn() as own_conn:
            own_conn.execute(sql, params)
    return raw_rt


def _replay_window_active(revoked_ts: Any) -> bool:
    try:
        ts = float(revoked_ts or 0.0)
    except Exception:
        return False
    if ts <= 0:
        return False
    return (time.time() - ts) <= _REPLAY_GRACE_SECONDS


def _make_consent_token(cid: str, ru: str, p: Dict[str, str], user: Dict[str, Any], fr_tok: str) -> str:
    usr = {
        "dept_id": str(user.get("dept_id") or ""),
        "roles": list(user.get("roles") or ["user"]),
        "role": str(user.get("role") or "user"),
        "is_admin": bool(user.get("is_admin")),
        "admin_source": str(user.get("admin_source") or ""),
        "server_id": str(user.get("server_id") or ""),
    }
    payload = {
        "k": "oauth_consent",
        "jti": secrets.token_urlsafe(18),
        "client_id": cid,
        "redirect_uri": ru,
        "code_challenge": str(p.get("code_challenge") or ""),
        "state": str(p.get("state") or ""),
        "scope": str(p.get("scope") or "mcp"),
        "user_id": str(user.get("user_id") or ""),
        "user_name": str(user.get("user_name") or ""),
        "usr": usr,
        "fr_enc": db.cipher.encrypt_secret(fr_tok) if fr_tok else "",
    }
    return db.cipher.sign_ticket(payload, ttl_seconds=CONSENT_TTL_SECONDS)


def _user_from_ticket(data: Dict[str, Any]) -> Dict[str, Any]:
    usr = data.get("usr") if isinstance(data.get("usr"), dict) else {}
    return {
        "user_id": str(data.get("user_id") or ""),
        "user_name": str(data.get("user_name") or ""),
        "dept_id": str(usr.get("dept_id") or ""),
        "roles": list(usr.get("roles") or ["user"]),
        "role": str(usr.get("role") or "user"),
        "is_admin": bool(usr.get("is_admin")),
        "admin_source": str(usr.get("admin_source") or ""),
        "server_id": str(usr.get("server_id") or ""),
    }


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
        if not isinstance(body, dict):
            return _oauth_error("注册请求必须是 JSON 对象")
        client_ip = request.client.host if request.client else "unknown"
        now_ts = time.time()
        hits = [t for t in _reg_rate_hits.get(client_ip, []) if now_ts - t < _REG_RATE_WINDOW]
        if len(hits) >= _REG_RATE_LIMIT:
            _reg_rate_hits[client_ip] = hits
            return _oauth_error("注册请求过于频繁，请稍后重试", 429)
        hits.append(now_ts)
        _reg_rate_hits[client_ip] = hits
        if len(_reg_rate_hits) > 5000:
            for ip_key in [k for k, v in list(_reg_rate_hits.items()) if not v or now_ts - v[-1] >= _REG_RATE_WINDOW][:2500]:
                _reg_rate_hits.pop(ip_key, None)
        redirect_uris: List[str] = body.get("redirect_uris") or []
        if not isinstance(redirect_uris, list) or not redirect_uris or len(redirect_uris) > 20:
            return _oauth_error("redirect_uris 必须是非空数组")
        bad = [u for u in redirect_uris if not isinstance(u, str) or not _valid_redirect_uri(u)]
        if bad:
            return _oauth_error(f"存在不允许的回调地址（仅允许 HTTPS、本机 loopback 或 workbuddy://）：{bad[0]}", 400)
        if _allowed_redirect_origins():
            bad_origin = [u for u in redirect_uris if not _redirect_origin_allowed(u)]
            if bad_origin:
                return _oauth_error(f"回调来源不在网关允许的白名单内：{bad_origin[0]}", 400, code="invalid_redirect_uri")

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
                    "DELETE FROM oauth_clients WHERE client_id NOT IN "
                    "(SELECT client_id FROM oauth_clients ORDER BY created_at DESC, rowid DESC LIMIT ?) "
                    "AND client_id NOT IN "
                    "(SELECT DISTINCT client_id FROM oauth_refresh WHERE revoked = 0 AND expires_at > ?)",
                    (MAX_CLIENTS, _now_str()),
                )

        return JSONResponse({
            "client_id": client_id,
            "client_name": str(body.get("client_name") or "")[:200],
            "redirect_uris": redirect_uris,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        }, status_code=201)

    def _validate_auth_params(p: Dict[str, str]) -> Tuple[Optional[Tuple[str, str, str]], Optional[str], bool]:
        cid = p.get("client_id") or ""
        ru = p.get("redirect_uri") or ""
        with db._conn() as conn:
            row = conn.execute("SELECT client_name, redirect_uris FROM oauth_clients WHERE client_id=?", (cid,)).fetchone()
        if not row:
            return None, "client_id 未注册，请重新在 WorkBuddy 中发起连接", False
        try:
            registered = json.loads(row["redirect_uris"])
        except Exception:
            registered = []
        if not isinstance(registered, list) or ru not in registered:
            return None, "redirect_uri 与客户端注册值不一致", False
        if not _valid_redirect_uri(ru):
            return None, "redirect_uri 不合法", False
        if not _redirect_origin_allowed(ru):
            return None, "redirect_uri 来源不在网关允许的回调白名单内", False
        ru_trusted = True
        if p.get("response_type") != "code":
            return None, "仅支持 response_type=code", ru_trusted
        if not (p.get("code_challenge") or "").strip():
            return None, "缺少 PKCE code_challenge", ru_trusted
        if not _CHALLENGE_RE.fullmatch(p.get("code_challenge") or ""):
            return None, "code_challenge 格式不合法（须为 43~128 位 base64url 字符）", ru_trusted
        if p.get("code_challenge_method") != "S256":
            return None, "code_challenge_method 必须为 S256", ru_trusted
        return (cid, ru, row["client_name"]), None, ru_trusted

    @router.get("/oauth/authorize")
    async def authorize_page(request: Request):
        p = dict(request.query_params)
        info, err, ru_trusted = _validate_auth_params(p)
        if err or not info:
            return _authz_param_error(p, p.get("redirect_uri") or "", err or "授权参数无效", ru_trusted)
        cid, ru, client_name = info

        cookie_tok = request.cookies.get("fr_gw_session") or ""
        if cookie_tok:
            sess_info = db.get_token(cookie_tok)
            if (
                sess_info
                and not sess_info.get("revoked")
                and str(sess_info.get("expires_at") or "") >= _now_str()
                and not db.is_token_reauth_required(str(sess_info.get("token_hash") or ""))
            ):
                fr_tok = str(sess_info.get("fr_auth_token") or "")
                if fr_tok and not _is_fr_token_jwt_expired(fr_tok):
                    roles = list(sess_info.get("roles") or ["user"])
                    user = {
                        "user_id": str(sess_info.get("user_id") or ""),
                        "user_name": str(sess_info.get("user_name") or ""),
                        "dept_id": str(sess_info.get("dept_id") or ""),
                        "roles": roles,
                        "role": str(roles[0] if roles else "user"),
                        "is_admin": bool(sess_info.get("is_admin")),
                        "admin_source": str(sess_info.get("admin_source") or ""),
                        "server_id": str(sess_info.get("server_id") or ""),
                    }
                    if user["user_id"]:
                        consent_token = _make_consent_token(cid, ru, p, user, fr_tok)
                        return _render_consent_page(consent_token, client_name, ru, p.get("scope") or "mcp")
        return _render_login_page(p, client_name)

    @router.post("/oauth/authorize")
    async def authorize_submit(request: Request):
        p = await _read_params(request)
        info, err, ru_trusted = _validate_auth_params(p)
        if err or not info:
            return _authz_param_error(p, p.get("redirect_uri") or "", err or "授权参数无效", ru_trusted)
        cid, ru, client_name = info
        client_ip = request.client.host if request.client else "127.0.0.1"
        user_agent = request.headers.get("user-agent", "WorkBuddy-OAuth")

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
        consent_token = _make_consent_token(cid, ru, p, user, fr_tok)
        return _render_consent_page(consent_token, client_name, ru, p.get("scope") or "mcp")

    @router.post("/oauth/consent")
    async def consent_submit(request: Request):
        origin = (request.headers.get("origin") or "").strip()
        if origin:
            try:
                op = urllib.parse.urlparse(origin)
                req_host = (request.headers.get("host") or request.url.netloc or "").lower()
                if not op.netloc or op.netloc.lower() != req_host:
                    return _oauth_error("Origin 与请求 Host 不一致（CSRF 防护）", 403)
            except Exception:
                return _oauth_error("Origin 头不合法", 403)

        p = await _read_params(request)
        consent_token = p.get("consent_token") or ""
        action = p.get("action") or ""
        data = db.cipher.verify_ticket(consent_token) if consent_token else None
        if (
            not data
            or data.get("k") != "oauth_consent"
            or not data.get("jti")
            or not data.get("client_id")
            or not data.get("redirect_uri")
            or not data.get("code_challenge")
            or not data.get("user_id")
        ):
            return HTMLResponse("<meta charset='utf-8'><h3>授权确认凭证无效或已过期，请重新发起授权</h3>", status_code=400)

        cid = str(data.get("client_id") or "")
        ru = str(data.get("redirect_uri") or "")
        state = str(data.get("state") or "")
        with db._conn() as conn:
            crow = conn.execute("SELECT client_name, redirect_uris FROM oauth_clients WHERE client_id=?", (cid,)).fetchone()
        registered = []
        if crow:
            try:
                registered = json.loads(crow["redirect_uris"])
            except Exception:
                registered = []
        if (
            not isinstance(registered, list)
            or ru not in registered
            or not _valid_redirect_uri(ru)
            or not _redirect_origin_allowed(ru)
        ):
            return HTMLResponse("<meta charset='utf-8'><h3>授权回调地址校验失败，请重新发起授权</h3>", status_code=400)

        if action == "deny":
            params = {"error": "access_denied"}
            if state:
                params["state"] = state
            return RedirectResponse(_build_redirect(ru, params), status_code=302)

        if action != "approve":
            return _oauth_error("不支持的 action（仅支持 approve 或 deny）", 400)

        try:
            fr_tok = db.cipher.decrypt_secret(str(data.get("fr_enc") or "")) if data.get("fr_enc") else ""
        except Exception:
            return HTMLResponse("<meta charset='utf-8'><h3>授权凭证解析失败，请重新发起授权</h3>", status_code=400)

        user = _user_from_ticket(data)
        if not user.get("server_id"):
            user["server_id"] = (db.get_default_server() or {}).get("id", "")
        code_challenge = str(data.get("code_challenge") or "")
        scope = str(data.get("scope") or "mcp")
        req_key = hashlib.sha256(f"oauth_consent:{data['jti']}".encode("utf-8")).hexdigest()
        client_ip = request.client.host if request.client else "127.0.0.1"
        user_agent = request.headers.get("user-agent", "WorkBuddy-OAuth")

        code = ""
        created_new = False
        try:
            with db._conn() as conn:
                conn.execute("BEGIN IMMEDIATE")
                exist = conn.execute(
                    "SELECT code_enc, expires_at, used FROM oauth_codes WHERE request_key=? ORDER BY created_at DESC, rowid DESC LIMIT 1",
                    (req_key,),
                ).fetchone()
                if exist and not exist["used"] and exist["expires_at"] > _now_str():
                    try:
                        code = db.cipher.decrypt_secret(exist["code_enc"])
                    except Exception:
                        code = ""
                if not code:
                    code = secrets.token_urlsafe(32)
                    code_hash = hash_token(code)
                    code_enc = db.cipher.encrypt_secret(code)
                    exp = _now_str(datetime.now() + timedelta(minutes=CODE_TTL_MINUTES))
                    fr_enc = db.cipher.encrypt_secret(fr_tok) if fr_tok else ""
                    conn.execute(
                        "INSERT INTO oauth_codes(code_hash, code_enc, request_key, client_id, redirect_uri, code_challenge, user_json, fr_token_enc, expires_at, used, created_at) "
                        "VALUES (?,?,?,?,?,?,?,?,?,0,?)",
                        (code_hash, code_enc, req_key, cid, ru, code_challenge, json.dumps(user, ensure_ascii=False), fr_enc, exp, _now_str()),
                    )
                    created_new = True
                conn.commit()
        except Exception:
            return HTMLResponse("<meta charset='utf-8'><h3>授权码签发失败，请稍后重试</h3>", status_code=500)

        if created_new:
            db.write_audit({
                "server_id": user.get("server_id") or "", "user_id": user["user_id"], "user_name": user.get("user_name") or "",
                "channel": "OAUTH_AUTH", "action": "authorize", "target": crow["client_name"] if crow and crow["client_name"] else "OAuth Client",
                "client_ip": client_ip, "user_agent": user_agent, "risk_level": "NORMAL",
                "detail": f"OAuth 用户确认授权成功（role={user.get('role')}, client_id={cid}, scope={scope}）",
            })

        params = {"code": code}
        if state:
            params["state"] = state
        return RedirectResponse(_build_redirect(ru, params), status_code=302)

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
            if not _VERIFIER_RE.fullmatch(verifier):
                return JSONResponse({"error": "invalid_grant", "error_description": "PKCE code_verifier 格式不合法"}, status_code=400)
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
            server_id = user.get("server_id") or (db.get_default_server() or {}).get("id", "")
            fr_tok = db.cipher.decrypt_secret(row["fr_token_enc"]) if row["fr_token_enc"] else ""
            issued = _issue_gateway_token(user, server_id, fr_tok)
            rt = _new_refresh_token(
                cid, user, fr_tok,
                src_token_hash=hash_token(issued["access_token"]), chain_id=uuid.uuid4().hex,
            )
            return JSONResponse({
                **issued, "token_type": "Bearer", "expires_in": issued["expires_in"],
                "refresh_token": rt, "scope": "mcp",
            })

        if grant == "refresh_token":
            rt = p.get("refresh_token") or ""
            cid = p.get("client_id") or ""
            th = hash_token(rt)
            with db._conn() as conn:
                row = conn.execute("SELECT * FROM oauth_refresh WHERE token_hash=?", (th,)).fetchone()
            if not row:
                return JSONResponse({"error": "invalid_grant", "error_description": "refresh_token 无效或已过期"}, status_code=400)
            row_d = dict(row)

            try:
                user_data = json.loads(row_d.get("user_json") or "{}")
            except Exception:
                user_data = {}
            row_src = str(row_d.get("src_token_hash") or "") or str(user_data.get("_src_th") or "")
            row_chain_id = str(row_d.get("chain_id") or "") or str(row_d.get("token_hash") or th)

            if not cid or cid != row_d["client_id"]:
                with db._conn() as conn:
                    conn.execute(
                        "UPDATE oauth_refresh SET revoked=1, revoked_ts=? WHERE token_hash=? AND revoked=0",
                        (time.time(), th),
                    )
                return JSONResponse({"error": "invalid_grant", "error_description": "client_id 缺失或不匹配"}, status_code=400)

            if row_d["revoked"]:
                if not _replay_window_active(row_d.get("revoked_ts")):
                    await asyncio.to_thread(db.revoke_oauth_chain, row_chain_id, row_src)
                return JSONResponse({"error": "invalid_grant", "error_description": "refresh_token 已吊销或发生重放"}, status_code=400)

            if row_d["expires_at"] < _now_str():
                return JSONResponse({"error": "invalid_grant", "error_description": "refresh_token 已过期"}, status_code=400)

            user = dict(user_data)
            user.pop("_src_th", None)
            parent_th = row_src
            server_id = str(user.get("server_id") or "") or (db.get_default_server() or {}).get("id", "")
            try:
                fr_tok = db.cipher.decrypt_secret(row_d["fr_token_enc"]) if row_d["fr_token_enc"] else ""
            except Exception:
                fr_tok = ""

            if parent_th and await asyncio.to_thread(db.is_token_reauth_required, parent_th):
                return JSONResponse(
                    {"error": "invalid_grant", "error_description": "上游登录态已失效或被顶出，请重新登录授权"},
                    status_code=400,
                )

            if not fr_tok:
                try:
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

            raw_at = f"frmcp_{secrets.token_urlsafe(32)}"
            new_at_hash = hash_token(raw_at)
            try:
                with db._conn() as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    cur_rt = conn.execute(
                        "UPDATE oauth_refresh SET revoked=1, revoked_ts=? WHERE token_hash=? AND revoked=0",
                        (time.time(), th),
                    )
                    if cur_rt.rowcount != 1:
                        raise _RefreshCASConflict()
                    new_rt = _new_refresh_token(
                        row_d["client_id"], user, fr_tok,
                        src_token_hash=new_at_hash, chain_id=row_chain_id, conn=conn,
                    )
                    conn.commit()
            except _RefreshCASConflict:
                with db._conn() as conn:
                    cur_row = conn.execute(
                        "SELECT revoked_ts, chain_id, src_token_hash FROM oauth_refresh WHERE token_hash=?",
                        (th,),
                    ).fetchone()
                cur_d = dict(cur_row) if cur_row else {}
                cur_chain = str(cur_d.get("chain_id") or "") or row_chain_id
                cur_src = str(cur_d.get("src_token_hash") or "") or row_src
                if not _replay_window_active(cur_d.get("revoked_ts")):
                    await asyncio.to_thread(db.revoke_oauth_chain, cur_chain, cur_src)
                return JSONResponse({"error": "invalid_grant", "error_description": "refresh_token 已被并发使用"}, status_code=400)
            except Exception:
                return JSONResponse(
                    {"error": "server_error", "error_description": "刷新令牌轮换失败，请稍后重试"},
                    status_code=500,
                )

            issued = _issue_gateway_token(user, server_id, fr_tok, raw_token=raw_at)
            if parent_th:
                db.revoke_token_by_hash(parent_th)
                db.revoke_refresh_tokens_for_access(parent_th)
            return JSONResponse({
                **issued, "token_type": "Bearer", "refresh_token": new_rt, "scope": "mcp",
            })

        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)

    return router
