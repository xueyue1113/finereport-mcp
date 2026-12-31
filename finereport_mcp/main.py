import asyncio
import csv
import io
import json
import logging
import math
import shutil
import tempfile
import threading
import time
import secrets
import urllib.parse
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field


from . import updater
from .crypto import VIEW_TICKET_TTL_SECONDS, hash_token
from .database import SettingsVersionConflictError, set_audit_context, audit_channel_cn, audit_action_cn, audit_risk_cn, audit_report_name
from .fr_client import (
    FRAuthError,
    _stamp_worksheet_xml,
    build_export_watermark_text,
    detect_fr_admin,
    login_finereport,
    stamp_export_watermark_bytes,
    test_fr_server_connectivity,
    verify_fr_token,
)
from .mcp_server import create_mcp_asgi_app, mcp_server
from .parser import datasets_to_csv_text
from .sanitizer import mask_csv_text, transform_xlsx_bytes
from .pipeline import (
    _get_cb_open_until,
    _run_cpu_thread,
    check_login_bruteforce,
    clear_login_failure,
    db,
    execute_secure_analysis,
    execute_secure_query,
    inspect_report_params_secure,
    list_user_reports_secure,
    prepare_export_excel_stream_secure,
    record_login_failure,
)


STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
PROXY_MAX_RESPONSE_BYTES = 512 * 1024 * 1024
_proxy_client: Optional[httpx.AsyncClient] = None
_logger = logging.getLogger(__name__)
_client_event_lock = threading.Lock()
_client_event_hits: Dict[str, List[float]] = {}
_client_event_tamper_hits: Dict[str, List[float]] = {}


def _strip_sensitive_query_params(query: str, raw_token: str = "") -> str:
    if not query:
        return ""
    gw_tok = (raw_token or "").strip()
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
    kept = [
        (k, v)
        for k, v in pairs
        if not (k.lower() == "token" and (v.startswith("frmcp_") or (gw_tok and v == gw_tok)))
    ]
    return urllib.parse.urlencode(kept)


def _norm_authority(value: str) -> str:
    v = (value or "").strip().lower()
    for suffix in (":80", ":443"):
        if v.endswith(suffix):
            return v[: -len(suffix)]
    return v


def _proxy_csrf_error(request: Request) -> Optional[Response]:
    method = request.method.upper()
    if method in ("GET", "HEAD", "OPTIONS"):
        return None
    expected_auths = set()
    req_auth = _norm_authority(request.headers.get("host") or "")
    if req_auth:
        expected_auths.add(req_auth)
    client_host = (request.client.host if request.client else "") or ""
    if client_host == "::1" or client_host.startswith("127."):
        xfh = (request.headers.get("x-forwarded-host") or "").split(",", 1)[0].strip()
        xfh_auth = _norm_authority(xfh)
        if xfh_auth:
            expected_auths.add(xfh_auth)
    origin = (request.headers.get("origin") or "").strip()
    if origin and origin.lower() != "null":
        scheme_ok = False
        try:
            parts = urllib.parse.urlsplit(origin)
            origin_auth = _norm_authority(parts.netloc)
            scheme_ok = parts.scheme.lower() in ("http", "https")
        except Exception:
            origin_auth = ""
        if not origin_auth or not expected_auths or not scheme_ok or origin_auth not in expected_auths:
            return Response(content="跨站请求校验失败：Origin 与网关来源不一致", status_code=403, media_type="text/plain; charset=utf-8")
        return None
    sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch_site == "cross-site":
        return Response(content="跨站请求校验失败：Sec-Fetch-Site 为 cross-site", status_code=403, media_type="text/plain; charset=utf-8")
    return None


def _admin_csrf_error(request: Request) -> Optional[Response]:
    """管理接口 CSRF 校验：与网页代理共用 Origin / Sec-Fetch-Site 判定，非浏览器客户端直接放行。"""
    return _proxy_csrf_error(request)


def _rest_channel(request: Request, portal_channel: str) -> str:
    if request.headers.get("x-fr-client", "").strip().lower() == "portal":
        return portal_channel
    return "REST"


async def _audit_retention_loop() -> None:
    try:
        await asyncio.sleep(15)
        while True:
            try:
                deleted = await asyncio.to_thread(db.cleanup_old_audit_logs)
                if deleted and deleted > 0:
                    _logger.info("Audit retention cleanup removed %s old records", deleted)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                _logger.warning("Audit retention cleanup failed: %s", exc)
            await asyncio.sleep(3600)
    except asyncio.CancelledError:
        raise


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global _proxy_client
    from .fr_client import _get_shared_ssl_context
    await asyncio.to_thread(_get_shared_ssl_context)
    _proxy_client = httpx.AsyncClient(
        timeout=60.0,
        follow_redirects=False,
        verify=_get_shared_ssl_context(),
        trust_env=False,
    )
    ret_task = asyncio.create_task(_audit_retention_loop())
    try:
        async with mcp_server.session_manager.run():
            yield
    finally:
        ret_task.cancel()
        try:
            await ret_task
        except asyncio.CancelledError:
            pass
        if _proxy_client is not None:
            await _proxy_client.aclose()
            _proxy_client = None
        from .fr_client import aclose_shared_fr_clients
        await aclose_shared_fr_clients()


app = FastAPI(
    title="FineReport MCP Gateway",
    version=updater.APP_VERSION,
    lifespan=lifespan,
)


class _MCPNoSlashMiddleware:
    """Allow Streamable HTTP MCP clients hitting /mcp without trailing slash."""

    def __init__(self, asgi_app):
        self.asgi_app = asgi_app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope.get("path") == "/mcp":
            scope = dict(scope)
            scope["path"] = "/mcp/"
        await self.asgi_app(scope, receive, send)


app.add_middleware(_MCPNoSlashMiddleware)
app.mount("/mcp", create_mcp_asgi_app())


from .oauth import create_oauth_router
app.include_router(create_oauth_router())
if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def _extract_raw_token(
    request: Request,
    authorization: Optional[str] = None,
    query_token: Optional[str] = None,
) -> Optional[str]:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization.split(" ", 1)[1].strip()
    if query_token:
        return query_token.strip()
    ck = request.cookies.get("fr_gw_session")
    if ck:
        return ck.strip()
    return None


def _require_token(
    request: Request,
    authorization: Optional[str] = None,
    query_token: Optional[str] = None,
) -> Dict[str, Any]:
    raw = _extract_raw_token(request, authorization, query_token)
    if not raw:
        raise HTTPException(status_code=401, detail="未登录或缺少 Bearer Token")
    info = db.get_token(raw)
    if not info or info["revoked"]:
        raise HTTPException(status_code=401, detail="Token 无效或已吊销")
    if datetime.now().strftime("%Y-%m-%d %H:%M:%S") > info["expires_at"]:
        raise HTTPException(status_code=401, detail="Token 已过期，请重新登录")
    if db.is_token_reauth_required(info.get("token_hash") or ""):
        raise HTTPException(status_code=401, detail="登录态已失效或需重新登录，请重新登录网关")

    set_audit_context(prefix=info.get("token_prefix") or "")
    return info


def _token_remaining_seconds(expires_at: Any, fallback_seconds: int = 3600) -> int:
    try:
        ts = datetime.strptime(str(expires_at or ""), "%Y-%m-%d %H:%M:%S").timestamp()
        return max(60, int(ts - time.time()))
    except Exception:
        return max(60, int(fallback_seconds))


def _view_login_hint_response(title: str, detail: str) -> Response:
    """原生查看链接失效时的引导页：说明原因并给出重新登录 MCP 网关的入口。"""
    html = (
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>请重新登录 MCP 网关</title>"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<style>body{font-family:-apple-system,'Microsoft YaHei',sans-serif;max-width:600px;margin:80px auto;padding:0 20px;color:#1f2937;line-height:1.7}"
        "h2{font-size:20px;margin:0 0 10px}a.btn{display:inline-block;margin-top:18px;padding:9px 20px;background:#2563eb;color:#fff;border-radius:6px;text-decoration:none}"
        "</style></head><body>"
        f"<h2>{title}</h2><p>{detail}</p>"
        "<a class=\"btn\" href=\"/\">去登录 MCP 网关</a>"
        "</body></html>"
    )
    return Response(content=html, status_code=401, media_type="text/html; charset=utf-8")


def _resolve_view_ticket_identity(ticket: str) -> Optional[Dict[str, Any]]:
    """校验原生报表查看票据（k=view），返回签发凭证对应的 token 信息；无效/过期/已吊销返回 None。"""
    payload = db.cipher.verify_ticket(ticket or "")
    if not payload or str(payload.get("k") or "") != "view":
        return None
    t_hash = str(payload.get("h") or "")
    if not t_hash:
        return None
    info = db.get_token_by_hash(t_hash)
    if not info or info.get("revoked") or db.is_token_reauth_required(t_hash):
        return None
    if datetime.now().strftime("%Y-%m-%d %H:%M:%S") > str(info.get("expires_at") or ""):
        return None
    set_audit_context(prefix=info.get("token_prefix") or "")
    return info


def _require_download_ticket(
    ticket: str,
    entry_id: str,
    fmt: str,
    raw_params: Dict[str, Any],
) -> Dict[str, Any]:
    """校验导出链接的短期下载 ticket：签名与有效期、绑定报表/格式/参数、签发凭证仍有效。"""
    payload = db.cipher.verify_ticket(ticket)
    if not payload:
        raise HTTPException(status_code=401, detail="下载链接无效或已过期，请重新向 AI 助手申请导出链接")
    if str(payload.get("e") or "") != str(entry_id) or str(payload.get("f") or "") != str(fmt):
        raise HTTPException(status_code=403, detail="下载链接与所请求的报表或格式不匹配")
    if (payload.get("p") or {}) != (raw_params or {}):
        raise HTTPException(status_code=403, detail="下载链接与所请求的查询参数不匹配")
    t_hash = str(payload.get("h") or "")
    info = db.get_token_by_hash(t_hash) if t_hash else None
    if not info or info.get("revoked") or (t_hash and db.is_token_reauth_required(t_hash)):
        raise HTTPException(status_code=401, detail="签发该链接的登录凭证已失效，请重新申请导出链接")
    if datetime.now().strftime("%Y-%m-%d %H:%M:%S") > str(info.get("expires_at") or ""):
        raise HTTPException(status_code=401, detail="签发该链接的登录凭证已过期，请重新申请导出链接")
    set_audit_context(prefix=info.get("token_prefix") or "")
    return info


def _require_admin(
    request: Request,
    authorization: Optional[str] = None,
    query_token: Optional[str] = None,
) -> Dict[str, Any]:
    info = _require_token(request, authorization, query_token)
    if not info.get("is_admin"):
        raise HTTPException(status_code=403, detail="需要管理员权限")
    return info


def _can_access_audit(info: Dict[str, Any]) -> bool:
    roles = info.get("roles") or []
    return bool(info.get("is_admin") or ("auditor" in roles))


def _require_audit_access(
    request: Request,
    authorization: Optional[str] = None,
    query_token: Optional[str] = None,
) -> Dict[str, Any]:
    """审计工作台 / MCP 监控 / 审计导出 的准入：全局管理员 或 审计员（次级管理员）。

    注意：系统设置、服务器增删仍走 _require_admin，审计员碰不到。
    """
    info = _require_token(request, authorization, query_token)
    if not _can_access_audit(info):
        raise HTTPException(status_code=403, detail="需要管理员或审计员权限")
    return info


def _pick_server(server_id: Optional[str]) -> Dict[str, Any]:
    if server_id:
        srv = db.get_server(server_id.strip())
        if not srv:
            raise HTTPException(status_code=404, detail=f"未找到指定的 FineReport 服务: {server_id}")
    else:
        srv = db.get_default_server()
        if not srv:
            raise HTTPException(status_code=503, detail="当前没有可用的 FineReport 服务")
    if not srv.get("enabled", True):
        raise HTTPException(status_code=503, detail=f"FineReport 服务【{srv.get('name')}】已禁用")
    return srv


async def _resolve_roles(
    fr_base_url: str,
    fr_auth_token: str,
    candidate_names: List[str],
    settings: Dict[str, Any],
) -> tuple[str, List[str], bool, str]:
    """解析三级角色：返回 (role, roles列表, is_admin, admin_source)。

    role: 'admin' 全局管理员 | 'auditor' 审计员(对应帆软次级管理员) | 'user' 普通用户

    身份匹配同时比对登录输入名与帆软 JWT 解析出的 user_id / user_name，避免因
    sub 字段是内部 ID 而非账号名导致名单失效。
    """
    def _norm_set(raw: Any) -> set:
        return {str(x).strip().lower() for x in (raw or []) if str(x).strip()}

    admins = _norm_set(settings.get("admin_users"))
    auditors = _norm_set(settings.get("auditor_users"))
    candidates = {str(c).strip().lower() for c in (candidate_names or []) if str(c or "").strip()}

    in_admin = bool(candidates & admins)
    in_auditor = bool(candidates & auditors)
    is_fr_super = False
    if settings.get("sync_fr_admin", False):
        is_fr_super = await detect_fr_admin(
            fr_base_url, fr_auth_token, settings.get("fr_admin_probe_paths") or []
        )

    if in_admin or is_fr_super:
        sources = []
        if is_fr_super:
            sources.append("fr_admin")
        if in_admin:
            sources.append("config")
        return "admin", ["admin"], True, "+".join(sources)

    if in_auditor:

        return "auditor", ["auditor"], False, "auditor_config"

    return "user", ["user"], False, ""


def _issue_session_response(
    raw_token: str,
    user: Dict[str, Any],
    server: Dict[str, Any],
    ttl_hours: int,
    saved_meta: Dict[str, Any],
    extra: Optional[Dict[str, Any]] = None,
) -> JSONResponse:
    body: Dict[str, Any] = {
        "token": raw_token,
        "token_prefix": saved_meta["token_prefix"],
        "server_id": server["id"],
        "server_name": server["name"],
        "user": user,
        "expires_at": saved_meta["expires_at"],
    }
    if extra:
        body.update(extra)
    resp = JSONResponse(content=body)
    resp.set_cookie(
        key="fr_gw_session",
        value=raw_token,
        httponly=True,
        samesite="lax",
        max_age=max(3600, ttl_hours * 3600),
        path="/",
    )
    return resp


@app.get("/", include_in_schema=False)
async def serve_index():
    index_path = STATIC_DIR / "index.html"
    if index_path.is_file():
        return FileResponse(str(index_path))
    return JSONResponse({"service": "finereport-mcp", "status": "ok", "version": updater.get_current_version()})


@app.get("/api/health", tags=["System"])
async def health_check():
    return {
        "status": "ok",
        "service": "finereport-mcp",
        "version": updater.get_current_version(),
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


@app.get("/api/servers/public", tags=["Servers"])
async def list_public_servers():
    servers = db.list_servers(only_enabled=True, include_secret_status=False)
    return [
        {
            "id": s["id"],
            "name": s["name"],
            "auth_mode": s["auth_mode"],
            "is_default": s["is_default"],
        }
        for s in servers
    ]


class TokenIssueReq(BaseModel):
    username: str
    password: str
    server_id: Optional[str] = None


class TokenExchangeReq(BaseModel):
    fr_auth_token: str
    server_id: Optional[str] = None


@app.post("/api/token/issue", tags=["Auth"])
async def issue_token(req: TokenIssueReq, request: Request):
    client_ip = request.client.host if request.client else "127.0.0.1"
    user_agent = request.headers.get("user-agent", "")
    bf_key = f"{client_ip}:{req.username.strip().lower()}"
    ok, msg = check_login_bruteforce(bf_key)
    if not ok:
        raise HTTPException(status_code=429, detail=msg)

    server = _pick_server(req.server_id)
    try:
        login_res = await login_finereport(
            fr_base_url=server["base_url"],
            username=req.username.strip(),
            password=req.password,
            auth_mode=server.get("auth_mode", "auto"),
        )
    except FRAuthError as exc:
        record_login_failure(bf_key)
        await asyncio.to_thread(db.write_audit, {
            "server_id": server["id"],
            "user_id": req.username.strip(),
            "channel": "AUTH",
            "action": "login_failed",
            "target": server["name"],
            "client_ip": client_ip,
            "user_agent": user_agent,
            "risk_level": "WARN",
            "detail": str(exc),
        })
        raise HTTPException(status_code=401, detail=str(exc))
    except Exception as exc:
        _logger.warning("FineReport login failed (%s): %s", type(exc).__name__, exc)
        raise HTTPException(status_code=502, detail="连接 FineReport 登录失败，请稍后重试")

    clear_login_failure(bf_key)
    settings = db.get_settings()
    ttl_hours = int(settings.get("token_ttl_hours", 168))
    fr_tok = login_res["fr_auth_token"]
    db.save_user_fr_session(
        server["id"], login_res["user_id"],
        fr_auth_token=fr_tok, password=req.password, username=req.username.strip(),
    )
    role, roles, is_admin, admin_source = await _resolve_roles(
        server["base_url"],
        fr_tok,
        [req.username, login_res.get("user_id"), login_res.get("user_name")],
        settings,
    )

    user = {
        "user_id": login_res["user_id"],
        "user_name": login_res["user_name"],
        "dept_id": "",
        "roles": roles,
        "role": role,
        "is_admin": is_admin,
        "admin_source": admin_source,
    }
    raw_token = f"frmcp_{secrets.token_urlsafe(32)}"
    saved = db.save_token(raw_token, user, server_id=server["id"], ttl_hours=ttl_hours, fr_auth_token=fr_tok)
    await asyncio.to_thread(db.write_audit, {
        "server_id": server["id"],
        "user_id": user["user_id"],
        "user_name": user["user_name"],
        "channel": "AUTH",
        "action": "login",
        "target": server["name"],
        "client_ip": client_ip,
        "user_agent": user_agent,
        "risk_level": "NORMAL",
        "detail": f"账号登录成功（auth_mode={server.get('auth_mode')}, role={role}, source={admin_source or 'none'}）",
    })
    return _issue_session_response(raw_token, user, server, ttl_hours, saved)


@app.post("/api/token/exchange", tags=["Auth"])
async def exchange_token(req: TokenExchangeReq, request: Request):
    client_ip = request.client.host if request.client else "127.0.0.1"
    user_agent = request.headers.get("user-agent", "")
    server = _pick_server(req.server_id)

    try:
        verified = await verify_fr_token(server["base_url"], req.fr_auth_token)
    except FRAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc))
    except Exception as exc:
        _logger.warning("FineReport token verification failed (%s): %s", type(exc).__name__, exc)
        raise HTTPException(status_code=502, detail="验证 FineReport Token 失败，请稍后重试")

    settings = db.get_settings()
    ttl_hours = int(settings.get("token_ttl_hours", 168))
    fr_tok = verified["fr_auth_token"]
    db.save_user_fr_session(
        server["id"], verified["user_id"], fr_auth_token=fr_tok, username=str(verified.get("user_id") or ""),
    )
    role, roles, is_admin, admin_source = await _resolve_roles(
        server["base_url"],
        fr_tok,
        [verified.get("user_id"), verified.get("user_name")],
        settings,
    )
    user = {
        "user_id": verified["user_id"],
        "user_name": verified["user_name"],
        "dept_id": "",
        "roles": roles,
        "role": role,
        "is_admin": is_admin,
        "admin_source": admin_source,
    }
    raw_token = f"frmcp_{secrets.token_urlsafe(32)}"
    saved = db.save_token(raw_token, user, server_id=server["id"], ttl_hours=ttl_hours, fr_auth_token=fr_tok)
    await asyncio.to_thread(db.write_audit, {
        "server_id": server["id"],
        "user_id": user["user_id"],
        "user_name": user["user_name"],
        "channel": "AUTH",
        "action": "token_exchange",
        "target": server["name"],
        "client_ip": client_ip,
        "user_agent": user_agent,
        "risk_level": "NORMAL",
        "detail": f"Token 交换登录成功（可见报表 {len(verified.get('reports') or [])} 张, admin={is_admin}）",
    })
    return _issue_session_response(
        raw_token,
        user,
        server,
        ttl_hours,
        saved,
        extra={"visible_reports": len(verified.get("reports") or [])},
    )


@app.post("/api/token/revoke", tags=["Auth"])
async def revoke_token(request: Request, authorization: Optional[str] = Header(None)):
    csrf_err = _admin_csrf_error(request)
    if csrf_err is not None:
        return csrf_err
    raw = _extract_raw_token(request, authorization)
    revoked = db.revoke_token(raw) if raw else False
    revoked_refresh = db.revoke_refresh_tokens_for_access(hash_token(raw)) if raw else 0
    resp = JSONResponse({"revoked": revoked, "revoked_refresh": int(revoked_refresh or 0)})
    resp.delete_cookie("fr_gw_session", path="/")
    resp.delete_cookie("fr_gw_view", path="/")
    return resp


@app.get("/api/auth/me", tags=["Auth"])
async def auth_me(request: Request, authorization: Optional[str] = Header(None)):
    info = _require_token(request, authorization)
    server = db.get_server(info.get("server_id") or "")
    resp = JSONResponse({
        "user_id": info["user_id"],
        "user_name": info["user_name"],
        "dept_id": info.get("dept_id", ""),
        "roles": info.get("roles", []),
        "role": "admin" if info.get("is_admin") else ("auditor" if "auditor" in (info.get("roles") or []) else "user"),
        "is_admin": info.get("is_admin", False),
        "admin_source": info.get("admin_source", ""),
        "server_id": info.get("server_id", ""),
        "server_name": server["name"] if server else "",
        "expires_at": info["expires_at"],
    })
    raw_token = _extract_raw_token(request, authorization)
    if raw_token:
        resp.set_cookie(
            key="fr_gw_session",
            value=raw_token,
            httponly=True,
            samesite="lax",
            max_age=_token_remaining_seconds(info.get("expires_at")),
            path="/",
        )
    return resp


@app.get("/api/my/audit/logs", tags=["Auth"])
async def my_audit_logs(
    request: Request,
    limit: int = 100,
    keyword: str = "",
    result_status: str = "",
    authorization: Optional[str] = Header(None),
):
    info = _require_token(request, authorization)
    return await asyncio.to_thread(
        db.query_user_audit_logs,
        info["user_id"], min(max(1, limit), 500), keyword, result_status,
    )


@app.get("/api/v1/watermark-config", tags=["Portal"])
async def get_watermark_config(request: Request, authorization: Optional[str] = Header(None)):
    info = _require_token(request, authorization)
    settings = db.get_settings()
    client_ip = request.client.host if request.client else "127.0.0.1"
    default_tpl = "{user_name} ({user_id}) · {time} · {client_ip}"
    tpl = str(settings.get("visible_watermark_template") or default_tpl)
    fmt_kwargs = {
        "user_name": info.get("user_name", ""),
        "user_id": info.get("user_id", ""),
        "time": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "client_ip": client_ip,
    }
    try:
        text = tpl.format(**fmt_kwargs)
    except (KeyError, ValueError, IndexError):
        text = default_tpl.format(**fmt_kwargs)
    return {
        "enabled": bool(settings.get("visible_watermark_enabled", True)),
        "opacity": float(settings.get("visible_watermark_opacity", 0.08)),
        "text": text,
        "client_behavior_audit_enabled": bool(settings.get("client_behavior_audit_enabled", True)),
    }


class ClientEventReq(BaseModel):
    event_type: str
    target: str = ""
    report_name: str = ""
    source: str = "portal"
    meta: Dict[str, Any] = Field(default_factory=dict)


@app.post("/api/v1/audit/client-event", tags=["Portal"])
async def record_client_event(
    req: ClientEventReq,
    request: Request,
    authorization: Optional[str] = Header(None),
):
    info = _require_token(request, authorization)
    settings = db.get_settings()
    if not settings.get("client_behavior_audit_enabled", True):
        return {"recorded": False, "reason": "disabled"}

    evt = (req.event_type or "").strip().lower()
    uid = str(info.get("user_id") or "")
    now_ts = time.time()
    cutoff = now_ts - 60.0
    with _client_event_lock:
        recent = [t for t in _client_event_hits.get(uid, []) if t > cutoff]
        if len(recent) >= 60:
            _client_event_hits[uid] = recent
            raise HTTPException(status_code=429, detail="客户端事件上报过于频繁，请稍后再试")
        if evt == "watermark_tamper":
            tamper_recent = [t for t in _client_event_tamper_hits.get(uid, []) if t > cutoff]
            if len(tamper_recent) >= 10:
                _client_event_tamper_hits[uid] = tamper_recent
                raise HTTPException(status_code=429, detail="水印异常上报过于频繁，请稍后再试")
            tamper_recent.append(now_ts)
            _client_event_tamper_hits[uid] = tamper_recent
        recent.append(now_ts)
        _client_event_hits[uid] = recent
        if len(_client_event_hits) > 10000:
            stale_uids = [k for k, ts_list in _client_event_hits.items() if not ts_list or ts_list[-1] <= cutoff]
            for k in stale_uids[:5000]:
                _client_event_hits.pop(k, None)
                _client_event_tamper_hits.pop(k, None)

    raw_meta = req.meta if isinstance(req.meta, dict) else {}
    forbidden_keys = {"text", "content", "clipboard", "raw"}
    safe_meta: Dict[str, Any] = {}
    for k, v in raw_meta.items():
        if len(safe_meta) >= 10:
            break
        key = str(k).strip()
        if not key or key.lower() in forbidden_keys:
            continue
        if isinstance(v, float) and not math.isfinite(v):
            continue
        if isinstance(v, (int, float, bool)) or v is None:
            safe_meta[key] = v
        elif isinstance(v, str):
            safe_meta[key] = v[:120]

    report_name = (req.report_name or "").strip()[:80]
    report_suffix = f" [{report_name}]" if report_name else ""
    latency_ms = 0

    if evt == "watermark_tamper":
        action, risk_level = "watermark_tamper", "HIGH"
        detail = f"检测到页面水印被篡改/隐藏（已自动恢复）{report_suffix}"
    elif evt == "copy":
        action, risk_level = "copy", "WARN"
        char_count = safe_meta.get("char_count", 0)
        src_label = (req.source or "portal").strip()[:40]
        detail = f"页面复制数据（约 {char_count} 字，来源: {src_label}）{report_suffix}"
    elif evt == "browser_print":
        action, risk_level = "browser_print", "WARN"
        shortcut_or_event = safe_meta.get("shortcut") or safe_meta.get("trigger") or "browser_print"
        detail = f"触发浏览器打印（{shortcut_or_event}）{report_suffix}"
    elif evt == "screenshot_suspect":
        action, risk_level = "screenshot_suspect", "WARN"
        shortcut = safe_meta.get("shortcut") or "unknown"
        detail = f"疑似截屏快捷键触发（{shortcut}，仅浏览器可感知按键）{report_suffix}"
    elif evt == "devtools_shortcut":
        action, risk_level = "devtools_shortcut", "WARN"
        shortcut = safe_meta.get("shortcut") or "devtools"
        detail = f"触发开发者工具/审查快捷键（{shortcut}）{report_suffix}"
    elif evt == "dwell":
        action, risk_level = "report_dwell", "NORMAL"
        try:
            raw_duration = float(safe_meta.get("duration_sec", 0))
            duration_sec = max(0, min(3600, int(raw_duration))) if math.isfinite(raw_duration) else 0
        except (TypeError, ValueError, OverflowError):
            duration_sec = 0
        latency_ms = duration_sec * 1000
        detail = f"报表页面停留 {duration_sec} 秒{report_suffix}"
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported client event_type: {evt}")

    try:
        await asyncio.to_thread(db.write_audit, {
            "server_id": info.get("server_id", ""),
            "user_id": info["user_id"],
            "user_name": info.get("user_name", ""),
            "dept_id": info.get("dept_id", ""),
            "channel": "WEB_ACTION",
            "action": action,
            "target": (req.target or req.report_name or "portal")[:120],
            "clicked_element": (req.source or "portal")[:40],
            "raw_params": safe_meta,
            "row_count": 0,
            "latency_ms": latency_ms,
            "client_ip": request.client.host if request.client else "127.0.0.1",
            "user_agent": request.headers.get("user-agent", "Browser"),
            "risk_level": risk_level,
            "detail": detail,
        })
    except RuntimeError:
        return {"recorded": False, "reason": "audit_unavailable"}

    return {"recorded": True, "action": action, "risk_level": risk_level}


@app.get("/api/v1/reports", tags=["Reports"])
async def list_reports_rest(
    request: Request,
    keyword: str = "",
    report_type: str = "",
    force_refresh: bool = False,
    authorization: Optional[str] = Header(None),
    user_agent: str = Header("REST"),
):
    info = _require_token(request, authorization)
    client_ip = request.client.host if request.client else "127.0.0.1"
    reports = await list_user_reports_secure(
        token_info=info,
        keyword=keyword,
        report_type=report_type,
        channel=_rest_channel(request, "WEB_VIEW"),
        client_ip=client_ip,
        user_agent=user_agent,
        force_refresh=force_refresh,
    )
    return {"count": len(reports), "reports": reports}


@app.get("/api/v1/reports/{entry_id}/params", tags=["Reports"])
async def inspect_params_rest(
    entry_id: str,
    request: Request,
    authorization: Optional[str] = Header(None),
    user_agent: str = Header("REST"),
):
    info = _require_token(request, authorization)
    client_ip = request.client.host if request.client else "127.0.0.1"
    return await inspect_report_params_secure(
        token_info=info,
        entry_id=entry_id,
        channel=_rest_channel(request, "WEB_VIEW"),
        client_ip=client_ip,
        user_agent=user_agent,
    )


class QueryReq(BaseModel):
    entry_id: str
    params: Dict[str, Any] = Field(default_factory=dict)


class AnalyzeReportReq(BaseModel):
    params: Dict[str, Any] = Field(default_factory=dict)
    filters: Optional[List[Dict[str, Any]]] = None
    group_by: Optional[List[str]] = None
    metrics: Optional[Any] = None
    sort_by: str = ""
    sort_order: str = "desc"
    limit: int = 50
    offset: int = 0
    dataset_index: int = 0
    include_total_rows: bool = False


@app.post("/api/v1/reports/{entry_id}/analyze", tags=["Reports"])
async def analyze_report_rest(
    entry_id: str,
    req: AnalyzeReportReq,
    request: Request,
    authorization: Optional[str] = Header(None),
    user_agent: str = Header("REST"),
):
    info = _require_token(request, authorization)
    client_ip = request.client.host if request.client else "127.0.0.1"
    return await execute_secure_analysis(
        token_info=info,
        entry_id=entry_id,
        raw_params=req.params,
        filters=req.filters,
        group_by=req.group_by,
        metrics=req.metrics,
        sort_by=req.sort_by,
        sort_order=req.sort_order,
        limit=req.limit,
        offset=req.offset,
        dataset_index=req.dataset_index,
        include_total_rows=req.include_total_rows,
        channel="REST",
        client_ip=client_ip,
        user_agent=user_agent,
    )


@app.post("/api/v1/query", tags=["Reports"])
async def query_report_rest(
    req: QueryReq,
    request: Request,
    authorization: Optional[str] = Header(None),
    user_agent: str = Header("REST"),
):
    info = _require_token(request, authorization)
    client_ip = request.client.host if request.client else "127.0.0.1"
    return await execute_secure_query(
        token_info=info,
        entry_id=req.entry_id,
        raw_params=req.params,
        channel=_rest_channel(request, "WEB_QUERY"),
        client_ip=client_ip,
        user_agent=user_agent,
    )


@app.get("/api/v1/export/{entry_id}", tags=["Reports"])
async def export_report_rest(
    entry_id: str,
    request: Request,
    format: str = "excel",
    token: Optional[str] = None,
    ticket: Optional[str] = None,
    authorization: Optional[str] = Header(None),
    user_agent: str = Header("REST"),
):
    client_ip = request.client.host if request.client else "127.0.0.1"
    fmt = (format or "excel").strip().lower()
    raw_params: Dict[str, Any] = {}
    for k, v in request.query_params.multi_items():
        if k in ("format", "token", "ticket"):
            continue
        if k in raw_params:
            if isinstance(raw_params[k], list):
                raw_params[k].append(v)
            else:
                raw_params[k] = [raw_params[k], v]
        else:
            raw_params[k] = v
    if ticket:
        info = _require_download_ticket(ticket, entry_id, fmt, raw_params)
    else:
        info = _require_token(request, authorization, query_token=token)
    dl_channel = "MCP_EXPORT" if ticket else "EXPORT"

    if fmt in ("excel", "csv"):
        filename, media_type, byte_gen, audit_id = await prepare_export_excel_stream_secure(
            token_info=info,
            entry_id=entry_id,
            raw_params=raw_params,
            channel=dl_channel,
            client_ip=client_ip,
            user_agent=user_agent,
            fmt=fmt,
        )
        encoded_name = urllib.parse.quote(filename)
        return StreamingResponse(
            byte_gen,
            media_type=media_type,
            headers={
                "Content-Disposition": f"attachment; filename*=UTF-8''{encoded_name}",
                "X-Audit-Id": str(audit_id),
            },
        )

    res = await execute_secure_query(
        token_info=info,
        entry_id=entry_id,
        raw_params=raw_params,
        channel=dl_channel,
        client_ip=client_ip,
        user_agent=user_agent,
    )
    report_name = res.get("report_name") or entry_id
    if fmt == "json":
        encoded_name = urllib.parse.quote(f"{report_name}.json")
        return Response(
            content=json.dumps(res, ensure_ascii=False, indent=2).encode("utf-8"),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename*=UTF-8''{encoded_name}"},
        )
    if fmt == "markdown":
        encoded_name = urllib.parse.quote(f"{report_name}.md")
        return Response(
            content=(res.get("markdown") or "").encode("utf-8"),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename*=UTF-8''{encoded_name}"},
        )

    csv_text = "\ufeff" + datasets_to_csv_text(res.get("datasets") or [])
    encoded_name = urllib.parse.quote(f"{report_name}.csv")
    return Response(
        content=csv_text.encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{encoded_name}"},
    )


@app.get("/api/v1/view/{entry_id}", tags=["Portal"])
async def view_report_portal(
    entry_id: str,
    request: Request,
    token: Optional[str] = None,
    vt: Optional[str] = None,
    authorization: Optional[str] = Header(None),
    user_agent: str = Header("Browser"),
):
    info = None
    try:
        info = _require_token(request, authorization, query_token=token)
    except HTTPException:
        if not (vt or "").strip():
            raise
    vt_used = ""
    if info is None:
        vt_s = (vt or "").strip()
        payload = db.cipher.verify_ticket(vt_s)
        if not payload or str(payload.get("k") or "") != "view" or str(payload.get("e") or "") != str(entry_id):
            return _view_login_hint_response(
                "原生报表查看链接无效或已过期",
                f"查看链接无效或已过期（有效期 {max(30, int(db.get_settings().get('view_ticket_ttl_minutes', 120) or 120))} 分钟）。请重新登录 MCP 网关后，让 AI 助手重新查询并生成最新的查看链接。",
            )
        info = _resolve_view_ticket_identity(vt_s)
        if not info:
            return _view_login_hint_response(
                "网关登录凭证已失效",
                "签发该查看链接的 MCP 登录凭证已过期或被吊销。请重新登录 MCP 网关（在 AI 客户端中重新授权），再让 AI 助手重新生成查看链接。",
            )
        vt_used = vt_s
    client_ip = request.client.host if request.client else "127.0.0.1"
    vt_mode = bool(vt_used)
    view_channel = "MCP" if vt_mode else "WEB_VIEW"
    reports = await list_user_reports_secure(
        token_info=info,
        channel=view_channel,
        client_ip=client_ip,
        user_agent=user_agent,
        force_refresh=False,
        write_audit=not vt_mode,
    )
    report = next((r for r in reports if r.get("entry_id") == entry_id), None)
    if not report:
        await asyncio.to_thread(db.write_audit, {
            "server_id": info.get("server_id", ""),
            "user_id": info["user_id"],
            "user_name": info.get("user_name", ""),
            "channel": view_channel,
            "action": "priv_escalation",
            "target": entry_id,
            "client_ip": client_ip,
            "user_agent": user_agent,
            "risk_level": "HIGH",
            "detail": f"越权尝试内嵌浏览无权报表: {entry_id}",
        })
        raise HTTPException(status_code=403, detail="无权访问该报表")

    await asyncio.to_thread(db.write_audit, {
        "server_id": info.get("server_id", ""),
        "user_id": info["user_id"],
        "user_name": info.get("user_name", ""),
        "channel": view_channel,
        "action": "view_link_opened" if vt_mode else "view",
        "target": entry_id,
        "clicked_element": report.get("name") or "",
        "client_ip": client_ip,
        "user_agent": user_agent,
        "risk_level": "NORMAL",
        "detail": f"MCP 查看链接打开原生报表: {report['name']}" if vt_mode else f"门户内嵌浏览报表: {report['name']}",
    })

    report_type = (report.get("report_type") or "").lower()
    extra_params: List[tuple] = []
    for k, v in request.query_params.items():
        if k not in ("token", "vt", "format", "expand_all"):
            extra_params.append((k, v))
    if report_type == "fvs":
        base_view = "/webroot/decision/view/duchamp"
        params: List[tuple] = [("viewlet", report["path"])] + extra_params
    else:
        base_view = f"/webroot/decision/v10/entry/access/{urllib.parse.quote(str(report['entry_id']), safe='')}"
        params = extra_params
    qs = urllib.parse.urlencode(params)
    target_url = f"{base_view}?{qs}" if qs else base_view
    resp = RedirectResponse(url=target_url, status_code=302)
    raw_cookie_tok = token or request.cookies.get("fr_gw_session") or ""
    if raw_cookie_tok:
        resp.set_cookie(
            key="fr_gw_session",
            value=raw_cookie_tok,
            httponly=True,
            samesite="lax",
            max_age=_token_remaining_seconds(info.get("expires_at")),
            path="/",
        )
    if vt_used:
        resp.set_cookie(
            key="fr_gw_view",
            value=vt_used,
            httponly=True,
            samesite="lax",
            max_age=max(1800, int(db.get_settings().get("view_ticket_ttl_minutes", 120) or 120) * 60),
            path="/",
        )
    return resp


@app.api_route(
    "/webroot/{full_path:path}",
    methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
    include_in_schema=False,
)
async def proxy_finereport_webroot(full_path: str, request: Request):
    def _valid_gw_token(raw_cand: Optional[str]) -> Optional[Dict[str, Any]]:
        rc = (raw_cand or "").strip()
        if not rc:
            return None
        cand = db.get_token(rc)
        if not cand or cand.get("revoked"):
            return None
        if datetime.now().strftime("%Y-%m-%d %H:%M:%S") > str(cand.get("expires_at") or ""):
            return None
        t_hash = str(cand.get("token_hash") or hash_token(rc))
        if db.is_token_reauth_required(t_hash):
            return None
        return cand

    auth_hdr = request.headers.get("authorization") or ""
    header_tok = auth_hdr.split(" ", 1)[1].strip() if auth_hdr.lower().startswith("bearer ") else None
    cookie_tok = request.cookies.get("fr_gw_session")
    query_tok = request.query_params.get("token")

    info = None
    used_gw_token = ""
    for cand_raw in (header_tok, cookie_tok, query_tok):
        cand_info = _valid_gw_token(cand_raw)
        if cand_info is not None:
            info = cand_info
            used_gw_token = (cand_raw or "").strip()
            set_audit_context(prefix=cand_info.get("token_prefix") or "")
            break

    via_view_ticket = False
    if info is None:
        info = _resolve_view_ticket_identity(request.cookies.get("fr_gw_view") or "")
        via_view_ticket = info is not None
    if info is None:
        return Response(content="请先登录网关（MCP），或重新向 AI 助手获取原生报表查看链接", status_code=401, media_type="text/plain; charset=utf-8")

    csrf_err = _proxy_csrf_error(request)
    if csrf_err is not None:
        return csrf_err

    body = await request.body()
    if via_view_ticket:
        merged_pairs: List[tuple] = list(request.query_params.multi_items())
        ct_req = (request.headers.get("content-type") or "").lower()
        if "application/x-www-form-urlencoded" in ct_req and body:
            try:
                merged_pairs.extend(urllib.parse.parse_qsl(body.decode("utf-8", errors="ignore"), keep_blank_values=True))
            except Exception:
                pass
        op_vals = [str(v or "").strip().lower() for k, v in merged_pairs if str(k).lower() == "op"]
        cmd_vals = [str(v or "").strip().lower() for k, v in merged_pairs if str(k).lower() == "cmd"]
        is_write_op = (
            any(op in ("fr_write", "write_submit") for op in op_vals)
            or any(cmd in ("submit_w_report", "write_submit", "submit") for cmd in cmd_vals)
        )
        if is_write_op:
            return Response(content="查看链接会话仅允许只读浏览与导出，已拒绝写操作", status_code=403, media_type="text/plain; charset=utf-8")

    server = db.get_server(info.get("server_id") or "") or db.get_default_server()
    if not server or not server.get("enabled", True):
        return Response(content="关联的 FineReport 服务不可用", status_code=503, media_type="text/plain; charset=utf-8")

    fr_auth_token = info.get("fr_auth_token") or ""
    if not fr_auth_token:
        try:
            sess = db.get_user_fr_session(str(server.get("id") or ""), str(info.get("user_id") or ""))
            if sess and sess.get("fr_auth_token"):
                fr_auth_token = sess["fr_auth_token"]
        except Exception:
            pass
    u = urllib.parse.urlsplit(server["base_url"])
    fr_origin = f"{u.scheme}://{u.netloc}"

    target_url = f"{fr_origin}/webroot/{full_path}"
    clean_qs = _strip_sensitive_query_params(request.url.query, used_gw_token)
    if clean_qs:
        target_url = f"{target_url}?{clean_qs}"

    fwd_headers: Dict[str, str] = {
        "Authorization": f"Bearer {fr_auth_token}",
        "Accept-Encoding": "identity",
    }
    for h_name in ("content-type", "accept", "sessionid", "x-requested-with", "user-agent"):
        val = request.headers.get(h_name)
        if val:
            fwd_headers[h_name] = val

    referer = request.headers.get("referer")
    if referer:
        try:
            ref_parts = urllib.parse.urlsplit(referer)
            ref_qs = _strip_sensitive_query_params(ref_parts.query, used_gw_token)
            if (ref_parts.scheme in ("http", "https") and ref_parts.netloc) or (not ref_parts.scheme and not ref_parts.netloc and ref_parts.path.startswith("/")):
                fwd_headers["Referer"] = urllib.parse.urlunsplit(
                    (u.scheme, u.netloc, ref_parts.path, ref_qs, "")
                )
        except Exception:
            pass
    if request.headers.get("origin"):
        fwd_headers["Origin"] = fr_origin

    cookie_parts: List[str] = []
    for item in (request.headers.get("cookie") or "").split(";"):
        part = item.strip()
        if not part or "=" not in part:
            continue
        ck_name = part.split("=", 1)[0].strip()
        if ck_name in ("fr_gw_session", "fr_gw_view", "fine_auth_token"):
            continue
        cookie_parts.append(part)
    if fr_auth_token:
        cookie_parts.append(f"fine_auth_token={fr_auth_token}")
    if cookie_parts:
        fwd_headers["Cookie"] = "; ".join(cookie_parts)

    qp_early = request.query_params
    op_early = (qp_early.get("op") or "").strip().lower()
    if op_early == "export":
        try:
            cb_until = _get_cb_open_until(db.get_settings())
        except Exception:
            cb_until = 0.0
        if cb_until > time.time():
            rem = max(1, int(cb_until - time.time()) + 1)
            return Response(
                content="帆软上游防刷熔断保护生效中：检测到访问频率拦截后已暂停报表导出回源，请稍候冷却结束后再试，或联系管理员确认帆软拦截名单已解除。",
                status_code=503,
                media_type="text/plain; charset=utf-8",
                headers={"Retry-After": str(rem)},
            )

    t0 = datetime.now()

    async def _send_upstream(hdrs: Dict[str, str]) -> httpx.Response:
        if _proxy_client is not None:
            return await _proxy_client.request(
                method=request.method,
                url=target_url,
                headers=hdrs,
                content=body if body else None,
            )
        from .fr_client import _get_shared_ssl_context
        async with httpx.AsyncClient(timeout=60.0, follow_redirects=False, trust_env=False, verify=_get_shared_ssl_context()) as tmp_client:
            return await tmp_client.request(
                method=request.method,
                url=target_url,
                headers=hdrs,
                content=body if body else None,
            )

    upstream = await _send_upstream(fwd_headers)

    loc_low = (upstream.headers.get("location") or "").lower()
    is_login_redirect = (
        upstream.status_code in (301, 302, 303, 307, 308)
        and ("/decision/login" in loc_low or loc_low.rstrip("/").endswith("/login"))
        and "/decision/login" not in full_path.lower()
    )
    if is_login_redirect and not via_view_ticket:
        try:
            from .pipeline import _renew_user_fr_session
            new_fr = await _renew_user_fr_session(info, server)
            if new_fr and new_fr != fr_auth_token:
                fr_auth_token = new_fr
                fwd_headers["Authorization"] = f"Bearer {new_fr}"
                retry_cookies = [p for p in cookie_parts if not p.startswith("fine_auth_token=")]
                retry_cookies.append(f"fine_auth_token={new_fr}")
                fwd_headers["Cookie"] = "; ".join(retry_cookies)
                upstream = await _send_upstream(fwd_headers)
        except HTTPException:
            return Response(
                content="<html><body style='font-family:sans-serif;padding:32px;color:#152544'><h3>帆软上游会话已失效</h3><p>自动续期未通过（可能是帆软密码已修改），请点击右上角「退出」后重新登录网关。</p></body></html>",
                status_code=401,
                media_type="text/html; charset=utf-8",
            )
        except Exception:
            pass

    qp = request.query_params
    op_val = (qp.get("op") or "").strip().lower()
    cmd_val = (qp.get("cmd") or "").strip().lower()
    fmt_val = (qp.get("format") or "").strip().lower()
    path_lower = full_path.lower()

    toolbar_audit = None
    if op_val == "export" or path_lower.endswith("widget/export") or (op_val == "fr_dialog" and "export" in cmd_val):
        cd = upstream.headers.get("content-disposition") or ""
        fname_hint = cd.split("filename", 1)[1].lstrip("*=").strip(" \"';")[:80] if "filename" in cd else ""
        toolbar_audit = ("WEB_EXPORT", "fr_toolbar_export", f"报表内工具栏导出 ({fmt_val or 'file'}) {fname_hint}".strip())
    elif op_val in ("print", "fr_print", "flashprint", "pdfprint") or ("print" in cmd_val and op_val == "fr_dialog"):
        toolbar_audit = ("WEB_EXPORT", "fr_toolbar_print", f"报表内工具栏打印 ({op_val or cmd_val})")
    elif op_val in ("fr_write", "write_submit") or cmd_val in ("submit_w_report", "write_submit", "submit"):
        toolbar_audit = ("WEB_WRITE", "fr_write_submit", f"报表内填报提交 ({op_val or cmd_val})")

    if toolbar_audit is not None:
        ch, act, det = toolbar_audit
        if via_view_ticket:
            ch = "MCP_EXPORT" if act == "fr_toolbar_export" else "MCP"
            det = f"MCP链接打开的原生页：{det}"
        latency_ms = int((datetime.now() - t0).total_seconds() * 1000)
        target_hint = qp.get("viewlet") or qp.get("sessionID") or full_path
        try:
            await asyncio.to_thread(db.write_audit, {
                "server_id": server["id"],
                "user_id": info["user_id"],
                "user_name": info.get("user_name", ""),
                "dept_id": info.get("dept_id", ""),
                "channel": ch,
                "action": act,
                "target": target_hint,
                "raw_params": {k: v for k, v in qp.items() if k not in ("token", "fine_auth_token")},
                "row_count": 0,
                "latency_ms": latency_ms,
                "client_ip": request.client.host if request.client else "127.0.0.1",
                "user_agent": request.headers.get("user-agent", "Browser"),
                "risk_level": "WARN",
                "detail": det,
            })
        except RuntimeError:
            settings = db.get_settings()
            if settings.get("fail_closed_enabled", True) and ch in ("WEB_EXPORT", "MCP_EXPORT"):
                return Response(
                    content="审计队列故障，已触发 Fail-Closed 熔断拒绝导出",
                    status_code=503,
                    media_type="text/plain; charset=utf-8",
                )
    else:
        settings = db.get_settings()
        if settings.get("proxy_query_audit_enabled", True):
            static_exts = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map")
            skip_ops = ("resource", "emb", "closesessionid", "heartbeat", "fr_base", "fr_attach")
            if op_val not in skip_ops and not path_lower.endswith(static_exts):
                referer = request.headers.get("referer") or ""
                query_audit = None
                if (op_val == "fr_dialog" and cmd_val in ("parameters_d", "parameter_commit")) or cmd_val in ("parameter_commit", "parameters_d"):
                    query_audit = ("WEB_QUERY", "fr_param_query", "NORMAL", "报表内参数筛选重查")
                elif op_val in ("view", "fr_report", "") and cmd_val in ("page_content", "fr_view_content", "sheet_change", "report_content"):
                    query_audit = ("WEB_QUERY", "fr_page_nav", "NORMAL", f"报表内翻页/刷新 (页码: {qp.get('pn') or '1'})")
                elif path_lower.endswith("duchamp/compute/attribute") or path_lower.endswith("duchamp/data") or path_lower.endswith("duchamp/parameters/commit"):
                    query_audit = ("WEB_QUERY", "fvs_data_query", "NORMAL", "FVS 看板数据查询/刷新")
                elif (path_lower.endswith("view/report") or path_lower.endswith("view/duchamp")) and qp.get("viewlet") and not op_val and referer and ("/webroot/decision/view/" in referer.lower()):
                    query_audit = ("WEB_QUERY", "fr_drill_down", "NORMAL", f"报表内钻取跳转: {qp.get('viewlet')}")

                if query_audit is not None:
                    q_ch, q_act, q_risk, q_det = query_audit
                    if via_view_ticket:
                        q_ch = "MCP"
                        q_det = f"MCP链接打开的原生页：{q_det}"
                    excluded_keys = {"token", "fine_auth_token", "password"}
                    safe_params: Dict[str, Any] = {}
                    for k, v in qp.items():
                        if len(safe_params) >= 15:
                            break
                        if k.lower() in excluded_keys:
                            continue
                        safe_params[k] = str(v)[:200]
                    ct = (request.headers.get("content-type") or "").lower()
                    if request.method == "POST" and "application/x-www-form-urlencoded" in ct and body and len(safe_params) < 15:
                        try:
                            form_qs = urllib.parse.parse_qs(body.decode("utf-8", errors="ignore"), keep_blank_values=False)
                            for fk, fvs in form_qs.items():
                                if len(safe_params) >= 15:
                                    break
                                if fk.lower() in excluded_keys or fk in safe_params:
                                    continue
                                if fvs:
                                    safe_params[fk] = str(fvs[0])[:200]
                        except Exception:
                            pass
                    latency_ms = int((datetime.now() - t0).total_seconds() * 1000)
                    target_hint = qp.get("viewlet") or qp.get("sessionID") or full_path
                    try:
                        await asyncio.to_thread(db.write_audit, {
                            "server_id": server["id"],
                            "user_id": info["user_id"],
                            "user_name": info.get("user_name", ""),
                            "dept_id": info.get("dept_id", ""),
                            "channel": q_ch,
                            "action": q_act,
                            "target": target_hint,
                            "raw_params": safe_params,
                            "row_count": 0,
                            "latency_ms": latency_ms,
                            "client_ip": request.client.host if request.client else "127.0.0.1",
                            "user_agent": request.headers.get("user-agent", "Browser"),
                            "risk_level": q_risk,
                            "detail": q_det,
                        })
                    except RuntimeError:
                        pass

    if len(upstream.content or b"") > PROXY_MAX_RESPONSE_BYTES:
        return Response(
            content=f"上游响应体超过代理大小上限（{PROXY_MAX_RESPONSE_BYTES} 字节），请改用导出接口下载",
            status_code=502,
            media_type="text/plain; charset=utf-8",
        )

    upstream_body = upstream.content
    if toolbar_audit is not None and toolbar_audit[1] == "fr_toolbar_export" and upstream.status_code == 200:
        settings_exp = db.get_settings()
        mask_on = bool(settings_exp.get("field_mask_enabled", True))
        mask_rules = settings_exp.get("mask_field_rules") or []
        do_mask = bool(mask_on and mask_rules)
        ct_resp = (upstream.headers.get("content-type") or "").lower()
        cd_resp = (upstream.headers.get("content-disposition") or "").lower()
        is_csv_export = (fmt_val == "csv") or ("csv" in ct_resp) or (".csv" in cd_resp)
        if upstream_body.startswith(b"PK\x03\x04"):
            wm_text = build_export_watermark_text(info["user_id"], info.get("user_name", ""))
            try:
                upstream_body, _mc = await _run_cpu_thread(
                    transform_xlsx_bytes,
                    upstream_body,
                    mask_rules if do_mask else None,
                    do_mask,
                    wm_text,
                    _stamp_worksheet_xml,
                )
            except Exception:
                if do_mask:
                    return Response(
                        content="导出文件字段脱敏处理失败，已阻断未脱敏文件下发",
                        status_code=500,
                        media_type="text/plain; charset=utf-8",
                    )
        elif is_csv_export and do_mask:
            try:
                txt_raw = upstream_body.decode("utf-8-sig", errors="replace")
                txt_masked, _mc = await _run_cpu_thread(mask_csv_text, txt_raw, mask_rules)
                upstream_body = txt_masked.encode("utf-8-sig")
            except Exception:
                return Response(
                    content="导出 CSV 字段脱敏处理失败，已阻断未脱敏文件下发",
                    status_code=500,
                    media_type="text/plain; charset=utf-8",
                )

    resp = Response(
        content=upstream_body,
        status_code=upstream.status_code,
        media_type=upstream.headers.get("content-type"),
    )
    for h_name in ("content-disposition", "cache-control"):
        val = upstream.headers.get(h_name)
        if val:
            resp.headers[h_name] = val
    location = upstream.headers.get("location")
    if location:
        if location.startswith(fr_origin):
            location = location[len(fr_origin):] or "/"
        resp.headers["Location"] = location
    for sc in upstream.headers.get_list("set-cookie"):
        resp.headers.append("set-cookie", sc)
    return resp


class ServerUpsertReq(BaseModel):
    id: Optional[str] = None
    name: str
    base_url: str
    auth_mode: str = "auto"
    open_client_id: str = ""
    open_secret: str = ""
    open_sign_alg: str = "SHA256"
    clear_open_secret: bool = False
    enabled: bool = True
    is_default: bool = False
    remark: str = ""


class ServerTestReq(BaseModel):
    base_url: str


@app.get("/api/admin/servers", tags=["Admin"])
async def admin_list_servers(request: Request, authorization: Optional[str] = Header(None)):
    _require_admin(request, authorization)
    return db.list_servers(only_enabled=False, include_secret_status=True)


@app.post("/api/admin/servers", tags=["Admin"])
async def admin_upsert_server(
    req: ServerUpsertReq,
    request: Request,
    authorization: Optional[str] = Header(None),
):
    csrf_err = _admin_csrf_error(request)
    if csrf_err is not None:
        return csrf_err
    admin = _require_admin(request, authorization)
    try:
        saved = db.upsert_server(req.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    await asyncio.to_thread(db.write_audit, {
        "server_id": saved["id"],
        "user_id": admin["user_id"],
        "user_name": admin.get("user_name", ""),
        "channel": "ADMIN",
        "action": "upsert_server",
        "target": saved["id"],
        "client_ip": request.client.host if request.client else "127.0.0.1",
        "user_agent": request.headers.get("user-agent", ""),
        "risk_level": "NORMAL",
        "detail": f"保存 FineReport 服务配置【{saved['name']}】({saved['base_url']})",
    })
    return saved


@app.delete("/api/admin/servers/{server_id}", tags=["Admin"])
async def admin_delete_server(
    server_id: str,
    request: Request,
    authorization: Optional[str] = Header(None),
):
    csrf_err = _admin_csrf_error(request)
    if csrf_err is not None:
        return csrf_err
    admin = _require_admin(request, authorization)
    try:
        deleted = db.delete_server(server_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not deleted:
        raise HTTPException(status_code=404, detail=f"未找到服务: {server_id}")
    await asyncio.to_thread(db.write_audit, {
        "server_id": server_id,
        "user_id": admin["user_id"],
        "user_name": admin.get("user_name", ""),
        "channel": "ADMIN",
        "action": "delete_server",
        "target": server_id,
        "client_ip": request.client.host if request.client else "127.0.0.1",
        "user_agent": request.headers.get("user-agent", ""),
        "risk_level": "WARN",
        "detail": f"删除 FineReport 服务配置: {server_id}",
    })
    return {"deleted": True, "id": server_id}


@app.post("/api/admin/servers/test", tags=["Admin"])
async def admin_test_server(
    req: ServerTestReq,
    request: Request,
    authorization: Optional[str] = Header(None),
):
    _require_admin(request, authorization)
    return await test_fr_server_connectivity(req.base_url)


@app.get("/api/settings", tags=["Admin"])
async def get_settings(request: Request, authorization: Optional[str] = Header(None)):
    _require_admin(request, authorization)
    d = dict(await asyncio.to_thread(db.get_settings))
    d["settings_version"] = await asyncio.to_thread(db.get_settings_version)
    return d


def _role_name_map(raw: Any) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for item in raw or []:
        name = str(item or "").strip()
        if name:
            result.setdefault(name.lower(), name)
    return result


def _settings_patch_summary(patch: Dict[str, Any]) -> Dict[str, Any]:
    sensitive_markers = ("password", "passwd", "token", "secret", "credential", "api_key", "private_key", "sign_key")
    summary: Dict[str, Any] = {}
    for k, v in list(patch.items())[:80]:
        key = str(k)[:80]
        kl = key.lower()
        if any(marker in kl for marker in sensitive_markers):
            summary[key] = "已变更（敏感值不记录）"
        elif isinstance(v, bool) or v is None or isinstance(v, int):
            summary[key] = v
        elif isinstance(v, float):
            summary[key] = v if math.isfinite(v) else str(v)
        elif isinstance(v, str):
            summary[key] = v[:200]
        elif isinstance(v, (list, dict)):
            summary[key] = f"{type(v).__name__}(len={len(v)})"
        else:
            summary[key] = str(v)[:200]
    return summary


def _revoke_role_tokens_for_settings_change(before: Dict[str, Any], after: Dict[str, Any]) -> None:
    old_admins = _role_name_map(before.get("admin_users"))
    new_admins = _role_name_map(after.get("admin_users"))
    old_auditors = _role_name_map(before.get("auditor_users"))
    new_auditors = _role_name_map(after.get("auditor_users"))
    to_revoke: Dict[str, str] = {}

    for lower_name, original in old_admins.items():
        if lower_name not in new_admins:
            to_revoke[lower_name] = original

    if before.get("sync_fr_admin") and not after.get("sync_fr_admin"):
        with db._conn() as conn:
            rows = conn.execute(
                "SELECT DISTINCT user_id FROM mcp_tokens WHERE revoked = 0 AND is_admin = 1"
            ).fetchall()
        for row in rows:
            uid = str(row["user_id"] or "").strip()
            if uid and uid.lower() not in new_admins:
                to_revoke.setdefault(uid.lower(), uid)

    for lower_name, original in old_auditors.items():
        if lower_name not in new_auditors and lower_name not in new_admins:
            to_revoke.setdefault(lower_name, original)

    for uid in to_revoke.values():
        try:
            db.revoke_user_tokens(uid)
        except Exception as exc:
            _logger.warning("Failed to revoke tokens for user %s: %s", uid, exc)


@app.post("/api/settings", tags=["Admin"])
async def update_settings(
    patch: Dict[str, Any],
    request: Request,
    authorization: Optional[str] = Header(None),
):
    csrf_err = _admin_csrf_error(request)
    if csrf_err is not None:
        return csrf_err
    admin = _require_admin(request, authorization)
    clean_patch = dict(patch)
    body_version: Any = clean_patch.pop("_settings_version", None)
    body_version2 = clean_patch.pop("settings_version", None)
    if body_version is None or body_version == "":
        body_version = body_version2
    raw_version: Any = request.headers.get("x-settings-version")
    if raw_version is None or str(raw_version).strip() == "":
        raw_version = body_version
    expected_version: Optional[int] = None
    if raw_version is not None and (not isinstance(raw_version, str) or raw_version.strip() != ""):
        if isinstance(raw_version, bool) or (isinstance(raw_version, float) and not raw_version.is_integer()):
            raise HTTPException(status_code=400, detail="版本号格式不正确")
        try:
            expected_version = int(raw_version)
        except (TypeError, ValueError, OverflowError) as exc:
            raise HTTPException(status_code=400, detail="版本号格式不正确") from exc
    clean_patch = {k: v for k, v in clean_patch.items() if k in db.default_settings}
    if not clean_patch:
        snapshot, committed_version = await asyncio.to_thread(db.get_settings_with_version)
        resp_data = dict(snapshot)
        resp_data["settings_version"] = committed_version
        return resp_data
    before = await asyncio.to_thread(db.get_settings)
    try:
        snapshot, committed_version = await asyncio.to_thread(
            db.update_settings_with_version, clean_patch, expected_version=expected_version
        )
    except SettingsVersionConflictError as exc:
        raise HTTPException(status_code=409, detail="配置已被其他管理员修改，请刷新最新配置后合并重试（当前页面的未保存修改已为你保留）") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        await asyncio.to_thread(_revoke_role_tokens_for_settings_change, before, snapshot)
    except Exception as exc:
        _logger.warning("Failed to revoke role tokens after settings update: %s", exc)
    audit_warning = ""
    try:
        await asyncio.to_thread(db.write_audit, {
            "user_id": admin["user_id"],
            "user_name": admin.get("user_name", ""),
            "channel": "ADMIN",
            "action": "update_settings",
            "target": "system_settings",
            "raw_params": {"keys": list(clean_patch.keys()), "changes": _settings_patch_summary(clean_patch)},
            "client_ip": request.client.host if request.client else "127.0.0.1",
            "user_agent": request.headers.get("user-agent", ""),
            "risk_level": "NORMAL",
            "detail": f"更新系统配置项: {', '.join(clean_patch.keys())}",
        })
    except Exception as exc:
        _logger.warning("Failed to write update_settings audit: %s", exc)
        audit_warning = "配置已保存，但审计记录写入失败"
    resp_data = dict(snapshot)
    if audit_warning:
        resp_data["_warning"] = audit_warning
    resp_data["settings_version"] = committed_version
    return resp_data


@app.post("/api/admin/mask/preview", tags=["Admin"])
async def mask_preview_api(
    payload: Dict[str, Any],
    request: Request,
    authorization: Optional[str] = Header(None),
):
    """字段脱敏规则预览（管理员）：用当前编辑中的规则对样例字段值试算，不落库。"""
    _require_admin(request, authorization)
    from .sanitizer import preview_mask_rules
    rules = payload.get("rules") if isinstance(payload, dict) else None
    samples = (payload or {}).get("samples") if isinstance(payload, dict) else {}
    include_inline = bool((payload or {}).get("include_inline", False)) if isinstance(payload, dict) else False
    if not isinstance(samples, dict):
        samples = {}
    samples = {str(k)[:40]: str(v)[:120] for k, v in list(samples.items())[:40]}
    return await asyncio.to_thread(preview_mask_rules, rules, samples, include_inline)


@app.get("/api/dashboard/stats", tags=["Admin"])
async def dashboard_stats(request: Request, authorization: Optional[str] = Header(None)):
    _require_audit_access(request, authorization)
    return await asyncio.to_thread(db.get_dashboard_stats)


@app.get("/api/admin/mcp/monitor", tags=["Admin"])
async def mcp_monitor(
    request: Request,
    hours: int = 24,
    include_test: bool = False,
    authorization: Optional[str] = Header(None),
):
    """AI 助手行为监控：用户行为排行、连接活动明细与异常告警（默认排除测试身份）。"""
    _require_audit_access(request, authorization)
    window = min(max(1, hours), 720)
    stats, activity, alerts, user_rank = await asyncio.gather(
        asyncio.to_thread(db.get_dashboard_stats),
        asyncio.to_thread(db.get_mcp_activity, hours=window, include_test=include_test),
        asyncio.to_thread(db.list_security_alerts, include_test=include_test),
        asyncio.to_thread(db.get_user_behavior_summary, hours=window, limit=30, include_test=include_test),
    )
    return {
        "window_hours": window,
        "stats": stats,
        "activity": activity,
        "alerts": alerts,
        "user_rank": user_rank,
    }


@app.get("/api/audit/logs", tags=["Admin"])
async def audit_logs(
    request: Request,
    channel: str = "",
    risk_level: str = "",
    action: str = "",
    server_id: str = "",
    keyword: str = "",
    token_prefix: str = "",
    user: str = "",
    report: str = "",
    result_status: str = "",
    time_from: str = "",
    time_to: str = "",
    min_latency_ms: int = 0,
    mcp_only: bool = False,
    hide_noise: bool = False,
    category: str = "",
    limit: int = 200,
    offset: int = 0,
    authorization: Optional[str] = Header(None),
):
    _require_audit_access(request, authorization)
    return await asyncio.to_thread(
        db.query_audit_logs,
        channel=channel,
        risk_level=risk_level,
        action=action,
        server_id=server_id,
        keyword=keyword,
        limit=min(max(1, limit), 1000),
        offset=max(0, offset),
        token_prefix_filter=token_prefix,
        user=user,
        report=report,
        result_status=result_status,
        time_from=time_from,
        time_to=time_to,
        min_latency_ms=min_latency_ms,
        mcp_only=mcp_only,
        hide_noise=hide_noise,
        category=category,
    )


@app.get("/api/audit/page", tags=["Admin"])
async def audit_page(
    request: Request,
    channel: str = "",
    risk_level: str = "",
    action: str = "",
    server_id: str = "",
    keyword: str = "",
    token_prefix: str = "",
    user: str = "",
    report: str = "",
    result_status: str = "",
    time_from: str = "",
    time_to: str = "",
    min_latency_ms: int = 0,
    mcp_only: bool = False,
    hide_noise: bool = False,
    category: str = "",
    limit: int = 50,
    offset: int = 0,
    authorization: Optional[str] = Header(None),
):
    _require_audit_access(request, authorization)
    return await asyncio.to_thread(
        db.query_audit_page,
        channel=channel,
        risk_level=risk_level,
        action=action,
        server_id=server_id,
        keyword=keyword,
        token_prefix_filter=token_prefix,
        user=user,
        report=report,
        result_status=result_status,
        time_from=time_from,
        time_to=time_to,
        min_latency_ms=min_latency_ms,
        mcp_only=mcp_only,
        hide_noise=hide_noise,
        category=category,
        limit=min(max(1, limit), 200),
        offset=max(0, offset),
    )


def _build_audit_export_csv(
    channel: str = "",
    risk_level: str = "",
    action: str = "",
    server_id: str = "",
    keyword: str = "",
    token_prefix: str = "",
    user: str = "",
    report: str = "",
    result_status: str = "",
    time_from: str = "",
    time_to: str = "",
    min_latency_ms: int = 0,
    mcp_only: bool = False,
    hide_noise: bool = False,
    category: str = "",
    limit: int = 2000,
) -> tuple[bytes, int]:
    rows = db.query_audit_logs(
        channel=channel,
        risk_level=risk_level,
        action=action,
        server_id=server_id,
        keyword=keyword,
        limit=min(max(1, limit), 5000),
        token_prefix_filter=token_prefix,
        user=user,
        report=report,
        result_status=result_status,
        time_from=time_from,
        time_to=time_to,
        min_latency_ms=min_latency_ms,
        mcp_only=mcp_only,
        hide_noise=hide_noise,
        category=category,
    )
    buf = io.StringIO()
    headers = [
        "序号", "时间", "用户账号", "用户姓名", "渠道", "行为动作", "动作代码",
        "报表名称", "传入参数", "实际生效参数", "结果行数", "耗时(毫秒)",
        "风险等级", "结果详情", "来源IP", "连接标识",
    ]
    writer = csv.DictWriter(buf, fieldnames=headers)
    writer.writeheader()
    def _csv_safe(v: Any) -> Any:
        if not isinstance(v, str) or not v:
            return v
        s = v.lstrip()
        if s.startswith(("=", "+", "@")) or (s.startswith("-") and not s[1:].replace(".", "", 1).isdigit()):
            return "'" + v
        return v

    for idx, r in enumerate(rows, 1):
        writer.writerow({
            k: _csv_safe(val)
            for k, val in {
            "序号": idx,
            "时间": r.get("event_time") or "",
            "用户账号": r.get("user_id") or "",
            "用户姓名": r.get("user_name") or "",
            "渠道": audit_channel_cn(r.get("channel")),
            "行为动作": audit_action_cn(r.get("action")),
            "动作代码": r.get("action") or "",
            "报表名称": audit_report_name(r),
            "传入参数": r.get("raw_params") or "",
            "实际生效参数": r.get("injected_params") or "",
            "结果行数": r.get("row_count"),
            "耗时(毫秒)": r.get("latency_ms"),
            "风险等级": audit_risk_cn(r.get("risk_level")),
            "结果详情": r.get("detail") or "",
            "来源IP": r.get("client_ip") or "",
            "连接标识": r.get("token_prefix") or "",
            }.items()
        })
    content = ("\ufeff" + buf.getvalue()).encode("utf-8")
    return content, len(rows)


@app.get("/api/audit/export", tags=["Admin"])
async def export_audit_logs_csv(
    request: Request,
    channel: str = "",
    risk_level: str = "",
    action: str = "",
    server_id: str = "",
    keyword: str = "",
    token_prefix: str = "",
    user: str = "",
    report: str = "",
    result_status: str = "",
    time_from: str = "",
    time_to: str = "",
    min_latency_ms: int = 0,
    mcp_only: bool = False,
    hide_noise: bool = False,
    category: str = "",
    limit: int = 2000,
    authorization: Optional[str] = Header(None),
):
    admin = _require_audit_access(request, authorization)
    content, row_count = await asyncio.to_thread(
        _build_audit_export_csv,
        channel=channel,
        risk_level=risk_level,
        action=action,
        server_id=server_id,
        keyword=keyword,
        token_prefix=token_prefix,
        user=user,
        report=report,
        result_status=result_status,
        time_from=time_from,
        time_to=time_to,
        min_latency_ms=min_latency_ms,
        mcp_only=mcp_only,
        hide_noise=hide_noise,
        category=category,
        limit=limit,
    )
    try:
        await asyncio.to_thread(db.write_audit, {
            "user_id": admin.get("user_id", ""),
            "user_name": admin.get("user_name", ""),
            "channel": "ADMIN",
            "action": "export_audit",
            "target": "audit_logs",
            "client_ip": request.client.host if request.client else "127.0.0.1",
            "user_agent": request.headers.get("user-agent", ""),
            "risk_level": "NORMAL",
            "detail": f"导出审计日志 {row_count} 条",
        })
    except Exception as exc:
        _logger.warning("Failed to write audit export self-audit: %s", exc)
    return Response(
        content=content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=audit_logs.csv"},
    )



@app.get("/api/version", tags=["System"])
async def get_app_version():
    return {"version": updater.get_current_version(), "app": "finereport-mcp", "package_version": updater.APP_VERSION}


@app.get("/api/admin/updates/status", tags=["Admin"])
async def admin_update_status(request: Request, authorization: Optional[str] = Header(None)):
    _require_admin(request, authorization)
    return await asyncio.to_thread(updater.get_status_payload)


class UpdateConfigBody(BaseModel):
    manifest_url: str = ""


@app.post("/api/admin/updates/config", tags=["Admin"])
async def admin_update_save_config(body: UpdateConfigBody, request: Request, authorization: Optional[str] = Header(None)):
    _require_admin(request, authorization)
    try:
        return await asyncio.to_thread(updater.save_update_config, body.manifest_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


class UpdateCheckBody(BaseModel):
    manifest_url: Optional[str] = None
    allow_insecure_http: bool = False


@app.post("/api/admin/updates/check", tags=["Admin"])
async def admin_update_check(body: UpdateCheckBody, request: Request, authorization: Optional[str] = Header(None)):
    _require_admin(request, authorization)
    try:
        return await updater.check_for_updates(body.manifest_url, allow_insecure_http=body.allow_insecure_http)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


class UpdateOnlineBody(BaseModel):
    version: str = ""
    download_url: str = ""
    sha256: str = ""
    allow_downgrade: bool = False
    allow_insecure_http: bool = False


@app.post("/api/admin/updates/apply-online", tags=["Admin"])
async def admin_update_apply_online(body: UpdateOnlineBody, request: Request, authorization: Optional[str] = Header(None)):
    csrf_err = _admin_csrf_error(request)
    if csrf_err is not None:
        return csrf_err
    _require_admin(request, authorization)
    try:
        job_id = await asyncio.to_thread(
            updater.start_update_job,
            "online", body.version, body.download_url, body.sha256, None,
            allow_downgrade=body.allow_downgrade,
            allow_insecure_http=body.allow_insecure_http,
        )
        return {"job_id": job_id, "ok": True}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@app.post("/api/admin/updates/apply-upload", tags=["Admin"])
async def admin_update_apply_upload(
    request: Request,
    version: str = "",
    sha256: str = "",
    allow_downgrade: bool = False,
    authorization: Optional[str] = Header(None),
):
    csrf_err = _admin_csrf_error(request)
    if csrf_err is not None:
        return csrf_err
    _require_admin(request, authorization)
    import uuid as _uuid
    try:
        updater._validate_sha256(sha256)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    incoming_dir = updater.DATA_DIR / "update_jobs" / "incoming"
    incoming_dir.mkdir(parents=True, exist_ok=True)
    jobs_root_dir = updater.DATA_DIR / "update_jobs"
    tmp_path = incoming_dir / f"upload_{_uuid.uuid4().hex[:12]}.bin"
    check_work: Optional[Path] = None
    total = 0
    max_bytes = updater.MAX_PACKAGE_MB * 1024 * 1024
    try:
        with open(tmp_path, "wb") as f:
            async for chunk in request.stream():
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    raise HTTPException(status_code=400, detail=f"安装包超过大小上限 {updater.MAX_PACKAGE_MB} MB")
                f.write(chunk)
        if total < 64:
            raise HTTPException(status_code=400, detail="未收到有效的安装包内容或文件过小")

        check_work = Path(tempfile.mkdtemp(prefix="precheck_", dir=str(jobs_root_dir)))
        try:
            info = await asyncio.to_thread(updater.inspect_package, tmp_path, check_work)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        target_ver = version.strip()
        job_id = await asyncio.to_thread(
            updater.start_update_job,
            "offline", target_ver, "", sha256.strip(), tmp_path,
            allow_downgrade=allow_downgrade,
        )
        return {"job_id": job_id, "ok": True, "package_version": target_ver or info.get("package_version"), "py_count": info.get("py_count")}
    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"安装包处理失败：{type(exc).__name__}: {str(exc)[:160]}")
    finally:
        if check_work is not None:
            shutil.rmtree(check_work, ignore_errors=True)
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except Exception:
            pass
