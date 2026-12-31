import asyncio
import base64
import contextvars
import functools
import hashlib
import json
import re
import secrets
import time
import urllib.parse
from datetime import datetime, timedelta
from typing import Annotated, Any, Dict, List, Optional, Tuple


from fastapi import HTTPException
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from pydantic import Field


from .crypto import VIEW_TICKET_TTL_SECONDS
from .database import mcp_request_ctx, set_audit_context
from .fr_client import FRAuthError, decode_fr_jwt_claims, login_finereport
from .pipeline import (
    UpstreamReauthRequiredError,
    _get_visible_reports,
    _safe_write_audit,
    _resolve_server,
    authorize_export_link_secure,
    check_login_bruteforce,
    clear_login_failure,
    db,
    execute_secure_analysis,
    execute_secure_query,
    inspect_report_params_secure,
    list_user_reports_secure,
    record_login_failure,
)


_request_ctx: contextvars.ContextVar[Optional[Dict[str, Any]]] = contextvars.ContextVar(
    "finereport_mcp_request_ctx", default=None
)
_stdio_ctx: Optional[Dict[str, Any]] = None
_mcp_upstream_reauth: contextvars.ContextVar[Optional[Dict[str, bool]]] = contextvars.ContextVar("fr_mcp_upstream_reauth", default=None)
_REAUTH_AUDIT_LAST: Dict[str, float] = {}


mcp_server = MCPServer(
    name="finereport-mcp",
    instructions=(
        "公司 FineReport（帆软）报表网关，仅查当前用户有权限的 CPT 普通报表（不支持 FRM/FVS 大屏）。\n"
        "【单表确认·最高优先级】默认一次只查用户确认的 1 张报表。拿不准或候选多张时先把候选名称+目录列给用户确认，严禁自行并行或连续试查多张报表；"
        "仅当用户明确要求一次查多张/对比多张时，才可逐张查询并传 user_requested_multi=true。"
        "ask_report 非精确表名遇多候选会 0ms 返回候选供确认（不查帆软），用户确认后传 user_confirmed=true 或直接查选定的 entry_id。\n"
        "【路由】精确表名一步查用 ask_report；确认 entry_id 后概况用 query_report，分组汇总用 analyze_report；参数拿不准先 inspect_report_params；"
        "要全量 Excel/CSV 或 oversized 直接 export_report（勿先 query 再导出）。\n"
        "【参数】params 的 key 传 name 或中文 label；日期 YYYY-MM-DD；多选传编码数组或简称；options 首项非默认值，未点名维度省略（勿传空串清空筛选，易触发全表慢查）；identity 参数省略。\n"
        "【速度口径】同 entry_id+params 缓存复用秒回，非用户要求勿 refresh=true；0 行或超时不换表盲试，先核对选项精确值；对比期天数不一致先说明口径；"
        "数值取自工具结果，链接用 Markdown 给出，不复述内部 token/缓存/审计细节。"
    ),
)

def set_stdio_context(
    token_info: Dict[str, Any],
    gateway_token: str = "",
    client_ip: str = "127.0.0.1",
    user_agent: str = "finereport-mcp-stdio",
) -> None:
    """Configure default execution context for stdio transport mode."""
    global _stdio_ctx
    _stdio_ctx = {
        "token_info": token_info,
        "gateway_token": gateway_token,
        "client_ip": client_ip,
        "user_agent": user_agent,
    }


READ_ONLY_TOOL = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=True)
EXPORT_TOOL = ToolAnnotations(read_only_hint=False, destructive_hint=False, idempotent_hint=True, open_world_hint=True)

F_ENTRY_ID = Annotated[str, Field(description="报表 entry_id（必须来自 list_my_reports / ask_report 返回的真实值，禁止编造）")]
F_PARAMS = Annotated[Optional[Dict[str, Any]], Field(description="源头筛选参数，key 用参数 name 或中文 label；未点名维度省略，勿传空串清空筛选")]
F_EXPAND_ALL = Annotated[Optional[list[str]], Field(description="逐维度展开（如一店一行）时传参数名列表；整体合计留空")]
F_REFRESH = Annotated[bool, Field(description="默认 False 复用缓存秒回；仅用户明确要求最新数据时传 True")]
F_RAW_PASS = Annotated[bool, Field(description="仅当明确掌握模板原生参数值与格式时传 True 跳过一次参数改写；一般保持 False")]
F_USER_MULTI = Annotated[bool, Field(description="仅用户明确要求一次查或对比多张报表时传 True，默认一次只查 1 张")]


async def _audit_mcp_action(
    ctx: Optional[Dict[str, Any]],
    action: str,
    detail: str = "",
    target: str = "",
    risk_level: str = "NORMAL",
    channel: str = "MCP",
) -> None:
    """为未被业务流水覆盖的 MCP 调用路径（身份查询、找表未命中/待确认、拦截、工具失败、资源读取）补写审计。"""
    try:
        info = (ctx or {}).get("token_info") or {}
        if not info.get("user_id"):
            return
        await _safe_write_audit({
            "server_id": info.get("server_id", ""),
            "user_id": info.get("user_id", ""),
            "user_name": info.get("user_name", ""),
            "dept_id": info.get("dept_id", ""),
            "channel": channel,
            "action": action,
            "target": str(target or "")[:200],
            "row_count": 0,
            "latency_ms": 0,
            "client_ip": (ctx or {}).get("client_ip", ""),
            "user_agent": (ctx or {}).get("user_agent", ""),
            "risk_level": risk_level,
            "detail": str(detail or "")[:300],
        })
    except Exception:
        pass


def _flag_upstream_reauth() -> None:
    st = _mcp_upstream_reauth.get()
    if isinstance(st, dict):
        st["v"] = True
    else:
        _mcp_upstream_reauth.set({"v": True})


def _tool_boundary(fn):
    @functools.wraps(fn)
    async def wrapper(*args, **kwargs):
        async def _audit_fail(exc_obj: Exception, final_msg: str) -> None:
            ctx_now = _request_ctx.get() or _stdio_ctx
            if ctx_now:
                await _audit_mcp_action(
                    ctx_now, "tool_error", f"{fn.__name__} 调用失败：{final_msg}",
                    target=fn.__name__, risk_level="WARN",
                )
        try:
            return await fn(*args, **kwargs)
        except UpstreamReauthRequiredError as exc:
            _flag_upstream_reauth()
            raise ToolError(str(exc)) from exc
        except ToolError as exc:
            await _audit_fail(exc, str(exc))
            raise
        except HTTPException as exc:
            msg = f"[{exc.status_code}] {exc.detail}"
            if exc.status_code == 401 and mcp_request_ctx.get():
                _flag_upstream_reauth()
            await _audit_fail(exc, msg)
            raise ToolError(msg) from exc
        except asyncio.TimeoutError as exc:
            msg = "[504] 查询/参数请求超时：上游报表计算超出预算。请缩小日期或维度筛选范围后重试，或直接调 export_report 导出全量 Excel。"
            await _audit_fail(exc, msg)
            raise ToolError(msg) from exc
        except Exception as exc:
            msg = f"[500] 工具执行异常（{type(exc).__name__}）：{str(exc)[:180]}"
            await _audit_fail(exc, msg)
            raise ToolError(msg) from exc
    return wrapper


def _get_ctx() -> Dict[str, Any]:
    ctx = _request_ctx.get() or _stdio_ctx
    if not ctx or not ctx.get("token_info"):
        raise ToolError("[401] 未授权：缺少有效网关 Bearer Token，请重新连接或完成 OAuth 授权。")
    return ctx


async def _ensure_cpt_report(ctx: Dict[str, Any], entry_id: str) -> Dict[str, Any]:
    try:
        server = _resolve_server(ctx["token_info"])
        reports = await _get_visible_reports(ctx["token_info"], server)
    except HTTPException as exc:
        raise ToolError(f"[{exc.status_code}] {exc.detail}")
    target = next((r for r in reports if r["entry_id"] == entry_id or r.get("path") == entry_id), None)
    if target and (target.get("report_type") or "cpt").lower() != "cpt":
        rtype = (target.get("report_type") or "").upper()
        raise ToolError(f"[400] 报表《{target.get('name')}》为 {rtype} 大屏/表单类，MCP 仅支持 CPT 普通报表。请调用 list_my_reports 查找 CPT 报表，或到帆软原生门户查看该大屏/表单。")
    if not target:
        info = ctx.get("token_info") or {}
        try:
            await _safe_write_audit({
                "server_id": server.get("id", "") if isinstance(server, dict) else "",
                "user_id": info.get("user_id", ""),
                "user_name": info.get("user_name", ""),
                "dept_id": info.get("dept_id", ""),
                "channel": "MCP",
                "action": "priv_escalation",
                "target": str(entry_id)[:200],
                "client_ip": ctx.get("client_ip", ""),
                "user_agent": ctx.get("user_agent", ""),
                "risk_level": "HIGH",
                "detail": f"MCP 越权或无效 entry_id 探测拦截：entry_id={str(entry_id)[:200]} 不在用户可见目录树中",
            })
        except Exception:
            pass
        raise ToolError(
            f"[403] 未在当前账号有权限的目录中找到该 CPT 报表（传入 entry_id={entry_id}）。"
            "entry_id 必须来自 list_my_reports 或 ask_report 返回，禁止猜测或编造。"
            "请调用 list_my_reports(keyword='报表关键词') 获取正确 entry_id，或调用 ask_report(keyword='关键词') 一步查询。"
        )
    return target

def _ctx_public_base(ctx: Dict[str, Any]) -> str:
    base = str(ctx.get("public_base_url") or "").strip().rstrip("/")
    if base:
        return base
    settings = db.get_settings()
    base = str(settings.get("public_base_url") or "").strip().rstrip("/")
    return base or "http://127.0.0.1:8000"


def _make_download_url(
    entry_id: str,
    fmt: str,
    params: Optional[Dict[str, Any]],
    ctx: Dict[str, Any],
    expand_all: Optional[list[str]] = None,
) -> str:
    base = _ctx_public_base(ctx)
    clean: Dict[str, Any] = {}
    for k, v in (params or {}).items():
        ks = str(k)
        if v is None or v == "" or ks.startswith("FINE_") or (ks.startswith("__") and ks != "__expand_all__"):
            continue
        clean[ks] = v
    for k, v in list(clean.items()):
        if isinstance(v, list) and len(v) > 100:
            clean[k] = "__ALL_ITEMS__"
    if expand_all:
        clean["__expand_all__"] = ",".join(str(x) for x in expand_all if str(x).strip())
    norm: Dict[str, Any] = {}
    for k, v in clean.items():
        if isinstance(v, list):
            if not v:
                continue
            norm[str(k)] = [str(x) for x in v] if len(v) > 1 else str(v[0])
        else:
            norm[str(k)] = str(v)
    info = ctx.get("token_info") or {}
    ticket = db.cipher.sign_ticket(
        {
            "e": str(entry_id),
            "f": str(fmt),
            "u": str(info.get("user_id") or ""),
            "n": str(info.get("user_name") or ""),
            "d": str(info.get("dept_id") or ""),
            "s": str(info.get("server_id") or ""),
            "h": str(info.get("token_hash") or ""),
            "p": norm,
        },
        ttl_seconds=900,
    )
    qs = urllib.parse.urlencode(norm, doseq=True)
    parts = [f"format={urllib.parse.quote(str(fmt))}"]
    if qs:
        parts.append(qs)
    parts.append("ticket=" + urllib.parse.quote(ticket))
    return f"{base}/api/v1/export/{urllib.parse.quote(str(entry_id))}?{'&'.join(parts)}"

def _clean_param_notes(notes: Optional[List[Any]], max_items: int = 5) -> List[str]:
    """过滤纯技术样板备注，减少 AI 把内部解析过程复述给用户；保留实质性提醒。"""
    out: List[str] = []
    for n in (notes or []):
        s = str(n or "").strip()
        if not s:
            continue
        if s.startswith("说明：其余多选维度"):
            continue
        if s.startswith("提示：以下多选筛选参数本次未显式传入"):
            continue
        s = s.replace("，通过帆软原生参数面板会话提交", "")
        out.append(s)

    seen = set()
    dedup = []
    for x in out:
        if x not in seen:
            seen.add(x)
            dedup.append(x)
    return dedup[:max_items]


def _make_preview_url(entry_id: str, params: Optional[Dict[str, Any]], ctx: Dict[str, Any], expand_all: Optional[list[str]] = None) -> str:
    """生成 MCP 原生查看链接：走网关 /api/v1/view 短期查看票据（自动种浏览器会话 Cookie 后 302 到决策系统官方入口），浏览器未登录网关也能直接打开。"""
    base = _ctx_public_base(ctx)
    clean: Dict[str, Any] = {}
    for k, v in (params or {}).items():
        ks = str(k)
        if v is None or v == "" or ks.startswith("__") or ks.startswith("FINE_"):
            continue
        if isinstance(v, list):
            items = [str(x) for x in v if str(x).strip()]
            if not items or len(items) > 20:
                continue
            clean[ks] = ",".join(items)
        else:
            clean[ks] = str(v)
        if len(clean) >= 8:
            break
    qs = urllib.parse.urlencode(clean, doseq=True)
    info = ctx.get("token_info") or {}
    t_hash = str(info.get("token_hash") or "")
    if not t_hash:
        url = f"{base}/webroot/decision/v10/entry/access/{urllib.parse.quote(str(entry_id), safe='')}"
        return f"{url}?{qs}" if qs else url
    ticket = db.cipher.sign_ticket(
        {"k": "view", "e": str(entry_id), "u": str(info.get("user_id") or ""), "h": t_hash},
        ttl_seconds=max(1800, int(db.get_settings().get("view_ticket_ttl_minutes", 120) or 120) * 60),
    )
    url = f"{base}/api/v1/view/{urllib.parse.quote(str(entry_id), safe='')}?vt={urllib.parse.quote(ticket)}"
    return f"{url}&{qs}" if qs else url

def _enrich_export_links(links: Optional[Dict[str, str]], ctx: Dict[str, Any]) -> Dict[str, str]:
    """把导出链接统一重建为带短期下载 ticket 的完整绝对地址（只保留原生 excel/csv 主推格式）。"""
    base = _ctx_public_base(ctx)
    out: Dict[str, str] = {}
    for fmt in ("excel", "csv"):
        url = str((links or {}).get(fmt) or "").strip()
        if not url:
            continue
        if url.startswith("/"):
            url = f"{base}{url}"
        parsed = urllib.parse.urlparse(url)
        eid = urllib.parse.unquote(parsed.path.rsplit("/", 1)[-1])
        if not eid:
            continue
        params: Dict[str, Any] = {}
        req_fmt = fmt
        for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
            if k == "format":
                req_fmt = str(v or fmt)
                continue
            if k in ("token", "ticket"):
                continue
            if k in params:
                params[k] = params[k] + [v] if isinstance(params[k], list) else [params[k], v]
            else:
                params[k] = v
        out[fmt] = _make_download_url(eid, req_fmt, params, ctx)
    return out


def _strip_report_suffix(keyword: str) -> str:
    kw = (keyword or "").strip()
    for _ in range(3):
        changed = False
        for suf in ("明细表", "统计表", "汇总表", "查询表", "报表", "明细", "汇总", "统计"):
            if kw.endswith(suf) and len(kw) > len(suf):
                kw = kw[: -len(suf)].strip()
                changed = True
                break
        if not changed:
            break
    return kw


def _fallback_report_candidates(keyword: str, all_cpt: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], str]:
    """常规子串搜索 0 命中时的保守回退：口语核心词反向包含 > 近似错字二元组匹配。返回 (候选, 生效词或空)。"""
    kw = (keyword or "").strip()
    if not kw or not all_cpt:
        return [], ""

    cleaned = re.sub(r"(帮我看看|帮我查一下|帮我查下|帮我|请问一下|请问|我想看看|我想看|我想要|我想|我要|看看|查一下|查下|查询|大概有多少|有多少|大概|怎么样|如何|情况|一下)", "", kw)
    cleaned = re.sub(r"(的|报表|明细)", "", cleaned).strip()
    cleaned = re.sub(r"(\d{1,2})月份?", "", cleaned)
    cleaned = cleaned.replace("十二月份", "").replace("十二个月", "")

    cleaned = re.sub(r"(十一|十二|[一二三四五六七八九十])月份?", "", cleaned)
    if 2 <= len(cleaned) <= 12 and cleaned != kw:
        hits = [r for r in all_cpt if cleaned.lower() in str(r.get("name") or "").lower()]
        if hits:
            return hits[:10], cleaned

    scored = []
    for r in all_cpt:
        nm = str(r.get("name") or "")
        core = re.sub(r"^\d+[._-]?", "", nm)
        core = re.sub(r"(报表|明细|数据|查询|表|汇总)+$", "", core).strip()
        core_clean = re.sub(r"[^\u4e00-\u9fa5a-zA-Z0-9]", "", core)
        if len(core_clean) >= 3 and core_clean in kw:
            scored.append((len(core_clean), core_clean, r))
    if scored:
        best_len = max(x[0] for x in scored)
        best_core = next(x[1] for x in scored if x[0] == best_len)
        top = [r for ln, _, r in sorted(scored, key=lambda x: -x[0]) if ln == best_len][:6]
        return top, best_core

    kw_clean = re.sub(r"[^\u4e00-\u9fa5a-zA-Z0-9]", "", re.sub(r"(报表|明细)$", "", kw))
    if 3 <= len(kw_clean) <= 12:
        def _bg(s: str) -> set:
            return {s[i:i + 2] for i in range(len(s) - 1)}
        bkw = _bg(kw_clean)
        near = []
        for r in all_cpt:
            nm = str(r.get("name") or "")
            core = re.sub(r"^\d+[._-]?|报表$|明细$", "", nm).strip()
            n_clean = re.sub(r"[^\u4e00-\u9fa5a-zA-Z0-9]", "", core)
            if len(n_clean) < 3:
                continue
            bn = _bg(n_clean)
            score = len(bkw & bn) / max(1, max(len(bkw), len(bn)))
            if score >= 0.66:
                near.append((score, r))
        if near:
            near.sort(key=lambda x: (-x[0], len(str(x[1].get("name") or "")), str(x[1].get("name") or "")))
            best_s = near[0][0]
            top = [r for s, r in near if s >= best_s - 0.05][:5]
            label_name = re.sub(r"(报表|明细)$", "", str(top[0].get("name") or ""))
            return top, label_name + "(近似纠错匹配)"
    return [], ""


async def _search_cpt_reports(
    ctx: Dict[str, Any],
    keyword: str,
    channel_action: str = "MCP",
    force_refresh: bool = False,
) -> Tuple[List[Dict[str, Any]], str]:
    """搜索可见 CPT 报表；0 命中时自动去掉'报表/明细'等后缀重试一次。返回 (结果, 实际生效关键词)。"""
    reports = await list_user_reports_secure(
        token_info=ctx["token_info"],
        keyword=keyword,
        report_type="cpt",
        channel="MCP",
        client_ip=ctx["client_ip"],
        user_agent=ctx["user_agent"],
        force_refresh=force_refresh,
    )
    used_kw = keyword
    if not reports and keyword.strip():
        shorter = _strip_report_suffix(keyword)
        if shorter and shorter != keyword.strip():
            reports = await list_user_reports_secure(
                token_info=ctx["token_info"],
                keyword=shorter,
                report_type="cpt",
                channel="MCP",
                client_ip=ctx["client_ip"],
                user_agent=ctx["user_agent"],
            )
            used_kw = shorter
    if not reports and keyword.strip():
        all_cpt = await list_user_reports_secure(
            token_info=ctx["token_info"], keyword="", report_type="cpt", channel="MCP",
            client_ip=ctx["client_ip"], user_agent=ctx["user_agent"],
        )
        cands, label = _fallback_report_candidates(keyword, all_cpt)
        if cands:
            return cands, label
    return reports, used_kw


async def _augment_with_param_value_matches(
    ctx: Dict[str, Any],
    keyword: str,
    reports: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Tuple[str, str, str]]]:
    """当关键词更像参数值（如活动名/计划名）而非报表名时，用本地已缓存下拉选项反查可见报表。纯内存检索。"""
    kw = (keyword or "").strip()
    if len(kw) < 2:
        return reports, []
    kw_norm = kw.lower().removesuffix(".cpt")
    if any(str(r.get("name") or "").lower().removesuffix(".cpt") == kw_norm for r in reports[:3]):
        return reports, []
    info = ctx.get("token_info") or {}
    uid = str(info.get("user_id") or "")
    sid = str(info.get("server_id") or "")
    from .pipeline import find_reports_by_param_value
    pv_hits = find_reports_by_param_value(sid, uid, kw, limit=8)
    if not pv_hits:
        return reports, []
    vis = await list_user_reports_secure(
        token_info=ctx["token_info"], keyword="", report_type="cpt", channel="MCP",
        client_ip=ctx["client_ip"], user_agent=ctx["user_agent"], write_audit=False,
    )
    visible_map = {str(r.get("entry_id")): r for r in vis}
    extra_items: List[Dict[str, Any]] = []
    used_pv: List[Tuple[str, str, str]] = []
    for eid, pname, pval in pv_hits:
        if eid not in visible_map:
            continue
        cloned = dict(visible_map[eid])
        cloned["_matched_param"] = pname
        cloned["_matched_value"] = pval
        extra_items.append(cloned)
        used_pv.append((eid, pname, pval))
    if not extra_items:
        return reports, []
    extra_ids = {str(r.get("entry_id")) for r in extra_items}
    merged = extra_items + [r for r in reports if str(r.get("entry_id")) not in extra_ids]
    return merged, used_pv


def _check_multi_table_gate(ctx: Dict[str, Any], entry_id: str, user_requested_multi: bool) -> Optional[str]:
    """同一连接 8 秒窗口内禁止对另一张不同报表发起连续/并发查询（状态跨 worker 共享），除非用户明确要求一次查多张。返回 None 放行。"""
    info = ctx.get("token_info") or {}
    key = str(info.get("token_hash") or info.get("token_prefix") or info.get("user_id") or "anon")
    if user_requested_multi:
        db.set_guard_state(f"mt:{key}", str(entry_id))
        return None
    hit = db.check_and_touch_multi_table_guard(key, str(entry_id), 8.0)
    if hit:
        gap_s = max(0, int(hit[1]))
        try:
            db.write_audit({
                "server_id": info.get("server_id", ""),
                "user_id": info.get("user_id", ""),
                "user_name": info.get("user_name", ""),
                "dept_id": info.get("dept_id", ""),
                "channel": "MCP",
                "action": "multi_table_blocked",
                "target": str(entry_id)[:200],
                "row_count": 0,
                "latency_ms": 0,
                "client_ip": ctx.get("client_ip", ""),
                "user_agent": ctx.get("user_agent", ""),
                "risk_level": "WARN",
                "detail": f"8 秒内跨表连查拦截：刚查过报表 {str(hit[0])[:40]}，本次目标 {str(entry_id)[:60]}（0 次请求帆软）",
            })
        except Exception:
            pass
        return (
            f"本次未执行查询（已拦截同一轮内对第 2 张不同报表的连续/并发调用，0 次请求帆软，0ms 返回）。\n"
            f"原因：{gap_s} 秒前刚查询了另一张报表；默认规则是每次只查用户确认的 1 张报表。\n"
            f"下一步：请先把已查到的报表结果回复给用户，并询问用户是否还需要查当前这张报表（entry_id={entry_id}）。"
            f"若用户已经明确表示要一次查多张/对比多张报表，重新调用时传 user_requested_multi=true。"
        )
    return None


def _whoami_upstream_state(sid: str, uid: str, fr_tok: str) -> Tuple[str, bool]:
    try:
        sess = db.get_user_fr_session(sid, uid)
        if sess and sess.get("fr_auth_token"):
            fr_tok = sess["fr_auth_token"]
    except Exception:
        pass
    auto_renew = False
    try:
        auto_renew = bool(db.has_user_fr_renewal_credential(sid, uid))
    except Exception:
        pass
    return fr_tok, auto_renew


@mcp_server.tool(title="查看当前登录身份", annotations=READ_ONLY_TOOL, structured_output=False)
@_tool_boundary
async def whoami() -> str:
    """查看当前网关 Token 对应的帆软身份、角色、有效期与上游自动续期状态。"""
    ctx = _get_ctx()
    info = ctx["token_info"]
    sid = str(info.get("server_id") or "")
    uid = str(info.get("user_id") or "")
    fr_tok = str(info.get("fr_auth_token") or "")
    fr_tok, auto_renew = await asyncio.to_thread(_whoami_upstream_state, sid, uid, fr_tok)
    claims = decode_fr_jwt_claims(fr_tok) if fr_tok else {}
    exp_ts = claims.get("exp")
    import time as _time
    jwt_exp_str = (
        datetime.fromtimestamp(float(exp_ts)).strftime("%Y-%m-%d %H:%M:%S")
        if isinstance(exp_ts, (int, float)) and exp_ts > 0 else None
    )
    jwt_expired = bool(isinstance(exp_ts, (int, float)) and _time.time() >= float(exp_ts)) if exp_ts else None
    await _audit_mcp_action(ctx, "whoami", f"身份校验：{info.get('user_name') or uid}（{uid}）", target=uid)
    return json.dumps(
        {
            "user_id": info.get("user_id"),
            "user_name": info.get("user_name"),
            "server_id": sid,
            "roles": info.get("roles") or [],
            "is_admin": bool(info.get("is_admin")),
            "token_prefix": info.get("token_prefix"),
            "gateway_token_expires_at": info.get("expires_at"),
            "upstream_fr_jwt_expires_at": jwt_exp_str,
            "upstream_jwt_expired_by_clock": jwt_expired,
            "upstream_auto_renew_enabled": auto_renew,
            "upstream_hint": "已启用上游自动续期，帆软会话过期会自动重登。" if auto_renew else "未开启自动续期；若遇上游会话失效，请重新连接 OAuth 授权。",
        },
        ensure_ascii=False,
        separators=(",", ": "),
    )


@mcp_server.tool(title="搜索可访问报表", annotations=READ_ONLY_TOOL, structured_output=False)
@_tool_boundary
async def list_my_reports(
    keyword: Annotated[str, Field(description="报表名、目录名或业务关键词，空格分隔多词；留空列出目录内报表")] = "",
    report_type: Annotated[str, Field(description="固定传 'cpt'（MCP 仅支持 CPT 普通报表，不支持大屏）")] = "cpt",
    limit: Annotated[int, Field(description="每页条数（默认 20，最大 100）")] = 20,
    offset: Annotated[int, Field(description="翻页跳过条数，配合 has_more 使用")] = 0,
    refresh: F_REFRESH = False,
) -> str:
    """按关键词搜索有权限的 CPT 报表，返回名称、目录与 entry_id。"""
    ctx = _get_ctx()
    rt_norm = str(report_type or "cpt").strip().lower()
    if rt_norm not in ("", "cpt"):
        raise ToolError(f"[400] list_my_reports 仅检索 CPT 普通报表（不支持 FVS/FRM 大屏，传入 report_type={report_type} 已拒绝）。请省略 report_type 或传 'cpt'。")
    limit = max(1, min(int(limit or 20), 100))
    offset = max(0, int(offset or 0))
    reports, used_kw = await _search_cpt_reports(ctx, keyword, force_refresh=refresh)
    reports, pv_used = await _augment_with_param_value_matches(ctx, keyword, reports)

    total = len(reports)
    page = reports[offset: offset + limit]
    compact = []
    for r in page:
        item = {"entry_id": r["entry_id"], "name": r["name"], "folder": r.get("folder", "")}
        desc = str(r.get("description") or "").strip()
        if desc:
            item["description"] = desc[:60]
        if r.get("_matched_param"):
            item["matched_param"] = r["_matched_param"]
            item["matched_value"] = r.get("_matched_value") or ""
        compact.append(item)

    payload: Dict[str, Any] = {
        "total_matched": total,
        "returned": len(page),
        "count": len(page),
        "offset": offset,
        "limit": limit,
        "has_more": (offset + len(page)) < total,
        "reports": compact,
    }
    if used_kw and used_kw != keyword:
        payload["matched_keyword"] = used_kw
    if total == 0:
        payload["hint"] = (
            "未命中 CPT 报表。可换核心业务名词/同义词重试，或调 list_my_reports(keyword='', limit=20) 浏览目录；"
            "同名多张时按 folder 确认主体；大屏 FRM/FVS 不支持 MCP 查询。"
        )
    elif pv_used:
        pv0 = pv_used[0]
        payload["hint"] = f"已按参数值匹配（如参数 {pv0[1]} 选项含「{pv0[2]}」）：优先只查第 1 张，传 params={{{pv0[1]}: {pv0[2]!r}}}，不要并行盲查多张相似报表。"
    elif total >= 5 and keyword.strip():
        payload["hint"] = "候选较多：禁止并行试查多张相似报表；若关键词是活动名/计划名，优先看带 matched_param 的候选传该参数查询，否则先只查第 1 张确认口径，不要反复拉全量目录。"
    elif offset + len(page) < total:
        payload["hint"] = f"共 {total} 张，可传 offset={offset + len(page)} 翻页或用更具体关键词缩小范围；禁止分页遍历全目录后逐张试查。"
    elif not keyword.strip():
        payload["hint"] = "未传关键词时仅列部分目录。问业务数据请直接用业务关键词调 ask_report(keyword=业务词) 一步查数，不要拉全目录自行试表。"
    else:
        payload["hint"] = "下一步：优先用 ask_report(keyword=..., ...) 一步查数；已知 entry_id 时可先 inspect_report_params 再 query_report/analyze_report。"
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


async def _query_core(
    ctx: Dict[str, Any],
    entry_id: str,
    params: Optional[Dict[str, Any]] = None,
    refresh: bool = False,
    expand_all: Optional[list[str]] = None,
    raw_passthrough: bool = False,
    skip_ensure: bool = False,
) -> Dict[str, Any]:
    if not skip_ensure:
        await _ensure_cpt_report(ctx, entry_id)
    try:
        return await execute_secure_query(
            token_info=ctx["token_info"],
            entry_id=entry_id,
            raw_params=params or {},
            channel="MCP",
            client_ip=ctx["client_ip"],
            user_agent=ctx["user_agent"],
            force_refresh=refresh,
            expand_all=expand_all,
            raw_passthrough=raw_passthrough,
        )
    except HTTPException as exc:
        raise ToolError(f"[{exc.status_code}] {exc.detail}") from exc


async def _analysis_core(
    ctx: Dict[str, Any],
    entry_id: str,
    params: Optional[Dict[str, Any]] = None,
    filters: Optional[list[dict[str, Any]]] = None,
    group_by: Optional[list[str]] = None,
    metrics: Any = None,
    sort_by: str = "",
    sort_order: str = "desc",
    limit: int = 50,
    offset: int = 0,
    dataset_index: int = 0,
    refresh: bool = False,
    expand_all: Optional[list[str]] = None,
    raw_passthrough: bool = False,
    skip_ensure: bool = False,
) -> Dict[str, Any]:
    if not skip_ensure:
        await _ensure_cpt_report(ctx, entry_id)
    try:
        return await execute_secure_analysis(
            token_info=ctx["token_info"],
            entry_id=entry_id,
            raw_params=params or {},
            filters=filters,
            group_by=group_by,
            metrics=metrics,
            sort_by=sort_by,
            sort_order=sort_order,
            limit=max(1, min(int(limit or 50), 200)),
            offset=max(0, int(offset or 0)),
            dataset_index=dataset_index,
            include_total_rows=True,
            channel="MCP",
            client_ip=ctx["client_ip"],
            user_agent=ctx["user_agent"],
            force_refresh=refresh,
            expand_all=expand_all,
            raw_passthrough=raw_passthrough,
        )
    except HTTPException as exc:
        detail = str(exc.detail)
        if exc.status_code == 400 and ("多区块" in detail or "group_by" in detail):
            detail += " 建议：多区块复合排版报表不支持分组，改用 export_report(format='excel') 导出原表分析，或用 list_my_reports 换同业务单区块明细表。"
        raise ToolError(f"[{exc.status_code}] {detail}") from exc


@mcp_server.tool(title="关键词找报表并一步取数", annotations=READ_ONLY_TOOL, structured_output=False)
@_tool_boundary
async def ask_report(
    keyword: Annotated[str, Field(description="报表名或核心业务词，必填")],
    params: F_PARAMS = None,
    filters: Annotated[Optional[list[dict[str, Any]]], Field(description="结果列筛选 [{'column','op','value'}]，源头条件放 params")] = None,
    group_by: Annotated[Optional[list[str]], Field(description="分组列名列表（仅单区块明细表支持）")] = None,
    metrics: Annotated[Optional[Any], Field(description="聚合定义：{'列':'sum'} 或 [{'column','agg','alias'}]")] = None,
    sort_by: Annotated[str, Field(description="排序列名或指标别名")] = "",
    sort_order: Annotated[str, Field(description="排序方向：asc/desc")] = "desc",
    limit: Annotated[int, Field(description="返回行数 1-200，默认 50")] = 50,
    expand_all: F_EXPAND_ALL = None,
    user_confirmed: Annotated[bool, Field(description="多候选经用户确认后传 True")] = False,
    user_requested_multi: F_USER_MULTI = False,
    refresh: F_REFRESH = False,
) -> str:
    """精确表名一步查数；多候选默认先返回候选请用户确认，确认后再查 1 张。"""
    ctx = _get_ctx()
    keyword = (keyword or "").strip()
    if not keyword:
        raise ToolError("[400] 请提供 keyword（报表名称或业务关键词），如 '销售日报'、'库存'。")

    matches, used_kw = await _search_cpt_reports(ctx, keyword)
    matches, pv_used = await _augment_with_param_value_matches(ctx, keyword, matches)

    if not matches:
        await _audit_mcp_action(ctx, "ask_not_found", f"智能找表未命中：关键词「{keyword[:80]}」", target=keyword[:120])
        tip_short = (
            "换行业同义词/全称或目录词再试（如 费控→预算/报销、早餐→早市/餐段）"
            if len(keyword) <= 3 else
            "提炼 2~6 字核心业务名词再调一次（去掉长句修饰词）"
        )
        return (
            f"未找到匹配「{keyword}」的可访问 CPT 普通报表（FRM/FVS 大屏不支持，系统不做模糊猜测强查，以防查错报表误导用户）。\n\n"
            "处理顺序（**严禁拿无关报表冒充查询结果**）：\n"
            f"1. {tip_short}（最多再换词尝试 1 次）。\n"
            "2. 若仍找不到，直接向用户说明未搜到对应报表，请用户提供报表全名或所在业务目录（如供应链、会员、财务），或用 list_my_reports(keyword='') 分页浏览目录。"
        )

    kw_norm = keyword.lower().removesuffix(".cpt")
    exact = [r for r in matches if str(r["name"]).lower().removesuffix(".cpt") == kw_norm]
    chosen = exact[0] if exact else matches[0]

    same_name = [r for r in matches if r["entry_id"] != chosen["entry_id"] and r["name"] == chosen["name"]]
    alt_reports = []
    seen_names = {chosen["name"]}
    for r in matches:
        if r["entry_id"] == chosen["entry_id"] or r["name"] in seen_names:
            continue
        alt_reports.append(r)
        seen_names.add(r["name"])
        if len(alt_reports) >= 3:
            break

    header_lines = [
        f"> 已自动匹配报表：《{chosen['name']}》（目录：{chosen.get('folder') or '根目录'}，entry_id=`{chosen['entry_id']}`）",
    ]
    if used_kw != keyword:
        header_lines.append(f"> （原关键词「{keyword}」未直接命中，已用核心词「{used_kw}」匹配）")
    if same_name:
        header_lines.append(f"> 注意：存在 {len(same_name)} 张同名报表在不同目录，本次默认查《{chosen['name']}》（{chosen.get('folder') or '根目录'}）；若用户指定主体不符请改用对应 entry_id 重查：")
        for i, r in enumerate(same_name[:4], 1):
            header_lines.append(f">   同名{i}. 《{r['name']}》目录={r.get('folder') or '根目录'} entry_id=`{r['entry_id']}`")
    if alt_reports:
        header_lines.append("> 若这不是目标报表，可改用以下候选 entry_id 直接调 query_report / analyze_report：")
        for i, r in enumerate(alt_reports, 1):
            header_lines.append(f">   {i}. 《{r['name']}》（{r.get('folder') or '根目录'}）entry_id=`{r['entry_id']}`")
    if not exact and not user_confirmed and (alt_reports or same_name):
        confirm_header = "\n".join(header_lines)
        await _audit_mcp_action(
            ctx, "ask_confirm",
            f"智能找表多候选待用户确认：关键词「{keyword[:80]}」，候选含《{chosen['name']}》等 {len(alt_reports) + 1 + len(same_name)} 张（未请求帆软）",
            target=chosen["entry_id"],
        )
        return (
            "【请先向用户确认目标报表】当前关键词匹配到多张候选，本次暂未执行查询（0 次请求帆软，立即返回），避免猜错报表让用户久等。\n\n"
            + confirm_header
            + "\n\n给 AI 的下一步：把上面候选（名称+目录）简要列给用户，请用户确认要查哪一张，不要自行逐个试查。"
            "用户确认后：用确认的 entry_id 调 query_report/analyze_report，或重调 ask_report 传精确报表全名 keyword（或加 user_confirmed=true 表示确认查第 1 张候选）。"
            "若用户明确要求一次查多张/对比多张报表，再按用户指定的报表逐张查询并传 user_requested_multi=true。"
        )
    auto_params = dict(params or {})
    if chosen.get("_matched_param") and chosen.get("_matched_value"):
        ap_k = str(chosen["_matched_param"])
        ap_v = str(chosen["_matched_value"])
        if auto_params.get(ap_k) in (None, "", []):
            auto_params[ap_k] = ap_v
            header_lines.append(f"> 已按参数值自动填参：{ap_k} = {ap_v}（来自下拉选项匹配，避免空参全量慢查）")
    header = "\n".join(header_lines)
    gate_ask = await asyncio.to_thread(_check_multi_table_gate, ctx, chosen["entry_id"], user_requested_multi)
    if gate_ask:
        return gate_ask
    use_analysis = bool(filters or group_by or metrics or sort_by)
    if use_analysis:
        try:
            res = await _analysis_core(
                ctx, chosen["entry_id"], params=auto_params, filters=filters, group_by=group_by, metrics=metrics,
                sort_by=sort_by, sort_order=sort_order, limit=limit, expand_all=expand_all, refresh=refresh,
            )
        except ToolError as exc:
            msg = str(exc)
            if msg.startswith("[413]") or "超过 AI 解析上限" in msg or "oversized" in msg.lower():
                guide = await _build_oversized_excel_guidance(ctx, chosen["entry_id"], auto_params, msg)
                return f"{header}\n\n{guide}"
            raise
        body = await _format_analysis_output(ctx, res, chosen["entry_id"], auto_params)
    else:
        res = await _query_core(ctx, chosen["entry_id"], params=auto_params, refresh=refresh, expand_all=expand_all)
        body = await _format_query_output(ctx, res, chosen["entry_id"], auto_params, expand_all)
    return f"{header}\n\n{body}"


def _compact_opt_list(opts: list) -> List[Any]:
    out: List[Any] = []
    for o in (opts or [])[:20]:
        if isinstance(o, dict):
            v = str(o.get("value") if o.get("value") is not None else "")
            t = str(o.get("text") if o.get("text") is not None else v)
            out.append(v if v == t else {"value": v, "text": t})
        elif o is not None:
            out.append(o)
    return out


@mcp_server.tool(title="查看报表查询参数", annotations=READ_ONLY_TOOL, structured_output=False)
@_tool_boundary
async def inspect_report_params(
    entry_id: F_ENTRY_ID,
    param: Annotated[str, Field(description="可选：只搜某个参数的下拉选项（参数 name 或中文 label）")] = "",
    option_keyword: Annotated[str, Field(description="可选：按关键词搜索下拉选项全部匹配值（不受前20项预览限制）")] = "",
) -> str:
    """查看报表参数定义、默认值、日期格式、多选标志与下拉候选预览；传 option_keyword 可按关键词搜选项精确值。"""
    ctx = _get_ctx()
    await _ensure_cpt_report(ctx, entry_id)
    try:
        info = await asyncio.wait_for(
            inspect_report_params_secure(
                token_info=ctx["token_info"],
                entry_id=entry_id,
                channel="MCP",
                client_ip=ctx["client_ip"],
                user_agent=ctx["user_agent"],
            ),
            timeout=45.0,
        )
    except HTTPException as exc:
        raise ToolError(f"[{exc.status_code}] {exc.detail}") from exc

    opt_kw = str(option_keyword or "").strip().lower()
    if opt_kw:
        try:
            from . import pipeline as _pipeline_mod
            full_map = await asyncio.wait_for(
                _pipeline_mod.get_full_param_options(ctx["token_info"], str(info.get("entry_id") or entry_id)),
                timeout=30.0,
            )
        except Exception:
            full_map = {}
        if not isinstance(full_map, dict):
            full_map = {}
        sel = str(param or "").strip().lower()
        terms = [t for t in opt_kw.split() if t]
        matches: List[Dict[str, Any]] = []
        preview_only: List[str] = []
        param_names: List[str] = []
        for p in (info.get("parameters") or []):
            if not isinstance(p, dict):
                continue
            pname = str(p.get("name") or "")
            plabel = str(p.get("label") or "")
            if not pname:
                continue
            param_names.append(pname)
            if sel and sel not in pname.lower() and sel not in plabel.lower():
                continue
            full_opts = full_map.get(pname)
            preview_opts = p.get("options") or []
            opts = full_opts or preview_opts
            hit_opts = []
            for o in opts:
                if isinstance(o, dict):
                    val = str(o.get("value") if o.get("value") is not None else "")
                    txt = str(o.get("text") if o.get("text") is not None else val)
                else:
                    val = txt = str(o)
                hay = f"{val} {txt}".lower()
                if all(t in hay for t in terms):
                    hit_opts.append(val if val == txt else {"value": val, "text": txt})
            if hit_opts:
                item_m: Dict[str, Any] = {"param": pname}
                if plabel and plabel != pname:
                    item_m["label"] = plabel
                item_m["matched_total"] = len(hit_opts)
                item_m["options"] = hit_opts[:30]
                if not full_opts:
                    try:
                        tot_n = int(p.get("options_count") or p.get("total_options") or len(preview_opts))
                    except Exception:
                        tot_n = len(preview_opts)
                    if tot_n > len(preview_opts):
                        preview_only.append(pname)
                        item_m["preview_only"] = True
                matches.append(item_m)
        result: Dict[str, Any] = {
            "entry_id": info.get("entry_id") or entry_id,
            "name": info.get("report_name") or info.get("name") or entry_id,
            "option_search": {"keyword": str(option_keyword).strip(), "param": str(param or "").strip()},
            "matched_params": len(matches),
            "matches": matches,
        }
        if preview_only:
            result["preview_only_params"] = preview_only
        hints: List[str] = []
        if not matches:
            hints.append("未找到包含该关键词的下拉选项。请换更短的核心词重试，或省略 option_keyword 查看参数预览。")
        if preview_only:
            hints.append(
                f"参数 {'、'.join(preview_only[:6])} 的下拉全量选项未加载成功，本次仅搜索了预览前几项（可能漏命中）；"
                "可稍后重试 option_keyword 搜索，或省略 option_keyword 查看参数预览。"
            )
        if not matches and sel and param_names:
            hints.append("可用参数名：" + "、".join(param_names[:20]) + "。")
        if hints:
            result["hint"] = " ".join(hints)
        return json.dumps(result, ensure_ascii=False, separators=(",", ":"))

    raw_params = [p for p in (info.get("parameters") or []) if isinstance(p, dict)]
    out_params: List[Dict[str, Any]] = []
    for p in raw_params:
        name = str(p.get("name") or "")
        if not name:
            continue
        label = str(p.get("label") or "")
        item: Dict[str, Any] = {"name": name}
        if label and label != name:
            item["label"] = label
        t_low = str(p.get("type") or "").lower()
        df = p.get("date_format")
        if df or "date" in t_low or t_low in ("year", "month"):
            item["date_format"] = str(df or "yyyy-MM-dd")
        if p.get("multi_select"):
            item["multi"] = True
        wm = str(p.get("watermark") or "").strip()
        req_flag = bool(p.get("required")) or ("必输" in wm)
        dv = p.get("default_value")
        has_def = dv not in (None, "")
        if p.get("identity_param"):
            item["identity"] = True
        elif req_flag:
            item["required"] = True
        if has_def and not p.get("identity_param"):
            item["default_value"] = dv
        elif has_def and p.get("identity_param"):
            item["default_value"] = dv
        if req_flag and not has_def:
            item["must_pass"] = True

        opts = p.get("options") or []
        c_opts = _compact_opt_list(opts)
        if c_opts:
            item["options"] = c_opts
            tot = p.get("options_count") or p.get("total_options") or len(opts)
            try:
                tot_n = int(tot)
            except Exception:
                tot_n = len(opts)
            if tot_n > len(c_opts):
                item["options_total"] = tot_n

        guide = ""
        first_opt = opts[0] if opts and isinstance(opts[0], dict) else None
        if p.get("identity_param"):
            guide = ""
        elif wm and wm not in ("必输", "必选"):
            guide = wm[:60]
        elif first_opt and str(first_opt.get("value")) != str(first_opt.get("text") or ""):
            guide = f"传 options 里的 value（示例 {first_opt.get('value')}={str(first_opt.get('text'))[:12]}）"
        elif p.get("options_note"):
            guide = str(p.get("options_note"))[:60]
        if guide:
            item["guide"] = guide
        out_params.append(item)

    rules = (
        "params 的 key 传 name（也支持中文 label）。options 首项只是字典顺序绝不是默认值，用户未点名的维度省略不传；"
        "options 项为字符串表示 value=text 可直接传，为对象时传 value（或让网关按名称匹配）。"
        "日期统一传 YYYY-MM-DD 自动转换。multi=true 传编码数组或简称逗号串。"
        "空串 '' 清除模板默认筛选（若因此 0 行则改为省略该 key）。"
        "expand_all=[参数name] 查一店一行。identity=true 为登录身份自动注入请省略。must_pass=true 表示无默认值需用户提供。"
    )
    out = {
        "entry_id": info.get("entry_id") or entry_id,
        "name": info.get("report_name") or info.get("name") or entry_id,
        "param_count": len(out_params),
        "parameters": out_params,
        "rules": rules if out_params else "该报表无参数控件，直接调 query_report(entry_id) 传 params={} 即可。",
    }
    _stats = None
    try:
        _stats = await asyncio.to_thread(db.get_report_query_stats, str(info.get("entry_id") or entry_id), 14)
    except Exception:
        _stats = None
    if _stats and _stats["runs"] >= 3 and (_stats["fails"] >= 1 or _stats["avg_ms"] >= 5000 or _stats["max_ms"] >= 15000):
        _avg_s = round(_stats["avg_ms"] / 1000.0, 1)
        _max_s = round(_stats["max_ms"] / 1000.0, 1)
        out["query_stats_14d"] = {"runs": _stats["runs"], "timeouts": _stats["fails"], "avg_s": _avg_s, "max_s": _max_s}
        out["perf_hint"] = (
            f"历史参考：近14天该报表被查询 {_stats['runs']} 次，平均 {_avg_s} 秒、最长 {_max_s} 秒、超时 {_stats['fails']} 次；"
            "多为未带有效筛选的全量计算所致。查询时尽量传有效筛选值（可用 option_keyword 搜选项编码），"
            "用户未给筛选条件时先告知可能较慢，或直接 export_report 导出原生文件。"
        )
    return json.dumps(out, ensure_ascii=False, separators=(",", ":"))


def _parse_day(val: Any) -> Optional[Any]:
    s = str(val or "").strip()
    for fmt in ("%Y%m%d", "%Y-%m-%d"):
        try:
            return datetime.strptime(s[:10] if fmt == "%Y-%m-%d" else s[:8], fmt)
        except Exception:
            continue
    return None


def _comparison_span_warning(applied: Dict[str, Any]) -> str:
    if not applied:
        return ""
    keys = {str(k).upper(): k for k in applied.keys() if k}

    def find_pair(names: Tuple[str, str]) -> Optional[Tuple[Any, int]]:
        k1, k2 = names
        if k1 not in keys or k2 not in keys:
            return None
        v1, v2 = applied[keys[k1]], applied[keys[k2]]
        d1, d2 = _parse_day(v1), _parse_day(v2)
        if not d1 or not d2 or d2 < d1:
            return None
        return (f"{v1}~{v2}", (d2 - d1).days + 1)

    main = find_pair(("KSSJ", "JSSJ"))
    if not main:
        main = find_pair(("KS", "JS")) if "KS" in keys and "JS" in keys else None
    if not main:
        for uk, orig_k in keys.items():
            if uk.endswith("KSSJ") and not uk.startswith(("HB", "TB")):
                jk = keys.get(uk[:-4] + "JSSJ")
                if jk:
                    d1, d2 = _parse_day(applied[orig_k]), _parse_day(applied[jk])
                    if d1 and d2 and d2 >= d1:
                        main = (f"{applied[orig_k]}~{applied[jk]}", (d2 - d1).days + 1)
                        break
    if not main:
        return None

    warns = []
    for label, pair in (("环比期", ("HBKSSJ", "HBJSSJ")), ("同比期", ("TBKSSJ", "TBJSSJ"))):
        cmp_span = find_pair(pair)
        if cmp_span and cmp_span[1] != main[1]:
            ratio = cmp_span[1] / max(1, main[1])
            if ratio > 1.5 or ratio < 0.5:
                warns.append(f"{label} {cmp_span[0]}（{cmp_span[1]}天）")
    if warns:
        return (
            f"【对比期口径强提醒】本期区间 {main[0]} 为 {main[1]} 天，而自动匹配/传入的 " + "、".join(warns)
            + f" 区间天数不一致！当前计算出的同环比百分比受统计天数差异严重影响，严禁直接当作真实业务涨跌汇报；"
            "如需可比结论请先向用户说明天数差异，并在 params 中显式传入等长对比期日期后重算。"
        )
    return ""


def _compact_applied(applied: Dict[str, Any]) -> Dict[str, Any]:
    return {
        str(k): v for k, v in (applied or {}).items()
        if v not in (None, "", []) and not str(k).startswith("FINE_") and not str(k).startswith("__")
    }


def _kv_table_for_wide_row(datasets: List[Dict[str, Any]], markdown_text: str) -> str:
    if not datasets or not isinstance(datasets[0], dict):
        return markdown_text
    d0 = datasets[0]
    rows = d0.get("rows") or []
    cols = d0.get("columns") or []
    if len(rows) != 1 or len(cols) <= 6 or not isinstance(rows[0], (list, tuple)):
        return markdown_text
    r0 = rows[0]
    lines = ["| 指标 | 值 |", "|---|---|"]
    for c, v in list(zip(cols, r0))[:45]:
        vs = str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")
        cs = str(c).replace("|", "\\|")
        lines.append(f"| {cs} | {vs} |")
    return "\n".join(lines)


async def _format_query_output(
    ctx: Dict[str, Any],
    res: Dict[str, Any],
    entry_id: str,
    params: Optional[Dict[str, Any]],
    expand_all: Optional[list[str]] = None,
) -> str:
    applied = res.get("applied_params") or params or {}
    datasets = [d for d in (res.get("datasets") or []) if isinstance(d, dict)]
    cols = list(datasets[0].get("columns") or []) if datasets else []
    enriched = _enrich_export_links(res.get("export_links"), ctx)
    excel_dl = enriched.get("excel") or _make_download_url(entry_id, "excel", applied, ctx, expand_all=expand_all)
    preview_url = _make_preview_url(entry_id, applied, ctx, expand_all=expand_all)
    is_multi = bool(res.get("image_heavy")) or any(d.get("multi_block") for d in datasets)

    clean_notes = _clean_param_notes(res.get("param_notes"), max_items=3)
    span_warn = _comparison_span_warning(applied)

    meta: Dict[str, Any] = {
        "entry_id": res.get("entry_id") or entry_id,
        "report_name": res.get("report_name") or "",
        "returned_rows": res.get("row_count"),
        "total_rows": res.get("total_original_rows", res.get("row_count")),
        "truncated": bool(res.get("truncated")),
        "cache_hit": bool(res.get("cache_hit")),
        "ms": res.get("latency_ms"),
        "preview_url": preview_url,
    }
    c_applied = _compact_applied(applied)
    if c_applied:
        meta["applied_params"] = c_applied
    if clean_notes:
        meta["param_notes"] = clean_notes[:2] if meta["cache_hit"] else clean_notes

    if res.get("oversized"):
        extra = f"\n\n数据量超大已停止在线解析，全量下载：[点击下载《{res['report_name']}》原生全量 Excel]({excel_dl})"
        return (
            (f"{res['empty_loop_warning']}\n\n" if res.get("empty_loop_warning") else "")
            + f"{res.get('summary') or ''}\n\n{extra.lstrip()}"
            + f"\n\n```json\n{json.dumps(meta, ensure_ascii=False, separators=(',', ':'))}\n```"
        )

    if is_multi:
        lines = [
            "> 本报表为多区块复杂排版，跨块拼接表格的行列口径不可靠，已省略自动拼接的 Markdown 明细以防误读指标；请改用原生页或导出全量 Excel 查看逐块数据：",
        ]
        for i, d in enumerate(datasets[:8]):
            dcols = list(d.get("columns") or [])[:12]
            lines.append(f"> - 块{i + 1}（{d.get('name') or '数据集'}）：约 {d.get('row_count', d.get('total_rows', 0))} 行，字段示例：{'、'.join(map(str, dcols))}")
        lines.append(f"> 原生页面查看：{preview_url}")
        body_md = "\n".join(lines)
        extra_parts: List[str] = []
        crit = [n for n in clean_notes if "【重要" in n or "警告" in n]
        if crit:
            extra_parts.append("> 注意：" + "；".join(crit[:2]))
        extra_parts.append(f"全量 Excel 导出下载（含本次条件）：[下载 Excel]({excel_dl})")
    else:
        body_md = _kv_table_for_wide_row(datasets, str(res.get("markdown") or ""))
        extra_parts = []
        crit = [n for n in clean_notes if "【重要" in n or "警告" in n]
        if crit:
            extra_parts.append("注意：" + "；".join(crit[:2]))
        if res.get("truncated"):
            total_n = res.get("total_original_rows", res.get("row_count"))
            extra_parts.append(f"> 共 {total_n} 行，上表为预览样本。全量文件：[下载 Excel]({excel_dl})")
        elif res.get("row_count") == 0 and cols:
            meta["output_columns"] = [str(c) for c in cols[:30]]

    prefix = ""
    if res.get("empty_loop_warning"):
        prefix += f"{res['empty_loop_warning']}\n\n"
    if span_warn:
        prefix += f"> {span_warn}\n\n"
    extra_str = ("\n\n" + "\n\n".join(extra_parts)) if extra_parts else ""
    return (
        f"{prefix}{res.get('summary') or ''}\n\n{body_md}{extra_str}\n\n"
        f"```json\n{json.dumps(meta, ensure_ascii=False, separators=(',', ':'))}\n```"
    )


@mcp_server.tool(title="查询报表概况（单表）", annotations=READ_ONLY_TOOL, structured_output=False)
@_tool_boundary
async def query_report(
    entry_id: F_ENTRY_ID,
    params: F_PARAMS = None,
    refresh: F_REFRESH = False,
    expand_all: F_EXPAND_ALL = None,
    raw_passthrough: F_RAW_PASS = False,
    user_requested_multi: F_USER_MULTI = False,
) -> str:
    """查单张报表概况（已确认 entry_id 时调用）。禁止跨表轮询试表或清空参数全表重跑。"""
    ctx = _get_ctx()
    await _ensure_cpt_report(ctx, entry_id)
    gate_msg = await asyncio.to_thread(_check_multi_table_gate, ctx, entry_id, user_requested_multi)
    if gate_msg:
        return gate_msg
    res = await _query_core(ctx, entry_id, params=params, refresh=refresh, expand_all=expand_all, raw_passthrough=raw_passthrough, skip_ensure=True)
    return await _format_query_output(ctx, res, entry_id, params, expand_all)


def _analysis_markdown_compact(res: Dict[str, Any]) -> str:
    rows = res.get("rows") or []
    if isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict) and len(rows[0]) > 6:
        r0 = rows[0]
        lines = ["| 指标 | 值 |", "|---|---|"]
        for k in list(r0.keys())[:60]:
            vs = str(r0.get(k) if r0.get(k) is not None else "").replace("|", "\\|").replace("\n", " ")
            ks = str(k).replace("|", "\\|")
            lines.append(f"| {ks} | {vs} |")
        return "\n".join(lines)
    return str(res.get("markdown") or "")


async def _format_analysis_output(ctx: Dict[str, Any], res: Dict[str, Any], entry_id: str, params: Optional[Dict[str, Any]]) -> str:
    applied = res.get("applied_params") or params or {}
    clean_notes = _clean_param_notes(res.get("param_notes"), max_items=2)
    span_warn = _comparison_span_warning(applied)
    meta: Dict[str, Any] = {
        "entry_id": res.get("entry_id") or entry_id,
        "matched_rows": res.get("matched_rows"),
        "returned_rows": res.get("returned_rows"),
        "truncated": bool(res.get("truncated")),
        "cache_hit": bool(res.get("cache_hit")),
        "ms": res.get("latency_ms"),
        "preview_url": _make_preview_url(entry_id, applied, ctx),
    }
    c_applied = _compact_applied(applied)
    if c_applied:
        meta["applied_params"] = c_applied
    if clean_notes and not meta["cache_hit"]:
        meta["param_notes"] = clean_notes

    extra = ""
    src_rows = res.get("source_total_rows") or 0
    m_rows = res.get("matched_rows") or 0
    if res.get("oversized") or src_rows > 50000 or m_rows > 50000:
        dl_url = _make_download_url(entry_id, "excel", applied, ctx)
        extra = (
            f"\n\n> 数据量较大（全量 {src_rows or m_rows} 行），若需逐行明细本地二次分析请调用 export_report(format='excel') 或直接下载："
            f"[下载全量 Excel]({dl_url})"
        )
    prefix = f"> {span_warn}\n\n" if span_warn else ""
    return (
        f"{prefix}{res.get('summary') or ''}\n\n{_analysis_markdown_compact(res)}{extra}\n\n"
        f"```json\n{json.dumps(meta, ensure_ascii=False, separators=(',', ':'))}\n```"
    )


@mcp_server.tool(title="分组汇总与筛选分析", annotations=READ_ONLY_TOOL, structured_output=False)
@_tool_boundary
async def analyze_report(
    entry_id: F_ENTRY_ID,
    params: F_PARAMS = None,
    filters: Annotated[Optional[list[dict[str, Any]]], Field(description="结果列筛选：[{'column','op':'eq|neq|gt|gte|lt|lte|contains|in|between|is_null|not_null','value'}]，源头条件放 params")] = None,
    group_by: Annotated[Optional[list[str]], Field(description="分组列名列表；留空返回明细")] = None,
    metrics: Annotated[Optional[Any], Field(description="聚合：{'列':'sum|avg|min|max|count|distinct_count'} 或 [{'column','agg','alias'}]")] = None,
    sort_by: Annotated[str, Field(description="排序列名或指标别名，留空按首指标降序")] = "",
    sort_order: Annotated[str, Field(description="排序方向：asc/desc")] = "desc",
    limit: Annotated[int, Field(description="返回行数 1-200，默认 50")] = 50,
    offset: Annotated[int, Field(description="分页偏移，默认 0")] = 0,
    dataset_index: Annotated[int, Field(description="Sheet 下标，默认 0")] = 0,
    refresh: F_REFRESH = False,
    expand_all: F_EXPAND_ALL = None,
    raw_passthrough: F_RAW_PASS = False,
    user_requested_multi: F_USER_MULTI = False,
) -> str:
    """对已确认报表做全量精确筛选、分组汇总与 Top-N 排名。列名用报表字段名；多区块不支持 group_by，改用 export_report。"""
    ctx = _get_ctx()
    await _ensure_cpt_report(ctx, entry_id)
    gate_msg = await asyncio.to_thread(_check_multi_table_gate, ctx, entry_id, user_requested_multi)
    if gate_msg:
        return gate_msg
    try:
        res = await _analysis_core(
            ctx, entry_id, params=params, filters=filters, group_by=group_by, metrics=metrics,
            sort_by=sort_by, sort_order=sort_order, limit=limit, offset=offset,
            dataset_index=dataset_index, refresh=refresh, expand_all=expand_all, raw_passthrough=raw_passthrough,
            skip_ensure=True,
        )
    except ToolError as exc:
        msg = str(exc)
        if msg.startswith("[413]") or "超过 AI 解析上限" in msg or "oversized" in msg.lower():
            return await _build_oversized_excel_guidance(ctx, entry_id, params or {}, msg)
        raise
    return await _format_analysis_output(ctx, res, entry_id, params)

async def _build_oversized_excel_guidance(
    ctx: Dict[str, Any],
    entry_id: str,
    params: Dict[str, Any],
    reason: str,
) -> str:
    """超大报表解析被拦截时，返回可直接点击下载的原生全量 Excel 引导（而非抛 500/413 报错）。"""
    try:
        auth_res = await authorize_export_link_secure(
            token_info=ctx["token_info"],
            entry_id=entry_id,
            raw_params=params,
            fmt="excel",
            channel="MCP_EXPORT",
            client_ip=ctx["client_ip"],
            user_agent=ctx["user_agent"],
            prefetch=False,
        )
        report_name = auth_res["report"]["name"]
        export_url = auth_res["export_url"]
    except HTTPException:
        report_name = entry_id
    export_url = _make_download_url(entry_id, "excel", params, ctx)

    return "\n".join([
        "【数据量过大，建议导出全量 Excel 分析】",
        f"原因：{reason}",
        "",
        f"请直接改用帆软原生流式导出完整 Excel（不受分页影响、不截断行数、无需 AI 内存解析）：",
        f"[点击下载《{report_name}》全量 Excel]({export_url})",
        "",
        "给 AI 的执行指引：",
        f"1. 立即把上面的 Markdown 下载链接发给用户（链接已带 15 分钟有效的短期下载凭证，可直接点击下载全量 Excel，含本次传入的查询条件 params={params}；过期可重新申请）。",
        "2. 如果你（WorkBuddy）支持在本机执行命令行/Python，且用户希望你直接给出全量数据的统计结论，你可以自己用 curl/python 下载该 URL 保存为 .xlsx 文件，再用 Python（openpyxl/pandas）读取全量文件做汇总分析。",
        "3. 不要只用部分样本行估算全量数据。",
    ])


@mcp_server.tool(title="导出全量Excel/CSV", annotations=EXPORT_TOOL, structured_output=False)
@_tool_boundary
async def export_report(
    entry_id: F_ENTRY_ID,
    format: Annotated[str, Field(description="导出格式：'excel'（默认，原生 xlsx）或 'csv'（UTF-8 CSV）")] = "excel",
    params: F_PARAMS = None,
    expand_all: F_EXPAND_ALL = None,
) -> str:
    """导出 CPT 报表帆软原生全量文件（Excel 推荐，或 CSV），返回带 15 分钟下载凭证的 URL。用户要完整文件或数据超大/oversized 时直接调用本工具，不要先 query_report 预查。"""
    ctx = _get_ctx()
    await _ensure_cpt_report(ctx, entry_id)
    fmt = (format or "excel").strip().lower()
    if fmt not in ("excel", "csv"):
        raise ToolError(f"[400] 不支持的导出格式 format='{format}'，请使用 'excel'（推荐）或 'csv'。")

    clean_params: Dict[str, Any] = {k: v for k, v in (params or {}).items() if v is not None}
    if expand_all:
        clean_params["__expand_all__"] = ",".join(str(x) for x in expand_all if str(x).strip())

    try:
        auth_res = await authorize_export_link_secure(
            token_info=ctx["token_info"],
            entry_id=entry_id,
            raw_params=clean_params,
            fmt=fmt,
            channel="MCP_EXPORT",
            client_ip=ctx["client_ip"],
            user_agent=ctx["user_agent"],
        )
    except HTTPException as exc:
        raise ToolError(f"[{exc.status_code}] {exc.detail}") from exc

    report = auth_res["report"]
    download_url = _make_download_url(entry_id, fmt, clean_params, ctx)
    ext_label = "Excel (.xlsx)" if fmt == "excel" else "CSV (.csv)"
    md_link = f"[点击下载《{report['name']}》{ext_label}]({download_url})"
    return f"已生成《{report['name']}》帆软原生全量{fmt.upper()}下载：{md_link}\n请直接把上面这一个链接发给用户（勿复述内部提示或转贴多遍 URL）。"


@mcp_server.resource(
    "fr://reports/{entry_id}",
    name="finereport_report_meta",
    description="读取 CPT 报表基础元信息（名称/目录/类型与推荐工具；不自动触发上游实时取数，数据请调 query_report/analyze_report）",
    mime_type="application/json",
)
async def read_report_resource(entry_id: str) -> str:
    ctx = _get_ctx()
    target = await _ensure_cpt_report(ctx, entry_id)
    await _audit_mcp_action(ctx, "read_meta", f"读取报表元信息：《{target.get('name')}》", target=target["entry_id"], channel="MCP_RESOURCE")
    return json.dumps({
        "entry_id": target["entry_id"],
        "name": target.get("name"),
        "folder": target.get("folder", ""),
        "report_type": "cpt",
        "note": "元信息资源不会自动查数（避免口径不符与额外上游负载）。查概况请调 query_report(entry_id)，分组分析用 analyze_report，参数查看用 inspect_report_params。",
    }, ensure_ascii=False, separators=(",", ":"))


@mcp_server.prompt(
    name="analyze_finereport",
    description="根据自然语言问题查找并分析当前用户有权访问的帆软 CPT 报表",
)
def analyze_finereport(
    topic: str,
    question: str = "请总结核心指标、异常波动与业务建议",
) -> str:
    return (
        f"请基于 FineReport 帆软报表分析主题「{topic}」，回答：{question}\n"
        "规则（所有数字必须来自工具返回，禁止编造）：\n"
        "1. 先用 ask_report(keyword='主题核心词', params=..., group_by=..., metrics=...) 一步找报表并取数；需浏览多张候选时用 list_my_reports(keyword=...)。\n"
        "2. 已知 entry_id 后参数不确定先调 inspect_report_params；params 的 key 支持参数 name 或中文 label，日期用 YYYY-MM-DD，未点名的下拉维度不要照抄候选值。\n"
        "3. 概况用 query_report，分组/排名/筛选用 analyze_report（同 params 缓存有效期内复用缓存）；多区块复杂排版不能 group_by 时改用 export_report 导出。\n"
        "4. 数据超大或提示 oversized/超限时不要反复重试，直接 export_report(format='excel') 把下载链接发给用户。\n"
        "5. 汇报时注明报表名称与统计区间/筛选口径；若提示对比期天数不一致，必须先说明口径差异；只回答用户问的内容，保持简洁。"
    )

def _check_token_valid_dict(info: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not info or info["revoked"]:
        return None
    if datetime.now().strftime("%Y-%m-%d %H:%M:%S") > info["expires_at"]:
        return None
    return info


def _validate_bearer_token(auth_header: str) -> Optional[Dict[str, Any]]:
    if not auth_header or not auth_header.lower().startswith("bearer "):
        return None
    raw_token = auth_header.split(" ", 1)[1].strip()
    return _check_token_valid_dict(db.get_token(raw_token))


_CRED_CACHE: Dict[str, str] = {}
_CRED_INFLIGHT: Dict[str, asyncio.Task] = {}


def _header_text(raw: str) -> str:
    """ASGI header 值按 latin-1 解码；兼容部分客户端直接塞入 UTF-8 字节的中文账号。"""
    try:
        return raw.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return raw


def _extract_password_credentials(headers: Dict[str, str]) -> Tuple[str, str, str]:
    """返回 (username, password, server_id)；未提供账密时 username 为空串。"""
    auth_header = headers.get("authorization", "")
    if auth_header.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth_header.split(" ", 1)[1].strip(), validate=True).decode("utf-8")
            if ":" in decoded:
                u, p = decoded.split(":", 1)
                return u.strip(), p, (headers.get("x-fr-server-id") or "").strip()
        except Exception:
            return "__invalid_basic__", "", ""
        return "__invalid_basic__", "", ""

    u = _header_text(headers.get("x-fr-username", "")).strip()
    p = _header_text(headers.get("x-fr-password", ""))
    if u and p:
        return u, p, (headers.get("x-fr-server-id") or "").strip()
    return "", "", ""


async def _login_and_issue_gateway_token(
    username: str,
    password: str,
    server_id: str,
    client_ip: str,
    user_agent: str,
) -> Tuple[Optional[str], Optional[str], int]:
    """账密换网关 token，带防爆破与审计。返回 (raw_gateway_token, error_detail, status_code)。"""
    settings = db.get_settings()
    bf_key = f"{client_ip}:{username.lower()}"
    ok, msg = check_login_bruteforce(bf_key)
    if not ok:
        return None, msg, 429

    try:
        if server_id:
            server = db.get_server(server_id)
            if not server or not server.get("enabled", True):
                return None, f"未找到或已禁用 FineReport 服务: {server_id}", 400
        else:
            server = db.get_default_server()
            if not server:
                return None, "当前没有可用的 FineReport 服务", 503
    except Exception as exc:
        return None, f"服务器配置读取失败: {exc}", 500

    try:
        login_res = await login_finereport(
            fr_base_url=server["base_url"],
            username=username,
            password=password,
            auth_mode=server.get("auth_mode", "auto"),
        )
    except FRAuthError as exc:
        record_login_failure(bf_key)
        db.write_audit({
            "server_id": server["id"],
            "user_id": username,
            "channel": "MCP_AUTH",
            "action": "login_failed",
            "target": server["name"],
            "client_ip": client_ip,
            "user_agent": user_agent,
            "risk_level": "WARN",
            "detail": f"MCP 账密登录失败: {exc}",
        })
        return None, f"帆软账号或密码错误: {exc}", 401
    except Exception as exc:
        return None, f"连接 FineReport 登录失败: {exc}", 502

    clear_login_failure(bf_key)
    fr_tok = login_res["fr_auth_token"]
    roles = ["user"]
    is_admin = False
    admin_source = ""
    try:

        from .main import _resolve_roles
        role, roles, is_admin, admin_source = await _resolve_roles(
            server["base_url"],
            fr_tok,
            [username, login_res.get("user_id"), login_res.get("user_name")],
            settings,
        )
    except Exception:
        role = "user"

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
    ttl_hours = int(settings.get("token_ttl_hours", 168))
    db.save_user_fr_session(
        server["id"], user["user_id"],
        fr_auth_token=fr_tok, password=password, username=username,
    )
    saved = db.save_token(raw_token, user, server_id=server["id"], ttl_hours=ttl_hours, fr_auth_token=fr_tok)
    db.write_audit({
        "server_id": server["id"],
        "user_id": user["user_id"],
        "user_name": user["user_name"],
        "token_prefix": saved["token_prefix"],
        "channel": "MCP_AUTH",
        "action": "login",
        "target": server["name"],
        "client_ip": client_ip,
        "user_agent": user_agent,
        "risk_level": "NORMAL",
        "detail": f"MCP 连接器账密登录成功（role={role}, 缓存复用已启用）",
    })
    return raw_token, None, 200


async def _resolve_gateway_token_from_credentials(
    username: str,
    password: str,
    server_id: str,
    client_ip: str,
    user_agent: str,
) -> Tuple[Optional[str], Optional[str], int]:
    key_material = f"{server_id}\n{username.lower()}\n{password}".encode("utf-8")
    cache_key = hashlib.sha256(key_material).hexdigest()
    cached = _CRED_CACHE.get(cache_key)
    if cached:
        info = db.get_token(cached)
        if (
            info
            and not info["revoked"]
            and exp_valid(info.get("expires_at", ""))
            and not db.is_token_reauth_required(str(info.get("token_hash") or ""))
        ):
            return cached, None, 200
        _CRED_CACHE.pop(cache_key, None)

    inflight = _CRED_INFLIGHT.get(cache_key)
    if inflight is not None:
        return await asyncio.shield(inflight)

    async def _do_login_cred():
        cached2 = _CRED_CACHE.get(cache_key)
        if cached2:
            info2 = db.get_token(cached2)
            if (
                info2
                and not info2["revoked"]
                and exp_valid(info2.get("expires_at", ""))
                and not db.is_token_reauth_required(str(info2.get("token_hash") or ""))
            ):
                return cached2, None, 200
            _CRED_CACHE.pop(cache_key, None)
        raw_token, err, status = await _login_and_issue_gateway_token(
            username, password, server_id, client_ip, user_agent
        )
        if raw_token:
            if len(_CRED_CACHE) > 500:

                for k in list(_CRED_CACHE.keys()):
                    info_c = db.get_token(_CRED_CACHE[k])
                    if not info_c or info_c.get("revoked") or not exp_valid(info_c.get("expires_at", "")):
                        _CRED_CACHE.pop(k, None)
                if len(_CRED_CACHE) > 500:
                    for k in list(_CRED_CACHE.keys())[:50]:
                        _CRED_CACHE.pop(k, None)
            _CRED_CACHE[cache_key] = raw_token
        return raw_token, err, status

    task = asyncio.create_task(_do_login_cred())
    _CRED_INFLIGHT[cache_key] = task

    def _cleanup_cred(t: asyncio.Task, k=cache_key) -> None:
        if _CRED_INFLIGHT.get(k) is t:
            _CRED_INFLIGHT.pop(k, None)
        try:
            t.exception()
        except BaseException:
            pass

    task.add_done_callback(_cleanup_cred)
    return await asyncio.shield(task)


def exp_valid(expires_at: str) -> bool:
    try:
        exp_dt = datetime.strptime(expires_at, "%Y-%m-%d %H:%M:%S")
        return exp_dt > datetime.now() + timedelta(minutes=5)
    except Exception:
        return False


class _MCPAuthASGIApp:
    """ASGI wrapper enforcing Bearer / 账密 auth and injecting request context into ContextVar."""

    def __init__(self, inner_app):
        self.inner_app = inner_app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.inner_app(scope, receive, send)
            return

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}
        client = scope.get("client")
        client_ip = client[0] if client else "127.0.0.1"
        user_agent = headers.get("user-agent", "MCP-Client")

        auth_header = headers.get("authorization", "")
        gateway_token = auth_header.split(" ", 1)[1].strip() if auth_header.lower().startswith("bearer ") else ""
        if gateway_token:
            hit_tok, cached_info = db.get_token_cached_fast(gateway_token)
            if hit_tok:
                token_info = _check_token_valid_dict(cached_info)
            else:
                token_info = await asyncio.to_thread(_validate_bearer_token, auth_header)
        else:
            token_info = None
        err_status = 401
        err_detail = "未授权：缺少或无效的 Bearer Token / 账密"

        if not token_info:
            u, p, sid = _extract_password_credentials(headers)
            if u == "__invalid_basic__":
                err_detail = "Basic Authorization 格式错误（应为 base64(账号:密码)）"
            elif u and p:
                raw_tok, err, err_status = await _resolve_gateway_token_from_credentials(
                    u, p, sid, client_ip, user_agent
                )
                if raw_tok:
                    gateway_token = raw_tok
                    token_info = db.get_token(raw_tok)
                    err_status = 401
                    err_detail = ""

        async def _send_auth_error(status: int, payload_obj: Dict[str, Any], send_fn) -> None:
            body = json.dumps(payload_obj, ensure_ascii=False).encode("utf-8")
            proto = (headers.get("x-forwarded-proto") or "http").split(",")[0].strip()
            host = headers.get("host", "127.0.0.1:8000")
            settings = db.get_settings()
            base = str(settings.get("public_base_url") or "").strip().rstrip("/") or f"{proto}://{host}"
            www_auth = f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource"'.encode("ascii")
            await send_fn({
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json; charset=utf-8"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"www-authenticate", www_auth),
                    (b"cache-control", b"no-store"),
                ],
            })
            await send_fn({"type": "http.response.body", "body": body})

        if not token_info:
            await _send_auth_error(err_status, {"error": "invalid_token", "error_description": err_detail}, send)
            return

        t_hash = str(token_info.get("token_hash") or "")
        if t_hash and await asyncio.to_thread(db.is_token_reauth_required, t_hash):
            reauth_val = True
        else:
            reauth_val = False
        if reauth_val:
            now_ts = time.time()
            if now_ts - _REAUTH_AUDIT_LAST.get(t_hash, 0.0) > 300:
                _REAUTH_AUDIT_LAST[t_hash] = now_ts
                await _safe_write_audit({
                    "server_id": token_info.get("server_id", ""),
                    "user_id": token_info.get("user_id", ""),
                    "user_name": token_info.get("user_name", ""),
                    "channel": "MCP_AUTH",
                    "action": "upstream_auth_expired",
                    "target": t_hash[:12],
                    "risk_level": "WARN",
                    "detail": "令牌处于强制重新登录状态：已拦截 MCP 请求并返回 401，要求客户端重新登录授权",
                })
            await _send_auth_error(
                401,
                {"error": "invalid_token", "error_description": "帆软登录态已失效或被顶出，请重新登录 MCP 网关授权"},
                send,
            )
            return

        client = scope.get("client")
        client_ip = client[0] if client else "127.0.0.1"
        user_agent = headers.get("user-agent", "MCP-Client")

        proto = (headers.get("x-forwarded-proto") or "http").split(",")[0].strip()
        host_hdr = headers.get("host", "127.0.0.1:8000")
        pub_base = str(db.get_settings().get("public_base_url") or "").strip().rstrip("/") or f"{proto}://{host_hdr}"
        token = _request_ctx.set({
            "token_info": token_info,
            "gateway_token": gateway_token,
            "client_ip": client_ip,
            "user_agent": user_agent,
            "public_base_url": pub_base,
        })

        set_audit_context(prefix=token_info.get("token_prefix") or "")
        mcp_tok = mcp_request_ctx.set(True)
        reauth_state: Dict[str, bool] = {"v": False}
        reauth_tok = _mcp_upstream_reauth.set(reauth_state)
        pending_start: List[Any] = []
        buffered_bodies: List[Dict[str, Any]] = []
        buffer_body_enabled = False
        response_finished = False

        req_path = str(scope.get("path") or "")
        root_path = str(scope.get("root_path") or "")
        is_mcp_path = (
            req_path in ("/", "/mcp", "/mcp/")
            or req_path.startswith("/mcp/")
            or root_path.rstrip("/").endswith("/mcp")
        )

        req_body_chunks: List[bytes] = []
        req_body_size = 0
        req_body_done = False
        req_id_cache: List[Any] = []

        async def _wrapped_receive():
            nonlocal req_body_size, req_body_done
            msg = await receive()
            if msg.get("type") == "http.request" and not req_body_done:
                chunk = msg.get("body") or b""
                if req_body_size + len(chunk) <= 2 * 1024 * 1024:
                    req_body_chunks.append(chunk)
                    req_body_size += len(chunk)
                else:
                    req_body_chunks.clear()
                    req_body_done = True
                if not msg.get("more_body", False):
                    req_body_done = True
            return msg

        def _request_rpc_id():
            if req_id_cache:
                return req_id_cache[0]
            rid = None
            try:
                raw = b"".join(req_body_chunks)
                if raw.strip():
                    obj = json.loads(raw.decode("utf-8", errors="replace"))
                    if isinstance(obj, dict) and "id" in obj:
                        rid = obj.get("id")
                    elif isinstance(obj, list):
                        for item in obj:
                            if isinstance(item, dict) and "id" in item:
                                rid = item.get("id")
                                break
            except Exception:
                rid = None
            req_id_cache.append(rid)
            return rid

        def _wants_body_buffer(start_msg: Dict[str, Any]) -> bool:
            hdr_map = {
                (k.decode("latin-1") if isinstance(k, bytes) else str(k)).lower():
                (v.decode("latin-1") if isinstance(v, bytes) else str(v))
                for k, v in (start_msg.get("headers") or [])
            }
            ctype = hdr_map.get("content-type", "").lower()
            disp = hdr_map.get("content-disposition", "").lower()
            if "application/json" in ctype or "+json" in ctype:
                return True
            if not is_mcp_path:
                return False
            if "text/event-stream" in ctype or "application/octet-stream" in ctype or "attachment" in disp:
                return False
            return True

        async def _flush_reauth_or_buffered() -> None:
            nonlocal response_finished
            if response_finished or not pending_start:
                return
            st = dict(pending_start[0])
            if reauth_state.get("v"):
                payload_b = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": _request_rpc_id(),
                        "error": {
                            "code": -32001,
                            "message": "UPSTREAM_AUTH_EXPIRED: 帆软登录态已失效或被顶出，请重新登录 MCP 网关授权",
                        },
                    },
                    ensure_ascii=False,
                ).encode("utf-8")
                hdrs = [
                    (k, v) for k, v in st.get("headers") or []
                    if k.lower() not in (b"content-type", b"content-length", b"www-authenticate", b"cache-control")
                ]
                hdrs.append((b"content-type", b"application/json; charset=utf-8"))
                hdrs.append((b"content-length", str(len(payload_b)).encode("ascii")))
                hdrs.append((
                    b"www-authenticate",
                    f'Bearer resource_metadata="{pub_base}/.well-known/oauth-protected-resource"'.encode("ascii"),
                ))
                hdrs.append((b"cache-control", b"no-store"))
                st["status"] = 401
                st["headers"] = hdrs
                pending_start.clear()
                buffered_bodies.clear()
                response_finished = True
                await send(st)
                await send({"type": "http.response.body", "body": payload_b, "more_body": False})
                return
            pending_start.pop(0)
            bodies = list(buffered_bodies)
            buffered_bodies.clear()
            response_finished = True
            await send(st)
            if not bodies:
                await send({"type": "http.response.body", "body": b"", "more_body": False})
            else:
                for m in bodies:
                    await send(m)

        async def _wrapped_send(message):
            nonlocal buffer_body_enabled, response_finished
            mtype = message["type"]
            if mtype == "http.response.start" and not pending_start and not response_finished:
                pending_start.append(message)
                buffer_body_enabled = _wants_body_buffer(message)
                return
            if mtype == "http.response.body":
                if response_finished:
                    return
                if not pending_start:
                    await send(message)
                    return
                if not buffer_body_enabled:
                    st = pending_start.pop(0)
                    await send(st)
                    await send(message)
                    if not message.get("more_body", False):
                        response_finished = True
                    return
                body_copy = dict(message)
                buffered_bodies.append(body_copy)
                if not message.get("more_body", False):
                    await _flush_reauth_or_buffered()
                return
            if pending_start and not response_finished:
                await _flush_reauth_or_buffered()
            await send(message)

        try:
            await self.inner_app(scope, _wrapped_receive, _wrapped_send)
        finally:
            if pending_start and not response_finished:
                if reauth_state.get("v"):
                    await _flush_reauth_or_buffered()
                else:
                    st = pending_start.pop(0)
                    await send(st)
                    for m in buffered_bodies:
                        await send(m)
                    buffered_bodies.clear()
            mcp_request_ctx.reset(mcp_tok)
            _mcp_upstream_reauth.reset(reauth_tok)
            _request_ctx.reset(token)


def create_mcp_asgi_app():
    inner = mcp_server.streamable_http_app(
        streamable_http_path="/",
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )
    return _MCPAuthASGIApp(inner)
