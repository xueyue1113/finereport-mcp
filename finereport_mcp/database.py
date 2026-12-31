import contextlib
import copy
import contextvars
import json
import math
import os
import re
import sqlite3
import string
import threading
import time
import uuid
from datetime import datetime, timedelta
from typing import Any, Dict, Iterator, List, Optional, Tuple


from .config import BootstrapConfig, config as default_config
from .crypto import TokenCipher, hash_token, token_prefix


_SETTINGS_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_LAST_SHARED_CACHE_CLEANUP = 0.0


_SETTINGS_NUMERIC_RULES: Dict[str, Tuple[float, float, bool]] = {
    "max_concurrent_queries": (1, 500, False),
    "per_user_concurrent_queries": (1, 100, False),
    "max_concurrent_exports": (1, 200, False),
    "query_total_timeout_seconds": (5, 120, True),
    "export_timeout_seconds": (5, 600, True),
    "token_ttl_hours": (1, 8760, False),
    "cache_ttl_seconds": (0, 86400, False),
    "stale_cache_serve_seconds": (0, 86400, False),
    "rate_limit_per_min": (0, 1000000, False),
    "rate_limit_per_day": (0, 100000000, False),
    "anti_scrape_distinct_per_min": (0, 100000, False),
    "upstream_live_rate_per_min": (0, 100000, False),
    "upstream_cb_cooldown_seconds": (5, 3600, False),
    "max_rows_limit": (1, 10000, False),
    "max_ai_parse_mb": (1, 500, False),
    "visible_watermark_opacity": (0.0, 1.0, True),
    "upstream_cb_open_until": (0.0, 4102444800.0, True),
    "alert_high_freq_per_5min": (1, 100000, False),
    "alert_daily_export_rows": (1, 1000000000, False),
    "alert_login_fail_threshold": (1, 100000, False),
    "fr_session_reuse_ttl_seconds": (60, 3600, False),
    "view_ticket_ttl_minutes": (30, 1440, False),
    "audit_retention_days": (0, 3650, False),
}

_SETTINGS_BOOL_RULES = frozenset({
    "sync_fr_admin", "shared_cache_enabled", "field_mask_enabled", "fail_closed_enabled",
    "audit_queue_healthy", "visible_watermark_enabled", "proxy_query_audit_enabled",
    "client_behavior_audit_enabled", "export_prefetch_enabled",
    "param_probe_fail_closed_enabled", "update_allow_http",
})


class AuditUnavailableError(RuntimeError):
    """Raised when audit storage is unavailable, full, or timed out; inherits RuntimeError for legacy handlers."""


class SettingsVersionConflictError(RuntimeError):
    pass


def _default_mask_rules() -> List[Dict[str, Any]]:
    from .sanitizer import DEFAULT_MASK_RULES
    return copy.deepcopy(DEFAULT_MASK_RULES)


def _validate_settings_patch(patch: Dict[str, Any]) -> Dict[str, Any]:
    clean: Dict[str, Any] = {}
    for k, v in patch.items():
        if k == "mask_field_rules":
            from .sanitizer import normalize_mask_rules
            if not isinstance(v, list):
                raise ValueError(f"mask_field_rules 必须是规则数组，当前类型: {type(v).__name__}")
            norm = normalize_mask_rules(v)
            if v and not norm:
                raise ValueError("mask_field_rules 未包含有效规则（每条规则至少配置一个字段关键字）")
            clean[k] = norm
        elif k in _SETTINGS_BOOL_RULES:
            if not isinstance(v, bool):
                raise ValueError(f"配置项 {k} 必须是布尔值 true/false，当前值: {v!r}")
            clean[k] = v
        elif k in _SETTINGS_NUMERIC_RULES:
            lo, hi, allow_float = _SETTINGS_NUMERIC_RULES[k]
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(f"配置项 {k} 必须是数字，当前值: {v!r}")
            fv = float(v)
            if not math.isfinite(fv):
                raise ValueError(f"配置项 {k} 不能为 NaN 或无穷值")
            if fv < lo or fv > hi:
                raise ValueError(f"配置项 {k} 超出允许范围 [{lo}, {hi}]，当前值: {v}")
            if not allow_float and not fv.is_integer():
                raise ValueError(f"配置项 {k} 必须为整数，当前值: {v}")
            clean[k] = fv if allow_float else int(fv)
        elif k == "alert_work_hours":
            if (
                not isinstance(v, list)
                or len(v) != 2
                or any(isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(float(x)) for x in v)
                or any(not float(x).is_integer() for x in v)
            ):
                raise ValueError("alert_work_hours 必须是包含 2 个整数小时的数组 [开始小时, 结束小时]")
            work_lo, work_hi = int(v[0]), int(v[1])
            if not (0 <= work_lo < work_hi <= 24):
                raise ValueError(f"alert_work_hours 必须满足 0 <= 开始小时 < 结束小时 <= 24，当前值: {v!r}")
            clean[k] = [work_lo, work_hi]
        elif k in ("admin_users", "auditor_users"):
            if not isinstance(v, list):
                raise ValueError(f"{k} 必须是用户名字符串数组，当前类型: {type(v).__name__}")
            users_norm: List[str] = []
            for item in v:
                if not isinstance(item, str):
                    raise ValueError(f"{k} 数组元素必须是字符串，当前值: {item!r}")
                s_item = item.strip()
                if s_item and s_item not in users_norm:
                    users_norm.append(s_item)
            clean[k] = users_norm
        elif k == "visible_watermark_template":
            if not isinstance(v, str):
                raise ValueError(f"visible_watermark_template 必须是字符串，当前类型: {type(v).__name__}")
            if len(v) > 500:
                raise ValueError(f"visible_watermark_template 长度不能超过 500 字符（当前 {len(v)} 字符）")
            try:
                tpl_fields = list(string.Formatter().parse(v))
            except ValueError as exc:
                raise ValueError("visible_watermark_template 大括号不配对，模板格式不正确") from exc
            allowed_fields = {"user_name", "user_id", "time", "client_ip"}
            for _lit, field_name, format_spec, conversion in tpl_fields:
                if field_name is not None:
                    if field_name not in allowed_fields:
                        raise ValueError(f"visible_watermark_template 不支持的占位符 {{{field_name}}}，仅支持 {{user_name}}、{{user_id}}、{{time}}、{{client_ip}}")
                    if conversion is not None or format_spec:
                        raise ValueError(f"visible_watermark_template 占位符 {{{field_name}}} 不支持转换符或格式说明")
            clean[k] = v
        elif k == "oauth_allowed_redirect_origins":
            if not isinstance(v, list) or len(v) > 50:
                raise ValueError("oauth_allowed_redirect_origins 必须是不超过 50 项的来源字符串数组")
            from urllib.parse import urlsplit
            norm_list: List[str] = []
            for item in v:
                s = str(item or "").strip().rstrip("/")
                sp = urlsplit(s)
                host = (sp.hostname or "").lower()
                if sp.scheme not in ("http", "https") or not sp.netloc or sp.path not in ("", "/") or sp.query or sp.fragment:
                    raise ValueError(f"OAuth 回调来源格式错误（需形如 https://example.com 的纯 origin）: {s!r}")
                if sp.scheme == "http" and host not in ("127.0.0.1", "localhost"):
                    raise ValueError(f"非本机 OAuth 回调来源必须使用 https: {s!r}")
                origin = f"{sp.scheme}://{sp.netloc.lower()}"
                if origin not in norm_list:
                    norm_list.append(origin)
            clean[k] = norm_list
        else:
            clean[k] = v
    return clean
_TOKEN_INFO_CACHE: Dict[Tuple[str, str], Tuple[float, Optional[Dict[str, Any]]]] = {}
_DB_CACHE_TTL = 2.0
_SETTINGS_CACHE_TTL = 30.0
_SERVER_CACHE_TTL = 10.0
_SERVER_ONE_CACHE: Dict[Tuple[str, str], Tuple[float, Optional[Dict[str, Any]]]] = {}
_DEFAULT_SERVER_CACHE: Dict[str, Tuple[float, Optional[Dict[str, Any]]]] = {}
_SESSION_INFO_CACHE: Dict[Tuple[str, str, str], Tuple[float, Optional[Dict[str, Any]]]] = {}


_lock = threading.RLock()


_AUDIT_INSERT_SQL = """
    INSERT INTO unified_report_audit (
        event_time, server_id, user_id, user_name, dept_id, channel, action,
        target, clicked_element, raw_params, injected_params,
        row_count, latency_ms, client_ip, user_agent, risk_level, detail,
        token_prefix
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


_EPOCH_STATE: Dict[Tuple[str, str], Tuple[int, int]] = {}
_TLS_SQLITE = threading.local()


def _use_sqlite_pool() -> bool:
    env = os.environ.get("FR_MCP_SQLITE_POOL")
    if env is None:
        return os.name != "nt"
    return env.strip().lower() in ("1", "true", "yes")


def _open_sqlite_conn(db_path: str, pooled: bool = False) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA synchronous=NORMAL;")
    if pooled:
        conn.execute("PRAGMA busy_timeout=10000;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        conn.execute("PRAGMA cache_size=-16000;")
    return conn


def _copy_settings_fast(d: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(d)
    for k, v in out.items():
        if isinstance(v, list):
            if k == "mask_field_rules":
                out[k] = copy.deepcopy(v)
            else:
                out[k] = list(v)
    return out


def _copy_token_fast(d: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(d)
    roles = out.get("roles")
    if isinstance(roles, list):
        out["roles"] = list(roles)
    return out


def _copy_server_fast(d: Dict[str, Any]) -> Dict[str, Any]:
    return dict(d)


_audit_ctx: "contextvars.ContextVar[Dict[str, str]]" = contextvars.ContextVar(
    "fr_audit_ctx", default={}
)


def set_audit_context(prefix: str = "") -> None:
    _audit_ctx.set({"token_prefix": str(prefix or "")})


def reset_audit_context() -> None:
    _audit_ctx.set({})


def get_audit_context() -> Dict[str, str]:
    return _audit_ctx.get() or {}


mcp_request_ctx: "contextvars.ContextVar[bool]" = contextvars.ContextVar("fr_mcp_request_ctx", default=False)

_REAUTH_CACHE: Dict[Tuple[str, str], Tuple[float, bool]] = {}


AUDIT_CHANNEL_CN = {
    "MCP": "MCP调用",
    "MCP_EXPORT": "MCP导出下载",
    "MCP_RESOURCE": "MCP资源读取",
    "MCP_AUTH": "MCP认证",
    "WEB_VIEW": "网页查看报表",
    "WEB_QUERY": "网页查询数据",
    "WEB_ACTION": "网页操作行为",
    "WEB_EXPORT": "网页导出文件",
    "WEB_WRITE": "网页填报写入",
    "REST": "接口调用",
    "EXPORT": "文件导出",
    "AUTH": "登录认证",
    "OAUTH_AUTH": "授权登录",
    "ADMIN": "后台管理",
}


AUDIT_ACTION_CN = {
    "query": "查询报表",
    "query_cached": "查询报表（缓存）",
    "query_failed": "查询失败",
    "query_oversized": "数据超大转导出",
    "analyze_report": "分组分析报表",
    "inspect_params": "查看报表参数",
    "list_reports": "搜索报表目录",
    "export_link_issued": "生成导出链接",
    "export": "导出文件",
    "export_excel_native_stream": "下载Excel导出",
    "export_csv_native_stream": "下载CSV导出",
    "download": "下载文件",
    "view": "查看报表页",
    "report_dwell": "页面停留时长",
    "fr_param_query": "网页参数查询",
    "fr_page_nav": "网页翻页浏览",
    "fr_toolbar_export": "工具栏导出",
    "fr_write_submit": "提交填报写入",
    "rate_limit": "触发访问限流",
    "anti_scrape_block": "触发防爬拦截",
    "priv_escalation": "越权访问拦截",
    "empty_result_loop": "空结果重复重试提醒",
    "upstream_session_renewed": "上游会话自动续期",
    "upstream_auth_expired": "上游会话失效需重新登录",
    "login": "登录成功",
    "login_failed": "登录失败",
    "authorize": "授权确认",
    "token_exchange": "凭证兑换",
    "update_settings": "修改系统配置",
    "copy": "复制内容",
    "fvs_data_query": "大屏数据请求",
    "browser_print": "浏览器打印",
    "screenshot_suspect": "疑似截图行为",
    "devtools_shortcut": "开发者工具快捷键",
    "fr_toolbar_print": "工具栏打印",
    "fr_drill_down": "报表钻取联动",
    "export_excel_fvs": "大屏Excel导出",
    "upsert_server": "新增或修改服务器",
    "delete_server": "删除服务器",
    "update_settings": "修改系统配置",
    "watermark_tamper": "水印防篡改告警",
    "client_event": "网页行为上报",
    "whoami": "查看登录身份",
    "ask_not_found": "智能找表未命中",
    "ask_confirm": "智能找表待确认",
    "multi_table_blocked": "多表连查拦截",
    "tool_error": "工具调用失败",
    "read_meta": "读取报表元信息",
    "view_link_opened": "打开MCP预览链接",
}

AUDIT_NOISE_ACTIONS = ("report_dwell", "client_event")


AUDIT_RISK_CN = {"NORMAL": "正常", "WARN": "需关注", "HIGH": "高风险"}


def audit_channel_cn(code: Any) -> str:
    s = str(code or "").strip()
    return AUDIT_CHANNEL_CN.get(s, s or "—")


def audit_action_cn(code: Any) -> str:
    s = str(code or "").strip()
    return AUDIT_ACTION_CN.get(s, s or "—")


def audit_risk_cn(code: Any) -> str:
    s = str(code or "").upper().strip()
    return AUDIT_RISK_CN.get(s, "正常")


_AUDIT_SOURCE_LABELS = frozenset({
    "portal", "iframe", "browser", "copy_button", "toolbar", "export_button", "unknown",
})


def _enrich_audit_row(row: Any) -> Dict[str, Any]:
    d = dict(row)
    d["action_label"] = audit_action_cn(d.get("action"))
    d["channel_label"] = audit_channel_cn(d.get("channel"))
    d["risk_label"] = audit_risk_cn(d.get("risk_level"))
    report_name = audit_report_name(d)
    d["report_name"] = report_name
    t = str(d.get("target") or "").strip()
    if t and report_name == f"报表({t[:8]}…)":
        d["report_filter"] = t
    elif report_name and report_name != "—":
        d["report_filter"] = report_name
    else:
        d["report_filter"] = t
    return d


def audit_report_name(rec: Dict[str, Any]) -> str:
    """从 clicked_element / detail 提取可读报表名，避免只给一串 entry_id UUID。"""
    ce = str(rec.get("clicked_element") or "").strip()
    if ce.lower() not in _AUDIT_SOURCE_LABELS:
        if ce and ":" in ce:
            tail = ce.rsplit(":", 1)[-1].strip()
            if tail and tail not in ("analyze", "query", "export") and tail.lower() not in _AUDIT_SOURCE_LABELS:
                return tail
        elif ce:
            return ce
    import re as _re
    detail = str(rec.get("detail") or "")
    m = _re.search(r"【([^】]+)】", detail)
    if not m:
        m = _re.search(r"\[\s*([^\[\]]{1,120})\s*\]", detail)
    if m and m.group(1).strip():
        return m.group(1).strip()
    t = str(rec.get("target") or "").strip()
    if len(t) == 36 and t.count("-") == 4:
        return f"报表({t[:8]}…)"
    return t or "—"


def _norm_audit_time(s: str, is_end: bool = False) -> str:
    raw = str(s or "").strip()
    m = re.search(r"([+-]\d{2}:?\d{2}|Z|z)$", raw[10:])
    if m:
        try:
            tail = raw[10:]
            base = tail[:m.start()]
            tstr = base.lstrip("T ")
            iso_base = raw[:10] + base
            if is_end and tstr.count(":") == 1:
                iso_base += ":59"
            tz_suffix = m.group(1)
            if tz_suffix in ("Z", "z"):
                tz_suffix = "+00:00"
            dt = datetime.fromisoformat(iso_base + tz_suffix)
            return dt.astimezone().replace(tzinfo=None).strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            pass
    v = raw.replace("T", " ")
    if len(v) == 16 and v[4] == "-" and v[10] == " ":
        v += ":59" if is_end else ":00"
    elif len(v) == 10 and v[4] == "-":
        v += " 23:59:59" if is_end else " 00:00:00"
    return v


_TEST_IDENTITY_EXCL_SQL = " AND user_id != 'mcp_eval' AND COALESCE(user_name,'') NOT LIKE '%压测%' AND COALESCE(user_name,'') NOT LIKE '%冒烟%' AND COALESCE(user_name,'') NOT LIKE '%抖动%' AND COALESCE(user_name,'') NOT IN ('测', 'sim') AND substr(COALESCE(user_id,''),1,7) != 'inproc_' "


def _get_test_identity_excl_sql() -> str:
    if os.environ.get("FR_MCP_STRICT_TEST_FILTER", "").strip().lower() in ("1", "true", "yes"):
        return _TEST_IDENTITY_EXCL_SQL + " AND (COALESCE(user_name,'') LIKE '%(%' OR substr(COALESCE(user_name,''),-1,1) NOT GLOB '[0-9]') "
    return _TEST_IDENTITY_EXCL_SQL


def _build_audit_where(
    channel: str = "",
    risk_level: str = "",
    action: str = "",
    server_id: str = "",
    keyword: str = "",
    token_prefix_filter: str = "",
    user: str = "",
    report: str = "",
    result_status: str = "",
    time_from: str = "",
    time_to: str = "",
    min_latency_ms: int = 0,
    mcp_only: bool = False,
    forced_user_id: str = "",
    hide_noise: bool = False,
    category: str = "",
):
    sql = " WHERE 1=1"
    args: List[Any] = []
    cat = str(category or "").strip().lower()
    if cat == "ai":
        sql += " AND channel LIKE 'MCP%'"
    elif cat == "export":
        sql += (
            " AND (channel IN ('MCP_EXPORT','WEB_EXPORT','EXPORT') "
            "OR action IN ('export_link_issued','export_excel_native_stream','export_csv_native_stream','fr_toolbar_export','fr_toolbar_print'))"
        )
    elif cat == "web":
        sql += " AND channel IN ('WEB_VIEW','WEB_QUERY','WEB_ACTION','WEB_WRITE')"
    elif cat == "security":
        sql += (
            " AND (risk_level IN ('WARN','HIGH') "
            "OR action IN ('query_failed','rate_limit','anti_scrape_block','priv_escalation','login_failed','upstream_auth_expired','watermark_tamper','screenshot_suspect','devtools_shortcut','browser_print'))"
        )
    elif cat == "auth_admin":
        sql += " AND channel IN ('AUTH','OAUTH_AUTH','MCP_AUTH','ADMIN')"
    if channel == "MCP_ALL":
        mcp_only = True
        channel = ""
    if forced_user_id:
        sql += " AND user_id = ?"
        args.append(forced_user_id)
    if channel:
        sql += " AND channel = ?"
        args.append(channel)
    if mcp_only:
        sql += " AND channel LIKE 'MCP%'"
    if hide_noise:
        sql += f" AND action NOT IN ({','.join('?' for _ in AUDIT_NOISE_ACTIONS)})"
        args.extend(AUDIT_NOISE_ACTIONS)
    if token_prefix_filter:
        sql += " AND token_prefix = ?"
        args.append(token_prefix_filter)
    if risk_level:
        sql += " AND risk_level = ?"
        args.append(risk_level)
    if action:
        acts = [a.strip() for a in str(action).split(",") if a.strip()]
        if len(acts) > 1:
            sql += f" AND action IN ({','.join('?' for _ in acts)})"
            args.extend(acts)
        elif acts:
            sql += " AND action = ?"
            args.append(acts[0])
    if server_id:
        sql += " AND server_id = ?"
        args.append(server_id)
    if user:
        ukw = f"%{user}%"
        sql += " AND (user_id LIKE ? OR user_name LIKE ?)"
        args.extend([ukw, ukw])
    if report:
        report_str = str(report).strip()
        if len(report_str) == 36 and report_str.count("-") == 4:
            sql += " AND target = ?"
            args.append(report_str)
        else:
            rkw = f"%{report_str}%"
            sql += " AND (clicked_element LIKE ? OR detail LIKE ? OR target LIKE ?)"
            args.extend([rkw, rkw, rkw])
    if keyword:
        sql += (
            " AND (user_id LIKE ? OR user_name LIKE ? OR target LIKE ? OR client_ip LIKE ? "
            "OR detail LIKE ? OR raw_params LIKE ? OR injected_params LIKE ? OR clicked_element LIKE ?)"
        )
        kw = f"%{keyword}%"
        args.extend([kw] * 8)
    if time_from:
        sql += " AND event_time >= ?"
        args.append(_norm_audit_time(time_from, False))
    if time_to:
        sql += " AND event_time <= ?"
        args.append(_norm_audit_time(time_to, True))
    if int(min_latency_ms or 0) > 0:
        sql += " AND latency_ms >= ? AND COALESCE(action,'') != 'report_dwell'"
        args.append(int(min_latency_ms))

    st = str(result_status or "")
    if st == "ok_data":
        sql += " AND action IN ('query','query_cached','analyze_report') AND row_count > 0"
    elif st == "empty":
        sql += " AND action IN ('query','query_cached','analyze_report') AND row_count = 0"
    elif st == "failed":
        sql += " AND (action IN ('query_failed','upstream_auth_expired') OR detail LIKE '%超时%' OR detail LIKE '%失败%')"
    elif st == "blocked":
        sql += " AND (action IN ('rate_limit','anti_scrape_block','priv_escalation') OR risk_level = 'HIGH' OR detail LIKE '%保护%')"
    elif st == "problem":
        sql += (
            " AND (action IN ('query_failed','rate_limit','anti_scrape_block','priv_escalation','upstream_auth_expired','empty_result_loop') "
            "OR risk_level IN ('WARN','HIGH') OR detail LIKE '%超时%' OR detail LIKE '%失败%')"
        )
    elif st == "export":
        sql += (
            " AND (action IN ('export','export_link_issued','export_excel_native_stream','export_csv_native_stream','download') "
            "OR channel IN ('MCP_EXPORT','WEB_EXPORT','EXPORT'))"
        )
    return sql, args


def _normalize_base_url(url: str) -> str:
    return str(url or "").strip().rstrip("/")


def _now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class GatewayDB:
    """SQLite WAL database for servers, settings, encrypted tokens, and audit logs."""

    def __init__(
        self,
        db_path: Optional[str] = None,
        cipher: Optional[TokenCipher] = None,
        cfg: Optional[BootstrapConfig] = None,
    ):
        self._cfg = cfg or default_config
        self.db_path = db_path or self._cfg.DB_PATH
        os.makedirs(os.path.dirname(self.db_path) or ".", exist_ok=True)
        self.cipher = cipher or TokenCipher(
            key=self._cfg.TOKEN_ENCRYPTION_KEY,
            db_path=self.db_path,
        )
        self.default_settings: Dict[str, Any] = {
            "public_base_url": "",

            "sync_fr_admin": False,

            "fr_admin_probe_paths": [],
            "admin_users": list(self._cfg.BOOTSTRAP_ADMIN_USERS),

            "auditor_users": [],
            "token_ttl_hours": 168,
            "cache_ttl_seconds": 300,
            "max_concurrent_queries": 24,
            "per_user_concurrent_queries": 4,
            "query_total_timeout_seconds": 42,
            "upstream_live_rate_per_min": 120,
            "upstream_cb_cooldown_seconds": 300,
            "upstream_cb_open_until": 0.0,
            "shared_cache_enabled": True,
            "stale_cache_serve_seconds": 600,
            "rate_limit_per_min": 60,
            "rate_limit_per_day": 2000,
            "anti_scrape_distinct_per_min": 30,
            "max_rows_limit": 200,
            "field_mask_enabled": True,
            "mask_field_rules": copy.deepcopy(_default_mask_rules()),
            "fail_closed_enabled": True,
            "audit_queue_healthy": True,
            "visible_watermark_enabled": True,
            "visible_watermark_template": "{user_name} ({user_id}) · {time} · {client_ip}",
            "visible_watermark_opacity": 0.08,
            "proxy_query_audit_enabled": True,
            "client_behavior_audit_enabled": True,
            "excel_export_type": "",
            "export_timeout_seconds": 240,
            "max_concurrent_exports": 12,
            "max_ai_parse_mb": 50,
            "export_prefetch_enabled": True,
            "fr_session_reuse_ttl_seconds": 600,
            "view_ticket_ttl_minutes": 120,
            "param_probe_fail_closed_enabled": True,
            "oauth_allowed_redirect_origins": [],
            "update_allow_http": False,

            "alert_work_hours": [9, 19],
            "alert_high_freq_per_5min": 30,
            "alert_daily_export_rows": 200000,
            "alert_login_fail_threshold": 5,
            "audit_retention_days": 90,
        }
        self._init_db()

        self._clear_local_cache_domain("settings")
        self._clear_local_cache_domain("token")
        self._clear_local_cache_domain("server")
        self._clear_local_cache_domain("session")

    @contextlib.contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        if not _use_sqlite_pool():
            conn = _open_sqlite_conn(self.db_path, pooled=False)
            try:
                with conn:
                    yield conn
            finally:
                conn.close()
            return
        pool = getattr(_TLS_SQLITE, "conns", None)
        if pool is None:
            pool = {}
            _TLS_SQLITE.conns = pool
        conn = pool.get(self.db_path)
        if conn is None:
            conn = _open_sqlite_conn(self.db_path, pooled=True)
            pool[self.db_path] = conn
        try:
            with conn:
                yield conn
        except (sqlite3.ProgrammingError, sqlite3.OperationalError) as exc:
            msg = str(exc).lower()
            if "closed" in msg or "disk i/o" in msg or "unable to open" in msg or "corrupt" in msg:
                pool.pop(self.db_path, None)
                try:
                    conn.close()
                except Exception:
                    pass
            raise

    def close_local_connections(self, db_path: Optional[str] = None) -> None:
        """Close thread-local pooled SQLite connections cleanly."""
        pool = getattr(_TLS_SQLITE, "conns", None)
        if not pool:
            return
        if db_path is not None:
            conn = pool.pop(db_path, None)
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            return
        for k in list(pool.keys()):
            conn = pool.pop(k, None)
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _init_db(self) -> None:

        last_exc: Optional[Exception] = None
        for attempt in range(10):
            try:
                self._init_db_once()
                return
            except sqlite3.OperationalError as exc:
                last_exc = exc
                if "locked" not in str(exc).lower() or attempt >= 9:
                    raise
                time.sleep(0.05 * (attempt + 1))
        if last_exc:
            raise last_exc

    def _init_db_once(self) -> None:
        with _lock, self._conn() as conn:
            jm = str(conn.execute("PRAGMA journal_mode").fetchone()[0] or "").lower()
            if jm != "wal":
                conn.execute("PRAGMA journal_mode=WAL;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS fr_servers (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    base_url TEXT NOT NULL,
                    auth_mode TEXT NOT NULL DEFAULT 'auto',
                    open_client_id TEXT DEFAULT '',
                    open_secret_enc TEXT DEFAULT '',
                    open_sign_alg TEXT DEFAULT 'SHA256',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    is_default INTEGER NOT NULL DEFAULT 0,
                    remark TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS system_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS shared_query_cache (
                    cache_key TEXT PRIMARY KEY,
                    ts REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    size_b INTEGER NOT NULL,
                    payload BLOB NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_shared_qcache_exp ON shared_query_cache(expires_at);
                CREATE INDEX IF NOT EXISTS idx_shared_qcache_ts ON shared_query_cache(ts);

                CREATE TABLE IF NOT EXISTS mcp_tokens (
                    token_hash TEXT PRIMARY KEY,
                    token_prefix TEXT NOT NULL,
                    server_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    user_name TEXT NOT NULL,
                    dept_id TEXT DEFAULT '',
                    roles TEXT NOT NULL,
                    is_admin INTEGER NOT NULL DEFAULT 0,
                    admin_source TEXT DEFAULT '',
                    fr_auth_token_enc TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    revoked INTEGER DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_tokens_user ON mcp_tokens(user_id);

                CREATE TABLE IF NOT EXISTS user_fr_sessions (
                    server_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    username TEXT NOT NULL DEFAULT '',
                    fr_token_enc TEXT NOT NULL DEFAULT '',
                    password_enc TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (server_id, user_id)
                );

                CREATE TABLE IF NOT EXISTS unified_report_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_time TEXT NOT NULL,
                    server_id TEXT DEFAULT '',
                    user_id TEXT NOT NULL,
                    user_name TEXT DEFAULT '',
                    dept_id TEXT DEFAULT '',
                    channel TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT DEFAULT '',
                    clicked_element TEXT DEFAULT '',
                    raw_params TEXT DEFAULT '{}',
                    injected_params TEXT DEFAULT '{}',
                    row_count INTEGER DEFAULT 0,
                    latency_ms INTEGER DEFAULT 0,
                    client_ip TEXT DEFAULT '',
                    user_agent TEXT DEFAULT '',
                    risk_level TEXT DEFAULT 'NORMAL',
                    detail TEXT DEFAULT '',
                    token_prefix TEXT DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_audit_time ON unified_report_audit(event_time DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_user ON unified_report_audit(user_id);
                CREATE INDEX IF NOT EXISTS idx_audit_risk ON unified_report_audit(risk_level);
                CREATE INDEX IF NOT EXISTS idx_audit_server ON unified_report_audit(server_id);
                CREATE INDEX IF NOT EXISTS idx_audit_target_time ON unified_report_audit(target, event_time);
                CREATE INDEX IF NOT EXISTS idx_audit_channel_id ON unified_report_audit(channel, id DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_user_id ON unified_report_audit(user_id, id DESC);

                CREATE TABLE IF NOT EXISTS oauth_clients (
                    client_id TEXT PRIMARY KEY,
                    client_name TEXT DEFAULT '',
                    redirect_uris TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS oauth_codes (
                    code_hash TEXT PRIMARY KEY,
                    code_enc TEXT NOT NULL,
                    request_key TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    user_json TEXT NOT NULL,
                    fr_token_enc TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_oauth_codes_req ON oauth_codes(request_key);

                CREATE TABLE IF NOT EXISTS oauth_refresh (
                    token_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    user_json TEXT NOT NULL,
                    fr_token_enc TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    src_token_hash TEXT NOT NULL DEFAULT '',
                    chain_id TEXT NOT NULL DEFAULT '',
                    revoked_ts REAL NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS runtime_guard_state (
                    guard_key TEXT PRIMARY KEY,
                    state_value TEXT NOT NULL DEFAULT '',
                    updated_at REAL NOT NULL DEFAULT 0
                );
                """
            )
            self._ensure_audit_columns(conn)
            self._ensure_security_migration(conn)
            self._ensure_oauth_refresh_columns(conn)

            for k, v in self.default_settings.items():
                conn.execute(
                    "INSERT OR IGNORE INTO system_settings(key, value) VALUES (?, ?)",
                    (k, json.dumps(v, ensure_ascii=False)),
                )

            server_count = conn.execute("SELECT COUNT(*) FROM fr_servers").fetchone()[0]
            if server_count == 0:
                now = _now_str()
                conn.execute(
                    """
                    INSERT INTO fr_servers (
                        id, name, base_url, auth_mode, open_client_id, open_secret_enc,
                        open_sign_alg, enabled, is_default, remark, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "default",
                        "默认 FineReport 11.5",
                        _normalize_base_url(self._cfg.DEFAULT_FR_BASE_URL),
                        "auto",
                        "",
                        "",
                        "SHA256",
                        1,
                        1,
                        "Auto-seeded from DEFAULT_FR_BASE_URL",
                        now,
                        now,
                    ),
                )

    def _ensure_audit_columns(self, conn: sqlite3.Connection) -> None:
        """幂等迁移：给存量库的审计表补 token_prefix 归因列。

        CREATE TABLE IF NOT EXISTS 对已存在的表不加列，所以必须显式 ALTER。
        重复执行安全（先查 PRAGMA table_info），新库建表时已含该列则跳过。
        """
        cols = {r[1] for r in conn.execute("PRAGMA table_info(unified_report_audit)")}
        if "token_prefix" not in cols:
            try:
                conn.execute(
                    "ALTER TABLE unified_report_audit ADD COLUMN token_prefix TEXT DEFAULT ''"
                )
            except sqlite3.OperationalError as exc:

                if "duplicate column name" not in str(exc).lower():
                    raise
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_token "
            "ON unified_report_audit(token_prefix)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_channel_id "
            "ON unified_report_audit(channel, id DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_user_id "
            "ON unified_report_audit(user_id, id DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_action_id "
            "ON unified_report_audit(action, id DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_risk_id "
            "ON unified_report_audit(risk_level, id DESC)"
        )

    def _ensure_oauth_refresh_columns(self, conn: sqlite3.Connection) -> None:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(oauth_refresh)")}
        if "src_token_hash" not in cols:
            try:
                conn.execute("ALTER TABLE oauth_refresh ADD COLUMN src_token_hash TEXT NOT NULL DEFAULT ''")
            except sqlite3.OperationalError as exc:
                if "duplicate column name" not in str(exc).lower():
                    raise
        if "chain_id" not in cols:
            try:
                conn.execute("ALTER TABLE oauth_refresh ADD COLUMN chain_id TEXT NOT NULL DEFAULT ''")
            except sqlite3.OperationalError as exc:
                if "duplicate column name" not in str(exc).lower():
                    raise
        if "revoked_ts" not in cols:
            try:
                conn.execute("ALTER TABLE oauth_refresh ADD COLUMN revoked_ts REAL NOT NULL DEFAULT 0")
            except sqlite3.OperationalError as exc:
                if "duplicate column name" not in str(exc).lower():
                    raise
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_oauth_refresh_src ON oauth_refresh(src_token_hash, revoked)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_oauth_refresh_chain ON oauth_refresh(chain_id, revoked)"
        )

    def _ensure_security_migration(self, conn: sqlite3.Connection) -> None:
        """一次性安全迁移：关闭自动管理员同步 + 降级历史自动同步产生的非白名单超管 token。

        背景：旧版 detect_fr_admin 探测 /v10/config/login（登录页配置接口）。若普通登录
        用户也能拿到 200+data，则历史 token 中可能已有被误判为超管的记录。而
        mcp_tokens.is_admin 在签发时已固化，只改开关管不到它们，必须显式降级。

        用 system_settings 中的标记保证只执行一次，避免每次重启覆盖管理员后续设置。
        执行结果写回标记的 value，便于事后核查。
        """
        done = conn.execute(
            "SELECT value FROM system_settings WHERE key = ?",
            ("security_role_mig_v1_done",),
        ).fetchone()
        if done:
            return

        conn.execute(
            "INSERT OR REPLACE INTO system_settings(key, value) VALUES (?, ?)",
            ("sync_fr_admin", json.dumps(False)),
        )
        row = conn.execute(
            "SELECT value FROM system_settings WHERE key = 'admin_users'"
        ).fetchone()
        try:
            allow_raw = json.loads(row[0]) if row else []
        except Exception:
            allow_raw = []
        allow = {str(u).strip().lower() for u in (allow_raw or []) if str(u).strip()}

        downgraded = 0
        for th, uid, src in conn.execute(
            "SELECT token_hash, user_id, admin_source FROM mcp_tokens WHERE is_admin = 1"
        ).fetchall():
            if "fr_admin" in (src or "") and str(uid).strip().lower() not in allow:
                conn.execute(
                    "UPDATE mcp_tokens SET is_admin = 0, roles = ?, admin_source = ? WHERE token_hash = ?",
                    (json.dumps(["user"], ensure_ascii=False), "demoted_by_security_mig", th),
                )
                downgraded += 1
        summary = f"downgraded={downgraded} at {_now_str()}"
        conn.execute(
            "INSERT OR REPLACE INTO system_settings(key, value) VALUES (?, ?)",
            ("security_role_mig_v1_done", json.dumps(summary, ensure_ascii=False)),
        )

    def _format_server_row(
        self,
        row: sqlite3.Row,
        include_secret_status: bool = True,
        decrypt_secret: bool = False,
    ) -> Dict[str, Any]:
        d = dict(row)
        enc = d.pop("open_secret_enc", "") or ""
        d["enabled"] = bool(d.get("enabled", 1))
        d["is_default"] = bool(d.get("is_default", 0))
        if include_secret_status:
            d["has_open_secret"] = bool(enc)
        if decrypt_secret:
            d["open_secret"] = self.cipher.decrypt_secret(enc) if enc else ""
        return d

    def list_servers(
        self,
        only_enabled: bool = False,
        include_secret_status: bool = True,
    ) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM fr_servers"
        if only_enabled:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY is_default DESC, created_at ASC"
        with self._conn() as conn:
            rows = conn.execute(sql).fetchall()
        return [
            self._format_server_row(r, include_secret_status=include_secret_status, decrypt_secret=False)
            for r in rows
        ]

    def _epoch_file_path(self, domain: str) -> str:
        d = os.path.join(os.path.dirname(os.path.abspath(self.db_path)), ".fr_cache_epochs")
        return os.path.join(d, f"{domain}.epoch")

    def _clear_local_cache_domain(self, domain: str) -> None:
        if domain == "settings":
            _SETTINGS_CACHE.pop(self.db_path, None)
        elif domain == "token":
            for k in list(_TOKEN_INFO_CACHE.keys()):
                if k[0] == self.db_path:
                    _TOKEN_INFO_CACHE.pop(k, None)
            for k in list(_REAUTH_CACHE.keys()):
                if k[0] == self.db_path:
                    _REAUTH_CACHE.pop(k, None)
        elif domain == "server":
            for k in list(_SERVER_ONE_CACHE.keys()):
                if k[0] == self.db_path:
                    _SERVER_ONE_CACHE.pop(k, None)
            _DEFAULT_SERVER_CACHE.pop(self.db_path, None)
        elif domain == "session":
            for k in list(_SESSION_INFO_CACHE.keys()):
                if k[0] == self.db_path:
                    _SESSION_INFO_CACHE.pop(k, None)

    def _bump_cache_epoch(self, domain: str) -> None:
        try:
            target = self._epoch_file_path(domain)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            tmp = f"{target}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
            with open(tmp, "w", encoding="ascii") as f:
                f.write(str(time.time_ns()))
            os.replace(tmp, target)
            st = os.stat(target)
            _EPOCH_STATE[(self.db_path, domain)] = (st.st_mtime_ns, st.st_ino)
        except OSError:

            pass

    def _epoch_signature(self, domain: str) -> Tuple[int, int]:
        try:
            st = os.stat(self._epoch_file_path(domain))
            return (st.st_mtime_ns, st.st_ino)
        except OSError:
            return (0, 0)

    def _sync_epoch_cache(self, domain: str) -> None:
        key = (self.db_path, domain)
        sig = self._epoch_signature(domain)
        prev = _EPOCH_STATE.get(key)
        if prev is None:
            _EPOCH_STATE[key] = sig
            return
        if prev != sig:
            _EPOCH_STATE[key] = sig
            self._clear_local_cache_domain(domain)

    def _invalidate_server_cache(self, broadcast: bool = True) -> None:
        self._clear_local_cache_domain("server")
        if broadcast:
            self._bump_cache_epoch("server")

    def _invalidate_session_cache(self, broadcast: bool = True) -> None:
        self._clear_local_cache_domain("session")
        if broadcast:
            self._bump_cache_epoch("session")

    def get_server(self, server_id: str, decrypt_secret: bool = False) -> Optional[Dict[str, Any]]:
        if decrypt_secret:
            with self._conn() as conn:
                row = conn.execute("SELECT * FROM fr_servers WHERE id = ?", (server_id,)).fetchone()
            if not row:
                return None
            return self._format_server_row(row, include_secret_status=True, decrypt_secret=True)
        self._sync_epoch_cache("server")
        key = (self.db_path, str(server_id or ""))
        now = time.time()
        hit = _SERVER_ONE_CACHE.get(key)
        if hit and now - hit[0] < _SERVER_CACHE_TTL:
            return _copy_server_fast(hit[1]) if hit[1] is not None else None
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM fr_servers WHERE id = ?", (server_id,)).fetchone()
        val = self._format_server_row(row, include_secret_status=True, decrypt_secret=False) if row else None
        _SERVER_ONE_CACHE[key] = (now, _copy_server_fast(val) if val is not None else None)
        return _copy_server_fast(val) if val is not None else None

    def get_default_server(self, decrypt_secret: bool = False) -> Optional[Dict[str, Any]]:
        if decrypt_secret:
            with self._conn() as conn:
                row = conn.execute(
                    "SELECT * FROM fr_servers WHERE enabled = 1 ORDER BY is_default DESC, created_at ASC LIMIT 1"
                ).fetchone()
            if not row:
                return None
            return self._format_server_row(row, include_secret_status=True, decrypt_secret=True)
        self._sync_epoch_cache("server")
        now = time.time()
        hit = _DEFAULT_SERVER_CACHE.get(self.db_path)
        if hit and now - hit[0] < _SERVER_CACHE_TTL:
            return _copy_server_fast(hit[1]) if hit[1] is not None else None
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM fr_servers WHERE enabled = 1 ORDER BY is_default DESC, created_at ASC LIMIT 1"
            ).fetchone()
        val = self._format_server_row(row, include_secret_status=True, decrypt_secret=False) if row else None
        _DEFAULT_SERVER_CACHE[self.db_path] = (now, _copy_server_fast(val) if val is not None else None)
        return _copy_server_fast(val) if val is not None else None

    def upsert_server(self, data: Dict[str, Any]) -> Dict[str, Any]:
        server_id = str(data.get("id") or "").strip() or uuid.uuid4().hex[:8]
        name = str(data.get("name") or "").strip() or server_id
        base_url = _normalize_base_url(data.get("base_url") or "")
        if not base_url:
            raise ValueError("base_url is required")
        auth_mode = str(data.get("auth_mode") or "auto").strip()
        if auth_mode not in ("auto", "rsa_login", "cross_domain", "token_only"):
            raise ValueError(f"Unsupported auth_mode: {auth_mode}")
        open_client_id = str(data.get("open_client_id") or "").strip()
        open_sign_alg = str(data.get("open_sign_alg") or "SHA256").strip() or "SHA256"
        enabled = 1 if data.get("enabled", True) else 0
        is_default = 1 if data.get("is_default", False) else 0
        remark = str(data.get("remark") or "").strip()
        now = _now_str()

        with _lock, self._conn() as conn:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute("SELECT * FROM fr_servers WHERE id = ?", (server_id,)).fetchone()
            if existing:
                if data.get("clear_open_secret"):
                    open_secret_enc = ""
                elif data.get("open_secret"):
                    open_secret_enc = self.cipher.encrypt_secret(str(data["open_secret"]))
                else:
                    open_secret_enc = existing["open_secret_enc"] or ""

                if not enabled and existing["enabled"]:
                    enabled_count = conn.execute(
                        "SELECT COUNT(*) FROM fr_servers WHERE enabled = 1 AND id != ?",
                        (server_id,),
                    ).fetchone()[0]
                    if enabled_count == 0:
                        raise ValueError("Cannot disable the last enabled FineReport server")

                if is_default:
                    conn.execute("UPDATE fr_servers SET is_default = 0")
                conn.execute(
                    """
                    UPDATE fr_servers SET
                        name = ?, base_url = ?, auth_mode = ?, open_client_id = ?,
                        open_secret_enc = ?, open_sign_alg = ?, enabled = ?, is_default = ?,
                        remark = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        name,
                        base_url,
                        auth_mode,
                        open_client_id,
                        open_secret_enc,
                        open_sign_alg,
                        enabled,
                        is_default if ("is_default" in data) else existing["is_default"],
                        remark,
                        now,
                        server_id,
                    ),
                )
            else:
                open_secret_enc = (
                    self.cipher.encrypt_secret(str(data["open_secret"]))
                    if data.get("open_secret")
                    else ""
                )
                if is_default:
                    conn.execute("UPDATE fr_servers SET is_default = 0")
                conn.execute(
                    """
                    INSERT INTO fr_servers (
                        id, name, base_url, auth_mode, open_client_id, open_secret_enc,
                        open_sign_alg, enabled, is_default, remark, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        server_id,
                        name,
                        base_url,
                        auth_mode,
                        open_client_id,
                        open_secret_enc,
                        open_sign_alg,
                        enabled,
                        is_default,
                        remark,
                        now,
                        now,
                    ),
                )

            default_exists = conn.execute(
                "SELECT COUNT(*) FROM fr_servers WHERE is_default = 1 AND enabled = 1"
            ).fetchone()[0]
            if default_exists == 0:
                first_enabled = conn.execute(
                    "SELECT id FROM fr_servers WHERE enabled = 1 ORDER BY created_at ASC LIMIT 1"
                ).fetchone()
                if first_enabled:
                    conn.execute("UPDATE fr_servers SET is_default = 0")
                    conn.execute("UPDATE fr_servers SET is_default = 1 WHERE id = ?", (first_enabled["id"],))

        with _lock:
            self._invalidate_server_cache()
        res = self.get_server(server_id, decrypt_secret=False)
        assert res is not None
        return res

    def delete_server(self, server_id: str) -> bool:
        with _lock, self._conn() as conn:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN IMMEDIATE")
            target = conn.execute("SELECT * FROM fr_servers WHERE id = ?", (server_id,)).fetchone()
            if not target:
                conn.commit()
                return False
            if target["enabled"]:
                remaining_enabled = conn.execute(
                    "SELECT COUNT(*) FROM fr_servers WHERE enabled = 1 AND id != ?",
                    (server_id,),
                ).fetchone()[0]
                if remaining_enabled == 0:
                    raise ValueError("Cannot delete the last enabled FineReport server")
            conn.execute("DELETE FROM fr_servers WHERE id = ?", (server_id,))
            if target["is_default"]:
                nxt = conn.execute(
                    "SELECT id FROM fr_servers WHERE enabled = 1 ORDER BY created_at ASC LIMIT 1"
                ).fetchone()
                if nxt:
                    conn.execute("UPDATE fr_servers SET is_default = 1 WHERE id = ?", (nxt["id"],))
        with _lock:
            self._invalidate_server_cache()
        return True

    def _settings_dict_from_rows(self, rows: Any) -> Dict[str, Any]:
        res = dict(self.default_settings)
        for r in rows:
            if r["key"] == "_settings_version":
                continue
            try:
                res[r["key"]] = json.loads(r["value"])
            except Exception:
                continue
        return res

    @staticmethod
    def _version_from_settings_rows(rows: Any) -> int:
        for r in rows:
            if r["key"] == "_settings_version":
                try:
                    return int(json.loads(r["value"]))
                except Exception:
                    try:
                        return int(r["value"])
                    except Exception:
                        return 0
        return 0

    def get_settings(self) -> Dict[str, Any]:
        with _lock:
            self._sync_epoch_cache("settings")
            now = time.time()
            hit = _SETTINGS_CACHE.get(self.db_path)
            if hit and now - hit[0] < _SETTINGS_CACHE_TTL:
                return _copy_settings_fast(hit[1])
            sig_before = self._epoch_signature("settings")
            with self._conn() as conn:
                rows = conn.execute("SELECT key, value FROM system_settings").fetchall()
            res = self._settings_dict_from_rows(rows)
            if self._epoch_signature("settings") == sig_before:
                _SETTINGS_CACHE[self.db_path] = (now, _copy_settings_fast(res))
            return _copy_settings_fast(res)

    def get_shared_cache_blob(self, key_hex: str, now_ts: float) -> Optional[Tuple[float, bytes]]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT ts, payload FROM shared_query_cache WHERE cache_key = ? AND expires_at > ?",
                (key_hex, now_ts),
            ).fetchone()
        if not row:
            return None
        return float(row["ts"]), bytes(row["payload"])

    def put_shared_cache_blob(self, key_hex: str, ts: float, ttl: float, payload: bytes) -> None:
        global _LAST_SHARED_CACHE_CLEANUP
        with _lock, self._conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO shared_query_cache(cache_key, ts, expires_at, size_b, payload) VALUES (?, ?, ?, ?, ?)",
                (key_hex, ts, ts + ttl, len(payload), payload),
            )
            now_wall = time.time()
            if now_wall - _LAST_SHARED_CACHE_CLEANUP >= 60.0:
                _LAST_SHARED_CACHE_CLEANUP = now_wall
                conn.execute("DELETE FROM shared_query_cache WHERE expires_at < ?", (now_wall,))
                conn.execute(
                    "DELETE FROM shared_query_cache WHERE cache_key NOT IN (SELECT cache_key FROM shared_query_cache ORDER BY ts DESC LIMIT 400)"
                )

    def clear_shared_query_cache(self) -> None:
        with _lock, self._conn() as conn:
            conn.execute("DELETE FROM shared_query_cache")

    def get_settings_version(self) -> int:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT value FROM system_settings WHERE key = '_settings_version'"
            ).fetchone()
        if not row:
            return 0
        try:
            return int(json.loads(row["value"]))
        except Exception:
            try:
                return int(row["value"])
            except Exception:
                return 0

    def get_settings_with_version(self) -> Tuple[dict, int]:
        """Read settings and _settings_version from a single consistent read snapshot."""
        with self._conn() as conn:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN")
            try:
                rows = conn.execute("SELECT key, value FROM system_settings").fetchall()
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return self._settings_dict_from_rows(rows), self._version_from_settings_rows(rows)

    def update_settings_with_version(self, clean_patch: Dict[str, Any], expected_version: Optional[int] = None) -> Tuple[dict, int]:
        """Validate and apply a settings patch atomically; return (settings_snapshot, committed_version)."""
        clean = _validate_settings_patch(clean_patch)
        with _lock:
            with self._conn() as conn:
                if conn.in_transaction:
                    conn.commit()
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT value FROM system_settings WHERE key = '_settings_version'"
                ).fetchone()
                cur_ver = 0
                if row:
                    try:
                        cur_ver = int(json.loads(row["value"]))
                    except Exception:
                        try:
                            cur_ver = int(row["value"])
                        except Exception:
                            cur_ver = 0
                if expected_version is not None and int(expected_version) != cur_ver:
                    raise SettingsVersionConflictError(
                        f"settings version conflict: expected {expected_version}, current {cur_ver}"
                    )
                for k, v in clean.items():
                    if k in self.default_settings:
                        conn.execute(
                            "INSERT OR REPLACE INTO system_settings(key, value) VALUES (?, ?)",
                            (k, json.dumps(v, ensure_ascii=False)),
                        )
                conn.execute(
                    "DELETE FROM system_settings WHERE key IN ('auto_mask_enabled', 'export_mask_enabled', 'mask_rules_for_ai', 'custom_mask_keywords')"
                )
                conn.execute(
                    "INSERT OR REPLACE INTO system_settings(key, value) VALUES ('_settings_version', ?)",
                    (json.dumps(cur_ver + 1),),
                )
                rows = conn.execute("SELECT key, value FROM system_settings").fetchall()
                snapshot = self._settings_dict_from_rows(rows)
                committed_ver = self._version_from_settings_rows(rows)
            _SETTINGS_CACHE.pop(self.db_path, None)
            self._bump_cache_epoch("settings")
            return snapshot, committed_ver

    def update_settings(self, clean_patch: Dict[str, Any], expected_version: Optional[int] = None) -> Dict[str, Any]:
        snapshot, _ = self.update_settings_with_version(clean_patch, expected_version=expected_version)
        return snapshot

    def cleanup_old_audit_logs(
        self,
        retention_days: Optional[int] = None,
        batch_size: int = 2000,
        max_delete: int = 100000,
    ) -> int:
        if retention_days is None:
            try:
                retention_days = self.get_settings().get("audit_retention_days", 90)
            except Exception:
                retention_days = 90
        try:
            days = int(retention_days)
        except Exception:
            return 0
        if days <= 0:
            return 0
        try:
            bs = int(batch_size)
        except Exception:
            return 0
        if bs <= 0 or int(max_delete) <= 0:
            return 0
        max_del = int(max_delete)
        cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
        total = 0
        while total < max_del:
            limit = min(bs, max_del - total)
            with _lock, self._conn() as conn:
                cur = conn.execute(
                    "DELETE FROM unified_report_audit WHERE id IN (SELECT id FROM unified_report_audit WHERE event_time < ? ORDER BY id ASC LIMIT ?)",
                    (cutoff, limit),
                )
                deleted = cur.rowcount
            if deleted <= 0:
                break
            total += int(deleted)
            if deleted < limit:
                break
            time.sleep(0.01)
        return int(total)

    def _invalidate_token_cache(self, token_hash: str = "", broadcast: bool = True) -> None:
        if token_hash:
            _TOKEN_INFO_CACHE.pop((self.db_path, token_hash), None)
        else:
            prefix_db = self.db_path
            for k in list(_TOKEN_INFO_CACHE.keys()):
                if k[0] == prefix_db:
                    _TOKEN_INFO_CACHE.pop(k, None)
        if broadcast:
            self._bump_cache_epoch("token")

    def save_token(
        self,
        raw_token: str,
        user: Dict[str, Any],
        server_id: str,
        ttl_hours: int,
        fr_auth_token: str = "",
    ) -> Dict[str, Any]:
        now = datetime.now()
        exp = now + timedelta(hours=ttl_hours)
        t_hash = hash_token(raw_token)
        t_prefix = token_prefix(raw_token)
        fr_enc = self.cipher.encrypt_secret(fr_auth_token) if fr_auth_token else ""
        roles = user.get("roles") or []
        is_admin = 1 if user.get("is_admin") else 0
        admin_source = str(user.get("admin_source") or "")
        created_at = now.strftime("%Y-%m-%d %H:%M:%S")
        expires_at = exp.strftime("%Y-%m-%d %H:%M:%S")

        with _lock, self._conn() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO mcp_tokens (
                    token_hash, token_prefix, server_id, user_id, user_name, dept_id,
                    roles, is_admin, admin_source, fr_auth_token_enc,
                    created_at, expires_at, revoked
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    t_hash,
                    t_prefix,
                    server_id,
                    str(user.get("user_id") or ""),
                    str(user.get("user_name") or ""),
                    str(user.get("dept_id") or ""),
                    json.dumps(roles, ensure_ascii=False),
                    is_admin,
                    admin_source,
                    fr_enc,
                    created_at,
                    expires_at,
                ),
            )
            self._invalidate_token_cache(t_hash)
        if fr_auth_token:
            self.clear_token_reauth_required(t_hash)
        return {
            "token_prefix": t_prefix,
            "server_id": server_id,
            "created_at": created_at,
            "expires_at": expires_at,
        }

    def get_token(self, raw_token: str) -> Optional[Dict[str, Any]]:
        if not raw_token:
            return None
        return self.get_token_by_hash(hash_token(raw_token))

    def get_token_by_hash(self, t_hash: str) -> Optional[Dict[str, Any]]:
        if not t_hash:
            return None
        with _lock:
            self._sync_epoch_cache("token")
            key = (self.db_path, t_hash)
            now = time.time()
            hit = _TOKEN_INFO_CACHE.get(key)
            if hit and now - hit[0] < _DB_CACHE_TTL:
                cached_val = hit[1]
                if cached_val is not None and not cached_val.get("revoked") and cached_val.get("expires_at"):
                    try:
                        exp_epoch = datetime.strptime(str(cached_val["expires_at"]), "%Y-%m-%d %H:%M:%S").timestamp()
                        if now >= exp_epoch:
                            _TOKEN_INFO_CACHE.pop(key, None)
                            hit = None
                    except ValueError:
                        pass
                if hit:
                    return _copy_token_fast(cached_val) if cached_val is not None else None
            sig_before = self._epoch_signature("token")
            with self._conn() as conn:
                row = conn.execute(
                    "SELECT * FROM mcp_tokens WHERE token_hash = ?",
                    (t_hash,),
                ).fetchone()
            d = None
            if row:
                d = dict(row)
                d["roles"] = json.loads(d.get("roles") or "[]")
                d["is_admin"] = bool(d.get("is_admin", 0))
                d["revoked"] = bool(d.get("revoked", 0))
                enc = d.pop("fr_auth_token_enc", "") or ""
                d["fr_auth_token"] = self.cipher.decrypt_secret(enc) if enc else ""

            if self._epoch_signature("token") != sig_before:
                return _copy_token_fast(d) if d is not None else None

            removed = 0
            for k, (ts, _) in list(_TOKEN_INFO_CACHE.items()):
                if now - ts >= _DB_CACHE_TTL:
                    _TOKEN_INFO_CACHE.pop(k, None)
                    removed += 1
                    if removed >= 300:
                        break
            if len(_TOKEN_INFO_CACHE) > 5000:
                oldest_keys = sorted(_TOKEN_INFO_CACHE.keys(), key=lambda kk: _TOKEN_INFO_CACHE[kk][0])[:1250]
                for k in oldest_keys:
                    _TOKEN_INFO_CACHE.pop(k, None)
            _TOKEN_INFO_CACHE[key] = (now, _copy_token_fast(d) if d is not None else None)
            return _copy_token_fast(d) if d is not None else None

    def get_token_cached_fast(self, raw_token: str) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """Synchronously check token cache without opening SQLite."""
        if not raw_token:
            return True, None
        t_hash = hash_token(raw_token)
        with _lock:
            self._sync_epoch_cache("token")
            key = (self.db_path, t_hash)
            now = time.time()
            hit = _TOKEN_INFO_CACHE.get(key)
            if not (hit and now - hit[0] < _DB_CACHE_TTL):
                return False, None
            cached_val = hit[1]
            if cached_val is not None and not cached_val.get("revoked") and cached_val.get("expires_at"):
                try:
                    exp_epoch = datetime.strptime(str(cached_val["expires_at"]), "%Y-%m-%d %H:%M:%S").timestamp()
                    if now >= exp_epoch:
                        _TOKEN_INFO_CACHE.pop(key, None)
                        return False, None
                except ValueError:
                    pass
            return True, (_copy_token_fast(cached_val) if cached_val is not None else None)

    def is_token_reauth_cached_fast(self, token_hash: str) -> Tuple[bool, bool]:
        """Synchronously check token reauth cache without opening SQLite."""
        t_hash = str(token_hash or "").strip()
        if not t_hash:
            return True, False
        with _lock:
            self._sync_epoch_cache("token")
            ck = (self.db_path, t_hash)
            hit = _REAUTH_CACHE.get(ck)
            if hit and time.time() - hit[0] < 30.0:
                return True, hit[1]
            return False, False

    def _reauth_key(self, token_hash: str) -> str:
        return f"reauth_tok:{token_hash}"

    def mark_token_reauth_required(self, token_hash: str, reason: str = "") -> None:
        """标记某 MCP 令牌上游登录态已被顶出/失效：强制下次重新登录，并清空该令牌保存的旧上游 token。"""
        t_hash = str(token_hash or "").strip()
        if not t_hash:
            return
        self.set_guard_state(self._reauth_key(t_hash), str(reason or "upstream_auth_expired")[:180])
        with _lock, self._conn() as conn:
            conn.execute("UPDATE mcp_tokens SET fr_auth_token_enc='' WHERE token_hash=?", (t_hash,))
            for k in [k for k in _REAUTH_CACHE if k[0] == self.db_path and k[1] == t_hash]:
                _REAUTH_CACHE.pop(k, None)
            self._invalidate_token_cache(t_hash)

    def is_token_reauth_required(self, token_hash: str) -> bool:
        t_hash = str(token_hash or "").strip()
        if not t_hash:
            return False
        with _lock:
            self._sync_epoch_cache("token")
            ck = (self.db_path, t_hash)
            now = time.time()
            hit = _REAUTH_CACHE.get(ck)
            if hit and now - hit[0] < 30.0:
                return hit[1]
            sig_before = self._epoch_signature("token")
            st = self.get_guard_state(self._reauth_key(t_hash))
            val = bool(st and st[0] and (now - float(st[1] or 0.0)) < 7 * 86400)
            if self._epoch_signature("token") != sig_before:
                return val
            if len(_REAUTH_CACHE) > 5000:
                _REAUTH_CACHE.clear()
            _REAUTH_CACHE[ck] = (now, val)
            return val

    def clear_token_reauth_required(self, token_hash: str) -> None:
        t_hash = str(token_hash or "").strip()
        if not t_hash:
            return
        with _lock, self._conn() as conn:
            conn.execute("DELETE FROM runtime_guard_state WHERE guard_key=?", (self._reauth_key(t_hash),))
            for k in [k for k in _REAUTH_CACHE if k[0] == self.db_path and k[1] == t_hash]:
                _REAUTH_CACHE.pop(k, None)
            self._bump_cache_epoch("token")

    def get_guard_state(self, key: str) -> Optional[Tuple[str, float]]:
        """读取跨 worker 共享的短期护栏状态 (state_value, updated_at 时间戳)。"""
        try:
            with self._conn() as conn:
                row = conn.execute(
                    "SELECT state_value, updated_at FROM runtime_guard_state WHERE guard_key = ?",
                    (str(key),),
                ).fetchone()
        except Exception:
            return None
        if not row:
            return None
        try:
            return (str(row["state_value"] or ""), float(row["updated_at"] or 0.0))
        except Exception:
            return None

    def get_report_query_stats(self, entry_id: str, days: int = 14) -> Optional[Dict[str, Any]]:
        """汇总某报表近 N 天真实用户的 MCP 查询耗时/超时次数（排除压测与验收账号），读取失败返回 None。"""
        try:
            with self._conn() as conn:
                row = conn.execute(
                    "SELECT COUNT(*) AS runs, "
                    "COALESCE(SUM(CASE WHEN action = 'query_failed' THEN 1 ELSE 0 END), 0) AS fails, "
                    "AVG(latency_ms) AS avg_ms, MAX(latency_ms) AS max_ms "
                    "FROM unified_report_audit WHERE target = ? AND channel LIKE 'MCP%' "
                    "AND action IN ('query', 'query_failed') AND event_time >= datetime('now', 'localtime', ?) "
                    "AND user_id != 'mcp_eval' AND user_id NOT LIKE 'fcb_%' AND user_id NOT LIKE 'cmp_%' AND user_id NOT LIKE 'tmp_%'",
                    (str(entry_id), f"-{max(1, int(days or 14))} days"),
                ).fetchone()
        except Exception:
            return None
        if not row or not int(row["runs"] or 0):
            return None
        return {
            "runs": int(row["runs"]),
            "fails": int(row["fails"] or 0),
            "avg_ms": int(row["avg_ms"] or 0),
            "max_ms": int(row["max_ms"] or 0),
        }

    def set_guard_state(self, key: str, value: str) -> None:
        """写入/刷新跨 worker 共享护栏状态；读写失败不阻断主流程。"""
        try:
            now_t = time.time()
            with self._conn() as conn:
                conn.execute(
                    "INSERT INTO runtime_guard_state(guard_key, state_value, updated_at) VALUES (?,?,?) "
                    "ON CONFLICT(guard_key) DO UPDATE SET state_value=excluded.state_value, updated_at=excluded.updated_at",
                    (str(key), str(value), now_t),
                )
        except Exception:
            pass

    def check_and_touch_multi_table_guard(self, conn_key: str, entry_id: str, window_seconds: float = 8.0) -> Optional[Tuple[str, float]]:
        """跨 worker 原子校验：同一连接在 window_seconds 内是否刚查过另一张不同报表；放行时记录当前报表。"""
        gkey = f"mt:{conn_key}"
        now_t = time.time()
        try:
            with self._conn() as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT state_value, updated_at FROM runtime_guard_state WHERE guard_key = ?",
                    (gkey,),
                ).fetchone()
                if row:
                    last_eid = str(row["state_value"] or "")
                    last_ts = float(row["updated_at"] or 0.0)
                    if last_eid and last_eid != entry_id and (now_t - last_ts) < window_seconds:
                        conn.commit()
                        return (last_eid, max(0.0, now_t - last_ts))
                conn.execute(
                    "INSERT INTO runtime_guard_state(guard_key, state_value, updated_at) VALUES (?,?,?) "
                    "ON CONFLICT(guard_key) DO UPDATE SET state_value=excluded.state_value, updated_at=excluded.updated_at",
                    (gkey, str(entry_id), now_t),
                )
                conn.commit()
        except Exception:
            try:
                if "conn" in locals():
                    conn.rollback()
            except Exception:
                pass
            return None
        return None

    def revoke_token(self, raw_token: str) -> bool:
        if not raw_token:
            return False
        t_hash = hash_token(raw_token)
        with _lock, self._conn() as conn:
            cur = conn.execute(
                "UPDATE mcp_tokens SET revoked = 1 WHERE token_hash = ?",
                (t_hash,),
            )
            affected = cur.rowcount > 0
            self._invalidate_token_cache(t_hash)
        return affected

    def revoke_token_by_hash(self, token_hash: str) -> bool:
        th = str(token_hash or "").strip()
        if not th:
            return False
        with _lock, self._conn() as conn:
            cur = conn.execute(
                "UPDATE mcp_tokens SET revoked = 1 WHERE token_hash = ? AND revoked = 0",
                (th,),
            )
            affected = cur.rowcount > 0
            self._invalidate_token_cache(th)
        return affected

    def revoke_refresh_tokens_for_access(self, access_token_hash: str) -> int:
        th = str(access_token_hash or "").strip()
        if not th:
            return 0
        with _lock, self._conn() as conn:
            cur = conn.execute(
                "UPDATE oauth_refresh SET revoked = 1 WHERE src_token_hash = ? AND revoked = 0",
                (th,),
            )
            n_rows = cur.rowcount
        return n_rows

    def revoke_oauth_chain(self, chain_id: str, fallback_src_hash: str = "") -> int:
        cid = str(chain_id or "").strip()
        fb = str(fallback_src_hash or "").strip()
        if not cid and not fb:
            return 0
        conds = []
        params: List[Any] = []
        if cid:
            conds.append("chain_id = ?")
            params.append(cid)
        if fb:
            conds.append("((chain_id = '' OR chain_id IS NULL) AND src_token_hash = ?)")
            params.append(fb)
        now_ts = time.time()
        src_hashes = {fb} if fb else set()
        n_rows = 0
        with _lock, self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                "SELECT token_hash, src_token_hash FROM oauth_refresh WHERE revoked = 0 AND (" + " OR ".join(conds) + ")",
                tuple(params),
            ).fetchall()
            for r in rows:
                cur = conn.execute(
                    "UPDATE oauth_refresh SET revoked = 1, revoked_ts = ? WHERE token_hash = ? AND revoked = 0",
                    (now_ts, str(r["token_hash"])),
                )
                if cur.rowcount:
                    n_rows += int(cur.rowcount)
                s = str(r["src_token_hash"] or "").strip()
                if s:
                    src_hashes.add(s)
            for s in src_hashes:
                if s:
                    conn.execute(
                        "UPDATE mcp_tokens SET revoked = 1 WHERE token_hash = ? AND revoked = 0",
                        (s,),
                    )
            self._invalidate_token_cache()
        return n_rows

    def revoke_user_tokens(self, user_id: str) -> int:
        with _lock, self._conn() as conn:
            cur = conn.execute(
                "UPDATE mcp_tokens SET revoked = 1 WHERE (user_id = ? COLLATE NOCASE OR user_name = ? COLLATE NOCASE) AND revoked = 0",
                (user_id, user_id),
            )
            conn.execute("DELETE FROM user_fr_sessions WHERE user_id = ?", (str(user_id),))
            n_rows = cur.rowcount
            self._invalidate_token_cache()
            self._invalidate_session_cache()
        return n_rows

    def save_user_fr_session(
        self,
        server_id: str,
        user_id: str,
        fr_auth_token: str = "",
        password: str = "",
        username: str = "",
    ) -> None:
        sid = str(server_id or "")
        uid = str(user_id or "")
        if not uid:
            return
        now_s = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with _lock, self._conn() as conn:
            row = conn.execute(
                "SELECT fr_token_enc, password_enc, username FROM user_fr_sessions WHERE server_id=? AND user_id=?",
                (sid, uid),
            ).fetchone()
            old_fr = row["fr_token_enc"] if row else ""
            old_pwd = row["password_enc"] if row else ""
            old_uname = row["username"] if row else ""
            fr_enc = self.cipher.encrypt_secret(fr_auth_token) if fr_auth_token else old_fr
            pwd_enc = self.cipher.encrypt_secret(password) if password else old_pwd
            uname = str(username or old_uname or uid)
            conn.execute(
                """
                INSERT OR REPLACE INTO user_fr_sessions
                    (server_id, user_id, username, fr_token_enc, password_enc, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (sid, uid, uname, fr_enc, pwd_enc, now_s),
            )
            self._invalidate_token_cache()
            self._invalidate_session_cache()

    def update_token_fr_auth(self, token_hash: str, fr_auth_token: str) -> None:
        """精准更新单个令牌绑定的底层帆软会话 Token，不覆盖同账号其它独立令牌。"""
        th = str(token_hash or "").strip()
        ft = str(fr_auth_token or "").strip()
        if not th or not ft:
            return
        fr_enc = self.cipher.encrypt_secret(ft)
        with _lock, self._conn() as conn:
            conn.execute(
                "UPDATE mcp_tokens SET fr_auth_token_enc=? WHERE token_hash=? AND revoked=0",
                (fr_enc, th),
            )
            self._invalidate_token_cache(th)

    def get_user_fr_session(self, server_id: str, user_id: str) -> Optional[Dict[str, str]]:
        self._sync_epoch_cache("session")
        key = (self.db_path, str(server_id or ""), str(user_id or ""))
        now = time.time()
        hit = _SESSION_INFO_CACHE.get(key)
        if hit and now - hit[0] < _DB_CACHE_TTL:
            return copy.deepcopy(hit[1]) if hit[1] is not None else None
        with self._conn() as conn:
            row = conn.execute(
                "SELECT username, fr_token_enc, password_enc, updated_at FROM user_fr_sessions WHERE server_id=? AND user_id=?",
                (str(server_id or ""), str(user_id or "")),
            ).fetchone()
        if not row:
            val = None
        else:
            val = {
                "username": row["username"] or "",
                "fr_auth_token": self.cipher.decrypt_secret(row["fr_token_enc"]) if row["fr_token_enc"] else "",
                "password": self.cipher.decrypt_secret(row["password_enc"]) if row["password_enc"] else "",
                "updated_at": row["updated_at"] or "",
            }
        _SESSION_INFO_CACHE[key] = (now, copy.deepcopy(val) if val is not None else None)
        return copy.deepcopy(val) if val is not None else None

    def has_user_fr_renewal_credential(self, server_id: str, user_id: str) -> bool:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT password_enc FROM user_fr_sessions WHERE server_id=? AND user_id=?",
                (str(server_id or ""), str(user_id or "")),
            ).fetchone()
        return bool(row and row["password_enc"])

    @staticmethod
    def _redact_audit_value(value: Any, mask_fn: Any) -> Any:
        if isinstance(value, dict):
            out: Dict[str, Any] = {}
            for k, v in value.items():
                kl = str(k).lower()
                if any(tok in kl for tok in ("password", "secret", "token", "pwd")):
                    out[k] = "***"
                else:
                    out[k] = GatewayDB._redact_audit_value(v, mask_fn)
            return out
        if isinstance(value, list):
            return [GatewayDB._redact_audit_value(x, mask_fn) for x in value]
        if isinstance(value, tuple):
            return [GatewayDB._redact_audit_value(x, mask_fn) for x in value]
        if isinstance(value, str):
            return mask_fn(value)
        return value

    @staticmethod
    def _safe_audit_int(value: Any, upper: int = 2_147_483_647) -> int:
        try:
            n = int(value)
        except (TypeError, ValueError, OverflowError):
            try:
                f = float(value)
            except (TypeError, ValueError, OverflowError):
                return 0
            if not math.isfinite(f):
                return 0
            n = int(f)
        if n < 0:
            return 0
        return min(n, upper)

    @staticmethod
    def _audit_params(record: Dict[str, Any], t_prefix: str) -> tuple:
        from .sanitizer import mask_inline_text
        now = record.get("event_time") or _now_str()
        safe_raw = GatewayDB._redact_audit_value(record.get("raw_params", {}), mask_inline_text)
        safe_injected = GatewayDB._redact_audit_value(record.get("injected_params", {}), mask_inline_text)
        safe_detail = mask_inline_text(str(record.get("detail", "")))
        return (
            now,
            str(record.get("server_id", "")),
            str(record.get("user_id", "anonymous")),
            str(record.get("user_name", "")),
            str(record.get("dept_id", "")),
            str(record.get("channel", "MCP")),
            str(record.get("action", "query")),
            str(record.get("target", "")),
            str(record.get("clicked_element", "")),
            json.dumps(safe_raw, ensure_ascii=False),
            json.dumps(safe_injected, ensure_ascii=False),
            GatewayDB._safe_audit_int(record.get("row_count", 0)),
            GatewayDB._safe_audit_int(record.get("latency_ms", 0), 3_600_000),
            str(record.get("client_ip", "127.0.0.1")),
            str(record.get("user_agent", "")),
            str(record.get("risk_level", "NORMAL")),
            str(safe_detail),
            t_prefix,
        )

    def write_audit(self, record: Dict[str, Any]) -> int:
        settings = self.get_settings()
        if not settings.get("audit_queue_healthy", True):
            raise AuditUnavailableError("AUDIT_QUEUE_UNAVAILABLE")
        ctx = get_audit_context()
        t_prefix = str(record.get("token_prefix", "")) or ctx.get("token_prefix", "")
        try:
            params = self._audit_params(record, t_prefix)
            with _lock, self._conn() as conn:
                cur = conn.execute(_AUDIT_INSERT_SQL, params)
                return int(cur.lastrowid)
        except (sqlite3.Error, ValueError, OverflowError, TypeError) as exc:
            raise AuditUnavailableError(f"AUDIT_SQLITE_ERROR: {exc}") from exc

    def write_audit_batch(
        self,
        records: List[Dict[str, Any]],
        token_prefixes: Optional[List[str]] = None,
    ) -> List[int]:
        if not records:
            return []
        settings = self.get_settings()
        if not settings.get("audit_queue_healthy", True):
            raise AuditUnavailableError("AUDIT_QUEUE_UNAVAILABLE")
        prefixes = token_prefixes or [""] * len(records)
        row_ids: List[int] = []
        try:
            params_list = [
                self._audit_params(rec, str(rec.get("token_prefix", "")) or str(pfx or ""))
                for rec, pfx in zip(records, prefixes)
            ]
            with _lock, self._conn() as conn:
                for params in params_list:
                    cur = conn.execute(_AUDIT_INSERT_SQL, params)
                    row_ids.append(int(cur.lastrowid))
        except (sqlite3.Error, ValueError, OverflowError, TypeError) as exc:
            raise AuditUnavailableError(f"AUDIT_SQLITE_ERROR: {exc}") from exc
        return row_ids

    def update_audit_detail(self, audit_id: int, detail: str, latency_ms: int, row_count: Optional[int] = None) -> None:
        """Update detail and total elapsed latency_ms on an existing audit record."""
        from .sanitizer import mask_inline_text
        try:
            aid = int(audit_id)
        except (TypeError, ValueError, OverflowError):
            return
        if aid <= 0:
            return
        safe_detail = mask_inline_text(str(detail or ""))
        safe_latency = self._safe_audit_int(latency_ms)
        try:
            with _lock, self._conn() as conn:
                if row_count is not None:
                    conn.execute(
                        "UPDATE unified_report_audit SET detail = ?, latency_ms = ?, row_count = ? WHERE id = ?",
                        (safe_detail, safe_latency, self._safe_audit_int(row_count), aid),
                    )
                else:
                    conn.execute(
                        "UPDATE unified_report_audit SET detail = ?, latency_ms = ? WHERE id = ?",
                        (safe_detail, safe_latency, aid),
                    )
        except (sqlite3.Error, ValueError, OverflowError, TypeError) as exc:
            raise AuditUnavailableError(f"AUDIT_SQLITE_ERROR: {exc}") from exc

    @staticmethod
    def _audit_page_bounds(limit: Any, offset: Any, default_limit: int = 50) -> Tuple[int, int]:
        try:
            lim = int(limit)
        except (TypeError, ValueError, OverflowError):
            lim = default_limit
        try:
            off = int(offset)
        except (TypeError, ValueError, OverflowError):
            off = 0
        return min(max(1, lim), 5000), max(0, off)

    def query_audit_logs(
        self,
        channel: str = "",
        risk_level: str = "",
        action: str = "",
        server_id: str = "",
        keyword: str = "",
        limit: int = 100,
        token_prefix_filter: str = "",
        user: str = "",
        report: str = "",
        result_status: str = "",
        time_from: str = "",
        time_to: str = "",
        min_latency_ms: int = 0,
        mcp_only: bool = False,
        hide_noise: bool = False,
        category: str = "",
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        where_sql, args = _build_audit_where(
            channel=channel, risk_level=risk_level, action=action, server_id=server_id,
            keyword=keyword, token_prefix_filter=token_prefix_filter, user=user, report=report,
            result_status=result_status, time_from=time_from, time_to=time_to,
            min_latency_ms=min_latency_ms, mcp_only=mcp_only, hide_noise=hide_noise,
            category=category,
        )
        safe_limit, safe_offset = self._audit_page_bounds(limit, offset, 100)
        sql = "SELECT * FROM unified_report_audit" + where_sql + " ORDER BY id DESC LIMIT ? OFFSET ?"
        args.extend([safe_limit, safe_offset])
        with self._conn() as conn:
            rows = conn.execute(sql, args).fetchall()
        return [_enrich_audit_row(r) for r in rows]

    def query_user_audit_logs(
        self, user_id: str, limit: int = 100, keyword: str = "", result_status: str = "", offset: int = 0
    ) -> List[Dict[str, Any]]:
        where_sql, args = _build_audit_where(keyword=keyword, result_status=result_status, forced_user_id=user_id)
        safe_limit, safe_offset = self._audit_page_bounds(limit, offset, 100)
        sql = "SELECT * FROM unified_report_audit" + where_sql + " ORDER BY id DESC LIMIT ? OFFSET ?"
        args.extend([safe_limit, safe_offset])
        with self._conn() as conn:
            rows = conn.execute(sql, args).fetchall()
        return [_enrich_audit_row(r) for r in rows]

    def query_audit_page(self, channel: str = "", risk_level: str = "", action: str = "", server_id: str = "", keyword: str = "", token_prefix_filter: str = "", user: str = "", report: str = "", result_status: str = "", time_from: str = "", time_to: str = "", min_latency_ms: int = 0, mcp_only: bool = False, hide_noise: bool = False, category: str = "", limit: int = 50, offset: int = 0) -> Dict[str, Any]:
        """Return one page of enriched audit rows plus aggregate totals over all matches."""
        where_sql, args = _build_audit_where(
            channel=channel, risk_level=risk_level, action=action, server_id=server_id,
            keyword=keyword, token_prefix_filter=token_prefix_filter, user=user, report=report,
            result_status=result_status, time_from=time_from, time_to=time_to,
            min_latency_ms=min_latency_ms, mcp_only=mcp_only, hide_noise=hide_noise,
            category=category,
        )
        safe_limit, safe_offset = self._audit_page_bounds(limit, offset, 50)
        page_sql = (
            "SELECT * FROM unified_report_audit" + where_sql
            + " ORDER BY id DESC LIMIT ? OFFSET ?"
        )
        agg_sql = (
            "SELECT COUNT(*) AS total, "
            "COALESCE(SUM(CASE WHEN channel LIKE 'MCP%' THEN 1 ELSE 0 END), 0) AS ai, "
            "COALESCE(SUM(CASE WHEN channel IN ('MCP_EXPORT','WEB_EXPORT','EXPORT') "
            "OR action IN ('export_link_issued','export_excel_native_stream','export_csv_native_stream','fr_toolbar_export','fr_toolbar_print') "
            "THEN 1 ELSE 0 END), 0) AS export, "
            "COALESCE(SUM(CASE WHEN risk_level IN ('WARN','HIGH') THEN 1 ELSE 0 END), 0) AS risk, "
            "COALESCE(SUM(CASE WHEN latency_ms >= 3000 AND COALESCE(action,'') != 'report_dwell' THEN 1 ELSE 0 END), 0) AS slow "
            "FROM unified_report_audit" + where_sql
        )
        with self._conn() as conn:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN")
            try:
                rows = conn.execute(page_sql, args + [safe_limit, safe_offset]).fetchall()
                agg = conn.execute(agg_sql, args).fetchone()
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return {
            "items": [_enrich_audit_row(r) for r in rows],
            "total": int(agg["total"] or 0) if agg else 0,
            "summary": {
                "ai": int(agg["ai"] or 0) if agg else 0,
                "export": int(agg["export"] or 0) if agg else 0,
                "risk": int(agg["risk"] or 0) if agg else 0,
                "slow": int(agg["slow"] or 0) if agg else 0,
            },
        }

    def get_user_behavior_summary(self, hours: int = 24, limit: int = 30, include_test: bool = False) -> List[Dict[str, Any]]:
        """按用户维度汇总近期行为；默认排除压测/冒烟测试身份，原始审计日志不删除。"""
        since = (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
        test_excl = _get_test_identity_excl_sql() if not include_test else ""
        with self._conn() as conn:
            rows = conn.execute(
                f"""
                SELECT user_id, user_name,
                       COUNT(*) AS calls,
                       SUM(CASE WHEN channel LIKE 'MCP%' THEN 1 ELSE 0 END) AS mcp_calls,
                       SUM(CASE WHEN action IN ('query','query_cached','analyze_report') AND row_count > 0 THEN 1 ELSE 0 END) AS ok_queries,
                       SUM(CASE WHEN action = 'query_failed' OR detail LIKE '%失败%' THEN 1 ELSE 0 END) AS failures,
                       SUM(CASE WHEN action IN ('export','export_link_issued','export_excel_native_stream','export_csv_native_stream') THEN 1 ELSE 0 END) AS exports,
                       SUM(CASE WHEN latency_ms >= 10000 AND COALESCE(action,'') != 'report_dwell' THEN 1 ELSE 0 END) AS slow_calls,
                       CAST(ROUND(AVG(CASE WHEN COALESCE(action,'') != 'report_dwell' AND latency_ms > 0 THEN latency_ms END), 0) AS INTEGER) AS avg_ms,
                       MAX(event_time) AS last_seen
                FROM unified_report_audit
                WHERE event_time >= ? AND user_id NOT IN ('anonymous', ''){test_excl}
                GROUP BY user_id
                ORDER BY calls DESC
                LIMIT ?
                """,
                (since, int(limit)),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_dashboard_stats(self) -> Dict[str, Any]:
        now_dt = datetime.now()
        day_start = now_dt.strftime("%Y-%m-%d 00:00:00")
        day_end = (now_dt.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
        with self._conn() as conn:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN")
            try:
                agg = conn.execute(
                    """
                    SELECT
                      COUNT(DISTINCT CASE WHEN channel IN ('WEB_VIEW','WEB_QUERY','MCP','REST') THEN user_id END) AS view_users,
                      COALESCE(SUM(CASE WHEN channel LIKE 'MCP%' THEN 1 ELSE 0 END), 0) AS mcp_calls,
                      COALESCE(SUM(CASE WHEN risk_level = 'HIGH' THEN 1 ELSE 0 END), 0) AS high_risk,
                      COALESCE(SUM(CASE WHEN action IN ('export_excel_native_stream','export_csv_native_stream','export_excel_fvs','export','download','fr_toolbar_export') THEN 1 ELSE 0 END), 0) AS download_events,
                      COUNT(DISTINCT CASE WHEN token_prefix <> '' THEN token_prefix END) AS active_tokens
                    FROM unified_report_audit
                    WHERE event_time >= ? AND event_time < ?
                    """,
                    (day_start, day_end),
                ).fetchone()
                by_channel = conn.execute(
                    """
                    SELECT channel,
                           COUNT(*) AS calls,
                           COUNT(DISTINCT user_id) AS users,
                           COUNT(DISTINCT CASE WHEN token_prefix <> '' THEN token_prefix END) AS tokens
                    FROM unified_report_audit
                    WHERE event_time >= ? AND event_time < ?
                    GROUP BY channel
                    ORDER BY calls DESC
                    """,
                    (day_start, day_end),
                ).fetchall()
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return {
            "today_view_users": agg["view_users"],
            "today_mcp_calls": agg["mcp_calls"],
            "today_high_risk": agg["high_risk"],
            "today_download_events": agg["download_events"],
            "today_active_tokens": agg["active_tokens"],
            "today_by_channel": [dict(r) for r in by_channel],
        }

    def get_mcp_activity(self, hours: int = 24, limit: int = 60, include_test: bool = False) -> List[Dict[str, Any]]:
        """按 (token_prefix, user, server, channel) 聚合近期调用（默认排除压测/冒烟测试身份）。"""
        since = (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
        test_excl = _get_test_identity_excl_sql() if not include_test else ""
        with self._conn() as conn:
            rows = conn.execute(
                f"""
                SELECT token_prefix, user_id, user_name, server_id, channel,
                       COUNT(*) AS calls,
                       SUM(CASE WHEN action IN ('query','query_cached','analyze_report','export_excel_native_stream','export_csv_native_stream','export') THEN COALESCE(row_count,0) ELSE 0 END) AS rows_out,
                       SUM(CASE WHEN risk_level = 'HIGH' THEN 1 ELSE 0 END) AS high_risk,
                       MIN(event_time) AS first_seen,
                       MAX(event_time) AS last_seen
                FROM unified_report_audit
                WHERE event_time >= ?{test_excl}
                GROUP BY token_prefix, user_id, server_id, channel
                ORDER BY calls DESC
                LIMIT ?
                """,
                (since, int(limit)),
            ).fetchall()
        return [dict(r) for r in rows]

    def list_security_alerts(self, include_test: bool = False) -> List[Dict[str, Any]]:
        """现算告警；默认排除压测/冒烟测试身份，阈值来自 system_settings 可热改。"""
        test_excl = _get_test_identity_excl_sql() if not include_test else ""
        s = self.get_settings()
        wh = s.get("alert_work_hours") or [9, 19]
        try:
            work_lo, work_hi = int(wh[0]), int(wh[1])
        except (TypeError, ValueError, IndexError):
            work_lo, work_hi = 9, 19
        freq_thr = int(s.get("alert_high_freq_per_5min") or 30)
        export_thr = int(s.get("alert_daily_export_rows") or 200000)
        loginfail_thr = int(s.get("alert_login_fail_threshold") or 5)

        now = datetime.now()
        day_start = now.strftime("%Y-%m-%d 00:00:00")
        day_end = (now.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
        win5 = (now - timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S")
        alerts: List[Dict[str, Any]] = []

        with self._conn() as conn:
            for r in conn.execute(
                f"""
                SELECT user_id, user_name, token_prefix, channel,
                       COUNT(*) AS calls, MAX(event_time) AS last_seen
                FROM unified_report_audit
                WHERE event_time >= ?{test_excl}
                GROUP BY user_id, token_prefix, channel
                HAVING calls >= ?
                ORDER BY calls DESC LIMIT 20
                """,
                (win5, freq_thr),
            ):
                alerts.append({
                    "level": "HIGH", "type": "high_frequency",
                    "title": f"高频调用：{r['user_name'] or r['user_id']} 近 5 分钟调用 {r['calls']} 次",
                    "detail": f"渠道：{audit_channel_cn(r['channel'])} · 连接标识 {r['token_prefix'] or '—'}",
                    "user_id": r["user_id"], "token_prefix": r["token_prefix"],
                    "count": r["calls"], "time": r["last_seen"],
                })

            for r in conn.execute(
                f"""
                SELECT user_id, user_name, token_prefix, action,
                       COUNT(*) AS calls, MAX(event_time) AS last_seen
                FROM unified_report_audit
                WHERE event_time >= ? AND event_time < ? AND risk_level = 'HIGH'{test_excl}
                GROUP BY user_id, token_prefix, action
                ORDER BY calls DESC LIMIT 20
                """,
                (day_start, day_end),
            ):
                alerts.append({
                    "level": "HIGH", "type": "risk_event",
                    "title": f"风险行为：{r['user_name'] or r['user_id']} 触发「{audit_action_cn(r['action'])}」{r['calls']} 次",
                    "detail": "越权探测 / 限流 / 防爬拦截，详见审计流水",
                    "user_id": r["user_id"], "token_prefix": r["token_prefix"],
                    "count": r["calls"], "time": r["last_seen"],
                })

            for r in conn.execute(
                f"""
                SELECT user_id, user_name, token_prefix, channel,
                       COUNT(*) AS calls, MAX(event_time) AS last_seen
                FROM unified_report_audit
                WHERE event_time >= ? AND event_time < ?
                  AND CAST(SUBSTR(event_time, 12, 2) AS INTEGER) NOT BETWEEN ? AND ?{test_excl}
                GROUP BY user_id, token_prefix, channel
                HAVING calls >= 3
                ORDER BY calls DESC LIMIT 20
                """,
                (day_start, day_end, work_lo, work_hi - 1),
            ):
                alerts.append({
                    "level": "MEDIUM", "type": "off_hours",
                    "title": f"非工作时间调用：{r['user_name'] or r['user_id']} 在 {work_lo}:00-{work_hi}:00 时段外调用 {r['calls']} 次",
                    "detail": f"渠道：{audit_channel_cn(r['channel'])} · 连接标识 {r['token_prefix'] or '—'}",
                    "user_id": r["user_id"], "token_prefix": r["token_prefix"],
                    "count": r["calls"], "time": r["last_seen"],
                })

            export_calls_thr = max(10, min(1000, export_thr // 10000))
            for r in conn.execute(
                f"""
                SELECT user_id,
                       SUM(CASE WHEN row_count > 0 THEN row_count ELSE 0 END) AS total_rows,
                       COUNT(*) AS calls,
                       MAX(event_time) AS last_seen
                FROM unified_report_audit
                WHERE event_time >= ? AND event_time < ?
                  AND action IN ('export','export_excel_native_stream','export_csv_native_stream','export_excel_fvs','fr_toolbar_export','download'){test_excl}
                GROUP BY user_id
                HAVING (total_rows >= ? OR calls >= ?)
                ORDER BY total_rows DESC LIMIT 20
                """,
                (day_start, day_end, export_thr, export_calls_thr),
            ):
                alerts.append({
                    "level": "HIGH", "type": "bulk_export",
                    "title": f"异常导出量：{r['user_id']} 今日导出 {r['calls']} 次 / {r['total_rows']} 行（阈值 {export_thr} 行）",
                    "detail": f"今日导出 {r['calls']} 次 / {r['total_rows']} 行（阈值 {export_thr} 行）",
                    "user_id": r["user_id"], "token_prefix": "",
                    "count": r["total_rows"], "time": r["last_seen"],
                })

            for r in conn.execute(
                f"""
                SELECT client_ip, user_id, COUNT(*) AS calls, MAX(event_time) AS last_seen
                FROM unified_report_audit
                WHERE event_time >= ? AND event_time < ? AND action = 'login_failed'{test_excl}
                GROUP BY client_ip, user_id
                HAVING calls >= ?
                ORDER BY calls DESC LIMIT 20
                """,
                (day_start, day_end, loginfail_thr),
            ):
                alerts.append({
                    "level": "HIGH", "type": "login_bruteforce",
                    "title": f"登录失败集中：{r['user_id']} 来自 {r['client_ip']} 共 {r['calls']} 次",
                    "detail": f"阈值 {loginfail_thr} 次/日，建议核查该账号",
                    "user_id": r["user_id"], "token_prefix": "",
                    "client_ip": r["client_ip"],
                    "count": r["calls"], "time": r["last_seen"],
                })

        order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        alerts.sort(key=lambda a: (order.get(a["level"], 9), str(a.get("time") or "")))
        return alerts
