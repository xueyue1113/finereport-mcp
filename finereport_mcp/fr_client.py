import asyncio
import base64
import contextlib
import hashlib
import html as _html_lib
import http.cookiejar
import io
import json
import re
import shutil
import ssl
import threading
import time
import urllib.parse
import weakref
import zipfile
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncIterator, Callable, Dict, List, Optional, Tuple


import certifi
import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


from .parser import parse_excel_datasets, datasets_to_xlsx_bytes


_SHARED_SSL_CTX: Optional[ssl.SSLContext] = None
_SHARED_SSL_CTX_LOCK = threading.Lock()


def _get_shared_ssl_context() -> ssl.SSLContext:
    global _SHARED_SSL_CTX
    if _SHARED_SSL_CTX is None:
        with _SHARED_SSL_CTX_LOCK:
            if _SHARED_SSL_CTX is None:
                _SHARED_SSL_CTX = ssl.create_default_context(cafile=certifi.where())
    return _SHARED_SSL_CTX


class _NoOpCookieJar(http.cookiejar.CookieJar):
    """CookieJar that drops all cookies to prevent cross-user leakage on pooled clients."""

    def extract_cookies(self, response: Any, request: Any) -> None:
        return None

    def set_cookie(self, cookie: Any) -> None:
        return None


class _TimeoutClientProxy:
    """Thin proxy injecting a per-call timeout onto a shared stateless httpx.AsyncClient."""

    def __init__(self, client: httpx.AsyncClient, timeout: Any) -> None:
        self._client = client
        self._timeout = timeout

    def _with_timeout(self, kwargs: Dict[str, Any]) -> Dict[str, Any]:
        if "timeout" not in kwargs:
            kwargs["timeout"] = self._timeout
        return kwargs

    async def get(self, *args: Any, **kwargs: Any) -> httpx.Response:
        return await self._client.get(*args, **self._with_timeout(kwargs))

    async def post(self, *args: Any, **kwargs: Any) -> httpx.Response:
        return await self._client.post(*args, **self._with_timeout(kwargs))

    async def request(self, *args: Any, **kwargs: Any) -> httpx.Response:
        return await self._client.request(*args, **self._with_timeout(kwargs))

    def stream(self, *args: Any, **kwargs: Any) -> Any:
        return self._client.stream(*args, **self._with_timeout(kwargs))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)


def _new_fr_async_client(**kwargs: Any) -> httpx.AsyncClient:
    kwargs.setdefault("trust_env", False)
    kwargs.setdefault("verify", _get_shared_ssl_context())
    return httpx.AsyncClient(**kwargs)


_ORIG_NEW_FR_ASYNC_CLIENT = _new_fr_async_client
_ORIG_HTTPX_ASYNC_CLIENT = httpx.AsyncClient
_POOLED_FR_LIMITS = httpx.Limits(
    max_connections=64,
    max_keepalive_connections=20,
    keepalive_expiry=30.0,
)
_POOLED_FR_CLIENTS: Dict[Tuple[int, bool], Tuple[Any, httpx.AsyncClient]] = {}


def _is_fr_client_patched() -> bool:
    return (
        _new_fr_async_client is not _ORIG_NEW_FR_ASYNC_CLIENT
        or httpx.AsyncClient is not _ORIG_HTTPX_ASYNC_CLIENT
    )


def _get_pooled_fr_client(follow_redirects: bool = False) -> httpx.AsyncClient:
    loop = asyncio.get_running_loop()
    key = (id(loop), bool(follow_redirects))
    entry = _POOLED_FR_CLIENTS.get(key)
    if entry is not None:
        loop_ref, client = entry
        if loop_ref() is loop and not client.is_closed:
            return client
    client = httpx.AsyncClient(
        cookies=_NoOpCookieJar(),
        trust_env=False,
        verify=_get_shared_ssl_context(),
        follow_redirects=bool(follow_redirects),
        limits=_POOLED_FR_LIMITS,
        timeout=30.0,
    )
    _POOLED_FR_CLIENTS[key] = (weakref.ref(loop), client)
    return client


@contextlib.asynccontextmanager
async def _acquire_fr_client(
    timeout: Any = 30.0,
    follow_redirects: bool = False,
) -> AsyncIterator[Any]:
    if _is_fr_client_patched():
        async with _new_fr_async_client(
            timeout=timeout,
            follow_redirects=follow_redirects,
            trust_env=False,
        ) as client:
            yield client
        return
    pooled = _get_pooled_fr_client(follow_redirects=follow_redirects)
    yield _TimeoutClientProxy(pooled, timeout)


async def aclose_shared_fr_clients() -> None:
    """Close all loop-local stateless pooled FineReport HTTP clients."""
    items = list(_POOLED_FR_CLIENTS.values())
    _POOLED_FR_CLIENTS.clear()
    for _, client in items:
        try:
            if not client.is_closed:
                await client.aclose()
        except Exception:
            pass


class FRAuthError(Exception):
    """Raised when FineReport authentication fails."""


class FRAuthExpiredError(FRAuthError):
    """Raised when FineReport session/token is invalid or expired."""


class FRClientError(Exception):
    """Raised when FineReport returns an unexpected error."""


_BRACKET_UNICODE_RE = re.compile(r"\[([0-9a-fA-F]{4})\]")
_JSONP_RE = re.compile(r"^[^(]*\((.*)\)\s*;?\s*$", re.DOTALL)
_TOKEN_RE = re.compile(r'"accessToken"\s*:\s*"([^"]+)"')
_SESSION_ID_RE = re.compile(r"""FR\.SessionMgr\.register\(\s*['"]([0-9a-fA-F\-]+)['"]""")
_IGNORED_WIDGET_TYPES = {"label", "formsubmit", "button", "freebutton"}
_CHOICE_WIDGET_TYPES = {
    "combo",
    "combobox",
    "combocheckbox",
    "tagcombocheckbox",
    "dropdown",
    "radiogroup",
    "checkboxgroup",
    "treecombobox",
    "treecheckbox",
    "list",
}
_MULTI_SELECT_TYPES = {
    "tagcombocheckbox",
    "combocheckbox",
    "checkboxgroup",
    "treecheckbox",
}


def _format_fr_date_default(val: Any, fmt_str: str = "") -> Any:
    """把帆软日期控件默认的 {date_milliseconds: ...} 转成可读日期字符串（按东八区）。"""
    if isinstance(val, dict) and isinstance(val.get("date_milliseconds"), (int, float)):
        dt = datetime.fromtimestamp(float(val["date_milliseconds"]) / 1000.0, tz=timezone(timedelta(hours=8)))
        f = (fmt_str or "").strip().lower()
        if f in ("yyyymmdd", "yyyymmddhh24miss"):
            return dt.strftime("%Y%m%d")
        if f in ("yyyy-mm", "yyyymm"):
            return dt.strftime("%Y-%m")
        return dt.strftime("%Y-%m-%d")
    return val if val is not None else ""


def _collect_link_defaults(parameters: List[Dict[str, Any]], fr_auth_token: str) -> Dict[str, str]:
    """收集联动下拉常用的父级参数默认值（如 fine_username/login_name 及已填文本参数）。"""
    defaults: Dict[str, str] = {}
    sub = str(decode_fr_jwt_claims(fr_auth_token).get("sub") or "").strip()
    if sub:
        defaults["fine_username"] = sub
        defaults["login_name"] = sub
        defaults["username"] = sub
    for p in parameters:
        if not isinstance(p, dict):
            continue
        dv = p.get("default_value")
        if dv not in (None, "") and not isinstance(dv, (dict, list)) and p.get("name"):
            defaults[str(p["name"]).lower()] = str(dv)
    return defaults


def _fr_parameters_payload(params_dict: Dict[str, Any]) -> str:
    """生成帆软原生 __parameters__ 字符串（非 ASCII 字符按浏览器规则转义为 [hex]）。"""
    s = json.dumps(params_dict, ensure_ascii=False, default=str)
    return re.sub(r"[^\x00-\x7f]", lambda m: "[%04x]" % ord(m.group(0)), s)


def _strip_control_params(clean_params: Dict[str, Any]) -> Dict[str, Any]:
    reserved = {"viewlet", "reportlet", "op", "format", "extype", "pn", "__page", "sessionID", "callback", "encoding", "__parameters__", "token"}
    return {k: v for k, v in (clean_params or {}).items() if k not in reserved and v is not None}


async def _open_cpt_session_and_submit(
    client: httpx.AsyncClient,
    base: str,
    path: str,
    fr_auth_token: str,
    clean_params: Dict[str, Any],
    timings: Optional[Dict[str, Any]] = None,
    dialog_timeout: Optional[float] = None,
) -> str:
    """复刻帆软浏览器原生会话提交流程：加载报表会话 -> POST fr_dialog(parameters_d) -> check_register。

    返回已提交参数的 sessionID；调用方负责在 finally 中调用 _close_cpt_session_quiet 释放帆软会话。
    """
    headers = _fr_auth_headers(fr_auth_token)
    _t_view = time.perf_counter()
    r0 = await client.get(f"{base}/view/report", params={"viewlet": path}, headers=headers)
    if timings is not None:
        try:
            timings["view_ms"] = int((time.perf_counter() - _t_view) * 1000)
        except Exception:
            pass
    if r0.status_code == 401 or _is_login_redirect(r0):
        raise FRAuthExpiredError("UPSTREAM_AUTH_EXPIRED: 打开帆软报表会话被拒绝，上游 Token 已失效")
    m = _SESSION_ID_RE.search(r0.text or "")
    if not m:
        raise _html_failure_exception(r0.text or "", non_login_as_auth=False)
    sid = m.group(1)
    try:
        return await _submit_cpt_params_and_check(client, base, sid, fr_auth_token, headers, clean_params, timings=timings, dialog_timeout=dialog_timeout)
    except BaseException:

        try:
            close_task = asyncio.create_task(_close_cpt_session_quiet(client, base, sid, fr_auth_token))
            await asyncio.shield(asyncio.wait_for(asyncio.shield(close_task), timeout=4.0))
        except BaseException:
            pass
        raise


async def _submit_cpt_params_and_check(
    client: httpx.AsyncClient,
    base: str,
    sid: str,
    fr_auth_token: str,
    headers: Dict[str, str],
    clean_params: Dict[str, Any],
    timings: Optional[Dict[str, Any]] = None,
    dialog_timeout: Optional[float] = None,
) -> str:
    h = dict(headers, sessionID=sid)
    biz = _strip_control_params(clean_params)

    _t_dlg = time.perf_counter()
    rr = await client.post(
        f"{base}/view/report",
        params={"op": "fr_dialog", "cmd": "parameters_d"},
        data={"__parameters__": _fr_parameters_payload(biz), "sessionID": sid},
        headers=h,
        timeout=max(5.0, float(dialog_timeout)) if dialog_timeout else 30.0,
    )
    if timings is not None:
        try:
            timings["dialog_ms"] = int((time.perf_counter() - _t_dlg) * 1000)
        except Exception:
            pass
    if rr.status_code == 401 or _is_login_redirect(rr):
        raise FRAuthExpiredError("UPSTREAM_AUTH_EXPIRED: 提交帆软参数面板会话被拒绝")
    if rr.status_code != 200:
        ct = (rr.headers.get("content-type") or "").lower()
        if "html" in ct or (rr.text or "").lstrip().lower().startswith("<!doctype"):
            raise _html_failure_exception(rr.text or "", non_login_as_auth=False)
        raise FRClientError(f"提交帆软参数面板失败 HTTP {rr.status_code}: {(rr.text or '')[:200]}")
    try:
        j = rr.json()
        if isinstance(j, dict) and j.get("status") == "error":
            raise FRClientError(f"帆软参数面板校验未通过: {str(j)[:250]}")
    except ValueError:
        pass
    _t_ck = time.perf_counter()
    try:
        await client.get(f"{base}/view/report", params={"op": "export", "cmd": "check_register", "sessionID": sid}, headers=h)
    except Exception:
        pass
    if timings is not None:
        try:
            timings["check_ms"] = int((time.perf_counter() - _t_ck) * 1000)
        except Exception:
            pass
    return sid


def build_cpt_session_export_query(sid: str, fmt_norm: str = "excel", extype: str = "") -> Dict[str, Any]:
    """构造帆软会话内原生导出参数（对齐工具栏原生导出）。"""
    q: Dict[str, Any] = {"op": "export", "sessionID": sid, "format": fmt_norm}
    ext_val = (extype or "").strip().lower()
    if fmt_norm == "excel":
        q["extype"] = ext_val if (ext_val and ext_val != "default") else "all"
    if fmt_norm == "csv":
        q["encoding"] = "UTF-8"
    return q


async def _close_cpt_session_quiet(client: httpx.AsyncClient, base: str, sid: str, fr_auth_token: str) -> None:
    try:
        await client.get(
            f"{base}/view/report",
            params={"op": "closesessionid", "sessionID": sid},
            headers=_fr_auth_headers(fr_auth_token, {"sessionID": sid}),
            timeout=2.0,
        )
    except Exception:
        pass


def _parse_xls_with_xlrd(data: bytes, fallback_name: str) -> List[Dict[str, Any]]:
    try:
        import xlrd
    except ImportError:
        raise FRClientError("UPSTREAM_ARCHIVE_XLS: 帆软导出为包含旧版 .xls 的 zip 压缩包，网关缺少 xls 解析支持，请使用 export_report 下载原生压缩包查看")
    wb = xlrd.open_workbook(file_contents=data)
    out: List[Dict[str, Any]] = []
    for sh in wb.sheets():
        raw_rows = []
        for r in range(sh.nrows):
            row_vals = []
            for c in range(sh.ncols):
                cell = sh.cell(r, c)
                v = cell.value
                if cell.ctype == xlrd.XL_CELL_DATE:
                    try:
                        v = xlrd.xldate_as_datetime(v, wb.datemode).strftime("%Y-%m-%d")
                    except Exception:
                        pass
                elif cell.ctype in (xlrd.XL_CELL_EMPTY, xlrd.XL_CELL_BLANK):
                    v = None
                row_vals.append(v)
            if any(v is not None and v != "" for v in row_vals):
                raw_rows.append(row_vals)
        if not raw_rows:
            continue
        cols = [str(x).strip() if x is not None and str(x).strip() else f"col_{i+1}" for i, x in enumerate(raw_rows[0])]
        rows_out = [{cols[i]: (rvals[i] if i < len(rvals) else None) for i in range(len(cols))} for rvals in raw_rows[1:]]
        out.append({
            "name": sh.name or fallback_name, "kind": "table", "columns": cols, "rows": rows_out,
            "row_count": len(rows_out), "total_rows": len(rows_out), "truncated": False,
        })
    return out


_EXCEL_PARSE_SEM = threading.BoundedSemaphore(8)
_XLSX_UNCOMPRESSED_BUDGET_RATIO = 8


def _excel_xml_uncompressed_bytes(zf: zipfile.ZipFile, budget_bytes: int) -> int:
    """统计 xlsx 的 worksheets/sharedStrings 解压后字节数（zip-of-xlsx 递归内部 xlsx 并共享同一预算），超限即提前返回。"""
    total = 0
    names = set(zf.namelist())
    is_workbook = "xl/workbook.xml" in names or any(n.startswith("xl/worksheets/") for n in names)
    if is_workbook:
        for info in zf.infolist():
            n = info.filename
            if (n.startswith("xl/worksheets/") and n.endswith(".xml")) or n == "xl/sharedStrings.xml":
                total += int(info.file_size or 0)
                if total > budget_bytes:
                    return total
        return total
    for info in zf.infolist():
        fn = info.filename
        if not fn.lower().endswith(".xlsx") or fn.startswith("__MACOSX/"):
            continue
        if int(info.file_size or 0) > budget_bytes:
            total += int(info.file_size or 0)
            return total
        data = zf.read(info)
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as sub_zf:
                for sinfo in sub_zf.infolist():
                    sn = sinfo.filename
                    if (sn.startswith("xl/worksheets/") and sn.endswith(".xml")) or sn == "xl/sharedStrings.xml":
                        total += int(sinfo.file_size or 0)
        except zipfile.BadZipFile:
            continue
        finally:
            del data
        if total > budget_bytes:
            return total
    return total


async def _run_excel_parse_thread(raw: bytes, fallback_name: str) -> Tuple[List[Dict[str, Any]], bool]:
    """在线程池中执行 CPU 密集的 Excel 解析，信号量在线程内释放，避免协程取消后槽位空放导致 CPU 超订。"""

    def _job() -> Tuple[List[Dict[str, Any]], bool]:
        with _EXCEL_PARSE_SEM:
            return _parse_excel_payload_datasets(raw, fallback_name)

    return await asyncio.to_thread(_job)


def _parse_excel_payload_datasets(
    raw: bytes, fallback_name: str, max_parse_mb: int = 20
) -> Tuple[List[Dict[str, Any]], bool]:
    """解析帆软原生导出字节：普通 xlsx / zip 内嵌多个 xlsx|xls / 图片型 xlsx。返回 (datasets, image_heavy)。"""
    import zipfile
    import io as _io
    try:
        zf = zipfile.ZipFile(_io.BytesIO(raw))
        names = zf.namelist()
    except Exception as ze:
        raise FRClientError(f"导出 ZIP 文件损坏无法解析: {ze}")
    budget_bytes = max(1, int(max_parse_mb or 20)) * 1024 * 1024 * _XLSX_UNCOMPRESSED_BUDGET_RATIO
    try:
        uncomp_xml_bytes = _excel_xml_uncompressed_bytes(zf, budget_bytes)
    except Exception as ze:
        zf.close()
        raise FRClientError(f"导出 ZIP 解压检查失败: {ze}")
    if uncomp_xml_bytes > budget_bytes:
        zf.close()
        raise FRClientError(
            f"导出 Excel 解压后表格 XML 体积 {uncomp_xml_bytes / 1048576:.1f}MB 超过解析预算 {budget_bytes / 1048576:.0f}MB，已拒绝解析"
        )
    if "xl/workbook.xml" in names or any(n.startswith("xl/worksheets/") for n in names):
        datasets, _title = parse_excel_datasets(raw, fallback_name=fallback_name, compute_profiles=False)
        media_n = sum(1 for n in names if n.startswith("xl/media/") and not n.endswith("/"))
        tot_rows = sum(d.get("total_rows") or 0 for d in datasets)
        return datasets, (media_n >= 1 and tot_rows <= 20)

    members = [n for n in names if n.lower().endswith((".xlsx", ".xls")) and not n.startswith("__MACOSX/")]
    if not members:
        raise FRClientError(f"帆软返回了 zip 压缩包，但内部未找到 Excel 文件（内容={names[:10]}）")
    all_ds: List[Dict[str, Any]] = []
    unpacked_total = 0
    try:
        for mname in members[:50]:
            info = zf.getinfo(mname)
            unpacked_total += int(info.file_size or 0)
            if info.file_size > 256 * 1024 * 1024 or unpacked_total > 512 * 1024 * 1024:
                break
            data = zf.read(mname)
            stem = mname.rsplit("/", 1)[-1].rsplit(".", 1)[0]
            sub = parse_excel_datasets(data, fallback_name=stem, compute_profiles=False)[0] if mname.lower().endswith(".xlsx") else _parse_xls_with_xlrd(data, stem)
            for d in sub:
                if len(members) > 1:
                    d["name"] = f"{stem}/{d.get('name')}"
                all_ds.append(d)
    finally:
        zf.close()
    return all_ds, False


def _normalize_base(fr_base_url: str) -> str:
    return str(fr_base_url or "").strip().rstrip("/")


def _decode_fr_unicode(text: str) -> str:
    if not text:
        return ""
    return _BRACKET_UNICODE_RE.sub(lambda m: chr(int(m.group(1), 16)), text)


def decode_fr_jwt_claims(fr_auth_token: str) -> Dict[str, Any]:
    """Safely base64url-decode FineReport JWT payload and normalize unicode escapes."""
    try:
        parts = (fr_auth_token or "").split(".")
        if len(parts) < 2:
            return {}
        payload_b64 = parts[1]
        pad = "=" * (-len(payload_b64) % 4)
        raw = base64.urlsafe_b64decode(payload_b64 + pad)
        data = json.loads(raw.decode("utf-8", errors="replace"))
        if isinstance(data, dict):
            for k in ("sub", "description", "username"):
                if isinstance(data.get(k), str):
                    data[k] = _decode_fr_unicode(data[k])
            return data
    except Exception:
        pass
    return {}


def build_fr_digest_headers(client_id: str, secret: str, alg: str = "SHA256") -> Dict[str, str]:
    """Build FineReport 11.5 Open Platform digest signature headers."""
    ts = str(int(time.time() * 1000))
    raw = f"{client_id}{secret}{ts}".encode("utf-8")
    if alg.upper() == "MD5":
        digest = hashlib.md5(raw).hexdigest().upper()
    else:
        digest = hashlib.sha256(raw).hexdigest().upper()
    return {
        "clientId": client_id,
        "sign": f"{digest}{ts}",
    }


def _fr_auth_headers(fr_auth_token: str, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    headers: Dict[str, str] = {
        "Authorization": f"Bearer {fr_auth_token}",
        "Cookie": f"fine_auth_token={fr_auth_token}",
    }
    if extra:
        headers.update(extra)
    return headers


def _is_login_redirect(resp: httpx.Response) -> bool:
    if 300 <= resp.status_code < 400:
        loc = (resp.headers.get("location") or "").lower()
        return "login" in loc or not loc
    return False


def _inspect_html_page(raw_text: str) -> Tuple[str, str]:
    """区分帆软返回的 HTML：login(真登录页) / protect(数据量保护页) / error(SQL或模板报错页) / other(其他HTML)。"""
    import html as _html
    t = _html.unescape(raw_text or "")
    low = t.lower()
    clean = re.sub(r"<script.*?</script>", " ", t, flags=re.S | re.I)
    clean = re.sub(r"<style.*?</style>", " ", clean, flags=re.S | re.I)
    clean = re.sub(r"<[^>]+>", " ", clean)
    clean = re.sub(r"\s+", " ", clean).strip()
    if "数据量过大触发保护机制" in clean or ("无法查看该页面" in clean and "保护机制" in clean) or "触发保护机制" in clean:
        return "protect", "帆软触发数据量保护机制（当前查询数据量过大被平台拦截）"
    if ("数据集" in clean and "配置错误" in clean) or "出错页面" in clean or "detailMessage" in clean:
        m = re.search(r"(detailMessage\s*=?.{0,260})", clean)
        snippet = m.group(1) if m else clean[:260]
        for sep_mark in ("com.fr", "at java.", "详细信息", "解决方案"):
            pos = snippet.find(sep_mark)
            if pos > 20:
                snippet = snippet[:pos]
        return "error", snippet.strip()[:220]
    if ('type="password"' in low) or ("保持登录状态" in clean and "登录" in clean) or ("/decision/login" in low and "登录" in clean):
        return "login", "帆软登录页面"
    return "other", clean[:200]


def _html_failure_exception(raw_text: str, non_login_as_auth: bool = True) -> Exception:
    kind, msg = _inspect_html_page(raw_text)
    if kind == "protect":
        return FRClientError("UPSTREAM_DATA_PROTECTED: 帆软触发数据量保护机制（筛选范围过大）。建议补充日期/月份/门店等筛选条件缩小范围后重试，或缩小范围后导出原生 Excel。")
    if kind == "error":
        if "没有找到模板文件" in msg or "11300004" in msg:
            return FRClientError(
                "UPSTREAM_TEMPLATE_ERROR: 帆软报表模板文件缺失（错误代码 11300004：模板可能已被删除、移动或改名，重试无用）："
                + msg[:180] + "。请改用 list_my_reports/ask_report 选其他同业务报表，或联系报表负责人恢复模板。"
            )
        return FRClientError("UPSTREAM_TEMPLATE_ERROR: 帆软模板执行/SQL报错（非登录态问题）：" + msg)
    if kind == "login" or non_login_as_auth:
        return FRAuthExpiredError("UPSTREAM_AUTH_EXPIRED: FineReport 返回登录页面，上游 Token 已失效")
    return FRClientError("UPSTREAM_BAD_RESPONSE: 帆软返回非预期 HTML 页面：" + msg[:120])


def _check_not_login_html(resp: httpx.Response) -> None:
    if resp.status_code == 401:
        raise FRAuthExpiredError("UPSTREAM_AUTH_EXPIRED: FineReport 上游认证已失效 (HTTP 401)")
    if _is_login_redirect(resp):
        loc = resp.headers.get("location") or ""
        raise FRAuthExpiredError(
            f"UPSTREAM_AUTH_EXPIRED: FineReport 会话失效，HTTP {resp.status_code} 重定向至登录页 ({loc[:120]})"
        )
    ctype = (resp.headers.get("content-type") or "").lower()
    text_head = (resp.text or "")[:300].lstrip().lower()
    if "text/html" in ctype or text_head.startswith("<!doctype html") or text_head.startswith("<html"):
        raise _html_failure_exception(resp.text or "", non_login_as_auth=True)


def _extract_rsa_public_key(payload: Any) -> Optional[str]:
    if not isinstance(payload, dict):
        return None
    for key in ("publicKey", "rsaPublicKey"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    data = payload.get("data")
    if isinstance(data, dict):
        for key in ("publicKey", "rsaPublicKey"):
            val = data.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


def _encrypt_password_rsa(password: str, pub_key_str: str) -> Optional[str]:
    try:
        cleaned = pub_key_str.strip()
        if "BEGIN PUBLIC KEY" in cleaned:
            pem_bytes = cleaned.encode("utf-8")
            pub_key = serialization.load_pem_public_key(pem_bytes)
        else:
            raw_der = base64.b64decode(cleaned)
            pub_key = serialization.load_der_public_key(raw_der)
        if not isinstance(pub_key, rsa.RSAPublicKey):
            return None
        encrypted = pub_key.encrypt(password.encode("utf-8"), padding.PKCS1v15())
        return base64.b64encode(encrypted).decode("ascii")
    except Exception:
        return None


def _extract_token_from_response(resp: httpx.Response) -> Optional[str]:

    ck_tok = resp.cookies.get("fine_auth_token")
    if ck_tok:
        return ck_tok.strip()

    text = (resp.text or "").strip()
    data: Any = None
    try:
        data = resp.json()
    except Exception:
        m = _JSONP_RE.match(text)
        if m:
            try:
                data = json.loads(m.group(1))
            except Exception:
                data = None
    if isinstance(data, dict):
        if isinstance(data.get("accessToken"), str) and data["accessToken"].strip():
            return data["accessToken"].strip()
        inner = data.get("data")
        if isinstance(inner, dict) and isinstance(inner.get("accessToken"), str) and inner["accessToken"].strip():
            return inner["accessToken"].strip()

    m_tok = _TOKEN_RE.search(text)
    if m_tok:
        return m_tok.group(1).strip()
    return None


async def _try_rsa_or_native_login(base: str, username: str, password: str) -> Optional[str]:
    rsa_pub: Optional[str] = None
    async with _new_fr_async_client(timeout=6.0, trust_env=False) as client:
        for probe_path in ("/login/info", "/v10/config/login"):
            try:
                info_resp = await client.get(
                    f"{base}{probe_path}",
                    headers={"Accept": "application/json"},
                    timeout=3.0,
                )
                if info_resp.status_code == 200:
                    rsa_pub = _extract_rsa_public_key(info_resp.json())
                    if rsa_pub:
                        break
            except Exception:
                continue

        pwd_val = password
        is_enc = False
        if rsa_pub:
            enc_val = _encrypt_password_rsa(password, rsa_pub)
            if enc_val:
                pwd_val = enc_val
                is_enc = True

        try:
            resp = await client.post(
                f"{base}/login",
                json={
                    "username": username,
                    "password": pwd_val,

                    "validity": -2,
                    "encrypted": is_enc,
                },
                headers={"Accept": "application/json", "Content-Type": "application/json"},
                timeout=6.0,
            )
            if resp.status_code in (400, 404, 405):
                return None
            tok = _extract_token_from_response(resp)
            return tok or None
        except Exception:
            return None


async def _try_cross_domain_login(base: str, username: str, password: str) -> Optional[str]:
    url = f"{base}/login/cross/domain"
    params = {
        "fine_username": username,
        "fine_password": password,
        "validity": -2,
    }
    async with _new_fr_async_client(timeout=15.0, trust_env=False) as client:
        resp = await client.get(url, params=params)
        return _extract_token_from_response(resp)


async def login_finereport(
    fr_base_url: str,
    username: str,
    password: str,
    auth_mode: str = "auto",
) -> Dict[str, Any]:
    """Authenticate against a FineReport server using configured auth_mode."""
    base = _normalize_base(fr_base_url)
    if not base:
        raise FRAuthError("FineReport 服务地址为空")
    mode = (auth_mode or "auto").strip().lower()
    if mode == "token_only":
        raise FRAuthError("当前 FineReport 服务配置为仅 Token 登录模式，请在登录页使用「Token 直登」方式登录")

    tok: Optional[str] = None
    if mode == "rsa_login":
        tok = await _try_rsa_or_native_login(base, username, password)
        if not tok:
            raise FRAuthError("账号或密码错误，或服务器拒绝原生登录")
    elif mode == "cross_domain":
        tok = await _try_cross_domain_login(base, username, password)
        if not tok:
            raise FRAuthError("帆软账号或密码错误")
    else:

        tok = await _try_rsa_or_native_login(base, username, password)
        if not tok:
            tok = await _try_cross_domain_login(base, username, password)
        if not tok:
            raise FRAuthError("帆软账号或密码错误，或服务器不支持当前登录方式")

    claims = decode_fr_jwt_claims(tok)
    sub = claims.get("sub") or username
    desc = claims.get("description") or ""
    return {
        "fr_auth_token": tok,
        "user_id": sub,
        "user_name": desc or sub,
        "description": desc,
    }


async def verify_fr_token(fr_base_url: str, fr_auth_token: str) -> Dict[str, Any]:
    """Verify an existing FineReport access token by fetching the user's report tree."""
    tok = (fr_auth_token or "").strip()
    if not tok:
        raise FRAuthError("FineReport Token 不能为空")
    reports = await fetch_user_reports(fr_base_url, tok)
    claims = decode_fr_jwt_claims(tok)
    sub = claims.get("sub") or "fr_user"
    desc = claims.get("description") or ""
    return {
        "fr_auth_token": tok,
        "user_id": sub,
        "user_name": desc or sub,
        "description": desc,
        "reports": reports,
    }


async def detect_fr_admin(
    fr_base_url: str,
    fr_auth_token: str,
    probe_paths: Optional[List[str]] = None,
) -> bool:
    """Fail-closed 探测：只有配置了经过验证的"仅超管可访问"路径时才判定。

    旧实现默认探测 /v10/config/login 与 /v10/template/auth/config，两者都是登录/认证
    配置接口，普通登录用户很可能也能拿到 200 + {"data": ...}。一旦如此，任何用自己帆软
    账号登录的人都会被视为网关超管。

    现在要求：
      1. 调用方显式传入 probe_paths（来自系统设置 fr_admin_probe_paths），为空直接 False；
      2. 只认"200 + JSON 含非空 data 且无 errorCode"的正响应，302 跳转与 403 一律 False；
      3. 明确拒绝探测 /v10/config/login 这类登录配置路径（防御性兜底）。
    """
    base = _normalize_base(fr_base_url)
    paths = [str(p or "").strip() for p in (probe_paths or []) if str(p or "").strip()]
    if not base or not fr_auth_token or not paths:
        return False
    headers = _fr_auth_headers(fr_auth_token, {"Accept": "application/json"})
    async with _acquire_fr_client(timeout=5.0) as client:
        for path in paths:
            if "/config/login" in path:
                continue
            url = path if path.startswith("http") else f"{base}{path if path.startswith('/') else '/' + path}"
            try:
                resp = await client.get(url, headers=headers, timeout=5.0)
                if resp.status_code != 200:
                    continue
                ctype = (resp.headers.get("content-type") or "").lower()
                if "json" not in ctype:
                    continue
                body = resp.json()
                if isinstance(body, dict) and body.get("data") and "errorCode" not in body:
                    return True
            except Exception:
                continue
    return False


async def test_fr_server_connectivity(fr_base_url: str) -> Dict[str, Any]:
    """Probe a FineReport server for reachability and response latency."""
    base = _normalize_base(fr_base_url)
    if not base:
        return {"reachable": False, "status_code": 0, "latency_ms": 0, "detail": "base_url 不能为空"}
    t0 = time.time()
    async with _acquire_fr_client(timeout=5.0, follow_redirects=True) as client:
        last_err = ""
        for url in (f"{base}/v10/system/health", base):
            try:
                resp = await client.get(url)
                latency_ms = int((time.time() - t0) * 1000)
                return {
                    "reachable": resp.status_code < 500,
                    "status_code": resp.status_code,
                    "latency_ms": latency_ms,
                    "detail": f"HTTP {resp.status_code} ({url})",
                }
            except Exception as exc:
                last_err = str(exc)
        latency_ms = int((time.time() - t0) * 1000)
        return {
            "reachable": False,
            "status_code": 0,
            "latency_ms": latency_ms,
            "detail": f"连接失败: {last_err}",
        }


def _extract_json_array_after(text: str, key_marker: str) -> List[Any]:
    idx = text.find(key_marker)
    if idx == -1:
        return []
    arr_start = text.find("[", idx + len(key_marker))
    if arr_start == -1:
        return []
    depth = 0
    in_str = False
    escape = False
    for i in range(arr_start, len(text)):
        ch = text[i]
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    snippet = text[arr_start : i + 1]
                    try:
                        parsed = json.loads(snippet)
                        return parsed if isinstance(parsed, list) else []
                    except Exception:
                        return []
    return []


def _normalize_widget_options(raw: Any, max_items: int = 20000) -> Tuple[List[Dict[str, str]], bool]:
    items: Any = raw
    if isinstance(raw, dict):
        if isinstance(raw.get("data"), list):
            items = raw["data"]
        elif isinstance(raw.get("items"), list):
            items = raw["items"]
        else:
            return [], False
    if not isinstance(items, list):
        return [], False

    raw_count = len(items)
    seen = set()
    normalized: List[Dict[str, str]] = []
    truncated = False

    def _walk(seq: List[Any], prefix: str = "") -> None:
        nonlocal truncated
        for it in seq:
            if len(normalized) >= max_items:
                truncated = True
                return
            children = None
            if isinstance(it, dict):
                val = it.get("value")
                if val is None:
                    val = it.get("val", it.get("key", it.get("id", it.get("text", ""))))
                txt = it.get("text")
                if txt is None:
                    txt = it.get("label", it.get("name", val))
                children = it.get("children") or it.get("nodes")
            elif it is None or isinstance(it, (list, dict)):
                continue
            else:
                val = it
                txt = it
            v_str = str(val if val is not None else "").strip()
            t_str = str(txt if txt is not None else v_str).strip()
            full_t = f"{prefix} / {t_str}" if prefix and t_str and not t_str.startswith(prefix) else (t_str or v_str)
            if (v_str or t_str) and v_str not in seen:
                seen.add(v_str)
                normalized.append({"value": v_str or t_str, "text": full_t or v_str})
            if isinstance(children, list) and children:
                _walk(children, full_t or prefix)
                if truncated:
                    return

    _walk(items)
    return normalized, (truncated or raw_count > len(normalized))


def _match_label_for_widget(wx: float, wy: float, labels: List[Dict[str, Any]]) -> str:
    same_row: List[Tuple[float, str]] = []
    above: List[Tuple[float, str]] = []
    for lbl in labels:
        lx = float(lbl.get("x") or 0)
        ly = float(lbl.get("y") or 0)
        text = lbl.get("text") or ""
        if not text:
            continue
        if abs(ly - wy) <= 18 and 0 <= (wx - lx) <= 180:
            same_row.append((wx - lx, text))
        elif 0 < (wy - ly) <= 36 and abs(lx - wx) <= 30:
            above.append((wy - ly, text))
    if same_row:
        same_row.sort(key=lambda t: t[0])
        return same_row[0][1]
    if above:
        above.sort(key=lambda t: t[0])
        return above[0][1]
    return ""


def _extract_cpt_params_with_urls(html: str) -> List[Tuple[Dict[str, Any], Optional[str]]]:
    para_idx = html.find('"type":"parameter","widgetName":"PARA"')
    if para_idx == -1:
        para_idx = html.find('"widgetName":"PARA"')
    if para_idx == -1:
        return []
    items = _extract_json_array_after(html[para_idx:], '"items":')
    labels: List[Dict[str, Any]] = []
    for w in items:
        if not isinstance(w, dict):
            continue
        if str(w.get("type", "")).lower() == "label":
            txt = str(w.get("value") or "").strip().rstrip(":：")
            if txt:
                labels.append({"text": txt, "x": w.get("x", 0), "y": w.get("y", 0)})

    results: List[Tuple[Dict[str, Any], Optional[str]]] = []
    for w in items:
        if not isinstance(w, dict):
            continue
        wtype = str(w.get("type", "text")).lower()
        wname = w.get("widgetName") or w.get("name")
        if not wname or wtype in _IGNORED_WIDGET_TYPES:
            continue
        wname_str = str(wname)
        lbl_name = str(w.get("labelName") or "").strip().rstrip(":：")
        matched_label = lbl_name or _match_label_for_widget(
            float(w.get("x") or 0),
            float(w.get("y") or 0),
            labels,
        )
        date_fmt = str(w.get("format") or "") if ("date" in wtype or "time" in wtype or wtype in ("year", "month")) else ""
        if wtype == "year" and not date_fmt:
            date_fmt = "yyyy"
        elif wtype == "month" and not date_fmt:
            date_fmt = "yyyy-MM"
        p_info: Dict[str, Any] = {
            "name": wname_str,
            "label": matched_label or wname_str,
            "type": str(w.get("type", "text")),
            "required": w.get("allowBlank") is False,
            "multi_select": wtype in _MULTI_SELECT_TYPES,
            "return_array": bool(w.get("returnArray", False)),
            "delimiter": str(w.get("delimiter") if w.get("delimiter") is not None else ","),
            "watermark": str(w.get("watermark") or "").strip(),
            "default_value": _format_fr_date_default(w.get("value", ""), date_fmt),
        }
        if date_fmt:
            p_info["date_format"] = date_fmt
        static_src = (
            w.get("items")
            if isinstance(w.get("items"), list)
            else (w.get("data") if isinstance(w.get("data"), list) else None)
        )
        has_static = False
        if static_src is not None:
            opts, truncated = _normalize_widget_options(static_src, max_items=200)
            if opts:
                p_info["options"] = opts
                p_info["options_count"] = len(opts)
                if truncated:
                    p_info["options_truncated"] = True
                has_static = True

        widget_url: Optional[str] = None
        raw_url = w.get("widgetUrl")
        if not has_static and wtype in _CHOICE_WIDGET_TYPES and isinstance(raw_url, str) and raw_url.strip():
            widget_url = raw_url.strip()
        results.append((p_info, widget_url))
    return results


def _extract_fvs_widgets_and_formulas(
    widgets_payload: Dict[str, Any],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    page_names = widgets_payload.get("pageNames") or []
    pages = widgets_payload.get("widgets") or []
    summaries: List[Dict[str, Any]] = []
    formula_items: List[Dict[str, Any]] = []

    for p_idx, page_widgets in enumerate(pages):
        page_name = page_names[p_idx] if p_idx < len(page_names) else f"Page {p_idx + 1}"
        if not isinstance(page_widgets, list):
            continue
        for w_idx, w in enumerate(page_widgets):
            if not isinstance(w, dict):
                continue
            w_name = w.get("name") or w.get("widgetName") or f"widget_{p_idx}_{w_idx}"
            data_obj = w.get("data") or {}
            w_type = w.get("type") or (data_obj.get("type") if isinstance(data_obj, dict) else "") or ""
            w_display = w.get("displayName") or w_name
            summaries.append({
                "page": page_name,
                "name": w_name,
                "type": w_type,
                "displayName": w_display,
            })

            props_obj = data_obj.get("props") if isinstance(data_obj, dict) else {}
            rich_val = props_obj.get("value") if isinstance(props_obj, dict) else None
            if isinstance(rich_val, list):
                label_parts: List[str] = []
                for op in rich_val:
                    if not isinstance(op, dict):
                        continue
                    ins = op.get("insert")
                    if isinstance(ins, str):
                        t = ins.strip()
                        if t:
                            label_parts.append(t)
                    elif isinstance(ins, dict) and "fr-formula" in ins:
                        f_obj = ins["fr-formula"]
                        fx = f_obj.get("fx") if isinstance(f_obj, dict) else f_obj
                        if fx:
                            key = f"f_{p_idx}_{w_idx}_{len(formula_items)}"
                            formula_items.append({
                                "key": key,
                                "page": page_name,
                                "widget_name": w_name,
                                "display_name": w_display,
                                "label": " ".join(label_parts).strip() or w_display,
                                "fx": str(fx),
                            })
    return summaries, formula_items


async def fetch_user_reports(
    fr_base_url: str,
    fr_auth_token: str,
    keyword: str = "",
    report_type: str = "",
) -> List[Dict[str, Any]]:
    """Fetch visible decision-system reports for the given FineReport user token."""
    base = _normalize_base(fr_base_url)
    url = f"{base}/v10/view/entry/tree"
    async with _acquire_fr_client(timeout=20.0) as client:
        resp = await client.get(url, headers=_fr_auth_headers(fr_auth_token))
        _check_not_login_html(resp)
        if resp.status_code >= 400:
            raise FRClientError(
                f"UPSTREAM_HTTP_ERROR: 帆软目录树接口异常 (HTTP {resp.status_code}, "
                f"content-type={resp.headers.get('content-type') or 'unknown'})"
            )
        try:
            body = resp.json()
        except Exception:
            snippet = (resp.text or "")[:160].replace("\n", " ").strip()
            raise FRClientError(
                f"UPSTREAM_BAD_RESPONSE: 帆软目录树响应非 JSON (HTTP {resp.status_code}, "
                f"content-type={resp.headers.get('content-type') or 'unknown'}, 首段={snippet!r})"
            )

    items = body.get("data") if isinstance(body, dict) else []
    if not isinstance(items, list):
        return []

    reports: List[Dict[str, Any]] = []
    kw = (keyword or "").strip().lower()
    rtype_filter = (report_type or "").strip().lower()

    for item in items:
        if not isinstance(item, dict) or item.get("isParent"):
            continue
        path = item.get("path") or ""
        if not path:
            continue
        lower_path = path.lower()
        if lower_path.endswith(".cpt"):
            r_type = "cpt"
        elif lower_path.endswith(".frm"):
            r_type = "frm"
        elif lower_path.endswith(".fvs"):
            r_type = "fvs"
        else:
            r_type = "other"

        if rtype_filter and r_type != rtype_filter:
            continue

        parent_names = item.get("parentNames") or []
        folder = " / ".join(str(p) for p in parent_names if p)
        entry = {
            "entry_id": str(item.get("id", "")),
            "name": str(item.get("text", "")),
            "path": str(path),
            "folder": folder,
            "description": str(item.get("description") or ""),
            "report_type": r_type,
            "query_mode": "fvs_duchamp" if r_type == "fvs" else "excel_export",
        }
        if kw:
            hay = " ".join([entry["name"], entry["folder"], entry["path"], entry["description"]]).lower()
            if kw not in hay:
                continue
        reports.append(entry)
    return reports


async def inspect_report_params(
    fr_base_url: str,
    fr_auth_token: str,
    report_entry: Dict[str, Any],
    include_options: bool = True,
) -> Dict[str, Any]:
    """Inspect CPT/FRM parameters (with labels & live dropdown options) or FVS duchamp structure."""
    base = _normalize_base(fr_base_url)
    path = report_entry["path"]
    report_type = (report_entry.get("report_type") or "cpt").lower()
    headers = _fr_auth_headers(fr_auth_token)

    async with _acquire_fr_client(timeout=20.0) as client:
        if report_type == "fvs":
            resp = await client.get(
                f"{base}/view/duchamp",
                params={"viewlet": path},
                headers=headers,
            )
            if resp.status_code == 401:
                raise FRAuthExpiredError("FineReport 认证已失效 (401)")
            m = _SESSION_ID_RE.search(resp.text)
            if not m:
                raise FRClientError(f"未能从 FVS 页面提取 sessionID: {path}")
            sid = m.group(1)
            try:
                sid_headers = _fr_auth_headers(fr_auth_token, {"sessionID": sid})

                p_resp = await client.get(
                    f"{base}/view/duchamp/parameters/names",
                    params={"sessionID": sid},
                    headers=sid_headers,
                )
                param_names = p_resp.json() if p_resp.status_code == 200 else []
                parameters = [
                    {"name": str(n), "type": "fvs_param", "default_value": ""}
                    for n in (param_names if isinstance(param_names, list) else [])
                ]

                w_resp = await client.get(
                    f"{base}/view/duchamp/widgets",
                    params={"sessionID": sid},
                    headers=sid_headers,
                )
                widgets_payload = w_resp.json() if w_resp.status_code == 200 else {}
                widget_summaries, formula_items = _extract_fvs_widgets_and_formulas(widgets_payload)
                return {
                    "entry_id": report_entry["entry_id"],
                    "name": report_entry["name"],
                    "path": path,
                    "report_type": report_type,
                    "query_mode": "fvs_duchamp",
                    "parameters": parameters,
                    "widgets": widget_summaries,
                    "formula_count": len(formula_items),
                    "page_names": widgets_payload.get("pageNames") or [],
                }
            finally:
                await _close_cpt_session_quiet(client, base, sid, fr_auth_token)

        sid = None
        try:
            resp = await client.get(
                f"{base}/view/report",
                params={"viewlet": path},
                headers=headers,
            )
            if resp.status_code == 401 or _is_login_redirect(resp):
                raise FRAuthExpiredError(
                    f"UPSTREAM_AUTH_EXPIRED: 打开帆软报表会话被拒绝 (HTTP {resp.status_code})，上游 Token 已失效"
                )
            m = _SESSION_ID_RE.search(resp.text)
            if m:
                sid = m.group(1)
            params_with_urls = _extract_cpt_params_with_urls(resp.text)
            parameters = [p for p, _ in params_with_urls]
            jwt_sub = str(decode_fr_jwt_claims(fr_auth_token).get("sub") or "").strip()
            identity_names = {"login_name", "fine_username", "zuser", "username"}
            for p in parameters:
                dv = str(p.get("default_value") or "").strip()
                pname_l = str(p.get("name") or "").lower()
                is_id_param = (pname_l in identity_names) or bool(jwt_sub and dv.lower() == jwt_sub.lower())
                p["identity_param"] = bool(is_id_param)

            if sid and include_options:
                parsed_base = urllib.parse.urlparse(base)
                fr_origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
                sid_headers = _fr_auth_headers(fr_auth_token, {"sessionID": sid})
                opt_sem = asyncio.Semaphore(3)

                async def _fetch_one_options(p_info: Dict[str, Any], widget_url: str) -> None:
                    full_url = (
                        urllib.parse.urljoin(fr_origin, widget_url)
                        if widget_url.startswith("/") or widget_url.startswith("http")
                        else urllib.parse.urljoin(fr_origin + "/", widget_url)
                    )
                    opts: List[Dict[str, str]] = []
                    truncated = False
                    link_defaults = _collect_link_defaults(parameters, fr_auth_token)
                    post_data = {"start": "0", **link_defaults}
                    async with opt_sem:
                        try:
                            opt_resp = await client.post(
                                full_url,
                                data=post_data,
                                headers=sid_headers,
                                timeout=10.0,
                            )
                            if opt_resp.status_code == 200 and opt_resp.text.strip():
                                raw_opt_json = opt_resp.json()
                                if isinstance(raw_opt_json, dict) and (raw_opt_json.get("errorCode") or raw_opt_json.get("errorMsg")):
                                    p_info["options_note"] = (
                                        f"选项字典未返回：{raw_opt_json.get('errorMsg') or raw_opt_json.get('errorCode')}"
                                        "（通常因联动下拉缺少上级分类参数，或商品全集过大触发帆软保护机制；可直接传编码/名称关键词，或先传上级分类参数）"
                                    )
                                else:
                                    opts, truncated = _normalize_widget_options(raw_opt_json, max_items=20000)
                        except Exception:
                            opts = []
                        if not opts and not p_info.get("options_note"):
                            try:
                                sep = "&" if "?" in full_url else "?"
                                get_url = f"{full_url}{sep}start=0"
                                opt_resp = await client.get(
                                    get_url,
                                    headers=sid_headers,
                                    timeout=10.0,
                                )
                                if opt_resp.status_code == 200 and opt_resp.text.strip():
                                    raw_g = opt_resp.json()
                                    if isinstance(raw_g, dict) and raw_g.get("errorMsg"):
                                        p_info["options_note"] = f"选项字典未返回：{raw_g['errorMsg']}"
                                    else:
                                        opts, truncated = _normalize_widget_options(raw_g, max_items=20000)
                            except Exception:
                                opts = []
                    if opts:
                        p_info["_full_options"] = opts
                        p_info["options"] = opts[:20]
                        p_info["options_count"] = len(opts)
                        if len(opts) > 20 or truncated:
                            p_info["options_truncated"] = True

                targets = [(p, u) for p, u in params_with_urls if u][:25]
                if targets:
                    try:
                        await asyncio.wait_for(
                            asyncio.gather(
                                *(_fetch_one_options(p, u) for p, u in targets),
                                return_exceptions=True,
                            ),
                            timeout=15.0,
                        )
                    except Exception:
                        pass

            return {
                "entry_id": report_entry["entry_id"],
                "name": report_entry["name"],
                "path": path,
                "report_type": report_type,
                "query_mode": "excel_export",
                "parameters": parameters,
                "widgets": [],

                "options_pending_count": (0 if include_options else sum(1 for _, u in params_with_urls if u)),
            }
        finally:
            if sid:
                try:
                    await client.get(
                        f"{base}/view/report",
                        params={"op": "closesessionid", "sessionID": sid},
                        headers=headers,
                        timeout=2.5,
                    )
                except Exception:
                    pass


async def query_report_live(
    fr_base_url: str,
    fr_auth_token: str,
    report_entry: Dict[str, Any],
    params: Optional[Dict[str, Any]] = None,
    max_parse_mb: int = 20,
    session_out: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Query CPT/FRM via Excel export parsing or FVS via duchamp KPI + widget catalog."""
    base = _normalize_base(fr_base_url)
    clean_params = {k: v for k, v in (params or {}).items() if v is not None}
    path = report_entry["path"]
    report_type = (report_entry.get("report_type") or "cpt").lower()
    headers = _fr_auth_headers(fr_auth_token)

    async with _acquire_fr_client(timeout=30.0) as client:
        if report_type == "fvs":
            q_params = {"viewlet": path, **clean_params}
            resp = await client.get(
                f"{base}/view/duchamp",
                params=q_params,
                headers=headers,
            )
            if resp.status_code == 401:
                raise FRAuthExpiredError("FineReport 认证已失效 (401)")
            m = _SESSION_ID_RE.search(resp.text)
            if not m:
                raise FRClientError(f"未能从 FVS 页面提取 sessionID: {path}")
            sid = m.group(1)
            try:
                sid_headers = _fr_auth_headers(fr_auth_token, {"sessionID": sid})

                p_resp = await client.get(
                    f"{base}/view/duchamp/parameters/names",
                    params={"sessionID": sid},
                    headers=sid_headers,
                )
                param_names = p_resp.json() if p_resp.status_code == 200 else []

                w_resp = await client.get(
                    f"{base}/view/duchamp/widgets",
                    params={"sessionID": sid},
                    headers=sid_headers,
                )
                widgets_payload = w_resp.json() if w_resp.status_code == 200 else {}
                widget_summaries, formula_items = _extract_fvs_widgets_and_formulas(widgets_payload)

                eval_results: Dict[str, Any] = {}
                if formula_items:
                    configs = [
                        {
                            "type": "formula",
                            "key": fi["key"],
                            "columns": [{"formula": fi["fx"]}],
                        }
                        for fi in formula_items
                    ]
                    form_body = urllib.parse.urlencode({
                        "sessionID": sid,
                        "configs": json.dumps(configs, ensure_ascii=False),
                    })
                    c_resp = await client.post(
                        f"{base}/view/duchamp/compute/attribute",
                        content=form_body,
                        headers=_fr_auth_headers(
                            fr_auth_token,
                            {
                                "sessionID": sid,
                                "Content-Type": "application/x-www-form-urlencoded",
                            },
                        ),
                    )
                    if c_resp.status_code == 200:
                        try:
                            c_data = c_resp.json()
                            if isinstance(c_data, dict):
                                if isinstance(c_data.get("result"), dict):
                                    eval_results = c_data["result"]
                                elif isinstance(c_data.get("data"), dict):
                                    eval_results = c_data["data"]
                                else:
                                    eval_results = c_data
                        except Exception:
                            eval_results = {}

                rows: List[Dict[str, Any]] = []
                kpi_rows: List[Dict[str, Any]] = []
                catalog_rows: List[Dict[str, Any]] = []
                for fi in formula_items:
                    val = eval_results.get(fi["key"])
                    if isinstance(val, list) and len(val) == 1:
                        val = val[0]
                    if isinstance(val, dict) and "value" in val:
                        val = val["value"]
                    kpi_rows.append({
                        "page": fi["page"],
                        "widget_name": fi["display_name"],
                        "value": val,
                        "formula": fi["fx"],
                    })
                    rows.append({
                        "类型": "KPI公式",
                        "页面": fi["page"],
                        "组件名称": fi["display_name"],
                        "指标/标签": fi["label"],
                        "实时值": val,
                        "说明": fi["fx"],
                    })

                for ws in widget_summaries:
                    wtype = str(ws.get("type", ""))
                    if (
                        wtype.startswith("d-workbook")
                        or wtype.startswith("d-chart")
                        or "table" in wtype.lower()
                        or "chart" in wtype.lower()
                    ):
                        note = "数据表格组件" if "workbook" in wtype or "table" in wtype.lower() else "图表可视化组件"
                        catalog_rows.append({
                            "page": ws["page"],
                            "widget_name": ws["name"],
                            "widget_type": wtype,
                            "display_name": ws["displayName"],
                            "note": note,
                        })
                        rows.append({
                            "类型": "数据组件",
                            "页面": ws["page"],
                            "组件名称": ws["displayName"],
                            "指标/标签": ws["name"],
                            "实时值": wtype,
                            "说明": note,
                        })

                if not rows:
                    for ws in widget_summaries:
                        catalog_rows.append({
                            "page": ws["page"],
                            "widget_name": ws["name"],
                            "widget_type": str(ws.get("type", "")),
                            "display_name": ws["displayName"],
                            "note": "FVS 组件",
                        })
                        rows.append({
                            "类型": "大屏组件",
                            "页面": ws["page"],
                            "组件名称": ws["displayName"],
                            "指标/标签": ws["name"],
                            "实时值": ws["type"],
                            "说明": "FVS 组件",
                        })

                datasets: List[Dict[str, Any]] = []
                if kpi_rows:
                    datasets.append({
                        "name": "实时计算指标(KPI)",
                        "kind": "kpi",
                        "columns": ["page", "widget_name", "value", "formula"],
                        "rows": kpi_rows,
                        "row_count": len(kpi_rows),
                        "total_rows": len(kpi_rows),
                        "truncated": False,
                    })
                if catalog_rows:
                    datasets.append({
                        "name": "看板组件清单",
                        "kind": "widget_catalog",
                        "columns": ["page", "widget_name", "widget_type", "display_name", "note"],
                        "rows": catalog_rows,
                        "row_count": len(catalog_rows),
                        "total_rows": len(catalog_rows),
                        "truncated": False,
                    })

                preview_url = f"{base}/view/duchamp?viewlet={urllib.parse.quote(path)}"
                return {
                    "datasets": datasets,
                    "rows": rows,
                    "report_title": report_entry["name"],
                    "source": "LIVE_FR_11.5_FVS",
                    "query_mode": "fvs_duchamp",
                    "preview_url": preview_url,
                    "parameters": param_names if isinstance(param_names, list) else [],
                    "page_names": widgets_payload.get("pageNames") or [],
                }
            finally:
                await _close_cpt_session_quiet(client, base, sid, fr_auth_token)

        max_bytes = max(1, int(max_parse_mb or 20)) * 1024 * 1024
        timeout = httpx.Timeout(connect=10.0, read=36.0, write=20.0, pool=10.0)
        raw: Optional[bytes] = None
        async with _acquire_fr_client(timeout=timeout, follow_redirects=False) as stream_client:
            sid = None
            _keep_sid = False
            try:
                sid = await _open_cpt_session_and_submit(stream_client, base, path, fr_auth_token, clean_params)
                q_params = build_cpt_session_export_query(sid, "excel", "all")
                sh = _fr_auth_headers(fr_auth_token, {"sessionID": sid})
                async with stream_client.stream("GET", f"{base}/view/report", params=q_params, headers=sh) as resp:
                    if resp.status_code == 401 or _is_login_redirect(resp):
                        raise FRAuthExpiredError(
                            f"UPSTREAM_AUTH_EXPIRED: FineReport 导出接口拒绝认证 (HTTP {resp.status_code})，上游 Token 已失效"
                        )
                    cl_hdr = (resp.headers.get("content-length") or "").strip()
                    if cl_hdr.isdigit() and int(cl_hdr) > max_bytes:
                        return {
                            "oversized": True,
                            "raw_size_mb": round(int(cl_hdr) / (1024 * 1024), 2),
                            "datasets": [],
                            "rows": [],
                            "report_title": report_entry["name"],
                            "source": "LIVE_FR_11.5_OVERSIZED",
                            "query_mode": "excel_export",
                            "preview_url": f"{base}/view/report?viewlet={urllib.parse.quote(path)}",
                            "parameters": clean_params,
                        }
                    chunks: List[bytes] = []
                    total_len = 0
                    async for chunk in resp.aiter_bytes(65536):
                        if not chunk:
                            continue
                        total_len += len(chunk)
                        if total_len > max_bytes:
                            return {
                                "oversized": True,
                                "raw_size_mb": round(total_len / (1024 * 1024), 2),
                                "datasets": [],
                                "rows": [],
                                "report_title": report_entry["name"],
                                "source": "LIVE_FR_11.5_OVERSIZED",
                                "query_mode": "excel_export",
                                "preview_url": f"{base}/view/report?viewlet={urllib.parse.quote(path)}",
                                "parameters": clean_params,
                            }
                        chunks.append(chunk)
                    raw = b"".join(chunks)
                    if not raw.startswith(b"PK\x03\x04"):
                        ctype = (resp.headers.get("content-type") or "").lower()
                        head_text = raw[:300].decode("utf-8", errors="ignore").lstrip().lower()
                        if "text/html" in ctype or head_text.startswith("<!doctype html") or head_text.startswith("<html"):
                            raise _html_failure_exception(raw.decode("utf-8", errors="replace"), non_login_as_auth=True)
                        raise FRClientError(f"导出失败，HTTP {resp.status_code}: {raw[:200].decode('utf-8', errors='replace')}")
                if session_out is not None and sid:
                    session_out["sid"] = sid
                    _keep_sid = True
            except httpx.TimeoutException:
                raise FRClientError("UPSTREAM_TIMEOUT: 帆软查询超过 36 秒未返回（为保证在 WorkBuddy 客户端 60 秒超时前返回结果，网关已主动终止，但无筛选的大范围计算通常仍在帆软后台运行）。请勿传空值全表重试或换参数盲目重试：请先用 inspect_report_params 核对下拉选项中的精确值（如计划编码/活动名），只传有效筛选参数缩小范围后重试一次；若仍超时，用 export_report 导出原生文件或告知用户模板 SQL 过重。")
            finally:
                if sid and not _keep_sid:
                    await _close_cpt_session_quiet(stream_client, base, sid, fr_auth_token)

        assert raw is not None
        xml_budget_bytes = max_bytes * _XLSX_UNCOMPRESSED_BUDGET_RATIO
        try:
            with zipfile.ZipFile(io.BytesIO(raw), "r") as zf_chk:
                uncomp_xml_bytes = _excel_xml_uncompressed_bytes(zf_chk, xml_budget_bytes)
        except zipfile.BadZipFile:
            uncomp_xml_bytes = 0
        if uncomp_xml_bytes > xml_budget_bytes:
            return {
                "oversized": True,
                "raw_size_mb": round(uncomp_xml_bytes / (1024 * 1024), 2),
                "datasets": [],
                "rows": [],
                "report_title": report_entry["name"],
                "source": "LIVE_FR_11.5_OVERSIZED",
                "query_mode": "excel_export",
                "preview_url": f"{base}/view/report?viewlet={urllib.parse.quote(path)}",
                "parameters": clean_params,
            }
        datasets, img_heavy = await _run_excel_parse_thread(raw, report_entry.get("name") or "sheet1")
        report_title = report_entry.get("name") or "sheet1"
        first_rows = datasets[0]["rows"] if datasets else []
        return {
            "datasets": datasets,
            "rows": first_rows,
            "report_title": report_title or report_entry["name"],
            "source": "LIVE_FR_11.5_EXCEL",
            "image_heavy": img_heavy,
            "query_mode": "excel_export",
            "preview_url": f"{base}/view/report?viewlet={urllib.parse.quote(path)}",
            "parameters": clean_params,
        }


async def open_native_excel_export_stream(
    fr_base_url: str,
    fr_auth_token: str,
    report_entry: Dict[str, Any],
    params: Optional[Dict[str, Any]] = None,
    extype: str = "",
    timeout_seconds: float = 300.0,
    on_complete: Optional[Callable[[int, int], None]] = None,
    fmt: str = "excel",
    timings: Optional[Dict[str, Any]] = None,
) -> Tuple[str, str, AsyncIterator[bytes]]:
    """Open a streaming native FineReport export (.xlsx or .csv) with first-chunk validation.
    默认不带 extype（帆软原生分页导出全部页）；format=csv 走帆软原生 CSV 导出（UTF-8 编码）。"""
    base = _normalize_base(fr_base_url)
    clean_params = {k: v for k, v in (params or {}).items() if v is not None}
    path = report_entry["path"]
    report_name = report_entry.get("name") or report_entry.get("entry_id") or "report"
    headers = _fr_auth_headers(fr_auth_token)

    fmt_norm = "csv" if str(fmt).strip().lower() == "csv" else "excel"
    q_params = None

    timeout = httpx.Timeout(
        connect=15.0,
        read=max(10.0, float(timeout_seconds or 300.0)),
        write=30.0,
        pool=15.0,
    )
    close_pool_client = _is_fr_client_patched()
    client = (
        _new_fr_async_client(timeout=timeout, follow_redirects=False, trust_env=False)
        if close_pool_client
        else _TimeoutClientProxy(_get_pooled_fr_client(follow_redirects=False), timeout)
    )
    try:
        sid = await _open_cpt_session_and_submit(client, base, path, fr_auth_token, clean_params, timings=timings, dialog_timeout=max(30.0, min(float(timeout_seconds or 300.0), 120.0)))
    except BaseException:
        if close_pool_client:
            await client.aclose()
        raise
    q_params = build_cpt_session_export_query(sid, fmt_norm, extype)
    sh = _fr_auth_headers(fr_auth_token, {"sessionID": sid})
    _t_export_req = time.time()
    stream_cm = client.stream("GET", f"{base}/view/report", params=q_params, headers=sh)
    resp: Optional[httpx.Response] = None
    t0 = time.time()
    t_first_byte: Optional[float] = None

    async def _close_all() -> None:
        try:
            await stream_cm.__aexit__(None, None, None)
        except Exception:
            pass
        await _close_cpt_session_quiet(client, base, sid, fr_auth_token)
        if close_pool_client:
            try:
                await client.aclose()
            except Exception:
                pass

    try:
        try:
            resp = await stream_cm.__aenter__()
        except httpx.TimeoutException:
            raise FRClientError(
                f"UPSTREAM_TIMEOUT: 帆软原生导出计算超过 {int(max(10.0, float(timeout_seconds or 240)))} 秒未完成（模板 SQL 过重），已主动终止。"
                "建议缩小日期/门店/工厂等筛选范围后重新导出，或在帆软原生页面手动导出。"
            )
        if resp.status_code == 401:
            await _close_all()
            raise FRAuthExpiredError("FineReport 认证已失效 (401)")
        if resp.status_code != 200:
            err_body = (await resp.aread())[:300].decode("utf-8", errors="replace")
            await _close_all()
            raise FRClientError(f"原生 Excel 流式导出失败，HTTP {resp.status_code}: {err_body}")

        chunk_iter = resp.aiter_bytes(65536)
        first_chunk = b""
        async for ch in chunk_iter:
            if ch:
                first_chunk = ch
                break
        t_first_byte = time.time()
        if timings is not None:
            try:
                timings["first_byte_ms"] = int((t_first_byte - _t_export_req) * 1000)
            except Exception:
                pass

        if not first_chunk:
            await _close_all()
            raise FRClientError("FineReport 返回了空的 Excel 导出流")

        if fmt_norm == "csv":
            head_lower_csv = first_chunk[:300].decode("utf-8-sig", errors="ignore").lstrip().lower()
            if head_lower_csv.startswith("<!doctype html") or head_lower_csv.startswith("<html"):
                await _close_all()
                raise _html_failure_exception(first_chunk.decode("utf-8", errors="replace"), non_login_as_auth=True)
            filename = f"{report_name}.csv"
            content_type = "text/csv; charset=utf-8"
        else:
            is_xlsx = first_chunk.startswith(b"PK\x03\x04")
            is_xls = first_chunk.startswith(b"\xd0\xcf\x11\xe0")
            head_lower = first_chunk[:300].decode("utf-8", errors="ignore").lstrip().lower()
            if not (is_xlsx or is_xls):
                await _close_all()
                if head_lower.startswith("<!doctype html") or head_lower.startswith("<html"):
                    raise _html_failure_exception(first_chunk.decode("utf-8", errors="replace"), non_login_as_auth=True)
                raise FRClientError(f"FineReport 导出的不是有效 Excel 文件: {head_lower[:160]}")
            ct_hdr = (resp.headers.get("content-type") or "").lower()
            if "zip" in ct_hdr and "spreadsheetml" not in ct_hdr:
                ext = ".zip"
            else:
                ext = ".xlsx" if is_xlsx else ".xls"
            filename = f"{report_name}{ext}"
            content_type = ("application/zip" if ext == ".zip" else (resp.headers.get("content-type") or "")) or (
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                if is_xlsx
                else "application/vnd.ms-excel"
            )
    except httpx.TimeoutException:
        await _close_all()
        raise FRClientError(
            f"UPSTREAM_TIMEOUT: 帆软原生导出计算超过 {int(max(10.0, float(timeout_seconds or 240)))} 秒未完成（模板 SQL 过重），已主动终止。"
            "建议缩小日期/门店/工厂等筛选范围后重新导出，或在帆软原生页面手动导出。"
        )
    except BaseException:
        await _close_all()
        raise

    async def _byte_stream() -> AsyncIterator[bytes]:
        total_bytes = 0
        try:
            total_bytes += len(first_chunk)
            yield first_chunk
            async for chunk in chunk_iter:
                if chunk:
                    total_bytes += len(chunk)
                    yield chunk
        finally:
            if timings is not None:
                try:
                    timings["stream_ms"] = int((time.time() - (t_first_byte or t0)) * 1000)
                except Exception:
                    pass
            await _close_all()
            if on_complete is not None:
                elapsed_ms = int((time.time() - t0) * 1000)
                try:
                    on_complete(total_bytes, elapsed_ms)
                except Exception:
                    pass

    return filename, content_type, _byte_stream()


async def open_export_in_existing_session(
    fr_base_url: str,
    fr_auth_token: str,
    sid: str,
    report_name: str = "report",
    fmt: str = "excel",
    extype: str = "",
    timeout_seconds: float = 300.0,
    timings: Optional[Dict[str, Any]] = None,
) -> Tuple[str, str, AsyncIterator[bytes]]:
    """复用帆软已算好的会话 sessionID 直接导出（不重新开会话/提参/重跑 SQL）。保持 session 存活供后续复用，仅关闭当前流与 HTTP 连接。"""
    base = _normalize_base(fr_base_url)
    fmt_norm = "csv" if str(fmt).strip().lower() == "csv" else "excel"
    q_params = build_cpt_session_export_query(sid, fmt_norm, extype)
    sh = _fr_auth_headers(fr_auth_token, {"sessionID": sid})
    timeout = httpx.Timeout(
        connect=15.0,
        read=max(10.0, float(timeout_seconds or 300.0)),
        write=30.0,
        pool=15.0,
    )
    close_pool_client = _is_fr_client_patched()
    client = (
        _new_fr_async_client(timeout=timeout, follow_redirects=False, trust_env=False)
        if close_pool_client
        else _TimeoutClientProxy(_get_pooled_fr_client(follow_redirects=False), timeout)
    )
    t_req = time.time()
    stream_cm = client.stream("GET", f"{base}/view/report", params=q_params, headers=sh)

    async def _close_http() -> None:
        try:
            await stream_cm.__aexit__(None, None, None)
        except Exception:
            pass
        if close_pool_client:
            try:
                await client.aclose()
            except Exception:
                pass

    try:
        resp = await stream_cm.__aenter__()
        if resp.status_code != 200:
            await _close_http()
            raise FRClientError(f"复用帆软会话导出失败 HTTP {resp.status_code}")
        chunk_iter = resp.aiter_bytes(65536)
        first_chunk = b""
        async for ch in chunk_iter:
            if ch:
                first_chunk = ch
                break
        if timings is not None:
            try:
                timings["first_byte_ms"] = int((time.time() - t_req) * 1000)
            except Exception:
                pass
        t_first = time.time()
        if not first_chunk:
            await _close_http()
            raise FRClientError("复用帆软会话导出返回空流（会话可能已失效）")
        head_low = first_chunk[:300].decode("utf-8", errors="ignore").lstrip().lower()
        if head_low.startswith("<!doctype html") or head_low.startswith("<html"):
            await _close_http()
            raise _html_failure_exception(first_chunk.decode("utf-8", errors="replace"), non_login_as_auth=True)
        if fmt_norm == "excel" and not (first_chunk.startswith(b"PK\x03\x04") or first_chunk.startswith(b"\xd0\xcf\x11\xe0")):
            await _close_http()
            raise FRClientError(f"复用帆软会话导出返回非 Excel 内容: {head_low[:120]}")
    except BaseException:
        await _close_http()
        raise

    ct_hdr = (resp.headers.get("content-type") or "").lower()
    if fmt_norm == "csv":
        filename, content_type = f"{report_name}.csv", "text/csv; charset=utf-8"
    else:
        ext = ".xlsx" if first_chunk.startswith(b"PK\x03\x04") else ".xls"
        if "zip" in ct_hdr and "spreadsheetml" not in ct_hdr:
            ext = ".zip"
        filename = f"{report_name}{ext}"
        content_type = ("application/zip" if ext == ".zip" else (resp.headers.get("content-type") or "")) or (
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        )

    async def _byte_stream() -> AsyncIterator[bytes]:
        try:
            yield first_chunk
            async for chunk in chunk_iter:
                if chunk:
                    yield chunk
        finally:
            if timings is not None:
                try:
                    timings["stream_ms"] = int((time.time() - t_first) * 1000)
                except Exception:
                    pass
            await _close_http()

    return filename, content_type, _byte_stream()


async def export_report_excel_bytes(
    fr_base_url: str,
    fr_auth_token: str,
    report_entry: Dict[str, Any],
    params: Optional[Dict[str, Any]] = None,
) -> Tuple[bytes, str]:
    """Fetch native FineReport .xlsx bytes for CPT/FRM, or build clean workbook for FVS."""
    base = _normalize_base(fr_base_url)
    clean_params = {k: v for k, v in (params or {}).items() if v is not None}
    report_name = report_entry.get("name") or report_entry.get("entry_id") or "report"
    report_type = (report_entry.get("report_type") or "cpt").lower()

    if report_type == "fvs":
        res = await query_report_live(base, fr_auth_token, report_entry, clean_params)
        xlsx_bytes = await asyncio.to_thread(datasets_to_xlsx_bytes, report_name, res.get("datasets") or [])
        return xlsx_bytes, f"{report_name}.xlsx"

    path = report_entry["path"]
    async with _acquire_fr_client(timeout=120.0, follow_redirects=False) as client:
        sid = None
        try:
            sid = await _open_cpt_session_and_submit(client, base, path, fr_auth_token, clean_params)
            q_params = build_cpt_session_export_query(sid, "excel", "all")
            resp = await client.get(
                f"{base}/view/report",
                params=q_params,
                headers=_fr_auth_headers(fr_auth_token, {"sessionID": sid}),
            )
            if resp.status_code == 401 or _is_login_redirect(resp):
                raise FRAuthExpiredError("FineReport 认证已失效 (401)")
            raw = resp.content
            is_ole2_b = raw.startswith(b"\xd0\xcf\x11\xe0")
            if not raw.startswith(b"PK\x03\x04") and not is_ole2_b:
                _check_not_login_html(resp)
                raise FRClientError(f"原生 Excel 导出失败，HTTP {resp.status_code}: {resp.text[:200]}")
            ct_b = (resp.headers.get("content-type") or "").lower()
            if is_ole2_b:
                ext_b = ".xls"
            elif "zip" in ct_b and "spreadsheetml" not in ct_b:
                ext_b = ".zip"
            else:
                ext_b = ".xlsx"
            return raw, f"{report_name}{ext_b}"
        finally:
            if sid:
                await _close_cpt_session_quiet(client, base, sid, fr_auth_token)


_WS_XML_NAME_RE = re.compile(r"xl/worksheets/[^/]+\.xml$")
_HF_BLOCK_RE = re.compile(r"<headerFooter(?:\s[^>]*)?/>|<headerFooter(?:\s[^>]*)?>.*?</headerFooter>", re.S)
_HF_OPEN_RE = re.compile(r"<headerFooter(?:\s[^>]*)?>")
_HF_AFTER_TAGS_RE = re.compile(
    r"<(?:rowBreaks|colBreaks|customProperties|cellWatches|ignoredErrors|smartTags|drawing|legacyDrawing|"
    r"legacyDrawingHF|picture|oleObjects|controls|webPublishItems|tableParts|extLst)\b"
)
_HF_ORDER = ("oddHeader", "oddFooter", "evenHeader", "evenFooter", "firstHeader", "firstFooter")


def _hf_xml_escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _hf_clean_val(v: Any, limit: int = 50) -> str:
    s = re.sub(r"[\x00-\x1f]+", " ", str(v or "")).strip()[:limit]
    return s.replace("&", "&&")


def _hf_sections(inner_xml: str) -> Tuple[str, str, str]:
    logical = _html_lib.unescape(inner_xml or "")
    parts = {"L": "", "C": "", "R": ""}
    cur = "C"
    for seg in re.split(r"(&[LCR])", logical):
        if seg in ("&L", "&C", "&R"):
            cur = seg[1]
        elif seg:
            parts[cur] += seg
    return parts["L"], parts["C"], parts["R"]


def _hf_join(L: str, C: str, R: str) -> str:
    out = ""
    if L:
        out += "&L" + L
    if C:
        out += "&C" + C
    if R:
        out += "&R" + R
    return _hf_xml_escape(out)


def _hf_est_w(s: str, default_pt: float = 11.0) -> float:
    s = s or ""
    clean = re.sub(r"&\d{1,2}", "", s)
    sizes = [float(x) for x in re.findall(r"&(\d{1,2})(?!\d)", s) if 5 <= int(x) <= 36]
    pt = sizes[-1] if sizes else default_pt
    clean = clean.replace("&&", "&").replace("&P", "123").replace("&N", "123")
    clean = re.sub(r"&[A-Za-z]", "", clean)
    return sum((1.0 if ord(c) > 0x2E7F else (0.32 if c == " " else 0.5)) * pt for c in clean) * 1.05


def _hf_fits(L: str, C: str, R: str, page_w: float, left_pt: float, right_pt: float, min_gap: float = 12.0) -> bool:
    """Excel 的 L/C/R 分别按左对齐/整页居中/右对齐独立排版，这里按实际位置估算三栏是否互不重叠。"""
    wL = _hf_est_w(L) if L.strip() else 0.0
    wC = _hf_est_w(C, 8.0) if C.strip() else 0.0
    wR = _hf_est_w(R) if R.strip() else 0.0
    a0, a1 = left_pt, left_pt + wL
    b0, b1 = page_w / 2 - wC / 2, page_w / 2 + wC / 2
    c0, c1 = page_w - right_pt - wR, page_w - right_pt
    if a1 > b0 - min_gap and wL > 0 and wC > 0:
        return False
    if b1 > c0 - min_gap and wC > 0 and wR > 0:
        return False
    if a1 > c0 - min_gap and wL > 0 and wR > 0:
        return False
    return True


def _get_hf_tag_inner(s: str, tag: str) -> Optional[str]:
    m = re.search(rf"<{tag}(?:\s[^>]*)?>(.*?)</{tag}>", s, re.S)
    if m:
        return m.group(1)
    if re.search(rf"<{tag}(?:\s[^>]*)?/>", s):
        return ""
    return None


def _set_hf_tag(hf_inner: str, tag: str, content_xml: str) -> str:
    tag_re = re.compile(rf"<{tag}(?:\s[^>]*)?/>|<{tag}(?:\s[^>]*)?>.*?</{tag}>", re.S)
    m = tag_re.search(hf_inner)
    block = f"<{tag}>{content_xml}</{tag}>"
    if m:
        return hf_inner[:m.start()] + block + hf_inner[m.end():]
    after_tags = _HF_ORDER[_HF_ORDER.index(tag) + 1:]
    ins = len(hf_inner)
    for t in after_tags:
        mm = re.search(rf"<{t}\b", hf_inner)
        if mm:
            ins = mm.start()
            break
    return hf_inner[:ins] + block + hf_inner[ins:]


def _put_in_slot(L: str, C: str, R: str, slot: str, st: str):
    nl = st if slot == "L" else L
    nc = st if slot == "C" else C
    nr = st if slot == "R" else R
    return nl, nc, nr


def _choose_hf_placement(hf_inner: str, stamp_text: str, pw: float, lp: float, rp: float):
    """优先页脚 R/C/L 空白区；页脚挤不下则放页眉（独立一行不与页脚冲突）。返回 (kind, slot_letter)。"""
    st = "&8" + stamp_text
    L, C, R = _hf_sections(_get_hf_tag_inner(hf_inner, "oddFooter") or "")
    for slot in ("R", "C", "L"):
        if not {"L": L, "C": C, "R": R}[slot].strip():
            nl, nc, nr = _put_in_slot(L, C, R, slot, st)
            if _hf_fits(nl, nc, nr, pw, lp, rp):
                return "footer", slot
    hl, hc, hr = _hf_sections(_get_hf_tag_inner(hf_inner, "oddHeader") or "")
    for slot in ("R", "C", "L"):
        if not {"L": hl, "C": hc, "R": hr}[slot].strip():
            nl, nc, nr = _put_in_slot(hl, hc, hr, slot, st)
            if _hf_fits(nl, nc, nr, pw, lp, rp):
                return "header", slot
    return "header", "C"


def _apply_hf_placement_to_tag(hf_inner: str, target_tag: str, kind: str, slot: str, stamp_text: str) -> str:
    base_tag = ("oddFooter" if target_tag.endswith("Footer") else "oddHeader") if target_tag else "oddFooter"
    src_inner = _get_hf_tag_inner(hf_inner, target_tag)
    if src_inner is None:
        src_inner = _get_hf_tag_inner(hf_inner, base_tag) or ""
    L, C, R = _hf_sections(src_inner)
    nl, nc, nr = _put_in_slot(L, C, R, slot, "&8" + stamp_text)
    return _set_hf_tag(hf_inner, target_tag, _hf_join(nl, nc, nr))


def _set_page_margin_min(xml_text: str, attr: str, min_v: float, other_attr: str, min_other: float) -> str:
    m = re.search(r"<pageMargins\b[^>]*/?>", xml_text)
    if not m:
        return xml_text
    tag = m.group(0)

    def gv(k: str, d: float) -> float:
        mm = re.search(rf'{k}="([0-9.]+)"', tag)
        return float(mm.group(1)) if mm else d

    v1 = max(gv(attr, min_v), min_v)
    v2 = max(gv(other_attr, min_other), v1 + 0.25)

    def put(t: str, k: str, val: float) -> str:
        vs = f"{val:.2f}".rstrip("0").rstrip(".")
        if re.search(rf'{k}="[^"]*"', t):
            return re.sub(rf'{k}="[^"]*"', f'{k}="{vs}"', t, count=1)
        return t[:-2] + f' {k}="{vs}"/>' if t.endswith("/>") else t[:-1] + f' {k}="{vs}">'

    t2 = put(put(tag, attr, v1), other_attr, v2)
    return xml_text[:m.start()] + t2 + xml_text[m.end():]


def _stamp_worksheet_xml(xml_text: str, stamp_text: str) -> str:
    m_pm = re.search(r"<pageMargins\b[^>]*>", xml_text)
    lp, rp = 50.4, 50.4
    if m_pm:
        mm_l = re.search(r'left="([0-9.]+)"', m_pm.group(0))
        mm_r = re.search(r'right="([0-9.]+)"', m_pm.group(0))
        if mm_l:
            lp = float(mm_l.group(1)) * 72.0
        if mm_r:
            rp = float(mm_r.group(1)) * 72.0
    m_ps = re.search(r"<pageSetup\b[^>]*>", xml_text)
    pw = 841.9 if (m_ps and 'orientation="landscape"' in m_ps.group(0)) else 595.3

    pos = xml_text.find("<headerFooter")
    m = _HF_BLOCK_RE.match(xml_text, pos) if pos != -1 else None
    hf_open, hf_inner = "<headerFooter>", ""
    if m:
        full = m.group(0)
        if full.endswith("/>"):
            hf_open, hf_inner = full[:-2] + ">", ""
        else:
            hf_open = _HF_OPEN_RE.match(full).group(0) if _HF_OPEN_RE.match(full) else "<headerFooter>"
            hf_inner = full[len(hf_open):-len("</headerFooter>")]

    kind, slot = _choose_hf_placement(hf_inner, stamp_text, pw, lp, rp)
    new_inner = _apply_hf_placement_to_tag(hf_inner, "oddFooter" if kind == "footer" else "oddHeader", kind, slot, stamp_text)

    if kind == "footer":
        if 'differentOddEven="1"' in hf_open or "<evenFooter" in hf_inner:
            new_inner = _apply_hf_placement_to_tag(new_inner, "evenFooter", kind, slot, stamp_text)
        if 'differentFirst="1"' in hf_open or "<firstFooter" in hf_inner:
            new_inner = _apply_hf_placement_to_tag(new_inner, "firstFooter", kind, slot, stamp_text)
    else:
        if 'differentOddEven="1"' in hf_open or "<evenHeader" in hf_inner:
            new_inner = _apply_hf_placement_to_tag(new_inner, "evenHeader", kind, slot, stamp_text)
        if 'differentFirst="1"' in hf_open or "<firstHeader" in hf_inner:
            new_inner = _apply_hf_placement_to_tag(new_inner, "firstHeader", kind, slot, stamp_text)

    new_block = f"{hf_open}{new_inner}</headerFooter>"
    if m:
        xml_text = xml_text[:m.start()] + new_block + xml_text[m.end():]
    else:
        tail_off = max(0, len(xml_text) - 262144)
        after = _HF_AFTER_TAGS_RE.search(xml_text[tail_off:])
        if after:
            p2 = tail_off + after.start()
            xml_text = xml_text[:p2] + new_block + xml_text[p2:]
        else:
            ep = xml_text.rfind("</worksheet>")
            xml_text = (xml_text[:ep] + new_block + xml_text[ep:]) if ep != -1 else xml_text

    if kind == "footer":
        return _set_page_margin_min(xml_text, "footer", 0.3, "bottom", 0.75)
    return _set_page_margin_min(xml_text, "header", 0.3, "top", 0.75)


def _stamp_xlsx_stream_to_bytes(src_obj: Any, stamp_text: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(src_obj, "r") as zin, zipfile.ZipFile(
        out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1
    ) as zout:
        names = set(zin.namelist())
        is_workbook = "xl/workbook.xml" in names or any(_WS_XML_NAME_RE.match(n) for n in names)
        for info in zin.infolist():
            name = info.filename
            if is_workbook and _WS_XML_NAME_RE.match(name):
                raw = zin.read(name)
                txt = _stamp_worksheet_xml(raw.decode("utf-8"), stamp_text)
                with zout.open(info, mode="w", force_zip64=True) as wf:
                    wf.write(txt.encode("utf-8"))
            elif not is_workbook and name.lower().endswith(".xlsx") and not name.startswith("__MACOSX/"):
                inner_bytes = _stamp_xlsx_stream_to_bytes(io.BytesIO(zin.read(name)), stamp_text)
                zi = zipfile.ZipInfo(name, date_time=info.date_time)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.external_attr = info.external_attr
                zout.writestr(zi, inner_bytes, compress_type=zipfile.ZIP_DEFLATED, compresslevel=1)
            else:
                with zin.open(info) as rf, zout.open(info, mode="w", force_zip64=True) as wf:
                    shutil.copyfileobj(rf, wf, length=1024 * 1024)
    return out.getvalue()


def build_export_watermark_text(
    user_id: str = "", user_name: str = "", ts: Optional[str] = None
) -> str:
    """构造导出溯源水印文本（复用既有格式化与净化逻辑）。"""
    uid_raw = str(user_id or "").strip()
    uid = _hf_clean_val(uid_raw)
    uname_raw = re.sub(r"[\x00-\x1f]+", " ", str(user_name or "")).strip()
    if uid_raw and uname_raw:
        uname_raw = re.sub(r"[（(]\s*" + re.escape(uid_raw) + r"\s*[）)]$", "", uname_raw).strip()
    uname = _hf_clean_val(uname_raw)
    ts_clean = re.sub(r"[\x00-\x1f]+", " ", str(ts or datetime.now().strftime("%Y-%m-%d %H:%M:%S"))).strip()
    who = f"{uid}（{uname}）" if uname and uname != uid else (uid or uname)
    return f"导出：{who} · {ts_clean}" if who else f"导出时间：{ts_clean}"


def stamp_export_watermark_bytes(
    data: bytes, user_id: str = "", user_name: str = "", ts: Optional[str] = None
) -> bytes:
    """给导出 xlsx（或内含 xlsx 的 zip）每个 Sheet 写入页脚溯源水印（拥挤时自动放页眉避让原页码）。

    失败自动回退原始字节；非 zip/xlsx（如 csv/pdf）原样返回。
    """
    try:
        if not data or not data.startswith(b"PK\x03\x04"):
            return data
        stamp_text = build_export_watermark_text(user_id=user_id, user_name=user_name, ts=ts)
        return _stamp_xlsx_stream_to_bytes(io.BytesIO(data), stamp_text)
    except Exception:
        return data
