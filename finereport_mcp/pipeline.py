import asyncio
import concurrent.futures
import contextlib
import hashlib
import contextvars
import json
import os
import re
import tempfile
import threading
import uuid
import zlib
import time
import urllib.parse
from collections import OrderedDict, defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncIterator, Deque, Dict, List, Optional, Tuple


import httpx
from fastapi import HTTPException


from .database import AuditUnavailableError, GatewayDB, get_audit_context, mcp_request_ctx
from .fr_client import (
    FRAuthExpiredError,
    FRClientError,
    _fr_auth_headers,
    _stamp_worksheet_xml,
    build_export_watermark_text,
    decode_fr_jwt_claims,
    export_report_excel_bytes,
    fetch_user_reports,
    inspect_report_params,
    login_finereport,
    open_export_in_existing_session,
    open_native_excel_export_stream,
    query_report_live,
    stamp_export_watermark_bytes,
)
from .analytics import (
    analyze_dataset,
    compute_full_dataset_summary,
    get_sensitive_columns,
)
from .parser import datasets_to_csv_text, datasets_to_xlsx_bytes
from .sanitizer import (
    decode_csv_text_strict,
    mask_csv_chunks_stream,
    mask_csv_text,
    mask_rows_by_rules,
    mask_xlsx_bytes,
    rows_to_markdown,
    transform_xlsx_bytes,
)


db = GatewayDB()


_login_failures: Dict[str, Deque[float]] = defaultdict(deque)
_user_min_reqs: Dict[str, Deque[float]] = defaultdict(deque)
_user_day_reqs: Dict[str, Deque[float]] = defaultdict(deque)
_user_distinct_entries: Dict[str, Deque[Tuple[float, str]]] = defaultdict(deque)


_TREE_CACHE_TTL = 300.0
_PARAM_CACHE_TTL = 900.0
_tree_cache: Dict[Tuple[str, str], Tuple[float, List[Dict[str, Any]]]] = {}
_param_cache: Dict[Tuple[str, str, str], Tuple[float, Dict[str, Any]]] = {}
_param_probe_fail_closed_override: contextvars.ContextVar[Optional[bool]] = contextvars.ContextVar("param_probe_fail_closed_override", default=None)
_param_options_cache: Dict[Tuple[str, str, str], Tuple[float, Dict[str, List[Dict[str, str]]]]] = {}
_inflight_param_probes: Dict[Tuple[str, str, str], asyncio.Task] = {}


_template_filter_mode_cache: Dict[Tuple[str, str], Tuple[float, str]] = {}
_empty_loop_stats: Dict[Tuple[str, str], List[float]] = {}
_empty_loop_last_fp: Dict[Tuple[str, str], str] = {}
_MAX_QUERY_CACHE_ENTRIES = 256
_MAX_QUERY_CACHE_EST_MB = float(os.environ.get("FR_MCP_CACHE_MAX_MB", "1536.0") or "1536.0")
_MAX_QUERY_CACHE_TOTAL_ROWS = int(os.environ.get("FR_MCP_CACHE_MAX_ROWS", "300000") or "300000")
_query_cache: Dict[Tuple[str, str, str, str], Tuple[float, Dict[str, Any]]] = {}
_query_cache_meta: Dict[Tuple[str, str, str, str], Tuple[float, int]] = {}


_query_cache_lru: Dict[Tuple[str, str, str, str], float] = {}
_upstream_live_rate_events: Deque[float] = deque()
_local_cb_open_until: float = 0.0
_param_cache_has_dropdown: set = set()
_inflight_options_warm: Dict[Tuple[str, str, str], asyncio.Task] = {}
_inflight_queries: Dict[Tuple, asyncio.Task] = {}


def _est_cache_mb(fr_res: Dict[str, Any]) -> float:

    est_bytes = sum(
        len(d.get("rows") or []) * (max(1, len(d.get("columns") or [])) * 160 + 450)
        for d in (fr_res.get("datasets") or [])
        if isinstance(d, dict)
    )
    return max(0.05, est_bytes / (1024 * 1024))


def _prepare_clean_fr_result(fr_res: Dict[str, Any]) -> Dict[str, Any]:
    """在后台任务中一次性清洗结果并预计算空残标记，避免缓存命中时重复清洗与并发改写竞态。"""
    for d in (fr_res.get("datasets") or []):
        if isinstance(d, dict):
            _clean_ds_rows_inplace(d)
    fr_res["_empty_resid"] = _looks_like_empty_residual(fr_res)
    return fr_res


def _count_cache_rows(fr_res: Dict[str, Any]) -> int:
    return sum(
        len(d.get("rows") or [])
        for d in (fr_res.get("datasets") or [])
        if isinstance(d, dict)
    )


def _get_query_cache_limits() -> Tuple[float, int]:
    max_mb = float(_MAX_QUERY_CACHE_EST_MB)
    env_rows = os.environ.get("FR_MCP_CACHE_MAX_ROWS")
    if env_rows is not None and str(env_rows).strip() != "":
        try:
            max_rows = int(env_rows)
        except (TypeError, ValueError):
            max_rows = _MAX_QUERY_CACHE_TOTAL_ROWS
    else:
        max_rows = _MAX_QUERY_CACHE_TOTAL_ROWS
    return max_mb, max(0, max_rows)


def _put_query_cache(
    cache_key: Tuple[str, str, str, str],
    now: float,
    fr_res: Dict[str, Any],
    cache_ttl: int = 60,
) -> None:
    """Insert into _query_cache with expired-first, then LRU & memory/row-budget bounded eviction."""
    if not isinstance(fr_res, dict) or fr_res.get("oversized"):
        return
    max_mb, max_rows = _get_query_cache_limits()
    new_mb = _est_cache_mb(fr_res)
    new_rows = _count_cache_rows(fr_res)
    if new_mb > max_mb * 0.5 or (max_rows > 0 and new_rows > max_rows * 0.6):
        return
    _query_cache.pop(cache_key, None)
    _query_cache_lru.pop(cache_key, None)
    _query_cache_meta.pop(cache_key, None)
    for stale_meta_k in [k for k in _query_cache_meta if k not in _query_cache]:
        _query_cache_meta.pop(stale_meta_k, None)
    cur_mb = 0.0
    cur_rows = 0
    for k, (ts, v) in list(_query_cache.items()):
        if now - ts >= cache_ttl or not isinstance(v, dict):
            _query_cache.pop(k, None)
            _query_cache_lru.pop(k, None)
            _query_cache_meta.pop(k, None)
        else:
            meta = _query_cache_meta.get(k)
            if meta is None:
                meta = (_est_cache_mb(v), _count_cache_rows(v))
                _query_cache_meta[k] = meta
            cur_mb += meta[0]
            cur_rows += meta[1]
    while _query_cache and (
        len(_query_cache) >= _MAX_QUERY_CACHE_ENTRIES
        or cur_mb + new_mb > max_mb
        or (max_rows > 0 and cur_rows + new_rows > max_rows)
    ):
        oldest_key = min(_query_cache.keys(), key=lambda k: _query_cache_lru.get(k, _query_cache[k][0]))
        _query_cache.pop(oldest_key, None)
        _query_cache_lru.pop(oldest_key, None)
        removed = _query_cache_meta.pop(oldest_key, (0.0, 0))
        cur_mb -= removed[0]
        cur_rows -= removed[1]
    _query_cache[cache_key] = (now, fr_res)
    _query_cache_lru[cache_key] = now
    _query_cache_meta[cache_key] = (new_mb, new_rows)


_semaphore: Optional[asyncio.Semaphore] = None
_semaphore_limit: int = 0
_user_semaphores: Dict[str, Tuple[int, asyncio.Semaphore]] = {}
_export_semaphore: Optional[asyncio.Semaphore] = None
_export_semaphore_limit: int = 0


def _get_worker_divisor() -> int:
    """当前 uvicorn worker 进程数（由 cli.py 通过 FR_MCP_WORKERS 下发，默认 1）。"""
    try:
        return max(1, int(os.environ.get("FR_MCP_WORKERS") or "1"))
    except (TypeError, ValueError):
        return 1


def _per_worker_limit(limit: int) -> int:
    """将全局配置的限流/并发阈值按 worker 数向上取整分摊，保持多 worker 汇总上限约等于配置值。

    limit <= 0 表示不启用该限制，保持原语义返回。
    """
    lim = int(limit or 0)
    if lim <= 0:
        return lim
    n = _get_worker_divisor()
    return max(1, (lim + n - 1) // n)


def _get_concurrency_semaphore(limit: int) -> asyncio.Semaphore:
    global _semaphore, _semaphore_limit
    eff = max(1, _per_worker_limit(int(limit or 24)))
    if _semaphore is None or _semaphore_limit != eff:
        _semaphore = asyncio.Semaphore(eff)
        _semaphore_limit = eff
    return _semaphore


def _get_user_semaphore(user_id: str, limit: int) -> asyncio.Semaphore:
    eff = max(1, _per_worker_limit(int(limit or 4)))
    cur = _user_semaphores.get(user_id)
    if cur is None or cur[0] != eff:
        sem_u = asyncio.Semaphore(eff)
        _user_semaphores[user_id] = (eff, sem_u)
        return sem_u
    return cur[1]


def _get_export_semaphore(limit: int) -> asyncio.Semaphore:
    global _export_semaphore, _export_semaphore_limit
    eff = max(1, _per_worker_limit(int(limit or 3)))
    if _export_semaphore is None or _export_semaphore_limit != eff:
        _export_semaphore = asyncio.Semaphore(eff)
        _export_semaphore_limit = eff
    return _export_semaphore


_EXPORT_RESULT_CACHE_TTL = 240.0
_EXPORT_RESULT_CACHE_MAX_BYTES = 64 * 1024 * 1024
_EXPORT_RESULT_CACHE_MAX_TOTAL = 128 * 1024 * 1024
_EXPORT_RESULT_CACHE_MAX_ITEMS = 12
_EXPORT_RESULT_CACHE: "OrderedDict[str, Tuple[float, str, str, bytes]]" = OrderedDict()
_EXPORT_INFLIGHT: Dict[str, asyncio.Task] = {}
_EXPORT_PREFETCH_TASKS: set = set()
_EXPORT_DISK_CLEANUP_SEQ = [0]
_EXPORT_LEASE_TTL = 90.0
_EXPORT_LEASE_WAIT_TIMEOUT = 20.0
_EXPORT_PEER_TOTAL_WAIT = 100.0
_EXPORT_LEASE_HEARTBEAT_INTERVAL = 18.0
_EXPORT_LEASE_POLL_INTERVAL = 0.2
_EXPORT_QUEUE_TIMEOUT = 30.0
_EXPORT_STREAM_IDLE_TIMEOUT = 60.0
_EXPORT_DISK_SWEEP_MAX_FILES = 200


def _export_max_buffer_bytes() -> int:
    try:
        mb = float(os.environ.get("FR_MCP_MAX_EXPORT_BUFFER_MB", "512") or "512")
        if mb <= 0:
            mb = 512.0
        return int(mb * 1024 * 1024)
    except (TypeError, ValueError):
        return 512 * 1024 * 1024


_EXPORT_MAX_BUFFER_BYTES = _export_max_buffer_bytes()


class _ExportTooLarge(Exception):
    pass


def _mask_sig_from_settings(settings: Dict[str, Any]) -> Tuple[bool, Any]:
    return (bool(settings.get("field_mask_enabled", True)), settings.get("mask_field_rules") or [])


def _get_settings_version_safe() -> Optional[int]:
    try:
        return int(db.get_settings_version())
    except Exception:
        return None


def _settings_version_unchanged(expected_version: Optional[int]) -> bool:
    if expected_version is None:
        return True
    try:
        return int(db.get_settings_version()) == int(expected_version)
    except Exception:
        return False


def _export_cache_key(
    token_info: Dict[str, Any],
    entry_id: str,
    fmt_norm: str,
    extype: str,
    params_resolved: Dict[str, Any],
    mask_sig: Optional[Any] = None,
) -> str:
    """导出结果短期缓存键：同人 + 同实例 + 同报表 + 同格式/类型 + 同生效参数 + 当前字段脱敏配置签名。"""
    info = token_info or {}
    if mask_sig is None:
        try:
            _st = db.get_settings()
            mask_sig = _mask_sig_from_settings(_st)
        except Exception:
            mask_sig = None
    raw = json.dumps(
        {
            "s": str(info.get("server_id") or ""),
            "e": str(entry_id),
            "f": str(fmt_norm),
            "x": str(extype or ""),
            "u": str(info.get("user_id") or ""),
            "n": str(info.get("user_name") or ""),
            "p": params_resolved or {},
            "m": mask_sig,
        },
        sort_keys=True, ensure_ascii=False, default=str,
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _export_disk_cache_dir() -> str:
    db_p = str(getattr(db, "db_path", "") or "gateway.db")
    return os.path.join(os.path.dirname(os.path.abspath(db_p)), "export_file_cache")


def _export_disk_stem(key: str) -> str:
    return hashlib.sha256(str(key).encode("utf-8")).hexdigest()


def _export_disk_read_sync(key: str) -> Optional[Tuple[str, str, bytes]]:
    try:
        d = _export_disk_cache_dir()
        stem = _export_disk_stem(key)
        bp = os.path.join(d, stem + ".bin")
        mp = os.path.join(d, stem + ".meta.json")
        for _attempt in range(2):
            try:
                st = os.stat(bp)
                if st.st_size <= 0 or st.st_size > _EXPORT_RESULT_CACHE_MAX_BYTES:
                    return None
                if (time.time() - float(st.st_mtime)) > _EXPORT_RESULT_CACHE_TTL:
                    return None
                with open(bp, "rb") as f:
                    data = f.read(_EXPORT_RESULT_CACHE_MAX_BYTES + 1)
                if not data or len(data) > _EXPORT_RESULT_CACHE_MAX_BYTES or len(data) != int(st.st_size):
                    continue
                fn = "export.xlsx" if data[:2] != b"\xef\xbb" else "export.csv"
                mt = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" if fn.endswith(".xlsx") else "text/csv; charset=utf-8"
                meta_checked = False
                try:
                    with open(mp, "r", encoding="utf-8") as mf:
                        meta = json.loads(mf.read(8192) or "{}")
                    if isinstance(meta, dict):
                        if meta.get("size") is not None:
                            try:
                                if int(meta.get("size")) != len(data):
                                    continue
                            except (TypeError, ValueError):
                                continue
                            meta_checked = True
                        if meta.get("filename"):
                            fn = str(meta["filename"])
                        if meta.get("media_type"):
                            mt = str(meta["media_type"])
                except Exception:
                    pass
                if meta_checked or len(data) > 0:
                    return fn, mt, data
            except FileNotFoundError:
                continue
        return None
    except Exception:
        return None


def _export_disk_write_sync(key: str, filename: str, media_type: str, data: bytes) -> None:
    if not key or not data or len(data) > _EXPORT_RESULT_CACHE_MAX_BYTES:
        return
    d = _export_disk_cache_dir()
    os.makedirs(d, exist_ok=True)
    stem = _export_disk_stem(key)
    bp = os.path.join(d, stem + ".bin")
    mp = os.path.join(d, stem + ".meta.json")
    tmp_b = f"{bp}.tmp.{os.getpid()}.{uuid.uuid4().hex}"
    tmp_m = f"{mp}.tmp.{os.getpid()}.{uuid.uuid4().hex}"
    try:
        with open(tmp_b, "wb") as f:
            f.write(data)
        with open(tmp_m, "w", encoding="utf-8") as f:
            f.write(json.dumps({"filename": str(filename), "media_type": str(media_type), "size": len(data)}, ensure_ascii=False))
        os.replace(tmp_b, bp)
        os.replace(tmp_m, mp)
    finally:
        for _p in (tmp_b, tmp_m):
            try:
                if os.path.exists(_p):
                    os.remove(_p)
            except Exception:
                pass


def _export_disk_sweep_sync() -> None:
    try:
        d = _export_disk_cache_dir()
        if not os.path.isdir(d):
            return
        cutoff = time.time() - _EXPORT_RESULT_CACHE_TTL
        seen = 0
        for name in os.listdir(d):
            seen += 1
            if seen > _EXPORT_DISK_SWEEP_MAX_FILES:
                break
            if not (name.endswith(".bin") or ".meta.json" in name or ".tmp." in name):
                continue
            p = os.path.join(d, name)
            try:
                if os.path.isfile(p) and os.path.getmtime(p) < cutoff:
                    os.remove(p)
            except Exception:
                pass
    except Exception:
        pass


def _export_cache_mem_put(key: str, filename: str, media_type: str, data: bytes) -> None:
    _EXPORT_RESULT_CACHE[key] = (time.time(), str(filename), str(media_type), data)
    try:
        _EXPORT_RESULT_CACHE.move_to_end(key)
    except Exception:
        pass
    while _EXPORT_RESULT_CACHE and (
        len(_EXPORT_RESULT_CACHE) > _EXPORT_RESULT_CACHE_MAX_ITEMS
        or sum(len(v[3]) for v in _EXPORT_RESULT_CACHE.values()) > _EXPORT_RESULT_CACHE_MAX_TOTAL
    ):
        _EXPORT_RESULT_CACHE.popitem(last=False)


def _export_cache_get(key: str) -> Optional[Tuple[str, str, bytes]]:
    ent = _EXPORT_RESULT_CACHE.get(key)
    if ent:
        ts_c, fn_c, mt_c, data_c = ent
        if (time.time() - float(ts_c)) <= _EXPORT_RESULT_CACHE_TTL:
            try:
                _EXPORT_RESULT_CACHE.move_to_end(key)
            except Exception:
                pass
            return fn_c, mt_c, data_c
        try:
            _EXPORT_RESULT_CACHE.pop(key, None)
        except Exception:
            pass
    hit_d = _export_disk_read_sync(key)
    if hit_d is not None:
        _export_cache_mem_put(key, hit_d[0], hit_d[1], hit_d[2])
        return hit_d
    return None


def _export_cache_put(key: str, filename: str, media_type: str, data: bytes) -> None:
    if not key or not data or len(data) > _EXPORT_RESULT_CACHE_MAX_BYTES:
        return
    _export_cache_mem_put(key, filename, media_type, data)
    try:
        _export_disk_write_sync(key, filename, media_type, data)
    except Exception:
        pass
    _EXPORT_DISK_CLEANUP_SEQ[0] += 1
    if _EXPORT_DISK_CLEANUP_SEQ[0] % 20 == 0:
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(asyncio.to_thread(_export_disk_sweep_sync))
        except RuntimeError:
            try:
                _export_disk_sweep_sync()
            except Exception:
                pass
        except Exception:
            pass


async def _export_cache_get_async(key: str) -> Optional[Tuple[str, str, bytes]]:
    ent = _EXPORT_RESULT_CACHE.get(key)
    if ent:
        ts_c, fn_c, mt_c, data_c = ent
        if (time.time() - float(ts_c)) <= _EXPORT_RESULT_CACHE_TTL:
            try:
                _EXPORT_RESULT_CACHE.move_to_end(key)
            except Exception:
                pass
            return fn_c, mt_c, data_c
        try:
            _EXPORT_RESULT_CACHE.pop(key, None)
        except Exception:
            pass
    hit_d = await asyncio.to_thread(_export_disk_read_sync, key)
    if hit_d is not None:
        _export_cache_mem_put(key, hit_d[0], hit_d[1], hit_d[2])
        return hit_d
    return None


async def _export_cache_put_async(key: str, filename: str, media_type: str, data: bytes) -> None:
    if not key or not data or len(data) > _EXPORT_RESULT_CACHE_MAX_BYTES:
        return
    _export_cache_mem_put(key, filename, media_type, data)
    try:
        await asyncio.to_thread(_export_disk_write_sync, key, filename, media_type, data)
    except Exception:
        pass
    _EXPORT_DISK_CLEANUP_SEQ[0] += 1
    if _EXPORT_DISK_CLEANUP_SEQ[0] % 20 == 0:
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(asyncio.to_thread(_export_disk_sweep_sync))
        except Exception:
            pass


def _export_cache_clear() -> None:
    _EXPORT_RESULT_CACHE.clear()
    try:
        d = _export_disk_cache_dir()
        if not os.path.isdir(d):
            return
        for name in os.listdir(d):
            if not re.fullmatch(r"[0-9a-f]{64}\.(bin|meta\.json)(\.tmp\..*)?", name):
                continue
            try:
                os.remove(os.path.join(d, name))
            except Exception:
                pass
    except Exception:
        pass


def _export_lease_key(cache_key: str) -> str:
    return "exlease:" + hashlib.sha256(str(cache_key).encode("utf-8")).hexdigest()


def _export_lease_acquire_sync(lease_key: str, ttl_s: Optional[float] = None) -> Optional[str]:
    now_ts = time.time()
    eff_ttl = float(ttl_s) if ttl_s is not None else float(_EXPORT_LEASE_TTL)
    token = f"{os.getpid()}:{time.time_ns()}"
    state_val = json.dumps({"pid": os.getpid(), "ts": now_ts, "token": token}, separators=(",", ":"))
    try:
        with db._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT updated_at FROM runtime_guard_state WHERE guard_key = ?",
                (lease_key,),
            ).fetchone()
            if row is not None and (now_ts - float(row[0] or 0.0)) <= eff_ttl:
                conn.rollback()
                return ""
            conn.execute(
                "INSERT INTO runtime_guard_state(guard_key, state_value, updated_at) VALUES (?,?,?) "
                "ON CONFLICT(guard_key) DO UPDATE SET state_value=excluded.state_value, updated_at=excluded.updated_at",
                (lease_key, state_val, now_ts),
            )
            conn.commit()
            return token
    except Exception:
        return None


def _export_lease_release_sync(lease_key: str, token: str) -> None:
    if not lease_key or not token:
        return
    try:
        with db._conn() as conn:
            conn.execute(
                "DELETE FROM runtime_guard_state WHERE guard_key = ? AND state_value LIKE ?",
                (lease_key, f'%"token":"{token}"%'),
            )
            conn.commit()
    except Exception:
        pass


def _export_lease_renew_sync(lease_key: str, token: str) -> bool:
    if not lease_key or not token:
        return False
    try:
        with db._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT state_value FROM runtime_guard_state WHERE guard_key = ?",
                (lease_key,),
            ).fetchone()
            if not row:
                conn.rollback()
                return False
            sv = str(row[0] or "")
            matched = False
            try:
                obj = json.loads(sv)
                matched = isinstance(obj, dict) and str(obj.get("token") or "") == str(token)
            except Exception:
                matched = False
            if not matched:
                conn.rollback()
                return False
            cur = conn.execute(
                "UPDATE runtime_guard_state SET updated_at = ? WHERE guard_key = ? AND state_value = ?",
                (time.time(), lease_key, sv),
            )
            conn.commit()
            return int(cur.rowcount or 0) > 0
    except Exception:
        return False


class _ExportLeaseHeartbeat:
    def __init__(self, lease_key: str, token: str, interval_s: float = 0.0) -> None:
        self.lease_key = str(lease_key or "")
        self.token = str(token or "")
        self.interval_s = float(interval_s or 0.0)
        self.state: Dict[str, Any] = {"lost": False, "renewals": 0}
        self.task: Optional[asyncio.Task] = None

    @property
    def lost(self) -> bool:
        return bool(self.state.get("lost"))

    def _current_interval(self) -> float:
        if self.interval_s > 0:
            return max(0.05, self.interval_s)
        ttl = max(0.2, float(_EXPORT_LEASE_TTL or 90.0))
        return max(0.05, min(float(_EXPORT_LEASE_HEARTBEAT_INTERVAL), ttl / 4.0))

    async def _beat_loop(self) -> None:
        while True:
            try:
                await asyncio.sleep(self._current_interval())
                ok = await asyncio.to_thread(_export_lease_renew_sync, self.lease_key, self.token)
                if ok:
                    self.state["renewals"] = int(self.state.get("renewals") or 0) + 1
                else:
                    self.state["lost"] = True
            except asyncio.CancelledError:
                raise
            except BaseException:
                pass

    async def start(self) -> "_ExportLeaseHeartbeat":
        if self.task is None and self.lease_key and self.token:
            self.task = asyncio.create_task(self._beat_loop())
        return self

    def stop_sync(self) -> None:
        t = self.task
        self.task = None
        if t is not None and not t.done():
            try:
                t.cancel()
            except BaseException:
                pass

    async def stop(self) -> None:
        t = self.task
        self.stop_sync()
        if t is not None:
            try:
                await t
            except BaseException:
                pass

    async def aclose(self) -> None:
        await self.stop()


@contextlib.asynccontextmanager
async def _export_lease_heartbeat(lease_key: str, token: str):
    hb = _ExportLeaseHeartbeat(lease_key, token)
    await hb.start()
    try:
        yield hb
    finally:
        hb.stop_sync()
        if lease_key and token:
            try:
                _export_lease_release_sync(lease_key, token)
            except BaseException:
                pass


def _export_stream_cleanup_resources(st: Dict[str, Any]) -> None:
    hb = st.get("hb")
    if hb is not None:
        try:
            hb.stop_sync()
        except BaseException:
            pass
    if st.get("sem_held"):
        st["sem_held"] = False
        sem = st.get("sem")
        if sem is not None:
            try:
                sem.release()
            except BaseException:
                pass
    l_key = str(st.get("lease_key") or "")
    l_tok = str(st.get("lease_token") or "")
    st["lease_token"] = ""
    if l_key and l_tok:
        try:
            _export_lease_release_sync(l_key, l_tok)
        except BaseException:
            pass


class _ManagedExportStream:
    def __init__(self, inner_gen: Optional[AsyncIterator[bytes]], st: Dict[str, Any]) -> None:
        self._inner_gen = inner_gen
        self.st = st

    def __aiter__(self) -> "_ManagedExportStream":
        return self

    async def __anext__(self) -> bytes:
        if self.st.get("closed"):
            raise StopAsyncIteration
        self.st["started"] = True
        try:
            return await self._inner_gen.__anext__()
        except StopAsyncIteration:
            await self.aclose()
            raise
        except BaseException:
            try:
                await self.aclose()
            except BaseException:
                pass
            raise

    async def _cleanup_once(self) -> None:
        st = self.st
        lock = st.get("cleanup_lock")
        if lock is not None:
            with lock:
                if st.get("closed"):
                    return
                st["closed"] = True
        else:
            if st.get("closed"):
                return
            st["closed"] = True
        try:
            inner = self._inner_gen
            if inner is not None:
                close_fn = getattr(inner, "aclose", None)
                if close_fn is not None:
                    try:
                        await close_fn()
                    except BaseException:
                        pass
        finally:
            _export_stream_cleanup_resources(st)

    async def aclose(self) -> None:
        await self._cleanup_once()


async def _export_wait_for_peer_cache(cache_key: str, timeout_s: float) -> Optional[Tuple[str, str, bytes]]:
    deadline = time.monotonic() + max(0.0, float(timeout_s))
    while True:
        hit = await _export_cache_get_async(cache_key)
        if hit is not None:
            return hit
        rem = deadline - time.monotonic()
        if rem <= 0:
            return None
        await asyncio.sleep(min(max(0.01, float(_EXPORT_LEASE_POLL_INTERVAL)), rem))


async def _export_lease_acquire_cancellable(lease_key: str, ttl_s: Optional[float] = None) -> Optional[str]:
    """在线程中执行同步租约获取；若协程被取消，后台守护线程等待线程完成后立即按 token 释放租约，杜绝孤儿租约。"""
    box: Dict[str, Any] = {}
    done_ev = threading.Event()

    def _job() -> None:
        try:
            box["tok"] = _export_lease_acquire_sync(lease_key, ttl_s)
        except BaseException as exc:
            box["err"] = exc
        finally:
            done_ev.set()

    th = threading.Thread(target=_job, name="fr-lease-acquire", daemon=True)
    th.start()
    try:
        while not done_ev.is_set():
            await asyncio.sleep(0.01)
        if "err" in box:
            raise box["err"]
        return box.get("tok")
    except asyncio.CancelledError:
        def _release_when_done() -> None:
            try:
                done_ev.wait(timeout=30.0)
                tok = box.get("tok")
                if tok:
                    _export_lease_release_sync(lease_key, str(tok))
            except BaseException:
                pass

        try:
            t_cleanup = threading.Thread(target=_release_when_done, name="fr-lease-cancel-clean", daemon=True)
            t_cleanup.start()
        except Exception:
            pass
        raise


async def _export_lease_acquire_or_wait_peer(cache_key: str, lease_key: str) -> Tuple[str, Optional[Tuple[str, str, bytes]]]:
    if not lease_key:
        return "", None
    token = await _export_lease_acquire_cancellable(lease_key)
    for _attempt in range(3):
        if token is not None:
            break
        await asyncio.sleep(0.1 * (_attempt + 1))
        token = await _export_lease_acquire_cancellable(lease_key)
    if token is None:
        raise HTTPException(status_code=503, detail="导出租约数据库暂时不可用，请稍后重试")
    if token:
        return str(token), None
    total_wait = max(0.0, float(_EXPORT_PEER_TOTAL_WAIT))
    t_start = time.monotonic()
    first_to = max(0.0, float(_EXPORT_LEASE_WAIT_TIMEOUT))
    if total_wait > 0 and (first_to <= 0 or first_to > total_wait):
        first_to = total_wait
    hit = await _export_wait_for_peer_cache(cache_key, first_to)
    if hit is not None:
        return "", hit
    while True:
        token = await _export_lease_acquire_cancellable(lease_key)
        if token:
            return str(token), None
        hit = await _export_cache_get_async(cache_key)
        if hit is not None:
            return "", hit
        rem = total_wait - (time.monotonic() - t_start)
        if rem <= 0:
            break
        poll_to = min(max(0.05, float(_EXPORT_LEASE_WAIT_TIMEOUT or 0.2)), rem)
        hit = await _export_wait_for_peer_cache(cache_key, poll_to)
        if hit is not None:
            return "", hit
    raise HTTPException(status_code=503, detail="相同导出正在其它进程生成中，请稍后点击重试（结果已自动合并缓存）")


async def _export_next_item(it: AsyncIterator[bytes]) -> Tuple[bool, bytes]:
    try:
        return True, await it.__anext__()
    except StopAsyncIteration:
        return False, b""


async def _consume_export_stream_capped(
    gen: AsyncIterator[bytes],
    fmt_norm: str,
    user_id: str,
    user_name: str,
    cap_bytes: int,
    hb: Optional[_ExportLeaseHeartbeat] = None,
    settings_snapshot: Optional[Dict[str, Any]] = None,
) -> bytes:
    buf = bytearray()
    total = 0
    it = gen.__aiter__()
    idle_to = max(0.05, float(_EXPORT_STREAM_IDLE_TIMEOUT or 60.0))
    try:
        while True:
            try:
                ok, chunk = await asyncio.wait_for(_export_next_item(it), timeout=idle_to)
            except (asyncio.TimeoutError, TimeoutError) as exc:
                raise HTTPException(status_code=504, detail="上游导出流数据空闲超时，已主动终止并释放导出资源") from exc
            if not ok:
                break
            if hb is not None and hb.state.get("lost"):
                raise HTTPException(status_code=503, detail="导出任务租约已失效，已中止导出以避免覆盖新持有者缓存")
            if not chunk:
                continue
            total += len(chunk)
            if total > cap_bytes:
                raise _ExportTooLarge()
            buf.extend(chunk)
    finally:
        close_fn = getattr(gen, "aclose", None)
        if close_fn is not None:
            try:
                await close_fn()
            except BaseException:
                pass
    data = bytes(buf)
    _st = settings_snapshot
    if _st is None:
        try:
            _st = db.get_settings()
        except Exception:
            _st = {}
    rules = _st.get("mask_field_rules") or []
    mask_on = bool(_st.get("field_mask_enabled", True) and rules)
    if fmt_norm == "excel":
        wm_text = build_export_watermark_text(user_id, user_name)
        try:
            data, _mc = await _run_cpu_thread(
                transform_xlsx_bytes,
                data,
                rules if mask_on else None,
                mask_on,
                wm_text,
                _stamp_worksheet_xml,
            )
        except Exception as exc:
            if mask_on or isinstance(exc, ValueError):
                raise HTTPException(status_code=500, detail="预生成导出字段脱敏/格式校验失败，已放弃缓存") from exc
    elif mask_on and not data.startswith(b"PK\x03\x04"):
        txt = decode_csv_text_strict(data)
        txt_m, _mc = await _run_cpu_thread(mask_csv_text, txt, rules)
        data = txt_m.encode("utf-8-sig")
    return data


async def _prefetch_export_job(
    token_info: Dict[str, Any],
    target: Dict[str, Any],
    raw_params: Dict[str, Any],
    fmt_norm: str,
) -> None:
    """导出链接签发后后台预生成（同人同参数 4 分钟内复用）：用户点链接时直接取结果或合并同一在途导出，避免重复跑帆软重 SQL。"""
    key: Optional[str] = None
    lease_key = ""
    lease_token = ""
    hb: Optional[_ExportLeaseHeartbeat] = None
    me = asyncio.current_task()
    settings: Dict[str, Any] = {}
    settings_version: Optional[int] = None
    try:
        settings = db.get_settings()
        settings_version = _get_settings_version_safe()
        server, server_id, user_id, user_name, dept_id = _resolve_user_ctx(token_info)
        params = {k: v for k, v in (raw_params or {}).items() if v is not None}
        expand_raw = params.pop("__expand_all__", "")
        expand_list = [x.strip() for x in str(expand_raw).split(",") if x.strip()] if expand_raw else None
        params_resolved, _notes = await resolve_biz_params(token_info, server, target, params, expand_all=expand_list)
        extype = str(settings.get("excel_export_type") or "").strip().lower()
        key = _export_cache_key(token_info, target["entry_id"], fmt_norm, extype, params_resolved, mask_sig=_mask_sig_from_settings(settings))
        if await _export_cache_get_async(key) is not None or key in _EXPORT_INFLIGHT:
            return
        _EXPORT_INFLIGHT[key] = me
        lease_key = _export_lease_key(key)
        lease_token, peer_hit = await _export_lease_acquire_or_wait_peer(key, lease_key)
        if peer_hit is not None or not lease_token:
            return
        hb = _ExportLeaseHeartbeat(lease_key, lease_token)
        await hb.start()
        export_sem = _get_export_semaphore(int(settings.get("max_concurrent_exports", 12)))
        sem_taken = False
        try:
            try:
                await asyncio.wait_for(export_sem.acquire(), timeout=max(0.05, float(_EXPORT_QUEUE_TIMEOUT or 30.0)))
                sem_taken = True
            except (asyncio.TimeoutError, TimeoutError) as exc:
                raise HTTPException(status_code=503, detail="导出并发槽位排队超时，当前导出任务繁忙，请稍后重试") from exc
            filename, media_type, inner_gen, _src_tag, _st = await _open_export_stream_smart(
                token_info, server, server_id, target, params_resolved, extype,
                float(settings.get("export_timeout_seconds", 240)), fmt_norm,
            )
            data = await _consume_export_stream_capped(
                inner_gen, fmt_norm, str(user_id or ""), str(user_name or ""), _EXPORT_RESULT_CACHE_MAX_BYTES, hb=hb,
                settings_snapshot=settings,
            )
            if (hb is None or not hb.state.get("lost")) and _settings_version_unchanged(settings_version):
                await _export_cache_put_async(key, filename, media_type, data)
        finally:
            if sem_taken:
                export_sem.release()
    except asyncio.CancelledError:
        raise
    except BaseException as exc:
        try:
            if _is_upstream_anti_scrape_error(exc):
                await _trip_upstream_circuit(settings if settings else db.get_settings())
        except Exception:
            pass
    finally:
        if hb is not None:
            hb.stop_sync()
        if lease_key and lease_token:
            try:
                _export_lease_release_sync(lease_key, lease_token)
            except Exception:
                pass
        if key and me is not None and _EXPORT_INFLIGHT.get(key) is me:
            _EXPORT_INFLIGHT.pop(key, None)


def _schedule_export_prefetch(
    token_info: Dict[str, Any],
    target: Dict[str, Any],
    params: Dict[str, Any],
    fmt_norm: str,
) -> None:
    """为刚签发的导出链接投递后台预生成任务（最多 2 个并发后台任务，失败静默）。"""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    live_tasks = [t for t in list(_EXPORT_PREFETCH_TASKS) if not t.done()]
    _EXPORT_PREFETCH_TASKS.clear()
    _EXPORT_PREFETCH_TASKS.update(live_tasks)
    if len(live_tasks) >= 2:
        return
    task = loop.create_task(_prefetch_export_job(token_info, dict(target), dict(params or {}), fmt_norm))
    _EXPORT_PREFETCH_TASKS.add(task)
    task.add_done_callback(_EXPORT_PREFETCH_TASKS.discard)


_FR_SESSION_REUSE_TTL = 600.0
_FR_SESSION_SAVE_SEQ = [0]
_FR_SESSION_LOCK = threading.RLock()
_FR_SESSION_MAX_PER_USER = 8
_FR_SESSION_BG_TASKS: set = set()
_REUSABLE_SID_CLOSE_DELAY_SEC = 600.0
_FR_SESSION_CLOSE_TIMERS: Dict[str, threading.Timer] = {}
_FR_SESSION_LAST_LOADED: Dict[str, float] = {}


def _schedule_delayed_close_fr_session(server_base: str, fr_token: str, sid: Any, delay_s: float) -> None:
    """通过守护 Timer 延迟关闭刚被替换但仍可能被在途导出读取的帆软会话（与立即 best-effort 关闭区分）。"""
    s_val = str(sid or "")
    if not server_base or not fr_token or not s_val:
        return

    def _fire() -> None:
        with _FR_SESSION_LOCK:
            _FR_SESSION_CLOSE_TIMERS.pop(s_val, None)
        try:
            asyncio.run(_close_fr_session_best_effort(str(server_base), str(fr_token), s_val))
        except Exception:
            pass

    try:
        with _FR_SESSION_LOCK:
            if s_val in _FR_SESSION_CLOSE_TIMERS:
                return
            t = threading.Timer(max(0.05, float(delay_s)), _fire)
            t.daemon = True
            _FR_SESSION_CLOSE_TIMERS[s_val] = t
            t.start()
    except Exception:
        pass


def _fr_session_state_key(server_id: str, user_id: str, entry_id: str, params_resolved: Dict[str, Any]) -> str:
    raw = json.dumps(
        {"s": str(server_id), "u": str(user_id), "e": str(entry_id), "p": params_resolved or {}},
        sort_keys=True, ensure_ascii=False, default=str,
    )
    return "frsess:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _fr_session_reuse_ttl() -> float:
    try:
        return float(db.get_settings().get("fr_session_reuse_ttl_seconds", 600) or 600)
    except Exception:
        return 600.0


async def _close_fr_session_best_effort(fr_base_url: str, fr_auth_token: str, sid: str, timeout_s: float = 2.0) -> None:
    if not fr_base_url or not sid:
        return
    to = max(0.2, float(timeout_s or 2.0))
    base = str(fr_base_url).rstrip("/")
    try:
        async with httpx.AsyncClient(timeout=to, trust_env=False) as client:
            await asyncio.wait_for(
                client.get(
                    f"{base}/view/report",
                    params={"op": "closesessionid", "sessionID": str(sid)},
                    headers=_fr_auth_headers(fr_auth_token, {"sessionID": str(sid)}),
                ),
                timeout=to,
            )
    except BaseException:
        pass


def _schedule_close_fr_session_best_effort(server_base: str, fr_token: str, sid: Any) -> None:
    if not server_base or not fr_token or not sid:
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    try:
        t = loop.create_task(_close_fr_session_best_effort(str(server_base), str(fr_token), str(sid)))
        _FR_SESSION_BG_TASKS.add(t)
        t.add_done_callback(_FR_SESSION_BG_TASKS.discard)
    except Exception:
        pass


def _fr_session_cas_delete_row(conn: Any, guard_key: str, sid_snapshot: str) -> bool:
    if not guard_key or not sid_snapshot:
        return False
    cur = conn.execute(
        "DELETE FROM runtime_guard_state WHERE guard_key = ? AND state_value = ?",
        (guard_key, sid_snapshot),
    )
    return int(cur.rowcount or 0) > 0


def _save_reusable_fr_session(
    server_id: str,
    user_id: str,
    entry_id: str,
    params_resolved: Dict[str, Any],
    sid: Any,
    server_base: str = "",
    fr_token: str = "",
) -> None:
    """把已算好报表的帆软 sessionID 写入跨 worker 共享状态（按配置 TTL 内同人同参数可直接复用导出）；覆盖或淘汰旧会话时尽力关闭上游会话。"""
    if not sid:
        return
    try:
        key = _fr_session_state_key(server_id, user_id, entry_id, params_resolved)
        idx_key = f"frsess_idx:{server_id}:{user_id}"
        now_ts = time.time()
        ttl = _fr_session_reuse_ttl()
        close_sids: List[str] = []
        seen_close = set()

        def _mark_close(s_val: str) -> None:
            if s_val and s_val not in seen_close:
                seen_close.add(s_val)
                close_sids.append(s_val)

        with _FR_SESSION_LOCK:
            with db._conn() as conn:
                conn.execute("BEGIN IMMEDIATE")
                row_old = conn.execute(
                    "SELECT state_value FROM runtime_guard_state WHERE guard_key = ?",
                    (key,),
                ).fetchone()
                old_sid_val = str(row_old[0] or "") if row_old else ""
                if old_sid_val and old_sid_val != str(sid) and server_base and fr_token:
                    _mark_close(old_sid_val)
                conn.execute(
                    "INSERT INTO runtime_guard_state(guard_key, state_value, updated_at) VALUES (?,?,?) "
                    "ON CONFLICT(guard_key) DO UPDATE SET state_value=excluded.state_value, updated_at=excluded.updated_at",
                    (key, str(sid), now_ts),
                )
                try:
                    row_idx = conn.execute(
                        "SELECT state_value FROM runtime_guard_state WHERE guard_key = ?",
                        (idx_key,),
                    ).fetchone()
                    idx_items: List[List[Any]] = []
                    if row_idx and row_idx[0]:
                        parsed = json.loads(str(row_idx[0]) or "[]")
                        if isinstance(parsed, list):
                            for it in parsed:
                                if not (isinstance(it, list) and len(it) >= 2):
                                    continue
                                try:
                                    ts_it = float(it[1] or 0.0)
                                except (TypeError, ValueError):
                                    continue
                                k_it = str(it[0])
                                if k_it == key or ts_it < now_ts - ttl:
                                    continue
                                snap = str(it[2] or "") if len(it) >= 3 else ""
                                if not snap:
                                    r_cur = conn.execute(
                                        "SELECT state_value FROM runtime_guard_state WHERE guard_key = ?",
                                        (k_it,),
                                    ).fetchone()
                                    snap = str(r_cur[0] or "") if r_cur else ""
                                if snap:
                                    idx_items.append([k_it, ts_it, snap])
                    idx_items.append([key, now_ts, str(sid)])
                    idx_items.sort(key=lambda it: float(it[1] or 0.0), reverse=True)
                    keep_items = idx_items[:_FR_SESSION_MAX_PER_USER]
                    evict_items = idx_items[_FR_SESSION_MAX_PER_USER:]
                    conn.execute(
                        "INSERT INTO runtime_guard_state(guard_key, state_value, updated_at) VALUES (?,?,?) "
                        "ON CONFLICT(guard_key) DO UPDATE SET state_value=excluded.state_value, updated_at=excluded.updated_at",
                        (idx_key, json.dumps(keep_items, ensure_ascii=False), now_ts),
                    )
                    for ev in evict_items:
                        ev_k = str(ev[0])
                        if ev_k == key:
                            continue
                        ev_snap = str(ev[2] or "")
                        if ev_snap and _fr_session_cas_delete_row(conn, ev_k, ev_snap):
                            _mark_close(ev_snap)
                except Exception:
                    pass
                _FR_SESSION_SAVE_SEQ[0] += 1
                if _FR_SESSION_SAVE_SEQ[0] % 25 == 0:
                    cutoff = now_ts - ttl
                    idx_cutoff = now_ts - max(ttl * 2.0, 3600.0)
                    cur = conn.execute(
                        "SELECT guard_key, state_value FROM runtime_guard_state WHERE guard_key LIKE 'frsess:%' AND updated_at < ? LIMIT 200",
                        (cutoff,),
                    )
                    for r in cur.fetchall():
                        rk = str(r[0])
                        rv = str(r[1] or "")
                        if rv and rk != key and _fr_session_cas_delete_row(conn, rk, rv):
                            _mark_close(rv)
                    conn.execute(
                        "DELETE FROM runtime_guard_state WHERE guard_key LIKE 'frsess_idx:%' AND updated_at < ?",
                        (idx_cutoff,),
                    )
                conn.commit()
        for _csid in close_sids:
            last_load = _FR_SESSION_LAST_LOADED.get(_csid, 0.0)
            elapsed_since_load = now_ts - last_load if last_load else 1e12
            delay_s = float(_REUSABLE_SID_CLOSE_DELAY_SEC)
            if last_load and elapsed_since_load < delay_s:
                _schedule_delayed_close_fr_session(server_base, fr_token, _csid, max(0.05, delay_s - elapsed_since_load))
            else:
                _schedule_close_fr_session_best_effort(server_base, fr_token, _csid)
    except Exception:
        pass


def _load_reusable_fr_session(server_id: str, user_id: str, entry_id: str, params_resolved: Dict[str, Any]) -> Optional[str]:
    try:
        key = _fr_session_state_key(server_id, user_id, entry_id, params_resolved)
        g = db.get_guard_state(key)
        if not g:
            return None
        val, ts = g
        now_t = time.time()
        if not val or (now_t - float(ts or 0)) > _fr_session_reuse_ttl():
            return None
        s_val = str(val)
        _FR_SESSION_LAST_LOADED[s_val] = now_t
        try:
            with db._conn() as conn:
                conn.execute(
                    "UPDATE runtime_guard_state SET updated_at = ? WHERE guard_key = ? AND state_value = ?",
                    (now_t, key, s_val),
                )
                conn.commit()
        except Exception:
            pass
        return s_val
    except Exception:
        return None


def _drop_reusable_fr_session(server_id: str, user_id: str, entry_id: str, params_resolved: Dict[str, Any], expected_sid: str = "") -> bool:
    try:
        key = _fr_session_state_key(server_id, user_id, entry_id, params_resolved)
        if expected_sid:
            with db._conn() as conn:
                cur = conn.execute(
                    "DELETE FROM runtime_guard_state WHERE guard_key = ? AND state_value = ?",
                    (key, str(expected_sid)),
                )
                conn.commit()
                return int(cur.rowcount or 0) > 0
        db.set_guard_state(key, "")
        return True
    except Exception:
        return False


async def _query_live_keep_session(*a, _session_out, **kw):
    """调用 query_report_live 并回收帆软会话 ID；兼容不接受 session_out 参数的旧桩/实现。"""
    try:
        return await query_report_live(*a, session_out=_session_out, **kw)
    except TypeError as exc:
        msg = str(exc)
        if "unexpected keyword" in msg and "session_out" in msg:
            return await query_report_live(*a, **kw)
        raise


async def _open_export_stream_smart(
    token_info: Dict[str, Any],
    server: Dict[str, Any],
    server_id: str,
    target: Dict[str, Any],
    params_resolved: Dict[str, Any],
    extype: str,
    timeout_seconds: float,
    fmt_norm: str,
):
    """按优先级选择导出流：优先复用帆软已算会话（免重跑 SQL）→ 失败自动回退新开会话。返回 (fn, mt, gen, source_tag, timings)。"""
    stage_timings: Dict[str, Any] = {}
    extype_n = str(extype or "").strip().lower()
    uid = str(token_info.get("user_id") or "")
    if fmt_norm == "excel" and extype_n in ("", "all") and uid:
        sid = _load_reusable_fr_session(server_id, uid, target["entry_id"], params_resolved)
        if sid:
            try:
                fn, mt, gen = await open_export_in_existing_session(
                    fr_base_url=server["base_url"],
                    fr_auth_token=_get_fr_token(token_info),
                    sid=sid,
                    report_name=str(target.get("name") or "report"),
                    fmt=fmt_norm,
                    extype=extype,
                    timeout_seconds=timeout_seconds,
                    timings=stage_timings,
                )
                return fn, mt, gen, "reuse_session", stage_timings
            except Exception:
                _drop_reusable_fr_session(server_id, uid, target["entry_id"], params_resolved, expected_sid=str(sid))
                stage_timings = {}
    try:
        _cb_until = _get_cb_open_until(db.get_settings())
    except Exception:
        _cb_until = float(_local_cb_open_until or 0.0)
    if _cb_until > time.time():
        _rem = max(1, int(_cb_until - time.time()) + 1)
        raise HTTPException(
            status_code=503,
            detail=(
                f"帆软上游防刷熔断保护生效中（剩余冷却约 {_rem} 秒），已暂停新开实时导出会话；"
                "缓存命中与已有会话复用不受影响，请稍后重试"
            ),
            headers={"Retry-After": str(_rem)},
        )
    fr_tok = _get_fr_token(token_info)
    fn, mt, gen = await open_native_excel_export_stream(
        fr_base_url=server["base_url"],
        fr_auth_token=fr_tok,
        report_entry=target,
        params=params_resolved,
        extype=extype,
        timeout_seconds=timeout_seconds,
        fmt=fmt_norm,
        timings=stage_timings,
    )
    return fn, mt, gen, "new_session", stage_timings


def _is_upstream_anti_scrape_error(exc: BaseException) -> bool:
    seen = 0
    cur: Optional[BaseException] = exc
    while cur is not None and seen < 4:
        text = f"{str(cur)} {getattr(cur, 'detail', '') or ''}"
        if "11300015" in text or "访问频率过高" in text:
            return True
        cur = cur.__cause__ or cur.__context__
        seen += 1
    return False


def _persist_cb_open_until(open_until: float) -> None:
    try:
        current = float(db.get_settings().get("upstream_cb_open_until") or 0.0)
        db.update_settings({"upstream_cb_open_until": max(current, open_until)})
    except Exception:
        pass


def _get_cb_open_until(settings: Dict[str, Any]) -> float:
    try:
        stored = float(settings.get("upstream_cb_open_until") or 0.0)
    except (TypeError, ValueError):
        stored = 0.0
    return max(stored, _local_cb_open_until)


def _guard_live_fetch(settings: Dict[str, Any]) -> None:
    now_wall = time.time()
    open_until = _get_cb_open_until(settings)
    if open_until > now_wall:
        rem = max(1, int(open_until - now_wall) + 1)
        raise HTTPException(
            status_code=503,
            detail=(
                f"帆软上游防刷熔断保护生效中：检测到 11300015 访问频率过高拦截后已暂停新的实时回源请求，剩余冷却约 {rem} 秒。"
                "冷却期间命中网关缓存的查询不受影响，请勿频繁重试以免延长封禁；如需紧急恢复，请管理员在帆软「管理系统 → 安全管理 → 访问控制 → 当前拦截名单」移出网关服务器 IP。"
            ),
            headers={"Retry-After": str(rem)},
        )
    try:
        configured = int(settings.get("upstream_live_rate_per_min", 120) or 0)
    except (TypeError, ValueError):
        configured = 120
    if configured <= 0:
        return
    limit = _per_worker_limit(configured)
    now_mono = time.monotonic()
    while _upstream_live_rate_events and now_mono - _upstream_live_rate_events[0] >= 60.0:
        _upstream_live_rate_events.popleft()
    if len(_upstream_live_rate_events) >= limit:
        retry_after = max(1, int(60.0 - (now_mono - _upstream_live_rate_events[0])) + 1)
        raise HTTPException(
            status_code=429,
            detail=(
                f"网关全局上游保护限速：每分钟实时回源总上限 {configured} 次（所有用户共享，按 {_get_worker_divisor()} 个 worker 分摊，单进程上限 {limit} 次/分钟），用于避免触发帆软防刷 IP 黑名单。"
                f"当前已达保护阈值，请约 {retry_after} 秒后重试；命中网关缓存的查询不受影响。"
            ),
            headers={"Retry-After": str(retry_after)},
        )
    _upstream_live_rate_events.append(now_mono)


async def _trip_upstream_circuit(settings: Dict[str, Any]) -> int:
    global _local_cb_open_until
    try:
        cooldown = int(settings.get("upstream_cb_cooldown_seconds", 300) or 300)
    except (TypeError, ValueError):
        cooldown = 300
    cooldown = max(5, min(3600, cooldown))
    new_until = time.time() + cooldown
    _local_cb_open_until = max(_local_cb_open_until, new_until)
    await asyncio.to_thread(_persist_cb_open_until, new_until)
    return cooldown


_SHARED_CACHE_TASKS: set = set()
_self_heal_inflight: set = set()


_EPHEMERAL_DS_KEYS = frozenset(("_fs_cache", "_view_cache", "_analysis_cache"))
_MAX_SHARED_CACHE_BLOB_BYTES = 15 * 1024 * 1024
_MAX_SHARED_CACHE_RAW_BYTES = 256 * 1024 * 1024


def _snapshot_for_shared_cache(fr_res: Dict[str, Any]) -> Dict[str, Any]:
    snap = dict(fr_res)
    datasets = fr_res.get("datasets")
    if isinstance(datasets, list):
        clean_ds = []
        for d in datasets:
            if isinstance(d, dict):
                cd = {k: v for k, v in d.items() if k not in _EPHEMERAL_DS_KEYS}
                if isinstance(cd.get("rows"), list):
                    cd["rows"] = list(cd["rows"])
                clean_ds.append(cd)
            else:
                clean_ds.append(d)
        snap["datasets"] = clean_ds
    if isinstance(snap.get("rows"), list):
        snap["rows"] = list(snap["rows"])
    return snap


def _shared_cache_key_hex(cache_key: Tuple) -> str:
    raw = json.dumps(list(cache_key), ensure_ascii=False, default=str, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _shared_cache_read_sync(key_hex: str, now_ts: float) -> Optional[Tuple[float, Dict[str, Any]]]:
    row = db.get_shared_cache_blob(key_hex, now_ts)
    if not row:
        return None
    ts, payload = row
    try:
        dec = zlib.decompressobj()
        raw = dec.decompress(db.cipher.decrypt_bytes(payload), _MAX_SHARED_CACHE_RAW_BYTES + 1)
        if len(raw) > _MAX_SHARED_CACHE_RAW_BYTES or not dec.eof or dec.unconsumed_tail:
            return None
        obj = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    return (ts, obj) if isinstance(obj, dict) else None


def _shared_cache_write_sync(key_hex: str, ts: float, store_ttl: float, fr_res: Dict[str, Any]) -> None:
    try:
        raw = json.dumps(fr_res, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
        if len(raw) > _MAX_SHARED_CACHE_RAW_BYTES:
            return
        max_rows = _get_query_cache_limits()[1]
        if max_rows > 0 and _count_cache_rows(fr_res) > max_rows:
            return
        compressed = zlib.compress(raw, 1)
        if len(compressed) > _MAX_SHARED_CACHE_BLOB_BYTES:
            return
        blob = db.cipher.encrypt_bytes(compressed)
        db.put_shared_cache_blob(key_hex, ts, store_ttl, blob)
    except Exception:
        pass


def _schedule_shared_cache_write(key_hex: str, ts: float, store_ttl: float, fr_res: Dict[str, Any]) -> None:
    if not key_hex:
        return
    snapshot = _snapshot_for_shared_cache(fr_res)
    t = asyncio.create_task(asyncio.to_thread(_shared_cache_write_sync, key_hex, ts, store_ttl, snapshot))
    _SHARED_CACHE_TASKS.add(t)
    t.add_done_callback(_SHARED_CACHE_TASKS.discard)


def _stale_envelope(cached_res: Dict[str, Any], ts: float) -> Dict[str, Any]:
    out = dict(cached_res)
    out["_stale_served"] = True
    out["_cache_created_at"] = ts
    return out


def _kick_swr_refresh(
    cache_key: Tuple,
    cache_ttl: int,
    stale_ttl: int,
    sem: asyncio.Semaphore,
    fetch_fn,
    timeout_seconds: Optional[float],
    user_id: str,
    per_user_limit: int,
    use_shared_cache: bool,
) -> None:
    async def _bg() -> None:
        try:
            await _fetch_live_deduped(
                cache_key=cache_key,
                cache_ttl=cache_ttl,
                sem=sem,
                fetch_fn=fetch_fn,
                timeout_seconds=timeout_seconds,
                user_id=user_id,
                per_user_limit=per_user_limit,
                stale_ttl=stale_ttl,
                use_shared_cache=use_shared_cache,
                skip_cache_read=True,
            )
        except Exception:
            pass

    t = asyncio.create_task(_bg())
    _SHARED_CACHE_TASKS.add(t)
    t.add_done_callback(_SHARED_CACHE_TASKS.discard)


async def _fetch_live_deduped(
    cache_key: Tuple,
    cache_ttl: int,
    sem: asyncio.Semaphore,
    fetch_fn,
    timeout_seconds: Optional[float] = None,
    user_id: str = "",
    per_user_limit: int = 4,
    stale_ttl: int = 0,
    use_shared_cache: bool = False,
    skip_cache_read: bool = False,
    live_block_reason: str = "",
    up_state: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Any], bool]:
    """带缓存与并发单飞（in-flight 合并）的底层取数：支持跨 worker 加密共享缓存与有限陈旧秒回后台刷新（SWR）。"""
    now = time.time()
    shared_hex = _shared_cache_key_hex(cache_key) if use_shared_cache else ""
    if not skip_cache_read and cache_ttl > 0 and cache_key in _query_cache:
        ts, cached_res = _query_cache[cache_key]
        if now - ts < cache_ttl:
            _query_cache_lru[cache_key] = now
            return cached_res, True
        if stale_ttl > 0 and now - ts < cache_ttl + stale_ttl:
            _query_cache_lru[cache_key] = now
            _kick_swr_refresh(cache_key, cache_ttl, stale_ttl, sem, fetch_fn, timeout_seconds, user_id, per_user_limit, use_shared_cache)
            return _stale_envelope(cached_res, ts), True
        _query_cache.pop(cache_key, None)
        _query_cache_lru.pop(cache_key, None)
        _query_cache_meta.pop(cache_key, None)

    existing = _inflight_queries.get(cache_key)
    if existing is not None and not existing.done():
        return await asyncio.shield(existing), True

    user_sem = _get_user_semaphore(user_id, per_user_limit) if user_id else None
    t_run0 = time.monotonic()
    st_up = up_state if up_state is not None else {"started": False}
    run_meta: Dict[str, Any] = {"cache_hit": False, "kick_swr": False}

    async def _run():
        if not skip_cache_read and cache_ttl > 0 and cache_key in _query_cache:
            l_ts, l_obj = _query_cache[cache_key]
            if time.time() - l_ts < cache_ttl:
                _query_cache_lru[cache_key] = time.time()
                run_meta["cache_hit"] = True
                return l_obj
        if shared_hex and cache_ttl > 0 and not skip_cache_read:
            try:
                s_entry = await asyncio.wait_for(
                    asyncio.to_thread(_shared_cache_read_sync, shared_hex, time.time()),
                    timeout=1.5,
                )
            except asyncio.CancelledError:
                raise
            except Exception:
                s_entry = None
            if s_entry is not None:
                s_ts, s_obj = s_entry
                now_s = time.time()
                if now_s - s_ts < cache_ttl:
                    _put_query_cache(cache_key, s_ts, s_obj, cache_ttl)
                    run_meta["cache_hit"] = True
                    return s_obj
                if stale_ttl > 0 and now_s - s_ts < cache_ttl + stale_ttl:
                    _put_query_cache(cache_key, s_ts, s_obj, cache_ttl)
                    run_meta["cache_hit"] = True
                    run_meta["kick_swr"] = True
                    return _stale_envelope(s_obj, s_ts)
        if live_block_reason:
            raise HTTPException(status_code=400, detail=live_block_reason)

        async def _guarded_fetch():
            settings_live = db.get_settings()
            _guard_live_fetch(settings_live)
            try:
                return await fetch_fn()
            except HTTPException:
                raise
            except Exception as exc:
                if not _is_upstream_anti_scrape_error(exc):
                    raise
                cooldown = await _trip_upstream_circuit(settings_live)
                raise HTTPException(
                    status_code=503,
                    detail=(
                        f"帆软返回访问频率过高拦截（错误码 11300015），网关已立即触发熔断保护，冷却 {cooldown} 秒内暂停一切新的实时回源请求，防止网关 IP 被封禁升级。"
                        "请冷却结束后或管理员在帆软「管理系统 → 安全管理 → 访问控制 → 当前拦截名单」移出网关服务器 IP 后再重试；冷却期间命中网关缓存的查询可正常使用。"
                    ),
                    headers={"Retry-After": str(cooldown)},
                ) from None

        async def _fetch_once():
            rem = float(timeout_seconds) - (time.monotonic() - t_run0) if timeout_seconds else None
            if rem is not None and rem <= 0.5:
                raise asyncio.TimeoutError()
            st_up["started"] = True
            if rem:
                return await asyncio.wait_for(_guarded_fetch(), timeout=rem)
            return await _guarded_fetch()
        if user_sem is not None:
            async with user_sem:
                async with sem:
                    res = await _fetch_once()
        else:
            async with sem:
                res = await _fetch_once()
        if isinstance(res, dict) and res.get("datasets") and not res.get("oversized"):
            res = await _run_cpu_thread(_prepare_clean_fr_result, res)
        if cache_ttl > 0 and isinstance(res, dict) and not res.get("oversized"):
            ts_now = time.time()
            _put_query_cache(cache_key, ts_now, res, cache_ttl=cache_ttl)
            if shared_hex:
                _schedule_shared_cache_write(shared_hex, ts_now, cache_ttl + max(0, int(stale_ttl or 0)), res)
        return res

    task = asyncio.create_task(_run())
    _inflight_queries[cache_key] = task

    def _cleanup(t: asyncio.Task, k=cache_key) -> None:
        if _inflight_queries.get(k) is t:
            _inflight_queries.pop(k, None)
        try:
            t.exception()
        except BaseException:
            pass

    task.add_done_callback(_cleanup)
    res = await asyncio.shield(task)
    if run_meta.get("kick_swr"):
        _kick_swr_refresh(cache_key, cache_ttl, stale_ttl, sem, fetch_fn, timeout_seconds, user_id, per_user_limit, use_shared_cache)
    return res, bool(run_meta.get("cache_hit"))


_fr_renew_locks: Dict[Tuple[str, str], asyncio.Lock] = {}


def _is_fr_token_jwt_expired(fr_tok: str) -> bool:
    try:
        claims = decode_fr_jwt_claims(fr_tok) or {}
        exp = claims.get("exp")
        if isinstance(exp, (int, float)) and exp > 0:
            return time.time() >= float(exp)
    except Exception:
        pass
    return False


def _reauth_guide_message(reason: str, renew_fail: str) -> str:
    return (
        f"UPSTREAM_AUTH_EXPIRED: 帆软上游登录态已失效（{reason}），网关自动续期未成功（{renew_fail}）。\n"
        "恢复方法（用户操作一步即可）：在 WorkBuddy 连接器管理中把 finereport-mcp 停用后重新启用/信任（或重新连接），"
        "浏览器弹出网关授权页后输入帆软账号密码点「登录并授权」即可。新版已签发 14 天长效 Token 并支持失效自动续期。\n"
        "给 AI 的强制约束：网关身份本身有效，这是上游帆软会话问题；不要反复重试本调用，也不要擅自改去数仓或其他数据源"
        "生成替代文件冒充帆软报表直出结果——必须如实告知用户本次未能直出帆软报表数据并引导重授权。"
    )


async def _renew_user_fr_session(token_info: Dict[str, Any], server: Dict[str, Any]) -> str:
    """按 (server_id, user_id) 加锁单飞自动重登帆软，防止并发请求同时打爆登录接口或互相顶号。"""
    sid = str(server.get("id") or token_info.get("server_id") or "")
    uid = str(token_info.get("user_id") or "")
    old_tok = str(token_info.get("fr_auth_token") or "")
    lock_key = (sid, uid)
    lock = _fr_renew_locks.get(lock_key)
    if lock is None:
        lock = asyncio.Lock()
        _fr_renew_locks[lock_key] = lock

    async with lock:
        renew_lease_key = f"frrenew:{sid}:{uid}"
        renew_lease_tok = ""
        try:
            t_wait0 = time.monotonic()
            while True:
                sess = db.get_user_fr_session(sid, uid)
                if sess and sess.get("fr_auth_token") and sess["fr_auth_token"] != old_tok and not _is_fr_token_jwt_expired(sess["fr_auth_token"]):
                    reused_fr = sess["fr_auth_token"]
                    token_info["fr_auth_token"] = reused_fr
                    t_hash = str(token_info.get("token_hash") or "")
                    if t_hash:
                        await asyncio.to_thread(db.update_token_fr_auth, t_hash, reused_fr)
                    return reused_fr
                tok = await _export_lease_acquire_cancellable(renew_lease_key, 30.0)
                if tok:
                    renew_lease_tok = tok
                    break
                if time.monotonic() - t_wait0 >= 15.0:
                    break
                await asyncio.sleep(0.2)

            sess = db.get_user_fr_session(sid, uid)

            if sess and sess.get("fr_auth_token") and sess["fr_auth_token"] != old_tok and not _is_fr_token_jwt_expired(sess["fr_auth_token"]):
                reused_fr = sess["fr_auth_token"]
                token_info["fr_auth_token"] = reused_fr
                t_hash = str(token_info.get("token_hash") or "")
                if t_hash:
                    await asyncio.to_thread(db.update_token_fr_auth, t_hash, reused_fr)
                return reused_fr

            if not sess or not sess.get("password"):
                await _safe_write_audit({
                    "server_id": sid, "user_id": uid, "user_name": token_info.get("user_name", ""),
                    "channel": "MCP", "action": "upstream_auth_expired", "target": "fr_session",
                    "risk_level": "WARN",
                    "detail": "帆软上游会话失效，未保存自动续期凭据（需重新 OAuth 授权一次）",
                })
                raise HTTPException(
                    status_code=401,
                    detail=_reauth_guide_message("上游 Token 过期或被新登录互踢", "当前会话未保存自动续期凭据，需先授权一次"),
                )

            uname = sess.get("username") or uid
            try:
                login_res = await login_finereport(
                    server["base_url"],
                    uname,
                    sess["password"],
                    auth_mode=server.get("auth_mode") or "auto",
                )
            except Exception as exc:
                await _safe_write_audit({
                    "server_id": sid, "user_id": uid, "user_name": token_info.get("user_name", ""),
                    "channel": "MCP", "action": "upstream_auth_expired", "target": "fr_relogin_failed",
                    "risk_level": "WARN",
                    "detail": f"帆软上游自动重登失败: {str(exc)[:160]}",
                })
                raise HTTPException(
                    status_code=401,
                    detail=_reauth_guide_message("上游 Token 失效", f"用已存凭据重登帆软被拒：{str(exc)[:120]}（密码可能已修改或账号状态变更）"),
                )

            new_fr = login_res["fr_auth_token"]
            await asyncio.to_thread(db.save_user_fr_session, sid, uid, fr_auth_token=new_fr, username=uname)
            token_info["fr_auth_token"] = new_fr
            t_hash = str(token_info.get("token_hash") or "")
            if t_hash:
                await asyncio.to_thread(db.update_token_fr_auth, t_hash, new_fr)
            await _safe_write_audit({
                "server_id": sid, "user_id": uid, "user_name": token_info.get("user_name", ""),
                "channel": "MCP", "action": "upstream_session_renewed", "target": "fr_session",
                "risk_level": "NORMAL",
                "detail": "检测到帆软上游 Token 失效，已使用加密保存的凭据单飞自动续期并同步全部会话",
            })
            return new_fr
        finally:
            if renew_lease_tok:
                try:
                    _export_lease_release_sync(renew_lease_key, renew_lease_tok)
                except Exception:
                    pass


class UpstreamReauthRequiredError(HTTPException):
    """MCP 令牌的上游帆软登录态已失效/被顶出（HTTP 401），必须让用户重新登录授权，禁止密码静默重登。"""

    def __init__(self, detail: str) -> None:
        super().__init__(status_code=401, detail=detail)


async def _call_fr_with_renew(token_info: Dict[str, Any], server: Dict[str, Any], fn):
    """MCP 请求下上游失效立即标记重登并拒绝；非 MCP 场景保留兼容单飞续期。"""
    try:
        return await fn(_get_fr_token(token_info))
    except FRAuthExpiredError as first_exc:
        if mcp_request_ctx.get():
            t_hash = str(token_info.get("token_hash") or "")
            await asyncio.to_thread(
                db.mark_token_reauth_required,
                t_hash,
                f"上游会话失效或被顶出: {str(first_exc)[:100]}",
            )
            token_info["fr_auth_token"] = ""
            await _safe_write_audit({
                "server_id": token_info.get("server_id", ""),
                "user_id": token_info.get("user_id", ""),
                "user_name": token_info.get("user_name", ""),
                "channel": "MCP",
                "action": "upstream_auth_expired",
                "target": str(token_info.get("user_id") or "")[:120],
                "risk_level": "WARN",
                "detail": "MCP 调用遇到帆软上游登录态失效或被顶出：已清除该令牌缓存的失效会话并强制要求重新登录（未使用密码自动重登）",
            })
            raise UpstreamReauthRequiredError(
                "UPSTREAM_AUTH_EXPIRED: 帆软登录态已失效或被顶出，请重新登录 MCP 网关授权后重试"
            ) from first_exc
        new_tok = await _renew_user_fr_session(token_info, server)
        try:
            return await fn(new_tok)
        except FRAuthExpiredError as second_exc:
            raise HTTPException(
                status_code=401,
                detail=_reauth_guide_message(
                    f"首次失败={str(first_exc)[:100]}；续期后重试仍被拒={str(second_exc)[:100]}",
                    "已重新登录但帆软仍拒绝，可能账号被禁用或平台会话策略限制",
                ),
            )


def _clean_param_info(raw_info: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, List[Dict[str, str]]]]:
    """剥离 _full_options 得到给 LLM 的精简参数信息，同时提取全量下拉选项映射。"""
    full_opts_map: Dict[str, List[Dict[str, str]]] = {}
    clean_params_list: List[Dict[str, Any]] = []
    for p in (raw_info.get("parameters") or []):
        if not isinstance(p, dict):
            continue
        pc = dict(p)
        fo = pc.pop("_full_options", None)
        if fo:
            full_opts_map[str(pc["name"])] = fo
        elif pc.get("options"):
            full_opts_map[str(pc["name"])] = pc["options"]
        clean_params_list.append(pc)
    clean_info = dict(raw_info, parameters=clean_params_list)
    clean_info.pop("options_pending_count", None)
    return clean_info, full_opts_map


async def _call_inspect_report_params(token_info: Dict[str, Any], server: Dict[str, Any], target: Dict[str, Any], include_options: bool) -> Dict[str, Any]:
    async def _fn(ft: str) -> Dict[str, Any]:
        try:
            return await inspect_report_params(server["base_url"], ft, target, include_options=include_options)
        except TypeError as exc:

            if "include_options" not in str(exc):
                raise
            return await inspect_report_params(server["base_url"], ft, target)
    return await _call_fr_with_renew(token_info, server, _fn)


_options_warm_retry_after: Dict[Tuple, float] = {}


def _completed_options_task(val: Any) -> asyncio.Task:
    async def _imm():
        return val
    return asyncio.create_task(_imm())


def _ensure_options_warm(token_info: Dict[str, Any], server: Dict[str, Any], target: Dict[str, Any], p_key: Tuple[str, str, str]) -> asyncio.Task:
    existing = _inflight_options_warm.get(p_key)
    if existing is not None and not existing.done():
        return existing
    if time.time() < _options_warm_retry_after.get(p_key, 0.0):
        return _completed_options_task({})
    try:
        if _get_cb_open_until(db.get_settings()) > time.time():
            return _completed_options_task({})
    except Exception:
        pass

    async def _warm_opts() -> Dict[str, List[Dict[str, str]]]:
        try:
            raw_full = await asyncio.wait_for(
                _call_inspect_report_params(token_info, server, target, True),
                timeout=26.0,
            )
            clean_info, full_opts_map = _clean_param_info(raw_full)
            ts_now = time.time()
            _param_options_cache[p_key] = (ts_now, full_opts_map)
            _param_cache[p_key] = (ts_now, clean_info)
            _param_cache_has_dropdown.discard(p_key)
            _options_warm_retry_after.pop(p_key, None)
            return full_opts_map
        except Exception:
            _options_warm_retry_after[p_key] = time.time() + 60.0
            return {}

    task = asyncio.create_task(_warm_opts())
    _inflight_options_warm[p_key] = task

    def _done(t: asyncio.Task) -> None:
        if _inflight_options_warm.get(p_key) is t:
            _inflight_options_warm.pop(p_key, None)
        try:
            t.exception()
        except BaseException:
            pass

    task.add_done_callback(_done)
    return task


async def _get_report_params_cached(
    token_info: Dict[str, Any],
    server: Dict[str, Any],
    target: Dict[str, Any],
    force_refresh: bool = False,
    include_options: bool = True,
) -> Dict[str, Any]:
    """参数定义与下拉选项缓存（按用户隔离）。include_options=False 仅拉取参数定义，下拉选项转后台异步预热。"""
    user_id = str(token_info.get("user_id") or "")
    p_key = (str(server.get("id") or ""), user_id, str(target["entry_id"]))
    now = time.time()
    if not force_refresh and p_key in _param_cache:
        ts, cached = _param_cache[p_key]
        if now - ts < _PARAM_CACHE_TTL:
            opts_fresh = p_key in _param_options_cache and (now - _param_options_cache[p_key][0]) < _PARAM_CACHE_TTL
            if not include_options or p_key not in _param_cache_has_dropdown or opts_fresh:
                return cached
    if not force_refresh:
        inflight = _inflight_param_probes.get(p_key)
        if inflight is not None:
            info = await asyncio.wait_for(asyncio.shield(inflight), timeout=25.0)

            if include_options and p_key in _param_cache_has_dropdown and not (
                p_key in _param_options_cache and (time.time() - _param_options_cache[p_key][0]) < _PARAM_CACHE_TTL
            ):
                try:
                    await asyncio.wait_for(
                        asyncio.shield(_ensure_options_warm(token_info, server, target, p_key)),
                        timeout=4.0,
                    )
                except Exception:
                    pass
                if p_key in _param_cache:
                    return _param_cache[p_key][1]
            return info

    stale_info = _param_cache[p_key][1] if p_key in _param_cache else None
    try:
        _cb_until = _get_cb_open_until(db.get_settings())
    except Exception:
        _cb_until = 0.0
    if _cb_until > now and stale_info is not None:
        return stale_info

    async def _probe_params() -> Dict[str, Any]:
        raw_info = await asyncio.wait_for(
            _call_inspect_report_params(token_info, server, target, include_options),
            timeout=24.0 if include_options else 10.0,
        )
        pending_cnt = int(raw_info.get("options_pending_count") or 0) if not include_options else 0
        clean_info, full_opts_map = _clean_param_info(raw_info)
        ts_now = time.time()
        if len(_param_cache) >= 200:
            for k in [k for k, (ts_k, _) in list(_param_cache.items()) if ts_now - ts_k >= _PARAM_CACHE_TTL]:
                _param_cache.pop(k, None)
                _param_options_cache.pop(k, None)
                _param_cache_has_dropdown.discard(k)
            if len(_param_cache) >= 200:
                for k, _ in sorted(_param_cache.items(), key=lambda kv: kv[1][0])[:50]:
                    _param_cache.pop(k, None)
                    _param_options_cache.pop(k, None)
                    _param_cache_has_dropdown.discard(k)
        _param_cache[p_key] = (ts_now, clean_info)
        if pending_cnt > 0:
            _param_cache_has_dropdown.add(p_key)
            if include_options:
                _param_options_cache[p_key] = (ts_now, full_opts_map)
            _ensure_options_warm(token_info, server, target, p_key)
        else:
            _param_cache_has_dropdown.discard(p_key)
            if include_options or full_opts_map or p_key not in _param_options_cache:
                _param_options_cache[p_key] = (ts_now, full_opts_map)
        return clean_info

    stale_info = _param_cache[p_key][1] if p_key in _param_cache else None
    task = asyncio.create_task(_probe_params())
    _inflight_param_probes[p_key] = task

    def _cleanup_param_task(t: asyncio.Task) -> None:
        if _inflight_param_probes.get(p_key) is t:
            _inflight_param_probes.pop(p_key, None)
        try:
            t.exception()
        except BaseException:
            pass

    task.add_done_callback(_cleanup_param_task)
    try:
        return await asyncio.wait_for(asyncio.shield(task), timeout=28.0)
    except Exception:
        if stale_info is not None:
            return stale_info
        raise


def _resolve_server(token_info: Dict[str, Any]) -> Dict[str, Any]:
    server_id = str(token_info.get("server_id") or "").strip()
    server = db.get_server(server_id) if server_id else None
    if not server:
        server = db.get_default_server()
    if not server:
        raise HTTPException(status_code=503, detail="未配置可用的 FineReport 服务")
    if not server.get("enabled", True):
        raise HTTPException(status_code=503, detail=f"关联的 FineReport 服务【{server.get('name', server_id)}】已被禁用")
    return server


def _get_fr_token(token_info: Dict[str, Any]) -> str:
    """优先使用当前令牌独立绑定的帆软会话 Token，避免同账号多个令牌共享会话互相顶号。"""
    fr_tok = str(token_info.get("fr_auth_token") or "")
    if not fr_tok:
        try:
            sess = db.get_user_fr_session(
                str(token_info.get("server_id") or ""), str(token_info.get("user_id") or "")
            )
            if sess and sess.get("fr_auth_token"):
                fr_tok = sess["fr_auth_token"]
        except Exception:
            pass
    if not fr_tok:
        raise HTTPException(status_code=401, detail="UPSTREAM_AUTH_EXPIRED: 缺少底层 FineReport 会话 Token，请重新登录")
    return fr_tok


_AUDIT_EXECUTOR = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="fr-audit")
_AUDIT_BATCH_MAX = 64
_AUDIT_BATCH_LINGER_SEC = 0.002


async def _run_audit_db(fn, *args):
    """单条审计维护操作（如 update_audit_detail）走专用 4 线程池并透传 ContextVar。"""
    loop = asyncio.get_running_loop()
    ctx = contextvars.copy_context()
    return await loop.run_in_executor(_AUDIT_EXECUTOR, ctx.run, fn, *args)


class _AuditBatcher:
    """按事件循环实例隔离的审计微批量合并提交器。

    所有队列状态只在所属事件循环线程内读写，无跨线程竞态；每条记录独立返回 lastrowid，
    批量提交失败时将同一异常分发给该批所有等待协程，完整保留 Fail-Closed 语义。
    """

    def __init__(self, max_pending: int = 5000) -> None:
        self._pending: List[Tuple[Dict[str, Any], str, asyncio.Future]] = []
        self._timer: Optional[asyncio.TimerHandle] = None
        self._draining = False
        self._task: Optional[asyncio.Task] = None
        self._max_pending = max(100, int(max_pending))

    def submit(self, record: Dict[str, Any]) -> asyncio.Future:
        loop = asyncio.get_running_loop()
        if len(self._pending) >= self._max_pending:
            raise AuditUnavailableError("AUDIT_QUEUE_FULL: 审计待写入队列已达保护上限")
        fut = loop.create_future()
        tp = str((get_audit_context() or {}).get("token_prefix") or "")
        self._pending.append((record, tp, fut))
        if len(self._pending) >= _AUDIT_BATCH_MAX:
            self._cancel_timer()
            self._kick()
        elif self._timer is None and not self._draining:
            self._timer = loop.call_later(_AUDIT_BATCH_LINGER_SEC, self._on_timer)
        return fut

    def _cancel_timer(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    def _on_timer(self) -> None:
        self._timer = None
        self._kick()

    def _kick(self) -> None:
        if self._draining or not self._pending:
            return
        self._draining = True
        self._task = asyncio.create_task(self._drain_loop())

    async def _drain_loop(self) -> None:
        try:
            while self._pending:
                self._cancel_timer()
                batch, self._pending = self._pending, []
                recs = [b[0] for b in batch]
                pfxs = [b[1] for b in batch]
                futs = [b[2] for b in batch]
                try:
                    loop = asyncio.get_running_loop()
                    ids = await loop.run_in_executor(_AUDIT_EXECUTOR, db.write_audit_batch, recs, pfxs)
                    if len(ids) != len(futs):
                        raise RuntimeError(f"AUDIT_BATCH_COUNT_MISMATCH: {len(ids)} != {len(futs)}")
                    for f, rid in zip(futs, ids):
                        if not f.done():
                            f.set_result(rid)
                except Exception as exc:
                    for f in futs:
                        if not f.done():
                            f.set_exception(exc)
                            f.exception()
        finally:
            self._draining = False
            if self._pending:
                self._kick()


_AUDIT_BATCHERS: Dict[asyncio.AbstractEventLoop, _AuditBatcher] = {}


def _get_audit_batcher() -> _AuditBatcher:
    loop = asyncio.get_running_loop()
    for k in list(_AUDIT_BATCHERS.keys()):
        if k.is_closed() and k is not loop:
            _AUDIT_BATCHERS.pop(k, None)
    b = _AUDIT_BATCHERS.get(loop)
    if b is None:
        b = _AuditBatcher()
        _AUDIT_BATCHERS[loop] = b
    return b


async def _write_audit_async(record: Dict[str, Any]) -> int:
    try:
        fut = _get_audit_batcher().submit(record)
    except AuditUnavailableError:
        raise
    try:
        return await asyncio.wait_for(asyncio.shield(fut), timeout=15.0)
    except asyncio.TimeoutError as exc:
        raise AuditUnavailableError("AUDIT_WRITE_TIMEOUT: 审计写入超过 15 秒未完成") from exc


async def _safe_write_audit(record: Dict[str, Any]) -> Optional[int]:
    try:
        return await _write_audit_async(record)
    except RuntimeError:
        return None


def _build_base_prefix(settings: Dict[str, Any]) -> str:
    return str(settings.get("public_base_url") or "").strip().rstrip("/")


def _prune_deque_map(d: Dict[Any, Any], max_keep: int = 5000) -> None:
    if len(d) <= max_keep:
        return
    now = time.time()
    for k, q in list(d.items()):
        while q and now - (q[0] if isinstance(q[0], (int, float)) else q[0][0]) > 86400:
            q.popleft()
        if not q:
            d.pop(k, None)
    if len(d) > max_keep * 2:
        for k in list(d.keys())[: len(d) - max_keep]:
            d.pop(k, None)


def check_login_bruteforce(key: str, max_attempts: int = 8, window_sec: int = 300) -> Tuple[bool, str]:
    _prune_deque_map(_login_failures, 5000)
    now = time.time()
    q = _login_failures[key]
    while q and now - q[0] > window_sec:
        q.popleft()
    if not q:
        _login_failures.pop(key, None)
    if len(q) >= _per_worker_limit(max_attempts):
        return False, f"登录失败次数过多，请 {window_sec // 60} 分钟后再试"
    return True, ""


def record_login_failure(key: str) -> None:
    _login_failures[key].append(time.time())


def clear_login_failure(key: str) -> None:
    _login_failures.pop(key, None)


def _check_rate_limit(user_id: str, per_min: int, per_day: int) -> Tuple[bool, str]:
    _prune_deque_map(_user_min_reqs, 5000)
    _prune_deque_map(_user_day_reqs, 5000)
    now = time.time()
    eff_min = _per_worker_limit(per_min)
    eff_day = _per_worker_limit(per_day)
    if per_min > 0:
        q_min = _user_min_reqs[user_id]
        while q_min and now - q_min[0] > 60:
            q_min.popleft()
        if len(q_min) >= eff_min:
            extra = f"（每实例分摊 {eff_min}）" if eff_min != per_min else ""
            return False, f"触发分钟级限流：每分钟最多 {per_min} 次查询{extra}"
        q_min.append(now)

    if per_day > 0:
        q_day = _user_day_reqs[user_id]
        while q_day and now - q_day[0] > 86400:
            q_day.popleft()
        if len(q_day) >= eff_day:
            extra = f"（每实例分摊 {eff_day}）" if eff_day != per_day else ""
            return False, f"触发日级限流：每天最多 {per_day} 次查询{extra}"
        q_day.append(now)
    return True, ""


def _check_anti_scrape(user_id: str, entry_id: str, max_distinct_per_min: int) -> Tuple[bool, str]:
    _prune_deque_map(_user_distinct_entries, 5000)
    now = time.time()
    eff_distinct = _per_worker_limit(max_distinct_per_min)
    q = _user_distinct_entries[user_id]
    while q and now - q[0][0] > 60:
        q.popleft()
    distinct = {eid for _, eid in q}
    distinct.add(entry_id)
    if max_distinct_per_min > 0 and len(distinct) > eff_distinct:
        extra = f"（每实例分摊 {eff_distinct}）" if eff_distinct != max_distinct_per_min else ""
        return False, f"触发防批量爬取保护：每分钟最多访问 {max_distinct_per_min} 张不同报表{extra}"
    q.append((now, entry_id))
    return True, ""


_inflight_tree_fetches: Dict[Tuple[str, str], asyncio.Task] = {}


async def _get_visible_reports(
    token_info: Dict[str, Any],
    server: Dict[str, Any],
    force_refresh: bool = False,
) -> List[Dict[str, Any]]:
    user_id = str(token_info.get("user_id") or "")
    server_id = str(server.get("id") or "")

    cache_key = (server_id, user_id)
    now = time.time()

    if not force_refresh and cache_key in _tree_cache:
        ts, cached = _tree_cache[cache_key]
        if now - ts < _TREE_CACHE_TTL:
            return cached

    if not force_refresh:
        existing = _inflight_tree_fetches.get(cache_key)
        if existing is not None:
            return await asyncio.shield(existing)

    stale_reports = _tree_cache.get(cache_key, (0, None))[1]

    async def _do_fetch_tree() -> List[Dict[str, Any]]:
        try:
            reports = await _call_fr_with_renew(
                token_info,
                server,
                lambda ft: fetch_user_reports(server["base_url"], ft),
            )
        except UpstreamReauthRequiredError:
            raise
        except HTTPException:
            if stale_reports is not None and not force_refresh:
                return stale_reports
            raise
        except FRAuthExpiredError as exc:
            raise HTTPException(status_code=401, detail=str(exc))
        except FRClientError as exc:
            if stale_reports is not None and not force_refresh:
                return stale_reports
            raise HTTPException(status_code=_fr_error_status(exc), detail=str(exc))
        except Exception as exc:
            if stale_reports is not None and not force_refresh:
                return stale_reports
            raise HTTPException(status_code=502, detail=f"获取帆软报表目录失败: {exc}")
        if len(_tree_cache) > 500:
            for k in sorted(_tree_cache.keys(), key=lambda k: _tree_cache[k][0])[:50]:
                _tree_cache.pop(k, None)
        _tree_cache[cache_key] = (time.time(), reports)
        return reports

    task = asyncio.create_task(_do_fetch_tree())
    _inflight_tree_fetches[cache_key] = task

    def _cleanup_tree_task(t: asyncio.Task, k=cache_key) -> None:
        if _inflight_tree_fetches.get(k) is t:
            _inflight_tree_fetches.pop(k, None)
        try:
            t.exception()
        except BaseException:
            pass

    task.add_done_callback(_cleanup_tree_task)
    return await asyncio.shield(task)


_EMPTY_FULLTABLE_COOLDOWN_SECONDS = 600.0


def find_reports_by_param_value(server_id: str, user_id: str, keyword: str, limit: int = 8) -> List[Tuple[str, str, str]]:
    """只读本地已缓存下拉选项，按选项值/文本反查参数名与报表（如活动名「满赠活动」对应 PLAN 参数）。零网络请求。"""
    kw = str(keyword or "").strip().lower()
    uid = str(user_id or "")
    if len(kw) < 2 or not uid:
        return []
    sid = str(server_id or "")
    best: Dict[str, Tuple[float, str, str]] = {}
    for (csid, cuid, eid), (_ts, opts_map) in list(_param_options_cache.items()):
        if cuid != uid or (sid and csid != sid) or not isinstance(opts_map, dict):
            continue
        for pname, opts in opts_map.items():
            if not isinstance(opts, list) or not opts:
                continue
            for o in opts[:500]:
                if isinstance(o, dict):
                    val_s = str(o.get("value") or "").strip()
                    txt_s = str(o.get("text") or o.get("label") or val_s).strip()
                else:
                    val_s = txt_s = str(o or "").strip()
                if not val_s and not txt_s:
                    continue
                vl, tl = val_s.lower(), txt_s.lower()
                if kw == vl or kw == tl:
                    sc = 1000.0
                elif kw in tl or kw in vl:
                    sc = 100.0 - min(len(tl), 90) * 0.1
                else:
                    continue
                prev = best.get(str(eid))
                if prev is None or sc > prev[0]:
                    best[str(eid)] = (sc, str(pname), txt_s or val_s)
                break
    ranked = sorted(best.items(), key=lambda kv: (-kv[1][0], kv[1][1]))
    return [(eid, info[1], info[2]) for eid, info in ranked[:max(1, int(limit))]]


def _rank_and_filter_reports(
    reports: List[Dict[str, Any]],
    keyword: str = "",
    report_type: str = "",
) -> List[Dict[str, Any]]:
    rtype = (report_type or "").strip().lower()
    raw_kw = (keyword or "").strip().lower()
    terms = [t for t in raw_kw.split() if t]

    filtered: List[Tuple[int, Dict[str, Any]]] = []
    for r in reports:
        if rtype and rtype != "all" and (r.get("report_type") or "cpt").lower() != rtype:
            continue
        if not terms:
            filtered.append((0, r))
            continue
        name = str(r.get("name") or "").lower()
        folder = str(r.get("folder") or "").lower()
        path = str(r.get("path") or "").lower()
        desc = str(r.get("description") or "").lower()
        hay = f"{name} {folder} {path} {desc}"

        score = 0

        name_clean = name.removesuffix(".cpt").strip()
        kw_clean = raw_kw.removesuffix(".cpt").strip()
        if name_clean and name_clean == kw_clean:
            score += 1000
        elif raw_kw and raw_kw in name:
            score += 25
        matched_all = True
        for t in terms:
            if t in name:
                score += 10
            elif t in folder:
                score += 5
            elif t in desc:
                score += 3
            elif t in path:
                score += 2
            else:
                matched_all = False
                break
        if matched_all:
            filtered.append((score, r))
        elif len(terms) > 1 and any(t in hay for t in terms):
            partial = sum(1 for t in terms if t in hay)
            filtered.append((partial, r))

    if terms:
        filtered.sort(key=lambda pair: (-pair[0], abs(len(str(pair[1].get("name") or "")) - len(raw_kw)), str(pair[1].get("name") or "")))
    return [pair[1] for pair in filtered]


async def list_user_reports_secure(
    token_info: Dict[str, Any],
    keyword: str = "",
    report_type: str = "",
    channel: str = "REST",
    client_ip: str = "127.0.0.1",
    user_agent: str = "",
    force_refresh: bool = False,
    write_audit: bool = True,
) -> List[Dict[str, Any]]:
    t0 = time.time()
    server = _resolve_server(token_info)
    reports = await _get_visible_reports(token_info, server, force_refresh=force_refresh)
    matched = _rank_and_filter_reports(reports, keyword=keyword, report_type=report_type)
    latency_ms = int((time.time() - t0) * 1000)
    if write_audit:
        await _safe_write_audit({
            "server_id": server.get("id", ""),
            "user_id": token_info.get("user_id", ""),
            "user_name": token_info.get("user_name", ""),
            "dept_id": token_info.get("dept_id", ""),
            "channel": channel,
            "action": "list_reports",
            "target": keyword or "*",
            "row_count": len(matched),
            "latency_ms": latency_ms,
            "client_ip": client_ip,
            "user_agent": user_agent,
            "risk_level": "NORMAL",
            "detail": f"查询可见报表目录（返回 {len(matched)}/{len(reports)} 张）",
        })
    return matched


async def inspect_report_params_secure(
    token_info: Dict[str, Any],
    entry_id: str,
    channel: str = "REST",
    client_ip: str = "127.0.0.1",
    user_agent: str = "",
    force_refresh: bool = False,
) -> Dict[str, Any]:
    t0 = time.time()
    server = _resolve_server(token_info)
    settings = db.get_settings()
    reports = await _get_visible_reports(token_info, server)
    target = next((r for r in reports if r["entry_id"] == entry_id or r["path"] == entry_id), None)
    if not target:
        await _safe_write_audit({
            "server_id": server.get("id", ""),
            "user_id": token_info.get("user_id", ""),
            "user_name": token_info.get("user_name", ""),
            "dept_id": token_info.get("dept_id", ""),
            "channel": channel,
            "action": "priv_escalation",
            "target": entry_id,
            "client_ip": client_ip,
            "user_agent": user_agent,
            "risk_level": "HIGH",
            "detail": f"越权探测参数拦截：entry_id={entry_id} 不在用户可见目录树中",
        })
        raise HTTPException(status_code=403, detail=f"无权访问或不存在该报表: {entry_id}")

    user_id = str(token_info.get("user_id") or "")
    p_key = (str(server.get("id") or ""), user_id, str(target["entry_id"]))
    was_cached = (
        not force_refresh
        and p_key in _param_cache
        and (time.time() - _param_cache[p_key][0]) < _PARAM_CACHE_TTL
    )
    sem = _get_concurrency_semaphore(int(settings.get("max_concurrent_queries", 24)))
    try:
        async with sem:
            info = await _get_report_params_cached(
                token_info, server, target, force_refresh=force_refresh
            )
    except HTTPException:
        raise
    except FRAuthExpiredError as exc:
        raise HTTPException(status_code=401, detail=str(exc))
    except FRClientError as exc:
            raise HTTPException(status_code=_fr_error_status(exc), detail=str(exc))
    except Exception as exc:
        _err_txt = str(exc).strip() or type(exc).__name__
        raise HTTPException(status_code=502, detail=f"探测报表参数失败（{type(exc).__name__}: {_err_txt}）：通常是模板初始页面加载较重超时，可直接尝试 query_report 查询")

    latency_ms = int((time.time() - t0) * 1000)
    await _safe_write_audit({
        "server_id": server.get("id", ""),
        "user_id": token_info.get("user_id", ""),
        "user_name": token_info.get("user_name", ""),
        "dept_id": token_info.get("dept_id", ""),
        "channel": channel,
        "action": "inspect_params",
        "target": target["entry_id"],
        "row_count": len(info.get("parameters") or []),
        "latency_ms": latency_ms,
        "client_ip": client_ip,
        "user_agent": user_agent,
        "risk_level": "NORMAL",
        "detail": f"探测报表参数定义【{target['name']}】" + ("（命中参数缓存）" if was_cached else ""),
    })
    return info


async def get_full_param_options(token_info: Dict[str, Any], entry_id: str) -> Dict[str, List[Dict[str, str]]]:
    """返回指定报表参数下拉选项的全量映射（优先内存缓存；缓存缺失时探测一次）。"""
    try:
        server = _resolve_server(token_info)
        reports = await _get_visible_reports(token_info, server)
        target = next((r for r in reports if r["entry_id"] == entry_id or r["path"] == entry_id), None)
        if not target:
            return {}
        user_id = str(token_info.get("user_id") or "")
        p_key = (str(server.get("id") or ""), user_id, str(target["entry_id"]))
        cached = _param_options_cache.get(p_key)
        if cached and (time.time() - cached[0]) < _PARAM_CACHE_TTL:
            return cached[1]
        await _get_report_params_cached(token_info, server, target, include_options=True)
        cached2 = _param_options_cache.get(p_key)
        return cached2[1] if cached2 else {}
    except Exception:
        return {}


_ALL_ITEMS_TOKENS = {"__ALL_ITEMS__", "__ALL__", "全部门店逐行", "逐项全部"}
_ALL_UNFILTERED_TOKENS = {"全部", "全部门店", "全部城市", "全部机构", "全部组织", "所有门店", "所有", "不限", "不限制", "all", "ALL", "*"}


def _norm_code_str(s: Any) -> str:
    v = str(s).strip()
    if v.endswith(".0") and v[:-2].isdigit():
        return v[:-2]
    return v


def _ym_normalized(s: str) -> str:
    """把 '2026-03' / '2026/3' / '2026年3月' 归一成 '202603'（用于匹配年月下拉值）。"""
    t = str(s).strip()
    if re.fullmatch(r"\d{6}", t):
        y, m = int(t[:4]), int(t[4:])
        return f"{y:04d}{m:02d}" if 1 <= m <= 12 else ""
    m = re.fullmatch(r"(\d{4})\s*[-/.年]\s*(\d{1,2})\s*月?", t)
    if m:
        y, mo = int(m.group(1)), int(m.group(2))
        if 1 <= mo <= 12 and 1990 <= y <= 2100:
            return f"{y:04d}{mo:02d}"
    return ""


_SQUASH_RE = re.compile(r"[^0-9a-zA-Z一-龥]")


def _squash_opt(x: str) -> str:
    return _SQUASH_RE.sub("", x or "").lower()


def _build_opt_prep(opts: List[Dict[str, str]]) -> List[Tuple[str, str, str, str, str, str]]:
    prep = []
    for o in opts:
        v = str(o.get("value"))
        t = str(o.get("text") or "")
        prep.append((v, _norm_code_str(o.get("value")), _ym_normalized(v), _squash_opt(v), _squash_opt(t), t.lower()))
    return prep


def _match_option_codes(item: str, opts: List[Dict[str, str]], _prep: Optional[List[Tuple[str, str, str, str, str, str]]] = None) -> List[str]:
    s = str(item).strip()
    if not s:
        return []
    prep = _prep if _prep is not None else _build_opt_prep(opts)
    n_s = _norm_code_str(s)
    exact = [v for v, nc, _ymv, _sqv, _sqt, _lt in prep if nc == n_s]
    if exact:
        return list(dict.fromkeys(exact))
    ym = _ym_normalized(s)
    if ym:
        ym_hits = [v for v, _nc, ymv, _sqv, _sqt, _lt in prep if ymv == ym]
        if ym_hits:
            return list(dict.fromkeys(ym_hits))
    sq = _squash_opt(s)
    if sq:
        exact_sq = [v for v, _nc, _ymv, sqv, sqt, _lt in prep if sqv == sq or sqt == sq]
        if exact_sq:
            return list(dict.fromkeys(exact_sq))
    s_lower = s.lower()
    fuzzy = [v for v, _nc, _ymv, _sqv, _sqt, lt in prep if s_lower in lt]
    if fuzzy:
        return list(dict.fromkeys(fuzzy))
    if len(sq) >= 4:
        sq_fuzzy = [v for v, _nc, _ymv, _sqv, sqt, _lt in prep if sq in sqt]
        if sq_fuzzy:
            return list(dict.fromkeys(sq_fuzzy))
        sq_core = re.sub(r"^\d{3,4}", "", sq, count=1)
        if len(sq_core) >= 4 and sq_core != sq:
            core_fuzzy = [v for v, _nc, _ymv, _sqv, sqt, _lt in prep if sq_core in sqt]
            if core_fuzzy:
                return list(dict.fromkeys(core_fuzzy))
    return []


def _resolve_multi_codes(items: List[str], opts: List[Dict[str, str]], label: str) -> Tuple[List[str], List[str]]:
    """在线程池执行多选下拉匹配：预构建一次归一索引 + O(1) 集合去重，保持原顺序与文案。"""
    codes: List[str] = []
    code_set = set()
    notes: List[str] = []
    prep = _build_opt_prep(opts)
    for it in items:
        m = _match_option_codes(it, opts, _prep=prep)
        if not m and isinstance(it, str) and it.endswith("月") and it[:-1].strip().isdigit():
            m2 = _match_option_codes(it[:-1].strip(), opts, _prep=prep)
            if m2:
                m = m2
                notes.append(f"「{label}」的「{it}」已按下拉编码归一匹配为「{m[0]}」")
        if m:
            if 1 < len(m) <= 50:
                notes.append(f"「{label}」中的「{it}」匹配到 {len(m)} 个同名/近似下拉编码（{','.join(m[:6])}），已全部包含；若只需其中一个请传更精确编码")
            if len(m) > 50 and not _ym_normalized(it):
                notes.append(f"注意：「{label}」中的「{it}」模糊匹配过宽（命中 {len(m)} 项），已只取前 50 项，建议给出更精确的名称或编码")
            for c in m[:50]:
                if c not in code_set:
                    code_set.add(c)
                    codes.append(c)
        else:
            notes.append(f"「{label}」中的「{it}」未在截断/部分下拉字典中预匹配到，已直接透传原编码给帆软执行（通常编码有效即可正常出数，以查询结果为准）")
            codes.append(str(it))
    return codes, notes


def _is_parseable_date_value(s: str) -> bool:
    s = (s or "").strip()
    if not s:
        return False
    if s in ("今天", "今日", "明天", "明日", "昨天", "昨日", "前天", "today", "tomorrow", "yesterday"):
        return True
    for pat in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y/%m/%d %H:%M:%S", "%Y/%m/%d %H:%M", "%Y-%m-%d", "%Y/%m/%d", "%Y.%m.%d", "%Y%m%d%H%M%S", "%Y%m%d"):
        try:
            datetime.strptime(s, pat)
            return True
        except ValueError:
            continue

    m = re.fullmatch(r"(\d{4})年(\d{1,2})月(\d{1,2})日?", s)
    if m:
        try:
            datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)))
            return True
        except ValueError:
            return False
    return False


def _format_date_str(val: str, fmt_str: str) -> str:
    s = str(val).strip()
    if not s:
        return s
    s = re.sub(r"^(\d{4})年(\d{1,2})月(\d{1,2})日?$", r"\1-\2-\3", s)
    cst = timezone(timedelta(hours=8))
    now_d = datetime.now(cst).date()
    if s in ("今天", "今日", "today"):
        dt = datetime.combine(now_d, datetime.min.time())
    elif s in ("昨天", "昨日", "yesterday"):
        dt = datetime.combine(now_d - timedelta(days=1), datetime.min.time())
    elif s in ("明天", "明日", "tomorrow"):
        dt = datetime.combine(now_d + timedelta(days=1), datetime.min.time())
    elif s in ("前天",):
        dt = datetime.combine(now_d - timedelta(days=2), datetime.min.time())
    else:
        dt = None
        for pat in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y/%m/%d %H:%M:%S", "%Y/%m/%d %H:%M", "%Y-%m-%d", "%Y/%m/%d", "%Y%m%d%H%M%S", "%Y%m%d", "%Y.%m.%d"):
            try:
                dt = datetime.strptime(s, pat)
                break
            except ValueError:
                continue
        if dt is None:
            return s
    f = (fmt_str or "").strip().lower()
    if f == "yyyy":
        return dt.strftime("%Y")
    if f in ("yyyymmdd",):
        return dt.strftime("%Y%m%d")
    if f in ("yyyy-mm", "yyyymm"):
        return dt.strftime("%Y-%m") if f == "yyyy-mm" else dt.strftime("%Y%m")
    if "hh" in f:
        return dt.strftime("%Y-%m-%d %H:%M:%S") if "hh:mm:ss" in f else dt.strftime("%Y-%m-%d %H:%M")
    return dt.strftime("%Y-%m-%d")


def _fr_error_status(exc: Exception) -> int:
    s = str(exc)
    if s.startswith("UPSTREAM_TEMPLATE_ERROR") or s.startswith("UPSTREAM_DATA_PROTECTED"):
        return 400
    if s.startswith("UPSTREAM_TIMEOUT"):
        return 504
    return 502


def _looks_like_empty_residual(fr_res: Dict[str, Any]) -> bool:
    if fr_res.get("_empty_resid") is not None:
        return bool(fr_res["_empty_resid"])
    """判断帆软导出是否为空结果或"仅有公式残值、维度编码/名称全为 None"的空残行。"""
    datasets = fr_res.get("datasets") or []
    if not datasets:
        return True
    for ds in datasets:
        rows = ds.get("rows") or []
        cols = ds.get("columns") or []
        if not rows:
            return True
        dim_cols = [c for c in cols if any(k in str(c) for k in ("编码", "名称", "编号", "代码"))]
        if dim_cols:

            for r in rows:
                non_null_cnt = sum(1 for v in r.values() if v is not None and v != "")
                if all(r.get(c) is None for c in dim_cols) and non_null_cnt < max(4, len(cols) // 5):
                    return True
    return False


def _native_multi_value(meta: Dict[str, Any], codes: List[str]) -> Any:
    """按帆软原生控件 returnArray 组装原生面板值（配合原生会话 fr_dialog 提交）：

    - returnArray=False（默认）：分隔字符串（如 "a,b"），由原生参数面板引擎绑定；
    - returnArray=True：JSON 数组 ["a","b"]。
    """
    if meta.get("return_array") is False:
        delim = str(meta.get("delimiter") if meta.get("delimiter") is not None else ",")
        return delim.join(str(c) for c in codes)
    return [str(c) for c in codes]


def _apply_panel_defaults(params: Dict[str, Any], info: Dict[str, Any]) -> Dict[str, Any]:
    """复刻浏览器参数面板完整提交：未传的多选控件补原生空选 ''，其余未传控件带 default_value。"""
    out = dict(params or {})
    for p in (info.get("parameters") or []):
        if not isinstance(p, dict) or not p.get("name"):
            continue
        name = str(p["name"])
        if name in out:
            continue
        if p.get("multi_select"):
            dv = p.get("default_value")
            delim = str(p.get("delimiter") if p.get("delimiter") is not None else ",")
            if isinstance(dv, list) and dv:
                items = [str(x).strip() for x in dv if str(x).strip()]
                out[name] = _native_multi_value(p, items) if items else ""
            elif dv not in (None, ""):
                items = [x.strip() for x in str(dv).split(delim) if x.strip()] if delim else [str(dv).strip()]
                out[name] = _native_multi_value(p, items)
            else:
                out[name] = ""
            continue
        dv = p.get("default_value")
        if dv is not None and not isinstance(dv, (dict, list)):
            out[name] = str(dv)
    return out


async def resolve_biz_params(
    token_info: Dict[str, Any],
    server: Dict[str, Any],
    target: Dict[str, Any],
    raw_params: Optional[Dict[str, Any]] = None,
    expand_all: Optional[List[str]] = None,
    raw_passthrough: bool = False,
) -> Tuple[Dict[str, Any], List[str]]:
    """把业务自然参数（中文标签/门店简称/逗号串/日期横杠格式/expand_all）转成帆软原生参数。

    - key 支持中文 label 自动映射到 name（如 "门店" -> "SHOP_CODE"）。
    - 多选控件值统一转为 JSON 字符串数组，交由 __parameters__ 原生数组传输。
    - expand_all 中的参数（或值设为 __ALL_ITEMS__）展开为全量下拉选项编码数组，一次请求查全部门店逐行数据。
    - 显式空字符串 "" 保留，用于覆盖帆软参数面板默认值。
    - 参数探测异常/超时时默认按防误查保护 fail-closed（param_probe_fail_closed_enabled=True）抛 504，避免裸传参数误查全量。
    """
    base_params = {k: v for k, v in (raw_params or {}).items() if v is not None}
    notes: List[str] = []
    if raw_passthrough:
        return base_params, ["原生直传模式（raw_passthrough=True）：参数未经标签/日期/多选改写，按原值通过 __parameters__ 原生提交给帆软"]
    _fc_ov = _param_probe_fail_closed_override.get()
    fail_closed = True
    try:
        fail_closed = bool(db.get_settings().get("param_probe_fail_closed_enabled", True)) if _fc_ov is None else bool(_fc_ov)
    except Exception:
        fail_closed = True if _fc_ov is None else bool(_fc_ov)
    expand_list = [str(x).strip() for x in (expand_all or []) if str(x).strip()]

    p_key = (str(server.get("id") or ""), str(token_info.get("user_id") or ""), str(target["entry_id"]))
    now = time.time()
    info: Optional[Dict[str, Any]] = None
    if p_key in _param_cache and (now - _param_cache[p_key][0]) < _PARAM_CACHE_TTL:
        info = _param_cache[p_key][1]
    if info is None:
        try:
            info = await asyncio.wait_for(
                _get_report_params_cached(token_info, server, target, include_options=False),
                timeout=25.0,
            )
        except UpstreamReauthRequiredError:
            raise
        except HTTPException as exc:
            if int(getattr(exc, "status_code", 500) or 500) < 500:
                raise
            if not fail_closed:
                return base_params, [f"参数自动探测暂不可用（{str(getattr(exc, 'detail', exc))[:60]}），已按原始参数直传"]
            raise HTTPException(
                status_code=504,
                detail=f"参数探测失败（上游 HTTP {exc.status_code}），已按防误查保护终止，请缩小筛选或稍后重试（已阻止裸传参数查询全量）",
            ) from exc
        except (asyncio.TimeoutError, TimeoutError) as exc:
            if not fail_closed:
                return base_params, ["参数自动探测超时，已按原始参数直传"]
            raise HTTPException(
                status_code=504,
                detail="参数探测超时，已按防误查保护终止，请缩小筛选或稍后重试（已阻止裸传参数查询全量）",
            ) from exc
        except Exception as exc:
            if not fail_closed:
                return base_params, [f"参数自动探测暂不可用（{str(exc)[:60]}），已按原始参数直传"]
            raise HTTPException(
                status_code=504,
                detail=f"参数探测失败（{str(exc)[:120]}），已按防误查保护终止，请缩小筛选或稍后重试（已阻止裸传参数查询全量）",
            ) from exc
    if info is None:
        return base_params, notes

    params_def = [p for p in (info.get("parameters") or []) if isinstance(p, dict) and p.get("name")]
    if not params_def and base_params:
        notes.insert(0, (
            "【重要：该模板无查询控件，传入筛选未生效】帆软模板本身没有配置任何参数控件（SQL 为固定区间/固定口径），"
            "你传入的 " + "、".join(str(k) for k in base_params.keys())
            + " 不会被模板采用！当前返回的是模板内置固定范围的数据，请勿向用户声称已按其日期/门店条件过滤；如需其他时间范围请如实告知用户该模板限制，或给原生页面链接核对。"
        ))
    by_name = {str(p["name"]): p for p in params_def}
    by_label: Dict[str, Dict[str, Any]] = {}
    for p in params_def:
        lbl = str(p.get("label") or "").strip()
        if lbl and lbl not in by_label:
            by_label[lbl] = p

    def _opts_fresh() -> bool:
        return p_key in _param_options_cache and (time.time() - _param_options_cache[p_key][0] < _PARAM_CACHE_TTL)

    def _get_opts() -> Dict[str, List[Dict[str, str]]]:
        return _param_options_cache.get(p_key, (0, {}))[1] if _opts_fresh() else {}

    opts_map: Dict[str, List[Dict[str, str]]] = _get_opts()

    if not opts_map:
        opts_map = {str(p["name"]): p["options"] for p in params_def if p.get("options")}

    by_name_ci = {str(n).lower(): str(n) for n in by_name}
    by_label_ci = {str(lbl).strip().lower(): p for lbl, p in by_label.items()}
    unknown_param_keys: List[str] = []

    def _resolve_param_key(raw_k: str) -> str:
        k = str(raw_k).strip()
        if k in by_name:
            return k
        if k in by_label:
            real = str(by_label[k]["name"])
            notes.append(f"参数「{raw_k}」按中文标签映射为 {real}")
            return real
        if k.lower() in by_name_ci:
            real = by_name_ci[k.lower()]
            notes.append(f"参数「{raw_k}」忽略大小写后映射为 {real}")
            return real
        if k.lower() in by_label_ci:
            real = str(by_label_ci[k.lower()]["name"])
            notes.append(f"参数「{raw_k}」按中文标签映射为 {real}")
            return real

        alias_cands: List[Dict[str, Any]] = []
        if k in ("开始日期", "起始日期", "日期起", "开始日"):
            alias_cands = [p for p in params_def if any(w in str(p.get("label") or "") for w in ("开始", "起始")) and any(w in str(p.get("label") or "") for w in ("时间", "日期"))]
        elif k in ("结束日期", "截止日期", "终止日期", "日期止", "结束日"):
            alias_cands = [p for p in params_def if any(w in str(p.get("label") or "") for w in ("结束", "截止", "终止")) and any(w in str(p.get("label") or "") for w in ("时间", "日期"))]
        elif k.upper() in ("SHOP_CODE", "SHOPCODE", "STORE_CODE"):
            alias_cands = [p for p in params_def if "门店" in str(p.get("label") or "")]
        if len(alias_cands) > 1:
            _exact_lbl = [p for p in alias_cands if str(p.get("label") or "").strip() == k]
            if len(_exact_lbl) == 1:
                alias_cands = _exact_lbl
            elif k.upper() in ("SHOP_CODE", "SHOPCODE", "STORE_CODE"):
                _exact_shop = [p for p in alias_cands if str(p.get("label") or "").strip() == "门店"]
                if len(_exact_shop) == 1:
                    alias_cands = _exact_shop
        if len(alias_cands) == 1:
            real = str(alias_cands[0]["name"])
            notes.append(f"参数别名「{raw_k}」按唯一近似标签「{alias_cands[0].get('label') or real}」映射为 {real}")
            return real
        if params_def:
            unknown_param_keys.append(k)
        return k

    def _peek_key(k0: str) -> str:
        ks = str(k0).strip()
        if ks in by_name:
            return ks
        if ks in by_label:
            return str(by_label[ks]["name"])
        if ks.lower() in by_name_ci:
            return by_name_ci[ks.lower()]
        if ks.lower() in by_label_ci:
            return str(by_label_ci[ks.lower()]["name"])
        return ks

    def _needs_dropdown_options() -> bool:
        if expand_list:
            return True
        for bk, bv in base_params.items():
            if isinstance(bv, str) and bv.strip() in _ALL_ITEMS_TOKENS:
                return True
            rk0 = _peek_key(bk)
            m0 = by_name.get(rk0) or {}
            if m0.get("multi_select"):
                if isinstance(bv, list):
                    its = [x for x in bv if str(x).strip()]
                elif isinstance(bv, str):
                    s0 = bv.strip()
                    its = [] if (not s0 or s0 in _ALL_UNFILTERED_TOKENS) else [x for x in re.split(r"[,，、]", s0) if x.strip()]
                else:
                    its = [bv] if bv is not None and str(bv).strip() else []
                if its:
                    return True
            elif isinstance(bv, str) and bv.strip() and re.search(r"[\u4e00-\u9fff]", bv):

                if not any(w in str(m0.get("type") or "").lower() for w in ("date", "time")):
                    return True
        return False

    if not _opts_fresh():
        _need_opts = _needs_dropdown_options()
        if _need_opts:

            try:
                _ot = _ensure_options_warm(token_info, server, target, p_key)
                await asyncio.wait_for(asyncio.shield(_ot), timeout=4.0)
            except Exception:
                pass
            opts_map = _get_opts()
        elif p_key in _param_cache_has_dropdown:

            _ensure_options_warm(token_info, server, target, p_key)

    norm: Dict[str, Any] = {}
    for k, v in base_params.items():
        rk = _resolve_param_key(k)
        meta = by_name.get(rk) or {}
        ptype = str(meta.get("type") or "").lower()
        label = str(meta.get("label") or rk)

        _given_empty = (v == "" or v == [] or (isinstance(v, str) and not v.strip()))
        if _given_empty and not meta.get("identity_param"):
            _dv_clr = meta.get("default_value")
            if _dv_clr not in (None, "", []):
                notes.append(f"「{label}」显式传空值，已清除模板默认值「{str(_dv_clr)[:24]}」；若希望沿用默认筛选请省略该参数")
        is_expand = (rk in expand_list) or (isinstance(v, str) and v.strip() in _ALL_ITEMS_TOKENS)
        if is_expand:
            opts = opts_map.get(rk) or []
            codes = [str(o.get("value")) for o in opts if str(o.get("value") or "").strip()]
            if codes:
                norm[rk] = _native_multi_value(meta, codes)
                notes.append(f"「{label}」展开全部 {len(codes)} 个可选项值，一次查询返回逐行数据（如门店即一店一行）")
            else:
                norm[rk] = ""
                notes.append(f"「{label}」请求展开全部，但未获取到下拉选项，已置空值")
            continue

        if meta.get("multi_select") and isinstance(v, str) and v.strip() in _ALL_UNFILTERED_TOKENS:
            norm[rk] = ""
            notes.append(f"「{label}」值「{v}」按不限制处理（置空字符串以覆盖模板默认值）；如需每个门店一行明细请用 expand_all")
            continue

        date_fmt = str(meta.get("date_format") or "")
        if ("date" in ptype or "time" in ptype or date_fmt) and isinstance(v, str):
            vs = v.strip()
            _range_m = re.match(
                r"^(\d{4}[-/.]\d{1,2}[-/.]\d{1,2}(?:\s+\d{1,2}:\d{2}(?::\d{2})?)?)\s*(?:~|～|至|—|--|到)\s*(\d{4}[-/.]\d{1,2}[-/.]\d{1,2}(?:\s+\d{1,2}:\d{2}(?::\d{2})?)?)$",
                vs,
            )
            if _range_m:
                is_start_kw = any(w in (rk + label).lower() for w in ("开始", "起始", "start", "kssj"))
                is_end_kw = any(w in (rk + label).lower() for w in ("结束", "截止", "end", "jssj"))
                given_rks = {_resolve_param_key(bk) for bk in base_params.keys()}
                counterpart = None
                for cp in params_def:
                    cnm = str(cp["name"])
                    if cnm == rk or cnm in given_rks or cnm in norm:
                        continue
                    lbl_n = (cnm + str(cp.get("label") or "")).lower()
                    if (is_start_kw and not is_end_kw and any(w in lbl_n for w in ("结束", "截止", "jssj"))) or (is_end_kw and not is_start_kw and any(w in lbl_n for w in ("开始", "起始", "kssj"))):
                        counterpart = cp
                        break
                if counterpart is None:
                    raise HTTPException(
                        status_code=400,
                        detail=f"日期参数「{label}」({rk}) 收到了日期区间「{vs}」，但该控件只接受单个日期且未能唯一确定对端起止日期参数。请分别给开始日期和结束日期参数传单个日期值。",
                    )
                crk = str(counterpart["name"])
                cfmt = str(counterpart.get("date_format") or "")
                norm[rk] = _format_date_str(_range_m.group(1), date_fmt)
                norm[crk] = _format_date_str(_range_m.group(2), cfmt)
                notes.append(f"参数「{label}」收到区间串「{vs}」，已自动拆分为 {rk}={norm[rk]}、{crk}={norm[crk]}")
                continue
            fv = _format_date_str(v, date_fmt)
            if not _is_parseable_date_value(vs) and vs and (re.search(r"\d", vs) or any(w in vs for w in ("年", "月", "日"))):
                if re.match(r"^\d{4}[-/.年]\d{1,2}[-/.月]\d{1,2}", vs) or re.fullmatch(r"\d{6,8}", vs) or ("~" in vs or "至" in vs):
                    raise HTTPException(
                        status_code=400,
                        detail=f"日期参数「{label}」({rk}) 的值「{vs}」不是合法日历日期。请传真实存在的日期（格式 {date_fmt or 'yyyy-MM-dd'}，支持 YYYY-MM-DD / YYYYMMDD / 中文格式如 2026年12月25日 / 昨天 等），结束日期请传给对应的结束日期参数。",
                    )
            if fv != v:
                notes.append(f"日期参数「{label}」({rk}) 值 {v} 按报表格式 {date_fmt or 'yyyy-MM-dd'} 转换为 {fv}")
            norm[rk] = fv
            continue

        opts = opts_map.get(rk) or []
        if meta.get("multi_select"):
            if isinstance(v, list):
                items = [str(x).strip() for x in v if str(x).strip()]
            elif isinstance(v, str):
                parts = [x.strip() for x in re.split(r"[,，、]", v) if x.strip()]
                items = parts if len(parts) > 1 else ([v.strip()] if v.strip() else [])
            else:
                items = [str(v)] if v is not None else []
            if not items and v == "":
                norm[rk] = ""
                continue
            if opts and items:
                codes, m_notes = await _run_cpu_thread(_resolve_multi_codes, [str(x) for x in items], opts, str(label))
                notes.extend(m_notes)
                norm[rk] = _native_multi_value(meta, codes)
                preview = ",".join(codes[:6]) + ("…" if len(codes) > 6 else "")
                notes.append(f"「{label}」已解析为 {len(codes)} 个原生参数值（{preview}），通过帆软原生参数面板会话提交")
            elif items:
                norm[rk] = _native_multi_value(meta, [str(x) for x in items])
            else:
                norm[rk] = [] if meta.get("return_array") is not False else ""
            continue

        if opts and isinstance(v, str) and v:
            m = _match_option_codes(v, opts)
            if len(m) == 1 and m[0] != v:
                notes.append(f"「{label}」文本「{v}」匹配为选项值 {m[0]}")
                norm[rk] = m[0]
                continue
        norm[rk] = v

    if (expand_list or any(isinstance(v, str) and v.strip() in _ALL_ITEMS_TOKENS for v in base_params.values())):
        omitted_multi = [
            str(p.get("label") or p["name"]) + "(" + str(p["name"]) + ")"
            for p in params_def
            if p.get("multi_select") and str(p["name"]) not in {str(k) for k in base_params.keys()} and str(p["name"]) not in norm
        ]
        given_keys = {_resolve_param_key(k) for k in base_params.keys()} | {_resolve_param_key(ek) for ek in expand_list}
        omitted_multi = [
            str(p.get("label") or p["name"]) + "(" + str(p["name"]) + ")"
            for p in params_def
            if p.get("multi_select") and str(p["name"]) not in given_keys and str(p["name"]) not in norm
        ]
        if omitted_multi:
            notes.append(
                "说明：其余多选维度（" + "、".join(omitted_multi)
                + "）本次未指定具体值，网关已按空选（不限制）处理。仅当你发现结果意外只含某一个默认区域/门店时，才需要核对模板是否内置默认过滤；已用 expand_all 展开的维度请勿再改成空串。"
            )

    missing_expand = False
    for ek in expand_list:
        rk = _resolve_param_key(ek)
        if not (opts_map.get(rk) or []) and rk not in norm:
            missing_expand = True
    if missing_expand:
        try:
            info2 = await _get_report_params_cached(token_info, server, target, force_refresh=True)
            params_def = [p for p in (info2.get("parameters") or []) if isinstance(p, dict) and p.get("name")]
            by_name = {str(p["name"]): p for p in params_def}
            opts_map = _param_options_cache.get(p_key, (0, {}))[1]
        except Exception:
            pass

    for ek in expand_list:
        rk = _resolve_param_key(ek)
        if rk not in norm:
            opts = opts_map.get(rk) or []
            codes = [str(o.get("value")) for o in opts if str(o.get("value") or "").strip()]
            meta = by_name.get(rk) or {}
            if codes:
                norm[rk] = _native_multi_value(meta, codes)
                notes.append(f"expand_all「{meta.get('label') or rk}」展开 {len(codes)} 个选项值逐行查询")
            else:
                notes.append(f"警告：expand_all 指定的参数「{meta.get('label') or rk}」未获取到下拉选项（可能受联动或行数保护限制），未能自动展开；请显式传该参数的具体编码值")
    if unknown_param_keys:
        _avail = "、".join(f"{p['name']}({p.get('label') or p['name']})" for p in params_def[:12])
        notes.insert(0, (
            "【重要：参数未生效】参数名 " + "、".join(sorted(set(unknown_param_keys)))
            + " 不在该报表的查询控件定义中，帆软模板会忽略它们，本次结果**并未按这些条件过滤**（很可能是模板默认范围的全量数据）！"
            f"该报表真实可用参数：{_avail}。请改用真实参数的 name 或中文 label 重新查询后再回答用户。"
        ))
    norm = _apply_panel_defaults(norm, info)
    for _pm in params_def:
        _pn = str(_pm.get("name") or "") if isinstance(_pm, dict) else ""
        if _pn and _pm.get("identity_param"):
            _id_def = _pm.get("default_value")
            if _pn in norm and _id_def not in (None, "") and norm[_pn] != _id_def:
                notes.append(f"身份参数 {_pn} 已强制按当前登录身份取值，忽略调用方传入的其他值")
            if _id_def not in (None, ""):
                norm[_pn] = _id_def
            else:
                norm.pop(_pn, None)
    return norm, notes


_CPU_TASK_SEM = threading.BoundedSemaphore(8)


async def _run_cpu_thread(fn, *args, **kwargs):
    """在线程池执行 CPU 密集计算并限制并发；信号量在工作线程内获取与释放，协程超时取消不会提前空放槽位。"""

    def _job():
        with _CPU_TASK_SEM:
            return fn(*args, **kwargs)

    return await asyncio.to_thread(_job)


_LABEL_CHAR_RE = re.compile(r"[A-Za-z一-龥]")


def _clean_ds_rows_inplace(ds_in: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[int], List[str]]:
    if ds_in.get("_cleaned_ok"):
        ds_cols0 = list(ds_in.get("columns") or [])
        rows0 = ds_in.get("rows") or []
        if not ds_cols0 and rows0 and isinstance(rows0[0], dict):
            ds_cols0 = list(rows0[0].keys())
        return rows0, list(ds_in.get("total_row_indices") or []), ds_cols0

    orig_rows = ds_in.get("rows") or []
    ds_cols = list(ds_in.get("columns") or [])
    if not ds_cols and orig_rows and isinstance(orig_rows[0], dict):
        ds_cols = list(orig_rows[0].keys())
    ds_rows: List[Dict[str, Any]] = []
    idx_remap: Dict[int, int] = {}
    tidx_set = set(i for i in (ds_in.get("total_row_indices") or []) if isinstance(i, int))
    col_pairs = [(c, str(c).strip()) for c in ds_cols if str(c).strip()]
    _col_names_set = set()
    for _c, sc in col_pairs:
        _col_names_set.add(sc)
        for _part in sc.split(" / "):
            if _part.strip():
                _col_names_set.add(_part.strip())
    label_re = _LABEL_CHAR_RE

    _zero_strs = ("0", "0%", "0.0", "0.00%")
    for _oi, _r in enumerate(orig_rows):
        if not isinstance(_r, dict):
            continue
        _vals: List[str] = []
        _hdr_word_hits = 0
        _has_hdr_candidate = False
        _has_text_label = False
        _all_zero_num = True
        _all_str_zero_pct = True
        for _v in _r.values():
            if _v is None:
                continue
            if isinstance(_v, (int, float)) and not isinstance(_v, bool):
                _fv = float(_v)
                if _fv != 0.0:
                    _all_zero_num = False
                _s = str(_v)
                _vals.append(_s)
                if _s in _col_names_set:
                    _hdr_word_hits += 1
                    _has_hdr_candidate = True
            else:
                _s = _v if type(_v) is str else str(_v)
                _sv = _s.strip()
                if not _sv:
                    continue
                _vals.append(_sv)
                if _sv in _col_names_set:
                    _hdr_word_hits += 1
                    _has_hdr_candidate = True
                if not _has_text_label and (not _sv.endswith("%")) and label_re.search(_sv):
                    _has_text_label = True
                if _all_str_zero_pct and _sv not in _zero_strs:
                    _all_str_zero_pct = False
        if not _vals:
            idx_remap[_oi] = len(ds_rows)
            ds_rows.append(_r)
            continue
        _nvals = len(_vals)
        _hits = 0
        if _has_hdr_candidate:
            for _c, sc in col_pairs:
                _rv = _r.get(_c)
                if _rv is not None and str(_rv).strip() == sc:
                    _hits += 1
            if (
                (_hits >= 2 and _hits >= int(_nvals * 0.8))
                or (_hits >= 1 and _hits == _nvals and _nvals <= 4)
                or (_hdr_word_hits == _nvals and _nvals <= 4)
            ):
                continue
        if _oi not in tidx_set:
            if not _has_text_label and _all_zero_num and _all_str_zero_pct:
                continue
        idx_remap[_oi] = len(ds_rows)
        ds_rows.append(_r)
    full_total_indices = sorted(idx_remap[i] for i in tidx_set if i in idx_remap)
    ds_in["rows"] = ds_rows
    ds_in["total_row_indices"] = full_total_indices
    ds_in["total_rows"] = len(ds_rows)
    ds_in["_cleaned_ok"] = True
    return ds_rows, full_total_indices, ds_cols


def _contains_param_placeholder(val: Any) -> bool:
    if isinstance(val, dict):
        return any(_contains_param_placeholder(v) for v in val.values())
    if isinstance(val, list):
        return any(_contains_param_placeholder(x) for x in val)
    if isinstance(val, str):
        sv = val.strip()
        return sv.startswith("<") and sv.endswith(">") and any(w in sv for w in ("参数", "占位", "勿照抄", "编码或名称", "具体值"))
    return False


def _resolve_user_ctx(token_info: Dict[str, Any]):
    server = _resolve_server(token_info)
    return (
        server,
        str(server.get("id") or ""),
        str(token_info.get("user_id") or ""),
        str(token_info.get("user_name") or ""),
        str(token_info.get("dept_id") or ""),
    )


async def _audit_guard_high(server_id, user_id, user_name, dept_id, channel, action, target_id, params, client_ip, user_agent, detail) -> None:
    await _safe_write_audit({
        "server_id": server_id, "user_id": user_id, "user_name": user_name, "dept_id": dept_id,
        "channel": channel, "action": action, "target": target_id, "raw_params": params,
        "client_ip": client_ip, "user_agent": user_agent, "risk_level": "HIGH", "detail": detail,
    })


async def _enforce_query_gates(settings, entry_id, params, channel, client_ip, user_agent, server_id, user_id, user_name, dept_id, check_anti: bool = True) -> None:
    ok, reason = _check_rate_limit(user_id, int(settings.get("rate_limit_per_min", 20)), int(settings.get("rate_limit_per_day", 500)))
    if not ok:
        await _audit_guard_high(server_id, user_id, user_name, dept_id, channel, "rate_limit", entry_id, params, client_ip, user_agent, reason)
        raise HTTPException(status_code=429, detail=reason)
    if check_anti:
        anti_ok, anti_reason = _check_anti_scrape(user_id, entry_id, int(settings.get("anti_scrape_distinct_per_min", 10)))
        if not anti_ok:
            await _audit_guard_high(server_id, user_id, user_name, dept_id, channel, "anti_scrape_block", entry_id, params, client_ip, user_agent, anti_reason)
            raise HTTPException(status_code=429, detail=anti_reason)


async def _require_visible_target(token_info, server, server_id, user_id, user_name, dept_id, entry_id, params, channel, client_ip, user_agent, deny_detail: str):
    reports = await _get_visible_reports(token_info, server)
    target = next((r for r in reports if r["entry_id"] == entry_id or r["path"] == entry_id), None)
    if not target:
        await _audit_guard_high(server_id, user_id, user_name, dept_id, channel, "priv_escalation", entry_id, params, client_ip, user_agent, deny_detail)
        raise HTTPException(status_code=403, detail=f"无权访问或不存在该报表: {entry_id}")
    return target


async def execute_secure_query(
    token_info: Dict[str, Any],
    entry_id: str,
    raw_params: Optional[Dict[str, Any]] = None,
    channel: str = "REST",
    client_ip: str = "127.0.0.1",
    user_agent: str = "",
    force_refresh: bool = False,
    expand_all: Optional[List[str]] = None,
    raw_passthrough: bool = False,
) -> Dict[str, Any]:
    t0 = time.time()
    params = {k: v for k, v in (raw_params or {}).items() if v is not None}
    if _contains_param_placeholder(params):
        raise HTTPException(
            status_code=400,
            detail="检测到模板占位符尚未替换（形如 <...>）。请先调用 inspect_report_params 查看参数的真实 value/可选值，把占位符换成用户明确指定的具体编码或关键词后再查询。",
        )
    settings = db.get_settings()
    server, server_id, user_id, user_name, dept_id = _resolve_user_ctx(token_info)
    await _enforce_query_gates(settings, entry_id, params, channel, client_ip, user_agent, server_id, user_id, user_name, dept_id)
    target = await _require_visible_target(token_info, server, server_id, user_id, user_name, dept_id, entry_id, params, channel, client_ip, user_agent, f"越权取数拦截：entry_id={entry_id} 不在用户【{user_name}】可见目录树中")

    caller_had_filters = bool(expand_all) or bool(raw_params and any(v not in (None, "") and v != [] for v in raw_params.values()))
    fail_closed_probe = False if raw_passthrough else bool(settings.get("param_probe_fail_closed_enabled", True))
    try:
        params, param_notes = await asyncio.wait_for(
            resolve_biz_params(token_info, server, target, params, expand_all=expand_all, raw_passthrough=raw_passthrough),
            timeout=20.0,
        )
    except asyncio.TimeoutError as exc:
        if fail_closed_probe:
            raise HTTPException(
                status_code=504,
                detail="参数探测超时（超过20秒未完成），已按防误查保护终止，请缩小筛选或稍后重试（已阻止裸传参数查询全量）",
            ) from exc
        params = {k: v for k, v in (params or {}).items() if v is not None}
        param_notes = ["参数解析超过 20 秒未完成（下拉字典加载慢），已按当前参数直接查询模板；若返回 0 行请核对原生面板参数"]
    if not raw_passthrough:
        try:
            _pinfo_req = None
            _pkey_req = (str(server.get("id") or ""), str(user_id), str(target["entry_id"]))
            _cached_p_ent = _param_cache.get(_pkey_req)
            if _cached_p_ent and isinstance(_cached_p_ent[1], dict):
                _pinfo_req = _cached_p_ent[1]
            if _pinfo_req is None:
                _pinfo_req = await _get_report_params_cached(token_info, server, target, include_options=False)
            _missing_req = []
            _missing_desc = []
            for _mp in (_pinfo_req.get("parameters") or []):
                if isinstance(_mp, dict) and _mp.get("name") and "必输" in str(_mp.get("watermark") or ""):
                    _mn = str(_mp["name"])
                    _val = params.get(_mn)
                    if _val is None or _val == "" or _val == []:
                        _ml = str(_mp.get("label") or _mn)
                        _missing_req.append(f"{_ml}（{_mn}）")
                        _tags = []
                        if _mp.get("multi_select"):
                            _tags.append("多选，传编码数组或简称")
                        _df = str(_mp.get("date_format") or "")
                        _tl = str(_mp.get("type") or "").lower()
                        if _df or "date" in _tl or "time" in _tl:
                            _tags.append(f"日期格式={_df or 'yyyy-MM-dd'}")
                        _dv = _mp.get("default_value")
                        if _dv not in (None, "", []):
                            _tags.append(f"默认值={str(_dv)[:30]}")
                        _mopts = [o for o in (_mp.get("options") or []) if isinstance(o, dict) and str(o.get("value") or "").strip()]
                        if _mopts:
                            _samp = " / ".join(str(o.get("value")) for o in _mopts[:6])
                            _tot = _mp.get("options_count") or _mp.get("total_options") or len(_mopts)
                            _tag = f"可选value示例={_samp}"
                            try:
                                if int(_tot) > 6:
                                    _tag += f"（共{_tot}项，可用 inspect_report_params 的 option_keyword 搜索）"
                            except Exception:
                                pass
                            _tags.append(_tag)
                        _missing_desc.append(f"{_ml}（{_mn}）" + ("[" + "；".join(_tags) + "]" if _tags else ""))
            if _missing_req:
                raise HTTPException(status_code=400, detail="缺少模板必填筛选参数：" + "、".join(_missing_req) + "。请直接补传后重查，无需再单独 inspect；参数说明：" + "；".join(_missing_desc) + "。勿空参硬查。")
        except HTTPException:
            raise
        except Exception:
            pass
    guard_key = (str(server_id), str(user_id), str(target["entry_id"]))
    non_id_vals = [v for k, v in params.items() if not str(k).startswith("FINE_")]
    is_empty_filter_query = bool(non_id_vals) and all(v in ("", None, []) for v in non_id_vals)
    if not is_empty_filter_query:
        p_def_key = (str(server.get("id") or ""), str(user_id), str(target["entry_id"]))
        cached_pinfo = _param_cache.get(p_def_key)
        if cached_pinfo and isinstance(cached_pinfo[1], dict):
            has_non_id_param = any(
                isinstance(mp, dict) and mp.get("name") and not mp.get("identity_param")
                for mp in (cached_pinfo[1].get("parameters") or [])
            )
            is_empty_filter_query = has_non_id_param
    live_block_reason = ""
    _efz_guard_key = f"efz:{guard_key[0]}:{guard_key[1]}:{guard_key[2]}"
    _efz_row = db.get_guard_state(_efz_guard_key)
    _last_empty_timeout = float(_efz_row[1]) if _efz_row else 0.0
    if is_empty_filter_query and (time.time() - _last_empty_timeout) < _EMPTY_FULLTABLE_COOLDOWN_SECONDS and not force_refresh:
        p_names = [k for k in params.keys() if not str(k).startswith("FINE_")][:6]
        live_block_reason = (
            f"《{target['name']}》在无有效筛选条件（参数 {'、'.join(p_names) or '全部'} 均为空）下全表计算刚刚在帆软端超时，10 分钟内不再重复空参硬查。"
            "下一步：先用 inspect_report_params 核对下拉选项中的精确值（如计划编码/活动名）传入筛选参数后重试一次；"
            "若用户未给具体条件，请直接用 export_report 导出原生文件给用户下载，切勿继续空参或换相似表盲目重试。"
        )
    cache_ttl = int(settings.get("cache_ttl_seconds", 300))
    sorted_params_json = json.dumps(params, sort_keys=True, ensure_ascii=False, default=str)
    cache_key = (server_id, user_id, f"{str(server.get('base_url') or '')}|{target['entry_id']}", sorted_params_json)
    shared_cache_enabled = bool(settings.get("shared_cache_enabled", True))
    try:
        stale_serve_seconds = max(0, int(settings.get("stale_cache_serve_seconds", 600) or 0))
    except (TypeError, ValueError):
        stale_serve_seconds = 600
    cache_hit = False
    fr_res: Optional[Dict[str, Any]] = None
    if force_refresh:
        _query_cache.pop(cache_key, None)
        _query_cache_lru.pop(cache_key, None)
        _query_cache_meta.pop(cache_key, None)

    max_parse_mb = int(settings.get("max_ai_parse_mb", 20))
    sem = _get_concurrency_semaphore(int(settings.get("max_concurrent_queries", 24)))
    try:
        total_budget = float(settings.get("query_total_timeout_seconds", 42) or 42)
    except (TypeError, ValueError):
        total_budget = 42.0
    total_budget = max(10.0, min(50.0, total_budget))

    async def _audit_failed_q(err_msg: str) -> None:
        await _safe_write_audit({
            "server_id": server_id,
            "user_id": user_id,
            "user_name": user_name,
            "dept_id": dept_id,
            "channel": channel,
            "action": "query_failed",
            "target": target["entry_id"],
            "clicked_element": f"{channel}:{target['name']}",
            "raw_params": params,
            "injected_params": params,
            "row_count": 0,
            "latency_ms": int((time.time() - t0) * 1000),
            "client_ip": client_ip,
            "user_agent": user_agent,
            "risk_level": "WARN",
            "detail": f"查询失败【{target['name']}】: {str(err_msg)[:350]}",
        })

    q_session_out: Dict[str, Any] = {}
    up_state_q: Dict[str, Any] = {"started": False}
    _live_budget = max(6.0, total_budget - (time.time() - t0))
    try:
        fr_res, cache_hit = await asyncio.wait_for(
            _fetch_live_deduped(
                cache_key=cache_key,
                cache_ttl=cache_ttl,
                sem=sem,
                fetch_fn=lambda: _call_fr_with_renew(
                    token_info,
                    server,
                    lambda ft: _query_live_keep_session(
                        server["base_url"],
                        ft,
                        target,
                        params,
                        max_parse_mb=max_parse_mb,
                        _session_out=q_session_out,
                    ),
                ),
                timeout_seconds=_live_budget,
                user_id=user_id,
                per_user_limit=int(settings.get("per_user_concurrent_queries", 4) or 4),
                stale_ttl=stale_serve_seconds,
                use_shared_cache=shared_cache_enabled,
                skip_cache_read=force_refresh,
                live_block_reason=live_block_reason,
                up_state=up_state_q,
            ),
            timeout=_live_budget,
        )
    except (asyncio.TimeoutError, TimeoutError):
        if up_state_q.get("started"):
            if is_empty_filter_query:
                db.set_guard_state(_efz_guard_key, "1")
            msg = (
                f"查询超时：查询《{target['name']}》超过 {int(total_budget)} 秒预算未完成（WorkBuddy 客户端 60 秒会自动断开，网关已提前主动终止并释放会话，避免无意义等待）。"
                f"本次参数：{json.dumps(params, ensure_ascii=False)[:200]}。"
                "请勿原参数反复重试：① 若用户明确给了计划名称、日期、门店等条件，只传用户明确提到的参数缩小范围（严禁把下拉 options 第一个值当默认值传入）；"
                "② 若已缩到很小范围仍超时，建议改用 export_report 生成原生导出链接给用户下载，或告知用户该模板计算量大。"
            )
        else:
            msg = (
                "网关本地并发槽位排队超时（未向上游发起查询），请稍后重试。"
                f"查询《{target['name']}》在网关本地并发槽位排队超过 {int(total_budget)} 秒预算，上游未收到请求。"
            )
        await _audit_failed_q(msg)
        raise HTTPException(status_code=504, detail=msg)
    except FRAuthExpiredError as exc:
        await _audit_failed_q(str(exc))
        raise HTTPException(status_code=401, detail=str(exc))
    except FRClientError as exc:
        if "UPSTREAM_TIMEOUT" in str(exc) and is_empty_filter_query:
            db.set_guard_state(_efz_guard_key, "1")
        await _audit_failed_q(str(exc))
        raise HTTPException(status_code=_fr_error_status(exc), detail=str(exc))
    except HTTPException as exc:
        await _audit_failed_q(str(getattr(exc, "detail", exc)))
        raise
    except Exception as exc:
        await _audit_failed_q(str(exc))
        raise HTTPException(status_code=502, detail=f"帆软报表取数失败: {exc}")

    if q_session_out.get("sid") and not fr_res.get("oversized"):
        await asyncio.to_thread(
            _save_reusable_fr_session,
            server_id, user_id, target["entry_id"], params, q_session_out.get("sid"),
            server_base=server["base_url"], fr_token=_get_fr_token(token_info),
        )

    if fr_res.get("oversized"):
        raw_size_mb = fr_res.get("raw_size_mb", 0)
        guidance = (
            f"该报表原始数据文件过大（{raw_size_mb} MB，超过 AI 内存解析上限 {max_parse_mb} MB），"
            "已自动拦截解析防 OOM；请直接调用 `export_report(entry_id, format='excel', params=...)` "
            "或使用原生全量流式导出链接下载完整 Excel 文件，或补充筛选参数缩小范围后再由 AI 分析。"
        )
        base_prefix = _build_base_prefix(settings)
        _qs_params = {k: ("__ALL_ITEMS__" if isinstance(v, list) and len(v) > 100 else v) for k, v in params.items()}
        qs_extra = ("&" + urllib.parse.urlencode(_qs_params, doseq=True)) if _qs_params else ""
        export_links = {
            "excel": f"{base_prefix}/api/v1/export/{target['entry_id']}?format=excel{qs_extra}",
        }
        latency_ms = int((time.time() - t0) * 1000)
        audit_id = -1
        try:
            audit_id = await _write_audit_async({
                "server_id": server_id,
                "user_id": user_id,
                "user_name": user_name,
                "dept_id": dept_id,
                "channel": channel,
                "action": "query_oversized",
                "target": target["entry_id"],
                "raw_params": params,
                "row_count": 0,
                "latency_ms": latency_ms,
                "client_ip": client_ip,
                "user_agent": user_agent,
                "risk_level": "WARN",
                "detail": f"报表体积超过 AI 解析上限（{raw_size_mb} MB > {max_parse_mb} MB），已引导流式 Excel 导出",
            })
        except RuntimeError:
            if settings.get("fail_closed_enabled", True):
                raise HTTPException(status_code=503, detail="审计系统不可用，已触发 Fail-Closed 熔断，拒绝返回数据")

        md_oversized = (
            f"# {target['name']}\n\n"
            f"> ⚠️ {guidance}\n\n"
            f"- 原始文件大小：`{raw_size_mb} MB`\n"
            f"- AI 解析上限：`{max_parse_mb} MB`\n"
            f"- 原生流式 Excel 下载：`{export_links['excel']}`"
        )
        return {
            "protocol": "fr-ai-unified/v1",
            "audit_id": audit_id,
            "server_id": server_id,
            "oversized": True,
            "raw_size_mb": raw_size_mb,
            "max_ai_parse_mb": max_parse_mb,
            "report": {
                "entry_id": target["entry_id"],
                "name": target["name"],
                "path": target["path"],
                "folder": target.get("folder", ""),
                "report_type": target.get("report_type", "cpt"),
                "query_mode": "excel_export",
                "params_used": params,
            },
            "datasets": [],
            "markdown": md_oversized,
            "summary": guidance,
            "export_links": export_links,
            "rows": [],
            "row_count": 0,
            "truncated": False,
            "preview_url": fr_res.get("preview_url", ""),
            "parameters": fr_res.get("parameters", params),
            "cached": False,
            "cache_hit": False,
            "latency_ms": latency_ms,
            "entry_id": target["entry_id"],
            "report_name": target["name"],
            "report_title": fr_res.get("report_title", target["name"]),
            "report_type": target["report_type"],
            "query_mode": "excel_export",
            "source": "LIVE_FR_11.5_OVERSIZED",
        }

    if isinstance(fr_res, dict):
        _eff_cached = fr_res.get("_effective_params")
        if isinstance(_eff_cached, dict) and _eff_cached:
            params = dict(_eff_cached)
        if isinstance(fr_res.get("_heal_notes"), list) and fr_res["_heal_notes"]:
            param_notes = list(param_notes or [])
            for _hn in fr_res["_heal_notes"]:
                if _hn not in param_notes:
                    param_notes.append(_hn)

    if (
        not raw_passthrough
        and caller_had_filters
        and cache_key not in _self_heal_inflight
        and target.get("report_type", "cpt") == "cpt"
        and fr_res.get("query_mode") in (None, "excel_export")
        and _looks_like_empty_residual(fr_res)
        and not fr_res.get("_heal_attempted")
    ):
        _self_heal_inflight.add(cache_key)
        try:
            _pre_budget_left = total_budget - (time.time() - t0)
            p_info = await asyncio.wait_for(
                _get_report_params_cached(token_info, server, target, include_options=False),
                timeout=max(1.0, min(4.0, _pre_budget_left - 6.0)),
            )
            pk_opt = (str(server.get("id") or ""), str(user_id), str(target["entry_id"]))
            opts_map = _param_options_cache.get(pk_opt, (0, {}))[1]
            tkey = (str(server.get("id") or ""), str(target["entry_id"]))

            def _build_heal(mode_name: str) -> Tuple[Dict[str, Any], str]:
                hp = dict(params)
                touched: List[str] = []
                for mp in (p_info.get("parameters") or []):
                    if not isinstance(mp, dict):
                        continue
                    mn = str(mp.get("name") or "")
                    if not mp.get("multi_select") or not mn or mp.get("identity_param") or hp.get(mn) not in ("", None, []):
                        continue
                    lbl = str(mp.get("label") or mn)
                    if mode_name == "empty":
                        hp[mn] = ""
                        touched.append(lbl)
                    else:
                        opts = opts_map.get(mn) or mp.get("options") or []
                        codes = [str(o.get("value")) for o in opts if str(o.get("value") or "").strip()]
                        if codes and len(codes) <= 5000:
                            hp[mn] = _native_multi_value(mp, codes)
                            touched.append(lbl)
                return hp, "、".join(touched)

            modes_order = ["empty", "expand"]
            learned = _template_filter_mode_cache.get(tkey)
            if learned and (time.time() - learned[0]) < 1800.0 and learned[1] in ("empty", "expand"):
                modes_order = [learned[1]] + [m for m in modes_order if m != learned[1]]

            for mode_name in modes_order:
                _remain_s = total_budget - (time.time() - t0)
                if _remain_s < 8.0:
                    break
                hp, touched = _build_heal(mode_name)
                if not touched or hp == params:
                    continue
                try:
                    _guard_live_fetch(db.get_settings())
                    async with sem:
                        healed_fr = await asyncio.wait_for(
                            _call_fr_with_renew(
                                token_info,
                                server,
                                lambda ft, _hp=hp: query_report_live(
                                    server["base_url"],
                                    ft,
                                    target,
                                    _hp,
                                    max_parse_mb=max_parse_mb,
                                ),
                            ),
                            timeout=min(12.0, _remain_s - 2.0),
                        )
                except (asyncio.TimeoutError, HTTPException):
                    break
                except Exception as _he_exc:
                    if _is_upstream_anti_scrape_error(_he_exc):
                        await _trip_upstream_circuit(db.get_settings())
                        break
                    continue
                if isinstance(healed_fr, dict) and not healed_fr.get("oversized") and not _looks_like_empty_residual(healed_fr):
                    healed_clean = await _run_cpu_thread(_prepare_clean_fr_result, healed_fr)
                    mode_desc = "补空串清除默认限制" if mode_name == "empty" else "填入全量下拉选项编码覆盖模板默认值限制"
                    heal_notes = [
                        f"首次查询受未指定筛选项（{touched}）模板默认值限制为空残行；"
                        f"已自动{mode_desc}重查命中数据（已记忆该模板策略并缓存结果）"
                    ]
                    fr_res = dict(healed_clean)
                    fr_res["_heal_attempted"] = True
                    fr_res["_effective_params"] = dict(hp)
                    fr_res["_heal_notes"] = heal_notes
                    params = hp
                    param_notes = list(param_notes or []) + heal_notes
                    if cache_ttl > 0:
                        ts_h = time.time()
                        _put_query_cache(cache_key, ts_h, fr_res, cache_ttl=cache_ttl)
                        if shared_cache_enabled:
                            _schedule_shared_cache_write(_shared_cache_key_hex(cache_key), ts_h, cache_ttl + max(0, stale_serve_seconds), fr_res)
                    _template_filter_mode_cache[tkey] = (time.time(), mode_name)
                    break
            if _looks_like_empty_residual(fr_res) and not fr_res.get("_heal_attempted") and cache_ttl > 0:
                fr_fail = dict(fr_res)
                fr_fail["_heal_attempted"] = True
                fr_res = fr_fail
                _put_query_cache(cache_key, time.time(), fr_res, cache_ttl=cache_ttl)
        except Exception:
            pass
        finally:
            _self_heal_inflight.discard(cache_key)

    if isinstance(fr_res, dict) and fr_res.get("image_heavy"):
        param_notes = list(param_notes or []) + [
            "该报表为图表嵌入型模板（原生导出的 Excel 里主要是嵌入的曲线/图表图片，内联解析出的少量文字不是明细业务数据）。建议把结果中的 preview_url 发给用户打开帆软原生页面查看图表，或用 export_report 下载原生 Excel 文件。"
        ]
    for _ds_c in (fr_res.get("datasets") or []) if isinstance(fr_res, dict) else []:
        _cols_c = [str(c) for c in (_ds_c.get("columns") or [])]
        if not _cols_c:
            continue
        _col_set_c = set(_cols_c)
        _dup_suf_c = [c for c in _cols_c if (m := re.match(r"^(.*)_(\d+)$", c)) and m.group(1) in _col_set_c]
        if len(_dup_suf_c) >= 4 and len(_dup_suf_c) / len(_cols_c) >= 0.25:
            param_notes = list(param_notes or []) + [
                "该报表为交叉/矩阵型多级表头结构（列名后缀 _2、_3 等代表并列分组的同名指标列，不是重复脏数据）。解读各列归属时若不确定对应哪个上层分组，建议把 preview_url 发给用户核对原生表头，或用 export_report 导出完整文件。"
            ]
            break

    max_rows = int(settings.get("max_rows_limit", 200))
    field_mask_on = bool(settings.get("field_mask_enabled", True))
    field_rules = settings.get("mask_field_rules") or []

    raw_datasets = fr_res.get("datasets")
    if not raw_datasets:
        fallback_rows = fr_res.get("rows") or []
        fallback_cols = (
            list(fallback_rows[0].keys())
            if fallback_rows and isinstance(fallback_rows[0], dict)
            else []
        )
        raw_datasets = [
            {
                "name": fr_res.get("report_title", target["name"]),
                "kind": "table",
                "columns": fallback_cols,
                "rows": fallback_rows,
                "row_count": len(fallback_rows),
                "total_rows": len(fallback_rows),
                "truncated": False,
            }
        ]

    masked_datasets: List[Dict[str, Any]] = []
    any_truncated = False
    total_returned_rows = 0
    total_original_rows = 0

    _mask_sig = (bool(field_mask_on), json.dumps(field_rules, ensure_ascii=False, sort_keys=True))
    _cached_md_blocks: List[str] = []
    for ds in raw_datasets:
        if not ds.get("_cleaned_ok") and len(ds.get("rows") or []) >= 1000:
            ds_rows, full_total_indices, ds_cols = await _run_cpu_thread(_clean_ds_rows_inplace, ds)
        else:
            ds_rows, full_total_indices, ds_cols = _clean_ds_rows_inplace(ds)

        _view_key = (int(max_rows), _mask_sig)
        _view_cache = ds.get("_view_cache")
        if isinstance(_view_cache, OrderedDict) and _view_key in _view_cache:
            _view_cache.move_to_end(_view_key)
            _cached_ds_entry, _cached_md_block = _view_cache[_view_key]
            masked_datasets.append(dict(_cached_ds_entry))
            _cached_md_blocks.append(_cached_md_block)
            if _cached_ds_entry.get("truncated"):
                any_truncated = True
            total_returned_rows += int(_cached_ds_entry.get("row_count") or 0)
            total_original_rows += int(_cached_ds_entry.get("total_rows") or 0)
            continue

        ds_total = len(ds_rows)
        sensitive_cols = get_sensitive_columns(ds_cols, field_mask_on, field_rules)
        raw_summary_rows = [ds_rows[i] for i in full_total_indices if 0 <= i < len(ds_rows) and isinstance(ds_rows[i], dict)]
        masked_summary_rows = (
            mask_rows_by_rules(raw_summary_rows, field_rules, inline=True)
            if (field_mask_on and raw_summary_rows)
            else raw_summary_rows
        )

        full_summary: Optional[Dict[str, Any]] = None
        if not ds.get("multi_block") and ds.get("kind", "table") == "table" and ds_rows:
            _cached_fs = ds.get("_fs_cache")
            if _cached_fs and _cached_fs[0] == _mask_sig:
                full_summary = _cached_fs[1]
            else:
                full_summary = await _run_cpu_thread(
                    compute_full_dataset_summary,
                    ds_cols,
                    ds_rows,
                    total_row_indices=full_total_indices,
                    sensitive_columns=sensitive_cols,
                    mask_inline_values=field_mask_on,
                )
                ds["_fs_cache"] = (_mask_sig, full_summary)

        ds_truncated = ds_total > max_rows
        ds_sliced = ds_rows[:max_rows]
        ds_masked = (
            mask_rows_by_rules(ds_sliced, field_rules, inline=True)
            if field_mask_on
            else ds_sliced
        )
        if not ds_cols and ds_masked and isinstance(ds_masked[0], dict):
            ds_cols = list(ds_masked[0].keys())
        ds_entry: Dict[str, Any] = {
            "name": ds.get("name", target["name"]),
            "kind": ds.get("kind", "table"),
            "multi_block": bool(ds.get("multi_block")),
            "columns": ds_cols,
            "rows": ds_masked,
            "row_count": len(ds_masked),
            "total_rows": ds_total,
            "truncated": ds_truncated,
        }
        visible_total_indices = [i for i in full_total_indices if i < len(ds_masked)]
        if full_total_indices or ds.get("kind", "table") == "table":
            ds_entry["total_row_indices"] = visible_total_indices
            ds_entry["full_total_row_count"] = len(full_total_indices)
            ds_entry["summary_rows"] = masked_summary_rows
        if full_summary:
            if full_summary.get("column_profiles"):
                ds_entry["column_profiles"] = full_summary["column_profiles"]
            if full_summary.get("dimension_overviews"):
                ds_entry["dimension_overviews"] = full_summary["dimension_overviews"]
            ds_entry["profile_scope_rows"] = full_summary["detail_row_count"]
        if ds.get("key_values") and isinstance(ds["key_values"], dict):
            kv_raw = dict(ds["key_values"])
            if field_mask_on:
                kv_masked = mask_rows_by_rules([kv_raw], field_rules, inline=True)
                ds_entry["key_values"] = kv_masked[0] if kv_masked else kv_raw
            else:
                ds_entry["key_values"] = kv_raw
        if ds.get("notes"):
            ds_entry["notes"] = ds["notes"]
        if ds.get("banner"):
            ds_entry["banner"] = ds["banner"]

        _ds_md_parts: List[str] = []
        preview_limit = 30 if ds_entry["total_rows"] > 50 else 50
        if ds_entry["truncated"]:
            ds_title = (
                f"## {ds_entry['name']}（全量 {ds_entry['total_rows']} 行，"
                f"预览前 {min(len(ds_entry['rows']), preview_limit)} 行；统计基于全量精确计算）"
            )
        else:
            ds_title = f"## {ds_entry['name']}（{ds_entry['row_count']} 行）"
        _ds_md_parts.append(ds_title)
        if ds_entry.get("key_values"):
            kv_lines = [f"- **{k}**：{v}" for k, v in ds_entry["key_values"].items()]
            _ds_md_parts.append("### 关键字段摘要\n" + "\n".join(kv_lines))

        summary_rows = ds_entry.get("summary_rows") or []
        if summary_rows and len(summary_rows) <= 5:
            _ds_md_parts.append(
                "**报表原生总计/合计行**\n"
                + rows_to_markdown(summary_rows, max_preview=min(len(summary_rows), 5))
            )
        elif summary_rows and len(summary_rows) > 5:
            _ds_md_parts.append(
                f"> 注：结果包含 {len(summary_rows)} 行分组小计行（非全表总计），数值汇总与分组分析时已排除这些重复小计。"
            )

        scope_rows = ds_entry.get("profile_scope_rows", ds_entry["total_rows"])
        col_profiles = ds_entry.get("column_profiles") or {}
        num_profiles = [
            (col_name, prof)
            for col_name, prof in col_profiles.items()
            if isinstance(prof, dict) and prof.get("kind") == "numeric"
        ][:10]
        if num_profiles:
            prof_lines = [
                (f"- {col_name}: 最小={prof['min']}, 最大={prof['max']}, 均值={prof['avg']}（比率/单价类指标，不做跨行合计）" if prof.get("non_additive") else f"- {col_name}: 合计={prof['sum']}, 最小={prof['min']}, 最大={prof['max']}, 均值={prof['avg']}")
                for col_name, prof in num_profiles
            ]
            _ds_md_parts.append(
                f"**确定性全量数值汇总（基于全量 {scope_rows} 条明细行计算，已排除总计/合计行与脱敏列）**\n"
                + "\n".join(prof_lines)
            )

        dim_overviews = ds_entry.get("dimension_overviews") or []
        if dim_overviews:
            dim_lines: List[str] = []
            for dim in dim_overviews:
                p_metric = dim.get("primary_metric") or ""
                item_strs: List[str] = []
                for tv in dim.get("top_values") or []:
                    s = f"{tv['value']} {tv['count']}行({tv['share_pct']}%"
                    if p_metric and tv.get("metric_sum") is not None:
                        s += f", {p_metric}={tv['metric_sum']}"
                    s += ")"
                    item_strs.append(s)
                dim_lines.append(
                    f"- 按【{dim['column']}】（共 {dim['distinct_count']} 项）：{' | '.join(item_strs)}"
                )
            _ds_md_parts.append("**核心维度分布概览（Top-N）**\n" + "\n".join(dim_lines))

        _ds_md_parts.append(rows_to_markdown(ds_entry["rows"][:preview_limit], max_preview=preview_limit))
        t_indices = ds_entry.get("total_row_indices") or []
        if t_indices:
            row_nums_str = "、".join(str(i + 1) for i in t_indices)
            _ds_md_parts.append(f"> 注：第 {row_nums_str} 行为报表自带总计/合计行，汇总统计已自动排除以避免重复叠加。")
        if ds_entry["truncated"]:
            _ds_md_parts.append(
                f"> 提示：完整数据共 {ds_entry['total_rows']} 行已缓存，可调用 analyze_report 按任意维度分组汇总、条件筛选、排序 Top-N 或翻页下钻；如需完整文件请调用 export_report(format='excel')。"
            )
        if ds_entry.get("notes"):
            _ds_md_parts.append("\n".join(f"> 备注：{n}" for n in ds_entry["notes"]))

        _ds_md_str = "\n\n".join(_ds_md_parts)
        if not isinstance(_view_cache, OrderedDict):
            _view_cache = OrderedDict()
            ds["_view_cache"] = _view_cache
        _view_cache[_view_key] = (ds_entry, _ds_md_str)
        _view_cache.move_to_end(_view_key)
        while len(_view_cache) > 2:
            _view_cache.popitem(last=False)

        masked_datasets.append(dict(ds_entry))
        _cached_md_blocks.append(_ds_md_str)
        if ds_truncated:
            any_truncated = True
        total_returned_rows += len(ds_masked)
        total_original_rows += ds_total

    primary_rows = masked_datasets[0]["rows"] if masked_datasets else []

    md_parts = [
        f"# {target['name']}",
        f"> 目录：{target.get('folder', '') or '根目录'} | 类型：{target.get('report_type', 'cpt').upper()} | 模式：{fr_res.get('query_mode', target.get('query_mode', 'excel_export'))}"
        + (f" | 参数：{json.dumps(params, ensure_ascii=False)}" if params else ""),
    ]
    md_parts.extend(_cached_md_blocks)

    full_detail_count = sum(
        max(0, int(d.get("total_rows") or 0) - int(d.get("full_total_row_count") or 0))
        for d in masked_datasets
    )
    has_multi_block = any(bool(d.get("multi_block")) for d in masked_datasets)

    empty_hint: Optional[str] = None
    discovered_params: List[Dict[str, Any]] = []
    if full_detail_count == 0 and not has_multi_block and target.get("report_type") in ("cpt", "frm"):
        try:
            async with sem:
                p_res = await asyncio.wait_for(
                    _get_report_params_cached(token_info, server, target, include_options=False),
                    timeout=3.0,
                )
            p_list = p_res.get("parameters") or []
            if p_list:
                discovered_params = p_list
                hint_lines = ["当前查询返回 0 行数据（注意：0 行也可能是所选条件下模板确实无数据或交叉条件过窄）。该报表支持以下参数："]
                user_raw_vals = list((raw_params or {}).values())
                has_empty_val = any(v == "" for v in user_raw_vals)
                has_arr_val = any(isinstance(v, list) for v in user_raw_vals)
                if has_empty_val:
                    hint_lines.append(
                        "- **你显式传了空串 `''`**：多选参数不要传 `''`（网关对空多选也会补空选 `''`）。请改传具体选项编码，或用 `expand_all=['参数名']` 展开全部编码一次查询。"
                    )
                else:
                    hint_lines.append("- 实际下发参数中未指定具体值的多选控件按空选（''）提交：0 行可能是筛选条件交集无数据或当日无业务，也可能是模板 SQL 未对空多选做判空（具体下发值见 applied_params）。建议核对下方原生面板参数。")
                if has_arr_val:
                    hint_lines.append("- 本次使用了多选数组参数，请核对数组里的编码是否属于当前日期区间有业务的门店/项目。")
                hint_lines.append("- 最多只允许做 **1 次**「减少筛选维度/放宽最具体限制」的交叉验证（例如去掉非用户指定的城市或门店限制）；若仍 0 行，请直接把原生预览链接交给用户核对，不要继续换词重试。")
                if caller_had_filters:
                    hint_lines.append("- 也可以查看模板默认参数下的概况（省略 params 查询）确认模板本身默认区间是否有数。")
                for p in p_list:
                    pname = p.get("name", "")
                    plabel = p.get("label", pname)
                    req_tag = "必填" if "必输" in str(p.get("watermark") or "") else "选填"
                    def_val = p.get("default_value", "")
                    line = f"- `{pname}`（{plabel}，{req_tag}"
                    if def_val not in (None, ""):
                        line += f"，默认=`{def_val}`"
                    line += "）"
                    opts = p.get("options") or []
                    if opts:
                        sample = " / ".join(
                            str(o.get("text") if o.get("text") and o.get("text") != o.get("value") else o.get("value"))
                            for o in opts[:10]
                        )
                        line += f"，可选值示例：{sample}"
                    hint_lines.append(line)
                empty_hint = "\n".join(hint_lines)
                md_parts.append(f"> {empty_hint.replace(chr(10), chr(10) + '> ')}")
        except Exception:
            pass

    empty_loop_warning = ""
    if (not raw_passthrough and not has_multi_block) and (_looks_like_empty_residual(fr_res) or full_detail_count == 0):
        lk = (str(user_id), str(target["entry_id"]))
        now_ts = time.time()
        fp = json.dumps(params, sort_keys=True, ensure_ascii=False, default=str)
        prev_fp = _empty_loop_last_fp.get(lk)
        _empty_loop_last_fp[lk] = fp
        hist = [ts for ts in _empty_loop_stats.get(lk, []) if now_ts - ts < 300.0]
        if prev_fp is None or fp != prev_fp:
            hist.append(now_ts)
        _empty_loop_stats[lk] = hist
        if len(_empty_loop_stats) > 5000:
            for k_old in list(_empty_loop_stats.keys()):
                _empty_loop_stats[k_old] = [t for t in _empty_loop_stats[k_old] if now_ts - t < 300.0]
                if not _empty_loop_stats[k_old]:
                    _empty_loop_stats.pop(k_old, None)
                    _empty_loop_last_fp.pop(k_old, None)
        if len(hist) >= 2:
            empty_loop_warning = (
                f"【网关强提醒：5 分钟内本报表已连续 {len(hist)} 次查询返回 0 行/空残行】"
                "请立即停止继续更换参数值盲试重调工具！这种高频连续空结果通常说明模板 SQL 内置了额外硬过滤条件（如业务状态/群人数/剔除特定门店等口径）或所选业务区间底表确实无数据。"
                "请直接把本次尝试的参数口径、下方原生页面预览链接和导出入口交给用户，建议用户在帆软原生页面核对参数面板实际选项或联系报表负责人确认口径与底表更新时效。"
            )
            await _safe_write_audit({
                "server_id": server_id, "user_id": user_id, "user_name": user_name, "dept_id": dept_id,
                "channel": channel, "action": "empty_result_loop", "target": target["entry_id"],
                "raw_params": params, "row_count": 0, "client_ip": client_ip, "user_agent": user_agent,
                "risk_level": "WARN",
                "detail": f"5分钟内连续 {len(hist)} 次返回空结果（疑似模板硬过滤/区间无数据），已触发停止盲试提醒",
            })

    unified_markdown = "\n\n".join(md_parts)
    summary_text = (
        f"报表【{target['name']}】（{target['report_type'].upper()} / {fr_res.get('source', '')}）"
        f"共 {len(masked_datasets)} 个数据集，JSON内联数据行数 {total_returned_rows} 行（Markdown 表格仅展示少量样本行）"
    )
    cache_stale_flag = bool(isinstance(fr_res, dict) and fr_res.get("_stale_served"))
    cache_age_seconds = 0
    if cache_stale_flag:
        try:
            cache_age_seconds = max(0, int(time.time() - float(fr_res.get("_cache_created_at") or time.time())))
        except (TypeError, ValueError):
            cache_age_seconds = 0
        age_min = max(1, int(round(cache_age_seconds / 60.0)))
        summary_text = (
            f"【数据时效提示】本次为减少等待秒回了约 {age_min} 分钟前的缓存数据，后台正在自动刷新最新结果；"
            "若用户要求最新实时结果，可用 force_refresh=True 重查。\n\n" + summary_text
        ) + f"（秒回近期缓存·{age_min}分钟前）"
    elif cache_hit:
        summary_text += "（命中缓存）"
    if any_truncated:
        summary_text += (
            f"；注意口径：帆软本次实际查出 {total_original_rows} 行有效行（数值汇总/维度分布基于有效行精确计算，已剔除跨页重复表头），"
            f"JSON datasets.rows 仅内联预览前 {max_rows} 行/数据集；如需全量明细行请调 export_report 下载原生文件或调 analyze_report 分组汇总"
        )
    if has_multi_block:
        summary_text = (
            "【多区块复合排版：内联列名与列值存在错位，已关闭数值汇总】该模板在同一 Sheet 内纵向堆叠了多个不同结构的子表，"
            "按位置展平后列头只取了第一组子表的名称（可能把订单数显示成环比%或把不同子表金额混在一起），"
            "**内联结果严禁当作各子表的真实指标或合计转述给用户**。请把 preview_url 原生链接发给用户查看真实排版，或用 export_report 下载原生 Excel 按各子表区域解析。\n\n" + summary_text
        )
    elif full_detail_count == 0:
        summary_text = (
            "【无有效业务明细数据】本次返回的实际纯明细行数为 0（原始解析中只有空残值行/小计或合计行），请勿当作有业务数据汇报给用户。\n\n" + summary_text
        )
    if isinstance(fr_res, dict) and fr_res.get("image_heavy"):
        summary_text = (
            "【图表图片型模板：内联碎片文字不可当业务数据】原生导出 Excel 里主要是嵌入的图表图片（曲线/看板图），"
            "内联解析出的少量文字（如“预算完成率 / 0% / 去年同期”）只是图片旁的标签碎片，**不是真实业绩数值**。"
            "请把 preview_url 原生链接发给用户查看真实图表，或用 export_report 下载原文件。\n\n" + summary_text
        )
    for _cn in (param_notes or []):
        if isinstance(_cn, str) and _cn.startswith("【重要"):
            summary_text = _cn + "\n\n" + summary_text

    latency_ms = int((time.time() - t0) * 1000)

    audit_id = -1
    try:
        audit_id = await _write_audit_async({
            "server_id": server_id,
            "user_id": user_id,
            "user_name": user_name,
            "dept_id": dept_id,
            "channel": channel,
            "action": "query_cached" if cache_hit else "query",
            "target": target["entry_id"],
            "clicked_element": f"{channel}:{target['name']}",
            "raw_params": params,
            "injected_params": params,
            "row_count": total_returned_rows,
            "latency_ms": latency_ms,
            "client_ip": client_ip,
            "user_agent": user_agent,
            "risk_level": "NORMAL",
            "detail": f"安全取数成功【{target['name']}】，返回 {total_returned_rows} 行" + (" (陈旧缓存秒回，后台刷新中)" if cache_stale_flag else (" (缓存命中)" if cache_hit else "")),
        })
    except RuntimeError:
        if settings.get("fail_closed_enabled", True):
            raise HTTPException(status_code=503, detail="审计系统不可用，已触发 Fail-Closed 熔断，拒绝返回数据")

    base_prefix = _build_base_prefix(settings)
    _qs_params = {k: ("__ALL_ITEMS__" if isinstance(v, list) and len(v) > 100 else v) for k, v in params.items()}
    qs_extra = ("&" + urllib.parse.urlencode(_qs_params, doseq=True)) if _qs_params else ""
    export_links = {
        "csv": f"{base_prefix}/api/v1/export/{target['entry_id']}?format=csv{qs_extra}",
        "json": f"{base_prefix}/api/v1/export/{target['entry_id']}?format=json{qs_extra}",
        "markdown": f"{base_prefix}/api/v1/export/{target['entry_id']}?format=markdown{qs_extra}",
        "excel": f"{base_prefix}/api/v1/export/{target['entry_id']}?format=excel{qs_extra}",
    }

    payload: Dict[str, Any] = {
        "protocol": "fr-ai-unified/v1",
        "audit_id": audit_id,
        "server_id": server_id,
        "report": {
            "entry_id": target["entry_id"],
            "name": target["name"],
            "path": target["path"],
            "folder": target.get("folder", ""),
            "report_type": target.get("report_type", "cpt"),
            "query_mode": fr_res.get("query_mode", target.get("query_mode", "excel_export")),
            "params_used": params,
        },
        "datasets": masked_datasets,
        "markdown": unified_markdown,
        "summary": summary_text,
        "empty_loop_warning": empty_loop_warning,
        "export_links": export_links,
        "rows": primary_rows,
        "row_count": total_returned_rows,
        "total_original_rows": total_original_rows,
        "detail_row_count": full_detail_count,
        "truncated": any_truncated,
        "image_heavy": bool(isinstance(fr_res, dict) and fr_res.get("image_heavy")),
        "preview_url": fr_res.get("preview_url", ""),
        "parameters": fr_res.get("parameters", params),
        "cached": cache_hit,
        "cache_hit": cache_hit,
        "cache_stale": cache_stale_flag,
        "cache_age_seconds": cache_age_seconds,
        "param_notes": param_notes,
        "applied_params": params,
        "latency_ms": latency_ms,
        "entry_id": target["entry_id"],
        "report_name": target["name"],
        "report_title": fr_res.get("report_title", target["name"]),
        "report_type": target["report_type"],
        "query_mode": fr_res.get("query_mode", target["query_mode"]),
        "source": fr_res.get("source", "LIVE_FR_11.5"),
    }
    if empty_hint:
        payload["empty_hint"] = empty_hint
        payload["discovered_params"] = discovered_params
    return payload


async def execute_secure_analysis(
    token_info: Dict[str, Any],
    entry_id: str,
    raw_params: Optional[Dict[str, Any]] = None,
    filters: Optional[List[Dict[str, Any]]] = None,
    group_by: Optional[List[str]] = None,
    metrics: Optional[Any] = None,
    sort_by: str = "",
    sort_order: str = "desc",
    limit: int = 50,
    offset: int = 0,
    dataset_index: int = 0,
    include_total_rows: bool = False,
    channel: str = "MCP",
    client_ip: str = "127.0.0.1",
    user_agent: str = "",
    force_refresh: bool = False,
    expand_all: Optional[List[str]] = None,
    raw_passthrough: bool = False,
) -> Dict[str, Any]:
    """Run server-side full-dataset filtering, grouping, aggregation, sorting, and pagination."""
    t0 = time.time()
    params = {k: v for k, v in (raw_params or {}).items() if v is not None}
    if _contains_param_placeholder(params):
        raise HTTPException(
            status_code=400,
            detail="检测到模板占位符尚未替换（形如 <...>）。请先把 params 里的 <...> 占位符换成 inspect_report_params 返回的真实参数值后再查询。",
        )
    settings = db.get_settings()
    server, server_id, user_id, user_name, dept_id = _resolve_user_ctx(token_info)
    await _enforce_query_gates(settings, entry_id, params, channel, client_ip, user_agent, server_id, user_id, user_name, dept_id)
    target = await _require_visible_target(token_info, server, server_id, user_id, user_name, dept_id, entry_id, params, channel, client_ip, user_agent, f"越权分析拦截：entry_id={entry_id} 不在用户【{user_name}】可见目录树中")

    caller_had_filters = bool(expand_all) or bool(raw_params and any(v not in (None, "") and v != [] for v in raw_params.values()))
    fail_closed_probe = False if raw_passthrough else bool(settings.get("param_probe_fail_closed_enabled", True))
    try:
        params, param_notes = await asyncio.wait_for(
            resolve_biz_params(token_info, server, target, params, expand_all=expand_all, raw_passthrough=raw_passthrough),
            timeout=20.0,
        )
    except asyncio.TimeoutError as exc:
        if fail_closed_probe:
            raise HTTPException(
                status_code=504,
                detail="参数探测超时（超过20秒未完成），已按防误查保护终止，请缩小筛选或稍后重试（已阻止裸传参数查询全量）",
            ) from exc
        params = {k: v for k, v in (params or {}).items() if v is not None}
        param_notes = ["参数解析超过 20 秒未完成，已按当前参数直接分析查询"]
    cache_ttl = int(settings.get("cache_ttl_seconds", 300))
    sorted_params_json = json.dumps(params, sort_keys=True, ensure_ascii=False, default=str)
    cache_key = (server_id, user_id, f"{str(server.get('base_url') or '')}|{target['entry_id']}", sorted_params_json)
    cache_hit = False
    fr_res: Optional[Dict[str, Any]] = None
    if force_refresh:
        _query_cache.pop(cache_key, None)
        _query_cache_lru.pop(cache_key, None)
        _query_cache_meta.pop(cache_key, None)

    max_parse_mb = int(settings.get("max_ai_parse_mb", 50))
    sem = _get_concurrency_semaphore(int(settings.get("max_concurrent_queries", 24)))
    a_session_out: Dict[str, Any] = {}
    try:
        _abudget_total = max(5.0, min(120.0, float(settings.get("query_total_timeout_seconds", 42) or 42)))
        _abudget = max(6.0, _abudget_total - (time.time() - t0))
        fr_res, cache_hit = await asyncio.wait_for(
            _fetch_live_deduped(
                cache_key=cache_key,
                cache_ttl=cache_ttl,
                sem=sem,
                fetch_fn=lambda: _call_fr_with_renew(
                    token_info,
                    server,
                    lambda ft: _query_live_keep_session(
                        server["base_url"],
                        ft,
                        target,
                        params,
                        max_parse_mb=max_parse_mb,
                        _session_out=a_session_out,
                    ),
                ),
                timeout_seconds=_abudget,
                user_id=user_id,
                per_user_limit=int(settings.get("per_user_concurrent_queries", 4) or 4),
                stale_ttl=int(settings.get("stale_cache_serve_seconds", 600) or 0),
                use_shared_cache=bool(settings.get("shared_cache_enabled", True)),
                skip_cache_read=force_refresh,
            ),
            timeout=_abudget,
        )
    except (asyncio.TimeoutError, TimeoutError) as exc:
        raise HTTPException(status_code=504, detail=f"分析取数超过 {int(_abudget)} 秒未完成，网关已主动终止以保护并发与客户端超时预算，请缩小筛选范围后重试") from exc
    except FRAuthExpiredError as exc:
        raise HTTPException(status_code=401, detail=str(exc))
    except FRClientError as exc:
            raise HTTPException(status_code=_fr_error_status(exc), detail=str(exc))
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"帆软报表取数失败: {exc}")

    if a_session_out.get("sid") and not fr_res.get("oversized"):
        await asyncio.to_thread(
            _save_reusable_fr_session,
            server_id, user_id, target["entry_id"], params, a_session_out.get("sid"),
            server_base=server["base_url"], fr_token=_get_fr_token(token_info),
        )

    if fr_res.get("oversized"):
        raw_size_mb = fr_res.get("raw_size_mb", 0)
        raise HTTPException(
            status_code=413,
            detail=(
                f"该报表原始数据文件过大（{raw_size_mb} MB，超过 AI 内存解析上限 {max_parse_mb} MB），"
                "已拦截分析防 OOM；请补充筛选参数缩小范围后重试，或调用 export_report(format='excel') 原生流式下载完整文件。"
            ),
        )

    raw_datasets = fr_res.get("datasets") or []
    if not raw_datasets:
        fallback_rows = fr_res.get("rows") or []
        fallback_cols = (
            list(fallback_rows[0].keys())
            if fallback_rows and isinstance(fallback_rows[0], dict)
            else []
        )
        raw_datasets = [
            {
                "name": fr_res.get("report_title", target["name"]),
                "kind": "table",
                "columns": fallback_cols,
                "rows": fallback_rows,
                "row_count": len(fallback_rows),
                "total_rows": len(fallback_rows),
                "truncated": False,
            }
        ]

    if dataset_index < 0 or dataset_index >= len(raw_datasets):
        raise HTTPException(
            status_code=400,
            detail=f"dataset_index={dataset_index} 越界，该报表共 {len(raw_datasets)} 个数据集（有效范围 0..{len(raw_datasets) - 1}）",
        )

    ds = raw_datasets[dataset_index]
    field_mask_on = bool(settings.get("field_mask_enabled", True))
    field_rules = settings.get("mask_field_rules") or []
    if not ds.get("_cleaned_ok") and len(ds.get("rows") or []) >= 1000:
        await _run_cpu_thread(_clean_ds_rows_inplace, ds)
    else:
        _clean_ds_rows_inplace(ds)
    if ds.get("multi_block") and (group_by or metrics):
        raise HTTPException(
            status_code=400,
            detail="该报表为多区块复合排版（同一 Sheet 内堆叠多个不同结构子表），内联按位置展平存在列错位风险，已禁止对其做分组汇总/指标计算以防算错。请调用 export_report 下载原生 Excel 按各子表区域解析，或把 preview_url 发给用户查看原生报表。",
        )

    _ana_key = (
        json.dumps(filters or [], sort_keys=True, ensure_ascii=False, default=str),
        tuple(group_by or ()),
        json.dumps(metrics, sort_keys=True, ensure_ascii=False, default=str),
        str(sort_by or ""),
        str(sort_order or "desc"),
        int(limit),
        int(offset),
        bool(include_total_rows),
        bool(field_mask_on),
        json.dumps(field_rules, sort_keys=True, ensure_ascii=False),
    )
    _ana_cache = ds.get("_analysis_cache")
    if isinstance(_ana_cache, OrderedDict) and _ana_key in _ana_cache:
        _ana_cache.move_to_end(_ana_key)
        analysis = dict(_ana_cache[_ana_key])
    else:
        try:
            analysis = await _run_cpu_thread(
                analyze_dataset,
                ds,
                filters=filters,
                group_by=group_by,
                metrics=metrics,
                sort_by=sort_by,
                sort_order=sort_order,
                limit=limit,
                offset=offset,
                include_total_rows=include_total_rows,
                mask_enabled=field_mask_on,
                mask_rules=field_rules,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if not isinstance(_ana_cache, OrderedDict):
            _ana_cache = OrderedDict()
            ds["_analysis_cache"] = _ana_cache
        _ana_cache[_ana_key] = analysis
        _ana_cache.move_to_end(_ana_key)
        while len(_ana_cache) > 32:
            _ana_cache.popitem(last=False)

    latency_ms = int((time.time() - t0) * 1000)
    audit_id = -1
    try:
        audit_id = await _write_audit_async({
            "server_id": server_id,
            "user_id": user_id,
            "user_name": user_name,
            "dept_id": dept_id,
            "channel": channel,
            "action": "analyze_report",
            "target": target["entry_id"],
            "clicked_element": f"{channel}:analyze:{target['name']}",
            "raw_params": {
                "params": params,
                "filters": filters or [],
                "group_by": group_by or [],
                "sort_by": sort_by,
            },
            "injected_params": params,
            "row_count": analysis["returned_rows"],
            "latency_ms": latency_ms,
            "client_ip": client_ip,
            "user_agent": user_agent,
            "risk_level": "NORMAL",
            "detail": (
                f"服务端分析报表【{target['name']}】mode={analysis['mode']} "
                f"matched={analysis['matched_rows']} returned={analysis['returned_rows']} cache_hit={cache_hit}"
            ),
        })
    except RuntimeError:
        if settings.get("fail_closed_enabled", True):
            raise HTTPException(status_code=503, detail="审计系统不可用，已触发 Fail-Closed 熔断，拒绝返回分析结果")

    meta_parts = [
        f"模式：`{analysis['mode']}`",
        f"全量：`{analysis['source_total_rows']}` 行",
        f"命中：`{analysis['matched_rows']}` 行",
        f"返回：`{analysis['returned_rows']}` 行",
    ]
    if analysis.get("group_by"):
        meta_parts.append(f"分组：{', '.join(analysis['group_by'])}")
    if analysis.get("filters_applied"):
        f_strs = [f"{f['column']} {f['op']} {f.get('value')}" for f in analysis["filters_applied"]]
        meta_parts.append(f"筛选：{' 且 '.join(f_strs)}")
    if cache_hit:
        meta_parts.append("命中TTL缓存")

    md_parts = [
        f"# {target['name']} — 服务端精准分析",
        "- " + " | ".join(meta_parts),
        rows_to_markdown(analysis["rows"], max_preview=min(len(analysis["rows"]), 200)),
    ]
    if analysis.get("mode") != "detail" and not metrics and analysis.get("group_by"):
        md_parts.append("> 注：本次未指定 metrics，已按默认规则挑选可加总数值列（最多 5 个）及记录数做汇总，其余数值列未纳入；需要特定指标请显式传 metrics 参数。")
    if analysis["mode"] == "detail":
        matched_profs = analysis.get("matched_column_profiles") or {}
        num_profs = [
            (col_name, prof)
            for col_name, prof in matched_profs.items()
            if isinstance(prof, dict) and prof.get("kind") == "numeric"
        ][:10]
        if num_profs:
            p_lines = [
                (f"- {col_name}: 最小={prof['min']}, 最大={prof['max']}, 均值={prof['avg']}（比率/单价类指标，不做跨行合计）" if prof.get("non_additive") else f"- {col_name}: 合计={prof['sum']}, 最小={prof['min']}, 最大={prof['max']}, 均值={prof['avg']}")
                for col_name, prof in num_profs
            ]
            md_parts.append("**筛选命中行确定性数值汇总（已排除脱敏列）**\n" + "\n".join(p_lines))

    summary_text = (
        f"报表【{target['name']}】服务端分析（{analysis['mode']}）："
        f"全量 {analysis['source_total_rows']} 行，命中 {analysis['matched_rows']} 行，返回 {analysis['returned_rows']} 行"
        + ("（命中TTL缓存）" if cache_hit else "")
    )
    payload: Dict[str, Any] = {
        "protocol": "fr-ai-unified/v1",
        "audit_id": audit_id,
        "server_id": server_id,
        "entry_id": target["entry_id"],
        "report_name": target["name"],
        "cache_hit": cache_hit,
        "param_notes": param_notes,
        "applied_params": params,
        "latency_ms": latency_ms,
        "summary": summary_text,
        "markdown": "\n\n".join(md_parts),
        **analysis,
    }
    return payload


async def export_report_excel_secure(
    token_info: Dict[str, Any],
    entry_id: str,
    raw_params: Optional[Dict[str, Any]] = None,
    channel: str = "EXPORT",
    client_ip: str = "127.0.0.1",
    user_agent: str = "",
) -> Tuple[bytes, str]:
    t0 = time.time()
    params = {k: v for k, v in (raw_params or {}).items() if v is not None}
    settings = db.get_settings()
    server, server_id, user_id, user_name, dept_id = _resolve_user_ctx(token_info)
    target = await _require_visible_target(token_info, server, server_id, user_id, user_name, dept_id, entry_id, params, channel, client_ip, user_agent, f"越权导出 Excel 拦截：entry_id={entry_id}")

    fr_tok = _get_fr_token(token_info)
    sem = _get_concurrency_semaphore(int(settings.get("max_concurrent_queries", 24)))
    try:
        async with sem:
            xlsx_bytes, filename = await export_report_excel_bytes(server["base_url"], fr_tok, target, params)
    except FRAuthExpiredError as exc:
        raise HTTPException(status_code=401, detail=str(exc))
    except FRClientError as exc:
            raise HTTPException(status_code=_fr_error_status(exc), detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"导出 Excel 失败: {exc}")

    latency_ms = int((time.time() - t0) * 1000)
    try:
        await _write_audit_async({
            "server_id": server_id,
            "user_id": user_id,
            "user_name": user_name,
            "dept_id": dept_id,
            "channel": channel,
            "action": "export",
            "target": target["entry_id"],
            "raw_params": params,
            "injected_params": params,
            "row_count": 0,
            "latency_ms": latency_ms,
            "client_ip": client_ip,
            "user_agent": user_agent,
            "risk_level": "NORMAL",
            "detail": f"导出 Excel 文件【{filename}】（{len(xlsx_bytes)} bytes）",
        })
    except RuntimeError:
        if settings.get("fail_closed_enabled", True):
            raise HTTPException(status_code=503, detail="审计系统不可用，已触发 Fail-Closed 熔断，拒绝导出")

    return xlsx_bytes, filename


async def authorize_export_link_secure(
    token_info: Dict[str, Any],
    entry_id: str,
    raw_params: Optional[Dict[str, Any]] = None,
    fmt: str = "excel",
    channel: str = "MCP_EXPORT",
    client_ip: str = "127.0.0.1",
    user_agent: str = "",
    prefetch: bool = True,
) -> Dict[str, Any]:
    """Fast zero-parse RBAC + rate-limit + Fail-Closed audit gate for issuing a streaming export URL."""
    t0 = time.time()
    params = {k: v for k, v in (raw_params or {}).items() if v is not None}
    settings = db.get_settings()
    server, server_id, user_id, user_name, dept_id = _resolve_user_ctx(token_info)
    await _enforce_query_gates(settings, entry_id, params, channel, client_ip, user_agent, server_id, user_id, user_name, dept_id, check_anti=False)
    target = await _require_visible_target(token_info, server, server_id, user_id, user_name, dept_id, entry_id, params, channel, client_ip, user_agent, f"越权申请导出链接拦截：entry_id={entry_id}")

    extype = str(settings.get("excel_export_type") or "").strip().lower()
    latency_ms = int((time.time() - t0) * 1000)
    audit_id = -1
    try:
        audit_id = await _write_audit_async({
            "server_id": server_id,
            "user_id": user_id,
            "user_name": user_name,
            "dept_id": dept_id,
            "channel": channel,
            "action": "export_link_issued",
            "target": target["entry_id"],
            "raw_params": params,
            "injected_params": params,
            "row_count": 0,
            "latency_ms": latency_ms,
            "client_ip": client_ip,
            "user_agent": user_agent,
            "risk_level": "NORMAL",
            "detail": f"签发原生流式导出链接【{target['name']}】(format={fmt}, extype={extype})",
        })
    except RuntimeError:
        if settings.get("fail_closed_enabled", True):
            raise HTTPException(status_code=503, detail="审计系统不可用，已触发 Fail-Closed 熔断，拒绝签发导出链接")

    base_prefix = _build_base_prefix(settings)
    _qs_params = {k: ("__ALL_ITEMS__" if isinstance(v, list) and len(v) > 100 else v) for k, v in params.items()}
    qs_extra = ("&" + urllib.parse.urlencode(_qs_params, doseq=True)) if _qs_params else ""
    export_url = f"{base_prefix}/api/v1/export/{target['entry_id']}?format={fmt}{qs_extra}"
    if prefetch and settings.get("export_prefetch_enabled", True) and (target.get("report_type") or "cpt").lower() == "cpt":
        try:
            _schedule_export_prefetch(token_info, target, params, "csv" if str(fmt).strip().lower() == "csv" else "excel")
        except Exception:
            pass
    return {
        "report": target,
        "audit_id": audit_id,
        "export_url": export_url,
        "excel_export_type": extype,
    }


async def prepare_export_excel_stream_secure(
    token_info: Dict[str, Any],
    entry_id: str,
    raw_params: Optional[Dict[str, Any]] = None,
    channel: str = "EXPORT",
    client_ip: str = "127.0.0.1",
    user_agent: str = "",
    fmt: str = "excel",
) -> Tuple[str, str, AsyncIterator[bytes], int]:
    """Prepare a zero-copy streaming native export (Excel 默认分页全部页 / CSV 帆软原生) with RBAC & audit."""
    t0 = time.time()
    params = {k: v for k, v in (raw_params or {}).items() if v is not None}
    settings = db.get_settings()
    settings_version = _get_settings_version_safe()
    settings_mask_sig = _mask_sig_from_settings(settings)
    server, server_id, user_id, user_name, dept_id = _resolve_user_ctx(token_info)
    await _enforce_query_gates(settings, entry_id, params, channel, client_ip, user_agent, server_id, user_id, user_name, dept_id)
    target = await _require_visible_target(token_info, server, server_id, user_id, user_name, dept_id, entry_id, params, channel, client_ip, user_agent, f"越权导出 Excel 拦截：entry_id={entry_id}")

    report_type = (target.get("report_type") or "cpt").lower()
    fmt_norm = "csv" if str(fmt).strip().lower() == "csv" else "excel"
    extype = str(settings.get("excel_export_type") or "").strip().lower()
    timeout_seconds = float(settings.get("export_timeout_seconds", 300))
    is_fvs = (report_type == "fvs") and fmt_norm == "excel"
    action_name = (
        "export_excel_fvs" if is_fvs
        else ("export_csv_native_stream" if fmt_norm == "csv" else "export_excel_native_stream")
    )
    origin_tag = "MCP下载链接·" if channel == "MCP_EXPORT" else ""

    audit_id = -1
    try:
        audit_id = await _write_audit_async({
            "server_id": server_id,
            "user_id": user_id,
            "user_name": user_name,
            "dept_id": dept_id,
            "channel": channel,
            "action": action_name,
            "target": target["entry_id"],
            "clicked_element": target.get("name") or "",
            "raw_params": params,
            "injected_params": params,
            "row_count": 0,
            "latency_ms": int((time.time() - t0) * 1000),
            "client_ip": client_ip,
            "user_agent": user_agent,
            "risk_level": "NORMAL",
            "detail": "{}开始原生导出 {}【{}】（mode={}）".format(
                origin_tag,
                fmt_norm.upper(), target["name"],
                "fvs_workbook" if is_fvs else ("native_stream:" + (extype or "default_all_pages")),
            ),
        })
    except RuntimeError:
        if settings.get("fail_closed_enabled", True):
            raise HTTPException(status_code=503, detail="审计系统不可用，已触发 Fail-Closed 熔断，拒绝导出")

    if is_fvs:
        res = await execute_secure_query(
            token_info=token_info,
            entry_id=target["entry_id"],
            raw_params=params,
            channel=channel,
            client_ip=client_ip,
            user_agent=user_agent,
        )
        xlsx_bytes = await asyncio.to_thread(datasets_to_xlsx_bytes, target["name"], res.get("datasets") or [])
        filename = f"{target['name']}.xlsx"
        media_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

        async def _fvs_stream() -> AsyncIterator[bytes]:
            stamped_fvs = await _run_cpu_thread(stamp_export_watermark_bytes, xlsx_bytes, user_id, user_name)
            yield stamped_fvs
            elapsed_ms = int((time.time() - t0) * 1000)
            size_mb = round(len(xlsx_bytes) / (1024 * 1024), 3)
            try:
                await _run_audit_db(db.update_audit_detail,
                    audit_id,
                    f"导出 FVS Excel 完成【{filename}】（{len(xlsx_bytes)} bytes / {size_mb} MB）",
                    elapsed_ms,
                )
            except Exception:
                pass

        return filename, media_type, _fvs_stream(), audit_id

    expand_raw = params.pop("__expand_all__", "")
    expand_list = [x.strip() for x in str(expand_raw).split(",") if x.strip()] if expand_raw else None
    _fc_tok = _param_probe_fail_closed_override.set(False)
    try:
        params, _exp_notes = await resolve_biz_params(token_info, server, target, params, expand_all=expand_list)
    finally:
        _param_probe_fail_closed_override.reset(_fc_tok)
    cache_key = _export_cache_key(token_info, target["entry_id"], fmt_norm, extype, params, mask_sig=settings_mask_sig)

    def _cached_stream_gen(fn_c: str, data_c: bytes, cross_worker: bool = False) -> AsyncIterator[bytes]:
        async def _gen() -> AsyncIterator[bytes]:
            try:
                mv = memoryview(data_c)
                for off in range(0, len(mv), 262144):
                    yield bytes(mv[off:off + 262144])
            finally:
                elapsed_ms = int((time.time() - t0) * 1000)
                size_mb = round(len(data_c) / (1024 * 1024), 3)
                hit_txt = "命中导出结果缓存（跨worker共享）" if cross_worker else "命中导出结果缓存：同人同参数 4 分钟内复用/预生成合并"
                try:
                    await _run_audit_db(db.update_audit_detail,
                        audit_id,
                        f"原生流式 {fmt_norm.upper()} 导出完成【{fn_c}】（{hit_txt}，跳过帆软重算；{len(data_c)} bytes / {size_mb} MB）",
                        elapsed_ms,
                    )
                except Exception:
                    pass
        return _gen()

    cached_hit = await _export_cache_get_async(cache_key)
    if cached_hit is not None:
        cfn, cmt, cdata = cached_hit
        return cfn, cmt, _cached_stream_gen(cfn, cdata), audit_id

    inflight_task = _EXPORT_INFLIGHT.get(cache_key)
    if inflight_task is not None and not inflight_task.done():
        try:
            await asyncio.wait_for(asyncio.shield(inflight_task), timeout=max(5.0, timeout_seconds + 10.0))
        except Exception:
            pass
        cached_hit = await _export_cache_get_async(cache_key)
        if cached_hit is not None:
            cfn, cmt, cdata = cached_hit
            return cfn, cmt, _cached_stream_gen(cfn, cdata), audit_id

    lease_key = _export_lease_key(cache_key)
    lease_token = ""
    export_sem = _get_export_semaphore(int(settings.get("max_concurrent_exports", 12)))
    stream_st: Dict[str, Any] = {
        "sem": export_sem,
        "sem_held": False,
        "lease_key": "",
        "lease_token": "",
        "hb": None,
        "inner_gen": None,
        "closed": False,
        "started": False,
        "cleanup_lock": threading.Lock(),
    }
    handed_off = False
    try:
        if lease_key:
            lease_token, peer_hit = await _export_lease_acquire_or_wait_peer(cache_key, lease_key)
            if peer_hit is not None:
                cfn, cmt, cdata = peer_hit
                return cfn, cmt, _cached_stream_gen(cfn, cdata, True), audit_id
            if lease_token:
                stream_st["lease_key"] = lease_key
                stream_st["lease_token"] = str(lease_token)
        hb = _ExportLeaseHeartbeat(lease_key, stream_st["lease_token"]) if (stream_st["lease_key"] and stream_st["lease_token"]) else None
        stream_st["hb"] = hb
        if hb is not None:
            await hb.start()
        try:
            await asyncio.wait_for(export_sem.acquire(), timeout=max(0.05, float(_EXPORT_QUEUE_TIMEOUT or 30.0)))
        except (asyncio.TimeoutError, TimeoutError) as exc:
            raise HTTPException(status_code=503, detail="导出并发槽位排队超时，当前导出任务繁忙，请稍后重试") from exc
        stream_st["sem_held"] = True
        filename, media_type, inner_gen, source_tag, stage_timings = await _open_export_stream_smart(
            token_info, server, server_id, target, params, extype, timeout_seconds, fmt_norm
        )
        stream_st["inner_gen"] = inner_gen
        handed_off = True
    except FRAuthExpiredError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except FRClientError as exc:
        raise HTTPException(status_code=_fr_error_status(exc), detail=str(exc)) from exc
    except HTTPException:
        raise
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"流式导出 Excel 失败: {exc}") from exc
    finally:
        if not handed_off:
            _export_stream_cleanup_resources(stream_st)

    def _timing_suffix() -> str:
        lab_map = [("view_ms", "打开报表"), ("dialog_ms", "提交参数"), ("check_ms", "导出登记"), ("first_byte_ms", "首字节"), ("stream_ms", "流下载"), ("mask_ms", "字段脱敏"), ("stamp_ms", "水印写入")]
        parts = [f"{lab}{int(round(float(stage_timings.get(k))))}ms" for k, lab in lab_map if stage_timings.get(k) is not None]
        tag_note = "复用帆软已算会话免重跑SQL，" if source_tag == "reuse_session" else ""
        return ("；阶段耗时：" + tag_note + " ".join(parts)) if (parts or tag_note) else ""

    async def _tracked_stream() -> AsyncIterator[bytes]:
        total_bytes = 0
        finished = False
        it = inner_gen.__aiter__()
        idle_to = max(0.05, float(_EXPORT_STREAM_IDLE_TIMEOUT or 60.0))
        try:
            while True:
                try:
                    ok, chunk = await asyncio.wait_for(_export_next_item(it), timeout=idle_to)
                except (asyncio.TimeoutError, TimeoutError) as exc:
                    raise HTTPException(status_code=504, detail="上游导出流数据空闲超时，已主动关闭连接并释放导出资源") from exc
                if not ok:
                    break
                if hb is not None and hb.state.get("lost"):
                    raise HTTPException(status_code=503, detail="导出任务租约已失效，已安全中止本次导出")
                total_bytes += len(chunk)
                yield chunk
            finished = True
        finally:

            close_inner = getattr(inner_gen, "aclose", None)
            if close_inner is not None:
                try:
                    await close_inner()
                except BaseException:
                    pass
            elapsed_ms = int((time.time() - t0) * 1000)
            size_mb = round(total_bytes / (1024 * 1024), 3)
            state_label = "完成" if finished else "中断"
            try:
                await _run_audit_db(db.update_audit_detail,
                    audit_id,
                    f"{origin_tag}原生流式 {fmt_norm.upper()} 导出{state_label}【{filename}】（extype={extype or 'default_all_pages'}, {total_bytes} bytes / {size_mb} MB）{_timing_suffix()}",
                    elapsed_ms,
                )
            except Exception:
                pass

    mask_export_on = bool(settings.get("field_mask_enabled", True))
    mask_rules = settings.get("mask_field_rules") or []

    async def _stamped_native_stream() -> AsyncIterator[bytes]:
        spool = None
        tracked = _tracked_stream()
        try:
            if fmt_norm != "excel":
                chunks_hold: List[bytes] = []
                hold_bytes = 0
                can_cache = True
                csv_completed = False
                csv_iter: AsyncIterator[bytes] = (
                    mask_csv_chunks_stream(tracked, mask_rules, True)
                    if mask_export_on and mask_rules
                    else tracked
                )
                async for chunk in csv_iter:
                    if can_cache:
                        if (hb is None or not hb.state.get("lost")) and hold_bytes + len(chunk) <= _EXPORT_RESULT_CACHE_MAX_BYTES:
                            chunks_hold.append(chunk)
                            hold_bytes += len(chunk)
                        else:
                            can_cache = False
                            chunks_hold = []
                    yield chunk
                csv_completed = True
                if csv_completed and can_cache and (hb is None or not hb.state.get("lost")) and _settings_version_unchanged(settings_version):
                    try:
                        data_all = b"".join(chunks_hold)
                        await _export_cache_put_async(cache_key, filename, media_type, data_all)
                    except Exception:
                        pass
                return
            spool = tempfile.SpooledTemporaryFile(max_size=64 * 1024 * 1024)
            spool_total = 0
            max_buf_bytes = int(_EXPORT_MAX_BUFFER_BYTES or 0)
            async for chunk in tracked:
                spool_total += len(chunk)
                if max_buf_bytes > 0 and spool_total > max_buf_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"导出文件体积超过网关缓冲上限（{max_buf_bytes / 1048576:.0f} MB），已中止导出并释放资源",
                    )
                await asyncio.to_thread(spool.write, chunk)

            spool.seek(0)
            raw_b = await asyncio.to_thread(spool.read)
            mask_cells = 0
            do_mask = bool(mask_export_on and mask_rules)
            wm_text = build_export_watermark_text(user_id, user_name)
            _t_proc0 = time.time()
            try:
                stamped, mask_cells = await _run_cpu_thread(
                    transform_xlsx_bytes,
                    raw_b,
                    mask_rules if do_mask else None,
                    do_mask,
                    wm_text,
                    _stamp_worksheet_xml,
                )
            except Exception as exc:
                if do_mask or isinstance(exc, ValueError):
                    raise HTTPException(status_code=500, detail=f"导出文件字段脱敏/格式校验失败，已阻断未脱敏文件下发（{type(exc).__name__}）") from exc
                stamped = raw_b
            finally:
                del raw_b
            try:
                await asyncio.to_thread(spool.close)
            except Exception:
                pass
            _proc_ms = int((time.time() - _t_proc0) * 1000)
            if do_mask:
                stage_timings["mask_ms"] = _proc_ms
            stage_timings["mask_cells"] = mask_cells
            try:
                stage_timings["stamp_ms"] = _proc_ms
                if (hb is None or not hb.state.get("lost")) and len(stamped) <= _EXPORT_RESULT_CACHE_MAX_BYTES and _settings_version_unchanged(settings_version):
                    await _export_cache_put_async(cache_key, filename, media_type, stamped)
                mc_note = f"，字段脱敏 {mask_cells} 格" if mask_export_on and mask_rules else ""
                await _run_audit_db(db.update_audit_detail,
                    audit_id,
                    f"原生流式 {fmt_norm.upper()} 导出完成【{filename}】（extype={extype or 'default_all_pages'}, {len(stamped)} bytes / {round(len(stamped) / (1024 * 1024), 3)} MB{mc_note}）{_timing_suffix()}",
                    int((time.time() - t0) * 1000),
                )
            except Exception:
                pass
            view = memoryview(stamped)
            for off in range(0, len(stamped), 262144):
                yield bytes(view[off:off + 262144])
        finally:
            try:
                try:
                    await asyncio.shield(tracked.aclose())
                except BaseException:
                    pass
            finally:
                if spool is not None:
                    try:
                        await asyncio.to_thread(spool.close)
                    except Exception:
                        pass

    return filename, media_type, _ManagedExportStream(_stamped_native_stream(), stream_st), audit_id


__all__ = [
    "db",
    "check_login_bruteforce",
    "record_login_failure",
    "clear_login_failure",
    "list_user_reports_secure",
    "inspect_report_params_secure",
    "execute_secure_query",
    "authorize_export_link_secure",
    "prepare_export_excel_stream_secure",
    "export_report_excel_secure",
    "datasets_to_csv_text",
    "datasets_to_xlsx_bytes",
]
