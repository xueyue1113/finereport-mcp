import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import threading
import time
import urllib.parse
import uuid
import zipfile
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx

try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None

APP_VERSION = "1.0.1"
PKG_DIR = Path(__file__).resolve().parent
APP_ROOT = PKG_DIR.parent
DATA_DIR = APP_ROOT / "data"
MAX_PACKAGE_MB = 300
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_UNPACK_TOTAL_BYTES = int(1.5 * 1024 * 1024 * 1024)
MAX_UNPACK_MEMBERS = 20000
MAX_REDIRECTS = 5

_STATE_LOCK = threading.Lock()
_START_LOCK = threading.Lock()


def _now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _config_path() -> Path:
    return DATA_DIR / "update_config.json"


def _state_path() -> Path:
    return DATA_DIR / "update_state.json"


def _version_file() -> Path:
    return DATA_DIR / "deployed_version.json"


def _jobs_root() -> Path:
    return DATA_DIR / "update_jobs"


def get_current_version() -> str:
    try:
        vf = _version_file()
        if vf.exists():
            data = json.loads(vf.read_text(encoding="utf-8"))
            v = str(data.get("version") or "").strip()
            if v:
                return v
    except Exception:
        pass
    return APP_VERSION


def _write_deployed_version(version: str) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    tmp = _version_file().with_suffix(".tmp")
    tmp.write_text(json.dumps({"version": str(version), "updated_at": _now_str()}, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, _version_file())


def _read_json_file(path: Path, default: Dict[str, Any]) -> Dict[str, Any]:
    try:
        if path.exists():
            obj = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(obj, dict):
                return obj
    except Exception:
        pass
    return dict(default)


def _write_json_atomic(path: Path, obj: Dict[str, Any]) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def get_update_config() -> Dict[str, Any]:
    cfg = _read_json_file(_config_path(), {})
    return {"manifest_url": str(cfg.get("manifest_url") or "")}


def save_update_config(manifest_url: str) -> Dict[str, Any]:
    url = str(manifest_url or "").strip()
    if url and not url.lower().startswith(("http://", "https://")):
        raise ValueError("外网版本清单地址必须以 http:// 或 https:// 开头")
    _write_json_atomic(_config_path(), {"manifest_url": url, "updated_at": _now_str()})
    return get_update_config()


def get_state() -> Dict[str, Any]:
    with _STATE_LOCK:
        st = _read_json_file(_state_path(), {})
    st.setdefault("job", None)
    st.setdefault("history", [])
    return st


def _mutate_state(fn) -> Dict[str, Any]:
    with _STATE_LOCK:
        st = _read_json_file(_state_path(), {})
        st.setdefault("job", None)
        st.setdefault("history", [])
        out = fn(st)
        _write_json_atomic(_state_path(), st)
        return out if out is not None else st


def _set_job_fields(job_id: str, **fields) -> None:
    def _fn(st):
        job = st.get("job") or {}
        if job.get("id") != job_id:
            return None
        job.update(fields)
        job["updated_at"] = _now_str()
        job["updated_ts"] = time.time()
        st["job"] = job
        return None
    _mutate_state(_fn)


def _append_job_log(job_id: str, msg: str, **extra) -> None:
    def _fn(st):
        job = st.get("job") or {}
        if job.get("id") != job_id:
            return None
        logs = list(job.get("logs") or [])
        logs.append(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")
        job["logs"] = logs[-30:]
        job.update(extra)
        job["updated_at"] = _now_str()
        job["updated_ts"] = time.time()
        st["job"] = job
        return None
    _mutate_state(_fn)


def _append_history(entry: Dict[str, Any]) -> None:
    def _fn(st):
        hist = list(st.get("history") or [])
        hist.insert(0, entry)
        st["history"] = hist[:50]
        return None
    _mutate_state(_fn)


def parse_version(v: str) -> Tuple[int, ...]:
    s = str(v or "").strip()
    s = re.sub(r"^[vV]\s*", "", s)
    m = re.match(r"(\d+(?:\.\d+)*)", s)
    if not m:
        return (0, 0, 0, 0)
    tup = tuple(int(x) for x in m.group(1).split(".")[:6])
    while len(tup) < 4:
        tup = tup + (0,)
    return tup


def _version_sort_key(v: str):
    core = parse_version(v)
    s = re.sub(r"^[vV]\s*", "", str(v or "").strip())
    m = re.match(r"(\d+(?:\.\d+)*)", s)
    rest = s[m.end():] if m else ""
    pre_part = rest.split("+", 1)[0].strip()
    if pre_part.startswith("-"):
        pre_ids = []
        for part in pre_part[1:].split("."):
            segs = tuple(
                (0, int(seg)) if seg.isdigit() else (1, seg)
                for seg in re.findall(r"\d+|\D+", part)
                if seg
            )
            pre_ids.append(segs)
        return core, 0, tuple(pre_ids)
    return core, 1, ()


def is_newer_version(candidate: str, current: str) -> bool:
    a = _version_sort_key(candidate)
    b = _version_sort_key(current)
    n = max(len(a[0]), len(b[0]))
    ca = a[0] + (0,) * (n - len(a[0]))
    cb = b[0] + (0,) * (n - len(b[0]))
    return (ca, a[1], a[2]) > (cb, b[1], b[2])


def _is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    if h == "localhost" or h.startswith("127."):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _is_forbidden_host(host: str) -> Tuple[bool, str]:
    h = (host or "").strip().lower().rstrip(".")
    if h in ("0.0.0.0", "::", "0:0:0:0:0:0:0:0", "169.254.169.254", "metadata.google.internal", "metadata"):
        return True, "地址指向未指定地址、云元数据地址，已拒绝"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False, ""
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    if ip.is_loopback:
        return False, ""
    if ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
        return True, f"出于安全考虑，禁止访问私网/内网/保留地址：{h}"
    return False, ""


def _allow_http_from_settings() -> bool:
    try:
        from .pipeline import db
        return bool(db.get_settings().get("update_allow_http", False))
    except Exception:
        return False


def _validate_fetch_url(url: str, allow_insecure_http: bool = False, label: str = "下载地址") -> str:
    u = str(url or "").strip()
    try:
        parts = urllib.parse.urlsplit(u)
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").strip().lower()
        _ = parts.port
    except Exception as exc:
        raise ValueError(f"{label}格式无效") from exc
    if scheme not in ("http", "https") or not host or not parts.netloc:
        raise ValueError(f"{label}必须是有效的 http:// 或 https:// 链接")
    if parts.username is not None or parts.password is not None:
        raise ValueError(f"{label}不允许包含用户名或密码等 userinfo 信息")
    if (
        host.startswith("0x")
        or re.fullmatch(r"[0-9]+", host) is not None
        or any(seg.startswith("0x") for seg in host.split("."))
    ):
        raise ValueError("不支持非标准 IP 地址格式")
    if re.fullmatch(r"[0-9.]+", host) is not None:
        segs = host.split(".")
        if len(segs) != 4 or any(
            not s or (len(s) > 1 and s.startswith("0")) or int(s) > 255 for s in segs
        ):
            raise ValueError("不支持非标准 IP 地址格式")
    if scheme != "https" and not _is_loopback_host(host):
        if not (allow_insecure_http or _allow_http_from_settings()):
            raise ValueError(
                f"{label}默认仅允许 https://（本机回环 http://127.0.0.1 或 http://localhost 除外）；"
                "如内网镜像确需明文 http，请开启 update_allow_http 或显式传 allow_insecure_http=True"
            )
    if not _is_loopback_host(host):
        bad, msg = _is_forbidden_host(host)
        if bad:
            raise ValueError(f"{label}校验未通过：{msg}")
    return u


def _assert_host_resolves_safe(url: str, allow_loopback: bool = True) -> None:
    try:
        parts = urllib.parse.urlsplit(str(url or "").strip())
        host = (parts.hostname or "").strip().lower()
        port = parts.port or (443 if (parts.scheme or "").lower() == "https" else 80)
    except Exception as exc:
        raise ValueError("URL 主机解析失败：地址格式无效") from exc
    if not host:
        raise ValueError("URL 主机解析失败：缺少主机名")
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except Exception as exc:
        raise ValueError(f"主机 DNS 解析失败，已拒绝访问：{host}") from exc
    if not infos:
        raise ValueError(f"主机 DNS 解析无结果，已拒绝访问：{host}")
    host_is_local_loopback = allow_loopback and _is_loopback_host(host)
    for info in infos:
        ip_str = str(info[4][0]).split("%", 1)[0].strip()
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise ValueError(f"主机解析返回非法 IP 地址，已拒绝访问：{ip_str}") from exc
        mapped = getattr(ip_obj, "ipv4_mapped", None)
        eff_ip = mapped if mapped is not None else ip_obj
        if eff_ip.is_loopback:
            if not host_is_local_loopback:
                raise ValueError(f"非本机域名解析到回环地址，疑似 DNS 重绑定，已拒绝访问：{host} -> {ip_str}")
            continue
        bad, msg = _is_forbidden_host(ip_str)
        if bad:
            raise ValueError(f"{msg}（{host} -> {ip_str}）")


def _validate_sha256(value: str, label: str = "安装包 sha256") -> str:
    s = str(value or "").strip().lower()
    if not s:
        raise ValueError(f"缺少{label}（必填，64 位十六进制摘要），出于安全考虑拒绝安装或应用")
    if not re.fullmatch(r"[0-9a-f]{64}", s):
        raise ValueError(f"{label}格式非法：必须是 64 位十六进制字符串")
    return s


def is_safe_manifest_url(url: str) -> Tuple[bool, str]:
    u = str(url or "").strip()
    if not u.lower().startswith(("http://", "https://")):
        return False, "清单地址必须是 http:// 或 https:// 链接"
    try:
        parsed = urllib.parse.urlparse(u)
        host = (parsed.hostname or "").strip().lower()
    except Exception:
        return False, "清单地址格式无效"
    if host in ("localhost", "0.0.0.0", "::1") or host.startswith("127.") or host == "169.254.169.254":
        return False, "出于安全考虑，更新源不能指向本机回环地址或云元数据地址"
    bad, msg = _is_forbidden_host(host)
    if bad:
        return False, msg
    return True, ""


def _http_get_json(url: str, allow_insecure_http: bool = False) -> Dict[str, Any]:
    current_url = _validate_fetch_url(url, allow_insecure_http=allow_insecure_http, label="清单地址")
    chunks = []
    with httpx.Client(timeout=httpx.Timeout(10.0, connect=6.0), follow_redirects=False) as client:
        for hop in range(MAX_REDIRECTS + 1):
            _assert_host_resolves_safe(current_url)
            with client.stream("GET", current_url, headers={"User-Agent": f"finereport-mcp-updater/{APP_VERSION}"}) as resp:
                if resp.status_code in (301, 302, 303, 307, 308):
                    if hop >= MAX_REDIRECTS:
                        raise ValueError(f"清单拉取重定向次数超过上限（{MAX_REDIRECTS} 次）")
                    loc = (resp.headers.get("location") or "").strip()
                    if not loc:
                        raise ValueError("清单重定向响应缺少 Location 头")
                    next_url = urllib.parse.urljoin(current_url, loc)
                    current_url = _validate_fetch_url(next_url, allow_insecure_http=allow_insecure_http, label="清单重定向目标地址")
                    continue
                if resp.status_code != 200:
                    raise ValueError(f"更新源返回 HTTP {resp.status_code}，请确认外网清单地址可正常访问")
                cl = (resp.headers.get("content-length") or "").strip()
                if cl.isdigit() and int(cl) > MAX_MANIFEST_BYTES:
                    raise ValueError("更新清单文件过大（超过 1 MB），格式可能不正确")
                chunks = []
                total = 0
                for chunk in resp.iter_bytes(16384):
                    total += len(chunk)
                    if total > MAX_MANIFEST_BYTES:
                        raise ValueError("更新清单超过 1 MB 上限")
                    chunks.append(chunk)
            break
    raw = b"".join(chunks)
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except Exception as exc:
        raise ValueError(f"更新源返回的不是合法 JSON 清单：{exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("更新清单顶层必须是 JSON 对象")
    return data


def normalize_manifest(raw: Dict[str, Any], manifest_url: str, allow_insecure_http: bool = False) -> Dict[str, Any]:
    ver = str(raw.get("version") or "").strip().lstrip("vV")
    if not ver:
        raise ValueError("清单缺少必填字段 version")
    sha = _validate_sha256(raw.get("sha256"), "清单中的 sha256")
    dl = str(raw.get("download_url") or raw.get("url") or "").strip()
    if dl:
        dl = urllib.parse.urljoin(manifest_url, dl)
        _validate_fetch_url(dl, allow_insecure_http=allow_insecure_http, label="清单中的安装包下载地址")
    notes_raw = raw.get("notes", raw.get("changelog", []))
    if isinstance(notes_raw, str):
        notes = [ln.strip() for ln in notes_raw.splitlines() if ln.strip()]
    elif isinstance(notes_raw, list):
        notes = [str(x).strip() for x in notes_raw if str(x).strip()]
    else:
        notes = []
    return {
        "version": ver,
        "download_url": dl,
        "sha256": sha,
        "published_at": str(raw.get("published_at") or raw.get("date") or ""),
        "notes": notes[:50],
        "min_version": str(raw.get("min_version") or ""),
    }


async def check_for_updates(manifest_url: Optional[str] = None, allow_insecure_http: bool = False) -> Dict[str, Any]:
    import asyncio
    url = str(manifest_url if manifest_url is not None else get_update_config().get("manifest_url") or "").strip()
    if not url:
        raise ValueError("请先填写并保存外网版本清单地址")
    _validate_fetch_url(url, allow_insecure_http=allow_insecure_http, label="清单地址")
    try:
        if allow_insecure_http:
            raw = await asyncio.to_thread(_http_get_json, url, allow_insecure_http=True)
        else:
            raw = await asyncio.to_thread(_http_get_json, url)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"连接外网更新源失败（{type(exc).__name__}: {str(exc)[:160]}）。若内网服务器无外网出口，请改用下方「离线安装包更新」") from exc
    norm = normalize_manifest(raw, url, allow_insecure_http=allow_insecure_http)
    cur = get_current_version()
    has_upd = is_newer_version(norm["version"], cur)
    return {
        "current_version": cur,
        "latest_version": norm["version"],
        "has_update": has_upd,
        "published_at": norm["published_at"],
        "notes": norm["notes"],
        "download_url": norm["download_url"],
        "sha256": norm["sha256"],
        "min_version": norm["min_version"],
        "manifest_url": url,
        "checked_at": _now_str(),
        "hint": (
            "发现新版本，可点击「立即在线更新」升级（更新期间服务会短暂重启数秒，失败自动回滚）。"
            if has_upd and norm["download_url"] else
            "当前已是最新版本" if not has_upd else "检测到新版本号，但清单未提供 download_url，请联系发布方补全或下载离线包手动上传更新"
        ),
    }


def _safe_extract(package_path: Path, dest_dir: Path) -> None:
    max_total = int(MAX_UNPACK_TOTAL_BYTES)
    max_members = int(MAX_UNPACK_MEMBERS)
    if zipfile.is_zipfile(package_path):
        with zipfile.ZipFile(package_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > max_members:
                raise ValueError(f"压缩包成员数量（{len(infos)}）超过上限（{max_members} 个），已拒绝解压")
            total_bytes = 0
            for info in infos:
                name = info.filename
                norm = name.replace("\\", "/")
                parts = [p for p in norm.split("/") if p not in ("", ".")]
                if norm.startswith("/") or ":" in norm or ".." in parts:
                    raise ValueError(f"压缩包含不安全路径，已拒绝解压：{name}")
                if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    raise ValueError(f"压缩包含符号链接，已拒绝解压：{name}")
                total_bytes += max(0, int(info.file_size or 0))
                if total_bytes > max_total:
                    raise ValueError(f"压缩包累计解压字节数超过上限（{max_total} 字节），已拒绝解压")
            for info in infos:
                (dest_dir / info.filename.replace("\\", "/")).parent.mkdir(parents=True, exist_ok=True)
            zf.extractall(dest_dir)
        return
    if tarfile.is_tarfile(str(package_path)):
        with tarfile.open(package_path, "r:*") as tf:
            members = []
            total_bytes = 0
            for m in tf.getmembers():
                if len(members) + 1 > max_members:
                    raise ValueError(f"压缩包成员数量超过上限（{max_members} 个），已拒绝解压")
                name = m.name
                norm = name.replace("\\", "/")
                parts = [p for p in norm.split("/") if p not in ("", ".")]
                if norm.startswith("/") or ":" in norm or ".." in parts:
                    raise ValueError(f"压缩包含不安全路径，已拒绝解压：{name}")
                if m.issym() or m.islnk() or not (m.isdir() or m.isfile()):
                    raise ValueError(f"压缩包含链接或特殊文件，已拒绝解压：{name}")
                total_bytes += max(0, int(m.size or 0))
                if total_bytes > max_total:
                    raise ValueError(f"压缩包累计解压字节数超过上限（{max_total} 字节），已拒绝解压")
                members.append(m)
            tf.extractall(dest_dir, members=members)
        return
    raise ValueError("安装包格式不支持：请上传 .tar.gz / .tgz / .zip 压缩包")


def _find_source_root(staging_dir: Path) -> Path:
    direct = staging_dir / "finereport_mcp"
    if (direct / "__init__.py").exists():
        return staging_dir
    candidates: List[Path] = []
    for init_file in staging_dir.rglob("finereport_mcp/__init__.py"):
        rel_parts = init_file.relative_to(staging_dir).parts
        if len(rel_parts) <= 6 and "staging" not in rel_parts[:-2]:
            candidates.append(init_file.parent.parent)
    candidates.sort(key=lambda p: len(p.relative_to(staging_dir).parts))
    if not candidates:
        raise ValueError("安装包内未找到 finereport_mcp/__init__.py，不是有效的网关代码包")
    return candidates[0]


def _validate_package_tree(src_root: Path) -> Tuple[int, Optional[str]]:
    pkg_sub = src_root / "finereport_mcp"
    if not (pkg_sub / "updater.py").exists() or not (pkg_sub / "main.py").exists():
        raise ValueError("安装包缺少 finereport_mcp/main.py 或 updater.py，疑似不完整代码包")
    py_files = [p for p in pkg_sub.rglob("*.py") if "__pycache__" not in p.parts]
    if not py_files:
        raise ValueError("安装包内没有可执行的 Python 源码文件")
    for pf in py_files:
        try:
            compile(pf.read_text(encoding="utf-8"), str(pf), "exec")
        except SyntaxError as exc:
            raise ValueError(f"代码包预检失败：{pf.name} 第 {exc.lineno} 行语法错误（{exc.msg}），已中止更新，线上未做任何修改") from exc
    target_ver = None
    try:
        m = re.search(r'APP_VERSION\s*=\s*["\']([^"\']+)["\']', (pkg_sub / "updater.py").read_text(encoding="utf-8"))
        if m:
            target_ver = m.group(1).strip()
    except Exception:
        pass
    return len(py_files), target_ver


def inspect_package(package_path: Path, work_dir: Path) -> Dict[str, Any]:
    stage = work_dir / "staging"
    if stage.exists():
        raise ValueError("暂存目录已存在（安装包已在解包流程中），请勿重复提交")
    stage.mkdir(parents=True, exist_ok=True)
    _safe_extract(package_path, stage)
    src_root = _find_source_root(stage)
    py_count, pkg_ver = _validate_package_tree(src_root)
    return {
        "staging_dir": str(stage),
        "src_root": str(src_root),
        "py_count": py_count,
        "package_version": pkg_ver,
    }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _download_to_file(
    url: str,
    dest: Path,
    expected_sha: str,
    log_fn,
    allow_insecure_http: bool = False,
) -> str:
    expected = _validate_sha256(expected_sha)
    current_url = _validate_fetch_url(url, allow_insecure_http=allow_insecure_http, label="安装包下载地址")
    h = hashlib.sha256()
    total = 0
    max_bytes = MAX_PACKAGE_MB * 1024 * 1024
    try:
        with httpx.Client(timeout=httpx.Timeout(60.0, connect=10.0), follow_redirects=False) as client:
            for hop in range(MAX_REDIRECTS + 1):
                _assert_host_resolves_safe(current_url)
                with client.stream("GET", current_url, headers={"User-Agent": f"finereport-mcp-updater/{APP_VERSION}"}) as resp:
                    if resp.status_code in (301, 302, 303, 307, 308):
                        if hop >= MAX_REDIRECTS:
                            raise ValueError(f"安装包下载重定向次数超过上限（{MAX_REDIRECTS} 次）")
                        loc = (resp.headers.get("location") or "").strip()
                        if not loc:
                            raise ValueError("安装包重定向响应缺少 Location 头")
                        next_url = urllib.parse.urljoin(current_url, loc)
                        current_url = _validate_fetch_url(
                            next_url, allow_insecure_http=allow_insecure_http, label="安装包重定向目标地址"
                        )
                        continue
                    if resp.status_code != 200:
                        raise ValueError(f"下载安装包失败：HTTP {resp.status_code}")
                    with open(dest, "wb") as out:
                        for chunk in resp.iter_bytes(262144):
                            if not chunk:
                                continue
                            total += len(chunk)
                            if total > max_bytes:
                                raise ValueError(f"安装包超过大小上限（{MAX_PACKAGE_MB} MB），已中止下载")
                            h.update(chunk)
                            out.write(chunk)
                            if total % (10 * 1024 * 1024) < 262144:
                                log_fn(f"已下载 {total / (1024 * 1024):.1f} MB…")
                break
        digest = h.hexdigest()
        log_fn(f"安装包下载完成（{total / (1024 * 1024):.2f} MB），SHA-256={digest[:16]}…")
        if digest.lower() != expected:
            raise ValueError("安装包 SHA-256 校验不一致，文件可能损坏或被篡改，已丢弃，线上未做任何修改")
        return digest
    except Exception:
        try:
            if dest.exists():
                dest.unlink()
        except Exception:
            pass
        raise


def _find_master_process() -> Tuple[int, List[str], Dict[str, str], str]:
    procs: List[Tuple[int, int, List[str], Dict[str, str], str]] = []
    proc_root = Path("/proc")
    if not proc_root.exists():
        return 0, [], {}, str(APP_ROOT)
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            raw_cmd = (entry / "cmdline").read_bytes()
            if not raw_cmd:
                continue
            argv = [x.decode("utf-8", errors="replace") for x in raw_cmd.split(b"\x00") if x]
            joined = " ".join(argv)
            is_module_cli = "finereport_mcp.cli" in joined
            is_console_cli = any(
                os.path.basename(a) in ("finereport-mcp", "finereport-mcp.exe") for a in argv
            )
            if (
                (not is_module_cli and not is_console_cli)
                or "serve" not in argv
                or "multiprocessing" in joined
                or pid == os.getpid()
            ):
                continue
            ppid = 0
            for ln in (entry / "status").read_text(encoding="utf-8").splitlines():
                if ln.startswith("PPid:"):
                    ppid = int(ln.split()[1])
                    break
            environ: Dict[str, str] = {}
            try:
                for kv in (entry / "environ").read_bytes().split(b"\x00"):
                    if b"=" in kv:
                        k, v = kv.split(b"=", 1)
                        environ[k.decode("utf-8", errors="replace")] = v.decode("utf-8", errors="replace")
            except Exception:
                pass
            try:
                cwd = os.readlink(str(entry / "cwd"))
            except Exception:
                cwd = str(APP_ROOT)
            procs.append((pid, ppid, argv, environ, cwd))
        except Exception:
            continue
    if not procs:
        return 0, [], {}, str(APP_ROOT)
    procs.sort(key=lambda t: (0 if t[1] == 1 else 1, t[0]))
    pid, _ppid, argv, environ, cwd = procs[0]
    return pid, argv, environ, cwd


def _collect_child_pids(parent_pid: int) -> List[int]:
    children: List[int] = []
    proc_root = Path("/proc")
    if not proc_root.exists():
        return children
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            for ln in (entry / "status").read_text(encoding="utf-8").splitlines():
                if ln.startswith("PPid:"):
                    if int(ln.split()[1]) == parent_pid:
                        children.append(int(entry.name))
                    break
        except Exception:
            continue
    return children


def _pid_alive(pid: int) -> bool:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        state_ch = stat.split(") ", 1)[1][0]
        return state_ch != "Z"
    except Exception:
        return False


def _port_in_use(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.6):
            return True
    except Exception:
        return False


def _stop_old_master(master_pid: int, worker_pids: List[int], port: int, log_fn) -> None:
    all_pids = [p for p in ([master_pid] + worker_pids) if p > 0]
    for pid in all_pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except Exception as exc:
            log_fn(f"停止进程 {pid} 提示：{exc}")
    deadline = time.time() + 16.0
    while time.time() < deadline:
        alive = [p for p in all_pids if _pid_alive(p)]
        if not alive and not _port_in_use(port):
            return
        time.sleep(0.5)
    for pid in all_pids:
        if _pid_alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except Exception:
                pass
    time.sleep(1.0)


def _start_master(argv: List[str], env: Dict[str, str], cwd: str, port: int) -> int:
    logs_dir = APP_ROOT / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    out_f = open(logs_dir / "serve.out", "ab", buffering=0)
    use_argv = list(argv) if argv else [
        str(APP_ROOT / ".venv" / "bin" / "python"), "-m", "finereport_mcp.cli",
        "serve", "--host", "0.0.0.0", "--port", str(port), "--workers", "2",
    ]
    proc = subprocess.Popen(use_argv, cwd=cwd or str(APP_ROOT), env=env or dict(os.environ), stdout=out_f, stderr=subprocess.STDOUT, start_new_session=True, close_fds=True)
    out_f.close()
    return proc.pid


def _wait_health(port: int, timeout_s: float) -> bool:
    deadline = time.time() + timeout_s
    with httpx.Client(timeout=2.0) as client:
        while time.time() < deadline:
            try:
                r = client.get(f"http://127.0.0.1:{port}/api/health")
                if r.status_code == 200:
                    return True
            except Exception:
                pass
            time.sleep(1.0)
    return False


def _replace_dir_atomic(new_src: Path, live_dst: Path, backup_dst: Path) -> None:
    if live_dst.exists():
        shutil.move(str(live_dst), str(backup_dst))
    try:
        shutil.copytree(new_src, live_dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    except Exception:
        if backup_dst.exists() and not live_dst.exists():
            shutil.move(str(backup_dst), str(live_dst))
        raise


def _restore_from_backup(backup_dir: Path, failed_keep_dir: Path) -> None:
    live_pkg = APP_ROOT / "finereport_mcp"
    failed_keep_dir.mkdir(parents=True, exist_ok=True)
    if live_pkg.exists():
        shutil.move(str(live_pkg), str(failed_keep_dir / "finereport_mcp"))
    shutil.copytree(backup_dir / "finereport_mcp", live_pkg, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    b_static = backup_dir / "static"
    if b_static.exists():
        live_static = APP_ROOT / "static"
        if live_static.exists():
            shutil.move(str(live_static), str(failed_keep_dir / "static"))
        shutil.copytree(b_static, live_static, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))


def _parse_port_from_argv(argv: List[str], default: int = 8000, env: Optional[Dict[str, str]] = None) -> int:
    argv = argv or []
    for i, a in enumerate(argv):
        if a == "--port" and i + 1 < len(argv):
            try:
                p = int(str(argv[i + 1]).strip())
                if 0 < p < 65536:
                    return p
            except (TypeError, ValueError):
                pass
        elif isinstance(a, str) and a.startswith("--port="):
            try:
                p = int(a.split("=", 1)[1].strip())
                if 0 < p < 65536:
                    return p
            except (TypeError, ValueError):
                pass
    if env is not None:
        try:
            p = int(str(env.get("PORT", "")).strip())
            if 0 < p < 65536:
                return p
        except (TypeError, ValueError):
            pass
    return default


def _read_master_environ(pid: int, fallback: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    proc_env: Dict[str, str] = {}
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes()
        for kv in raw.split(b"\x00"):
            if b"=" in kv:
                k, v = kv.split(b"=", 1)
                proc_env[k.decode("utf-8", errors="replace")] = v.decode("utf-8", errors="replace")
    except Exception:
        pass
    merged = dict(os.environ)
    merged.update(fallback or {})
    merged.update(proc_env)
    return merged


def _detect_systemd_unit(pid: int, env: Dict[str, str]) -> str:
    cgroup_text = ""
    try:
        cgroup_text = Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8", errors="replace")
    except Exception:
        pass
    if not env.get("INVOCATION_ID") and "/system.slice/" not in cgroup_text:
        return ""
    m = re.search(r"/system\.slice/([^/\s]+\.service)", cgroup_text)
    return m.group(1) if m else "finereport-mcp.service"


def _stop_systemd_unit(unit: str, log_fn) -> bool:
    try:
        r = subprocess.run(
            ["systemctl", "stop", unit],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=40, check=False,
        )
        return r.returncode == 0
    except Exception as exc:
        log_fn(f"systemctl stop {unit} 异常：{exc}")
        return False


def _start_systemd_unit(unit: str, log_fn) -> int:
    r = subprocess.run(
        ["systemctl", "start", unit],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=40, check=False,
    )
    if r.returncode != 0:
        raise RuntimeError(f"systemctl start {unit} 失败（退出码 {r.returncode}）")
    try:
        out = subprocess.run(
            ["systemctl", "show", "-p", "MainPID", "--value", unit],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, check=False, text=True,
        )
        return int((out.stdout or "").strip() or 0)
    except Exception:
        return 0


def _execute_job(job_id: str) -> None:
    st = get_state()
    job = st.get("job") or {}
    if job.get("id") != job_id:
        return
    job_dir = _jobs_root() / job_id
    pkg_file = job_dir / "package.bin"
    t_start = time.time()
    from_ver = str(job.get("from_version") or get_current_version())
    mode = str(job.get("mode") or "online")
    target_ver = str(job.get("target_version") or "unknown")
    raw_expected_sha = str(job.get("expected_sha") or "")
    download_url = str(job.get("download_url") or "")
    allow_downgrade = bool(job.get("allow_downgrade", False))
    allow_insecure_http = bool(job.get("allow_insecure_http", False))
    log = lambda m, **kw: _append_job_log(job_id, m, **kw)

    backup_dir = APP_ROOT / "backups" / f"update_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{job_id[:8]}"
    old_version_content = get_current_version()
    port = 8000
    argv: List[str] = []
    env: Dict[str, str] = {}
    cwd = str(APP_ROOT)
    master_unit = ""

    try:
        expected_sha = _validate_sha256(raw_expected_sha)
        if mode == "online":
            _set_job_fields(job_id, status="running", step="downloading", progress=5, message="正在从外网下载安装包…")
            log(f"开始下载安装包：{download_url}")
            _download_to_file(download_url, pkg_file, expected_sha, lambda m: log(m), allow_insecure_http=allow_insecure_http)
        else:
            if not pkg_file.exists() or pkg_file.stat().st_size == 0:
                raise ValueError("上传的安装包不存在或为空")
            digest = _sha256_file(pkg_file)
            if digest.lower() != expected_sha.lower():
                raise ValueError("安装包 SHA-256 与提供值不一致，已中止更新")
            log(f"本地安装包就绪（{pkg_file.stat().st_size / (1024 * 1024):.2f} MB，SHA-256 校验通过）")

        _set_job_fields(job_id, status="running", step="validating", progress=20, message="正在解压并做语法预检…")
        info = inspect_package(pkg_file, job_dir / "extract")
        explicit_ver = target_ver if target_ver and target_ver not in ("unknown", "待识别") else ""
        pkg_ver_raw = str(info.get("package_version") or "").strip()
        pkg_ver_clean = pkg_ver_raw if pkg_ver_raw and pkg_ver_raw not in ("unknown", "待识别") else ""
        target_ver_final = explicit_ver or pkg_ver_clean or "unknown"
        target_ver_checked = bool(job.get("target_version_checked", False))
        if not allow_downgrade and not target_ver_checked and target_ver_final not in ("", "unknown", "待识别"):
            if not is_newer_version(target_ver_final, from_ver):
                raise ValueError(f"目标版本 {target_ver_final} 不高于当前版本 {from_ver}，默认拒绝相同或更旧版本更新；如确需降级请显式设置 allow_downgrade=True")
        log(f"代码包预检通过（{info['py_count']} 个 Python 文件语法检查通过），准备更新至版本 {target_ver_final}")

        master_pid, argv, env, cwd = _find_master_process()
        if not master_pid:
            raise RuntimeError("未找到运行中的网关 master 进程（finereport_mcp.cli serve），为避免误启冲突已中止更新，线上未改动")
        master_env = _read_master_environ(master_pid, env)
        port = _parse_port_from_argv(argv, 8000, env=master_env)
        master_unit = _detect_systemd_unit(master_pid, env)
        log(f"定位到运行中 master 进程 PID={master_pid}，端口 {port}" + (f"（systemd: {master_unit}）" if master_unit else ""))

        _set_job_fields(job_id, status="running", step="backing_up", progress=35, message="正在全量备份当前代码…")
        backup_dir.mkdir(parents=True, exist_ok=True)
        shutil.copytree(APP_ROOT / "finereport_mcp", backup_dir / "finereport_mcp", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        if (APP_ROOT / "static").exists():
            shutil.copytree(APP_ROOT / "static", backup_dir / "static")
        log(f"已备份当前代码至 {backup_dir.name}")

        _append_job_log(job_id, "准备优雅停止旧服务并原子替换代码…", status="running", step="restarting", progress=55, message="正在重启网关服务…")
        time.sleep(1.0)
        worker_pids = _collect_child_pids(master_pid)
        if master_unit and _stop_systemd_unit(master_unit, lambda m: log(m)):
            pass
        else:
            _stop_old_master(master_pid, worker_pids, port, lambda m: log(m))

        src_root = Path(info["src_root"])
        _replace_dir_atomic(src_root / "finereport_mcp", APP_ROOT / "finereport_mcp", backup_dir / "_unused_pkg")
        live_static = APP_ROOT / "static"
        new_static = src_root / "static"
        if new_static.exists() and (new_static / "index.html").exists():
            tmp_bk = backup_dir / "_static_old"
            if live_static.exists():
                shutil.move(str(live_static), str(tmp_bk))
            try:
                shutil.copytree(new_static, live_static, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            except Exception:
                if tmp_bk.exists() and not live_static.exists():
                    shutil.move(str(tmp_bk), str(live_static))
                raise

        if target_ver_final and target_ver_final != "unknown":
            _write_deployed_version(target_ver_final)
        log("新代码与静态资源已就位，正在启动网关服务…")
        if master_unit:
            new_pid = _start_systemd_unit(master_unit, log) or master_pid
        else:
            new_pid = _start_master(argv, env, cwd, port)
        _set_job_fields(job_id, status="running", step="health_check", progress=80, message="服务启动中，正在做健康检查…")
        log(f"已拉起新 master 进程 PID={new_pid}，等待健康检查通过…")

        healthy = _wait_health(port, 45.0)
        if not healthy:
            raise RuntimeError("新版本服务在 45 秒内未通过健康检查，触发自动回滚")

        dur = round(time.time() - t_start, 1)
        _set_job_fields(job_id, status="success", step="done", progress=100, message=f"更新成功：版本 {target_ver_final} 已生效并通过健康检查（用时 {dur} 秒）", finished_at=_now_str())
        _append_history({"time": _now_str(), "from_version": from_ver, "to_version": target_ver_final, "mode": "在线更新" if mode == "online" else "离线包更新", "result": "成功", "detail": f"用时 {dur} 秒，已通过健康检查"})
        log("更新完成，新版本运行正常")
    except Exception as exc:
        err_msg = str(exc)[:300]
        log(f"更新异常：{err_msg}")
        backup_ok = (backup_dir / "finereport_mcp").exists()
        if backup_ok and backup_dir.name != "":
            try:
                _set_job_fields(job_id, status="rolling_back", step="rolling_back", message="正在自动回滚到旧版本…")
                master_now, argv2, env2, cwd2 = _find_master_process()
                env2_m = _read_master_environ(master_now, env2) if master_now else env
                port2 = _parse_port_from_argv(argv2, port, env=env2_m) if master_now else port
                wp2 = _collect_child_pids(master_now) if master_now else []
                unit2 = (_detect_systemd_unit(master_now, env2) if master_now else "") or master_unit
                if unit2:
                    _stop_systemd_unit(unit2, lambda m: log(m))
                elif master_now:
                    _stop_old_master(master_now, wp2, port2, lambda m: log(m))
                _restore_from_backup(backup_dir, backup_dir / "_failed_new")
                _write_deployed_version(old_version_content)
                if unit2:
                    _start_systemd_unit(unit2, log)
                else:
                    _start_master(argv2 if master_now else argv, env2 if master_now else env, cwd2 if master_now else cwd, port2)
                ok_rb = _wait_health(port2, 35.0)
                if ok_rb:
                    _set_job_fields(job_id, status="rolled_back", step="done", progress=100, message=f"更新未完成，已自动回滚并恢复到版本 {old_version_content}（服务正常）。原因：{err_msg}", finished_at=_now_str())
                    _append_history({"time": _now_str(), "from_version": from_ver, "to_version": target_ver, "mode": "在线更新" if mode == "online" else "离线包更新", "result": "已回滚", "detail": err_msg[:160]})
                    log("自动回滚成功，旧版本服务已恢复")
                    return
            except Exception as rb_exc:
                err_msg += f"；自动回滚过程异常：{str(rb_exc)[:120]}"
        _set_job_fields(job_id, status="failed", step="failed", progress=100, message=f"更新失败：{err_msg}", finished_at=_now_str())
        _append_history({"time": _now_str(), "from_version": from_ver, "to_version": target_ver, "mode": "在线更新" if mode == "online" else "离线包更新", "result": "失败", "detail": err_msg[:160]})
        log(f"更新失败结束：{err_msg}")
    finally:
        try:
            if pkg_file.exists():
                pkg_file.unlink()
        except Exception:
            pass
        shutil.rmtree(job_dir / "extract", ignore_errors=True)


@contextmanager
def _start_job_guard():
    jobs_root = _jobs_root()
    jobs_root.mkdir(parents=True, exist_ok=True)
    lock_path = jobs_root / ".start.lock"
    if _fcntl is None:
        with _START_LOCK:
            yield
        return
    with open(lock_path, "a+b") as lock_f:
        _fcntl.flock(lock_f.fileno(), _fcntl.LOCK_EX)
        try:
            yield
        finally:
            try:
                _fcntl.flock(lock_f.fileno(), _fcntl.LOCK_UN)
            except Exception:
                pass


def start_update_job(
    mode: str,
    target_version: str = "",
    download_url: str = "",
    expected_sha: str = "",
    uploaded_tmp_file: Optional[Path] = None,
    allow_downgrade: bool = False,
    allow_insecure_http: bool = False,
) -> str:
    expected_sha = _validate_sha256(expected_sha)
    from_v = get_current_version()
    tv_clean = str(target_version or "").strip()
    target_version_checked = bool(tv_clean and tv_clean not in ("unknown", "待识别"))
    if target_version_checked and not allow_downgrade:
        if not is_newer_version(tv_clean, from_v):
            raise ValueError(f"目标版本 {tv_clean} 不高于当前版本 {from_v}，默认仅允许安装更新版本；如确需降级/重装请显式设置 allow_downgrade=True")

    if mode == "online":
        download_url = _validate_fetch_url(download_url, allow_insecure_http=allow_insecure_http, label="在线更新下载地址")
    else:
        if uploaded_tmp_file is None or not uploaded_tmp_file.exists():
            raise ValueError("未收到有效的上传安装包文件")

    with _start_job_guard():
        st = get_state()
        cur_job = st.get("job") or {}
        if cur_job.get("status") in ("running", "queued", "rolling_back") and (time.time() - float(cur_job.get("updated_ts") or 0)) < 600:
            raise RuntimeError(f"已有更新任务正在执行（当前阶段：{cur_job.get('step') or cur_job.get('status')}），请等待完成后再操作")

        job_id = uuid.uuid4().hex[:12]
        job_dir = _jobs_root() / job_id
        job_dir.mkdir(parents=True, exist_ok=True)
        try:
            if mode != "online":
                shutil.move(str(uploaded_tmp_file), str(job_dir / "package.bin"))

            job = {
                "id": job_id,
                "status": "queued",
                "step": "queued",
                "progress": 0,
                "message": "任务已创建，准备开始更新…",
                "logs": [f"[{datetime.now().strftime('%H:%M:%S')}] 更新任务创建（方式：{'在线更新' if mode == 'online' else '离线包更新'}）"],
                "mode": mode,
                "from_version": from_v,
                "target_version": tv_clean or "待识别",
                "target_version_checked": target_version_checked,
                "download_url": download_url,
                "expected_sha": expected_sha,
                "allow_downgrade": bool(allow_downgrade),
                "allow_insecure_http": bool(allow_insecure_http),
                "created_at": _now_str(),
                "updated_at": _now_str(),
                "updated_ts": time.time(),
            }

            def _fn(stt):
                stt["job"] = job
                return None
            _mutate_state(_fn)
        except BaseException:
            shutil.rmtree(job_dir, ignore_errors=True)
            raise

    logs_dir = APP_ROOT / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    log_path = logs_dir / f"update_{job_id}.log"
    lf = None
    try:
        lf = open(log_path, "ab", buffering=0)
        env = dict(os.environ)
        env["PYTHONPATH"] = str(APP_ROOT)
        proc = subprocess.Popen(
            [sys.executable, "-B", "-m", "finereport_mcp.updater", "--run-job", job_id],
            cwd=str(APP_ROOT), env=env, stdout=lf, stderr=subprocess.STDOUT, start_new_session=True, close_fds=True,
        )
    except BaseException as exc:
        if lf is not None:
            try:
                lf.close()
            except Exception:
                pass
        err_msg = f"更新子进程启动失败：{type(exc).__name__}: {str(exc)[:200]}"
        ts_now = time.time()

        def _fail_fn(stt):
            cur = stt.get("job") or {}
            if cur.get("id") == job_id:
                logs = list(cur.get("logs") or [])
                logs.append(f"[{datetime.now().strftime('%H:%M:%S')}] {err_msg}")
                cur.update({
                    "status": "failed",
                    "step": "failed",
                    "progress": 100,
                    "message": err_msg,
                    "logs": logs[-30:],
                    "finished_at": _now_str(),
                    "updated_at": _now_str(),
                    "updated_ts": ts_now,
                })
                stt["job"] = cur
            return None

        _mutate_state(_fail_fn)
        try:
            pkg_path = job_dir / "package.bin"
            if pkg_path.exists():
                pkg_path.unlink()
        except Exception:
            pass
        raise
    finally:
        if lf is not None and not lf.closed:
            try:
                lf.close()
            except Exception:
                pass

    _append_job_log(job_id, f"更新子进程已启动（PID={proc.pid}），即将开始更新。浏览器与服务短暂断连属正常现象，进度会自动恢复刷新。", pid=proc.pid)
    return job_id


def get_status_payload() -> Dict[str, Any]:
    st = get_state()
    return {
        "current_version": get_current_version(),
        "config": get_update_config(),
        "job": st.get("job"),
        "history": st.get("history") or [],
        "server_info": {
            "python": sys.version.split()[0],
            "app_root": str(APP_ROOT),
            "package_version": APP_VERSION,
            "time": _now_str(),
        },
    }


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--run-job":
        _execute_job(sys.argv[2])
    else:
        print(f"finereport-mcp updater {get_current_version()}")
