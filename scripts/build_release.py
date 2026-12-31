"""Release packager compatible with finereport_mcp.updater."""

from __future__ import annotations

import argparse
import io
import json
import re
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import List

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from finereport_mcp import updater

INCLUDE_DIRS = ("finereport_mcp", "static", "tests", "scripts")
INCLUDE_FILES = (
    "pyproject.toml",
    "README.md",
    "LICENSE",
    "Dockerfile",
    "docker-compose.yml",
    ".env.example",
    "deploy_linux.sh",
)

EXCLUDE_DIR_NAMES = {
    ".venv",
    "data",
    "logs",
    "backups",
    "__pycache__",
    ".git",
    "dist",
    "build",
}

EXCLUDE_FILE_NAMES = {".env"}
EXCLUDE_SUFFIXES = (".pyc", ".pyo", ".db", ".db-wal", ".db-shm")

LF_NORMALIZE_EXTS = {
    ".py",
    ".sh",
    ".yml",
    ".yaml",
    ".toml",
    ".md",
    ".txt",
    ".html",
    ".css",
    ".js",
    ".json",
    ".example",
    ".cfg",
    ".ini",
}


def _is_excluded(rel_path: Path) -> bool:
    for part in rel_path.parts:
        if part in EXCLUDE_DIR_NAMES or part.endswith(".egg-info"):
            return True
    name = rel_path.name
    if name in EXCLUDE_FILE_NAMES:
        return True
    if any(name.endswith(sfx) for sfx in EXCLUDE_SUFFIXES):
        return True
    return False


def _should_normalize_lf(path: Path) -> bool:
    if path.name in ("Dockerfile", ".env.example"):
        return True
    return path.suffix.lower() in LF_NORMALIZE_EXTS


def _collect_release_files() -> List[Path]:
    files: List[Path] = []
    for dname in INCLUDE_DIRS:
        base = ROOT / dname
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(ROOT)
            if _is_excluded(rel):
                continue
            files.append(rel)
    for fname in INCLUDE_FILES:
        p = ROOT / fname
        if not p.is_file():
            raise FileNotFoundError(f"Required release file missing: {fname}")
        files.append(Path(fname))
    files.sort(key=lambda r: r.as_posix())
    return files


def _build_tarball(archive_path: Path, top_dir: str, files: List[Path], version: str) -> None:
    now_ts = int(datetime.now(timezone.utc).timestamp())
    added_dirs = set()
    with tarfile.open(archive_path, mode="w:gz", format=tarfile.PAX_FORMAT) as tf:
        root_info = tarfile.TarInfo(name=top_dir)
        root_info.type = tarfile.DIRTYPE
        root_info.mode = 0o755
        root_info.uid = 0
        root_info.gid = 0
        root_info.uname = ""
        root_info.gname = ""
        root_info.mtime = now_ts
        tf.addfile(root_info)
        added_dirs.add(top_dir)

        for rel in files:
            src = ROOT / rel
            arc_rel = rel.as_posix()
            parent = Path(arc_rel).parent
            if str(parent) != ".":
                accum = Path(top_dir)
                for part in parent.parts:
                    accum = accum / part
                    key = accum.as_posix()
                    if key not in added_dirs:
                        dinfo = tarfile.TarInfo(name=key)
                        dinfo.type = tarfile.DIRTYPE
                        dinfo.mode = 0o755
                        dinfo.uid = 0
                        dinfo.gid = 0
                        dinfo.uname = ""
                        dinfo.gname = ""
                        dinfo.mtime = now_ts
                        tf.addfile(dinfo)
                        added_dirs.add(key)

            raw = src.read_bytes()
            if _should_normalize_lf(src):
                raw = raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")

            rel_posix = rel.as_posix()
            if rel_posix in ("finereport_mcp/updater.py", "pyproject.toml"):
                text = raw.decode("utf-8")
                if rel_posix == "finereport_mcp/updater.py":
                    text, replaced = re.subn(
                        r"""APP_VERSION\s*=\s*["'][^"']*["']""",
                        lambda _m: f'APP_VERSION = "{version}"',
                        text,
                        count=1,
                    )
                    if replaced != 1:
                        raise RuntimeError("APP_VERSION assignment not found in finereport_mcp/updater.py")
                else:
                    text = re.sub(
                        r"""^version[ \t]*=[ \t]*["'][^"']*["']""",
                        lambda _m: f'version = "{version}"',
                        text,
                        count=1,
                        flags=re.MULTILINE,
                    )
                raw = text.encode("utf-8")

            info = tarfile.TarInfo(name=f"{top_dir}/{arc_rel}")
            info.type = tarfile.REGTYPE
            info.size = len(raw)
            info.mode = 0o755 if src.suffix.lower() == ".sh" else 0o644
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mtime = now_ts
            tf.addfile(info, io.BytesIO(raw))


def _self_validate_archive(archive_path: Path) -> dict:
    with tempfile.TemporaryDirectory() as tmpdir:
        info = updater.inspect_package(archive_path, Path(tmpdir) / "inspect")
        src_root = Path(info["src_root"])
        extra_py_count = 0
        for pf in sorted(src_root.rglob("*.py")):
            if "__pycache__" in pf.parts:
                continue
            compile(pf.read_text(encoding="utf-8"), str(pf), "exec")
            extra_py_count += 1
        info["total_py_compiled"] = extra_py_count
        return info


def _parse_notes(raw_notes: List[str] | None) -> List[str]:
    if not raw_notes:
        return []
    out: List[str] = []
    for item in raw_notes:
        for line in item.splitlines():
            cleaned = line.strip()
            if cleaned:
                out.append(cleaned)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Build finereport-mcp release archive and manifest.json")
    parser.add_argument("--version", default=updater.APP_VERSION, help="Release version string")
    parser.add_argument("--download-url", default="", help="Download URL written to manifest.json")
    parser.add_argument("--out-dir", default="dist", help="Output directory for release artifacts")
    parser.add_argument("--notes", action="append", default=None, help="Release note line (repeatable or newline-separated)")
    args = parser.parse_args()

    version = str(args.version).strip()
    if not version:
        raise SystemExit("Error: --version cannot be empty")

    out_dir = Path(args.out_dir)
    if not out_dir.is_absolute():
        out_dir = (Path.cwd() / out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    top_dir = f"finereport-mcp-{version}"
    archive_path = out_dir / f"{top_dir}.tar.gz"
    manifest_path = out_dir / "manifest.json"

    files = _collect_release_files()
    _build_tarball(archive_path, top_dir, files, version)
    validation = _self_validate_archive(archive_path)
    sha256_hex = updater._sha256_file(archive_path).lower()

    manifest = {
        "version": version,
        "published_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "download_url": str(args.download_url or "").strip(),
        "sha256": sha256_hex,
        "notes": _parse_notes(args.notes),
    }
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    print(f"Built archive: {archive_path}")
    print(f"Files packed: {len(files)}")
    print(f"Size bytes: {archive_path.stat().st_size}")
    print(f"SHA-256: {sha256_hex}")
    print(
        "Updater validation: PASSED "
        f"(pkg_py={validation['py_count']}, total_py_compiled={validation['total_py_compiled']}, "
        f"package_version={validation['package_version']})"
    )
    print(f"Wrote manifest: {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
