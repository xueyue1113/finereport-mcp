"""Standalone CI and local open-source hygiene guard for finereport-mcp."""

from __future__ import annotations

import asyncio
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import tokenize
from pathlib import Path
from typing import Iterable, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

FORBIDDEN_KEYWORDS = (
    "10.11.",
    "lingnuo",
    "liwh",
    "changff",
    "李文慧",
    "jms_ed25519",
    "JumpServer",
)

EXPECTED_TOOLS = [
    "whoami",
    "list_my_reports",
    "ask_report",
    "inspect_report_params",
    "query_report",
    "analyze_report",
    "export_report",
]

MAX_INSTRUCTIONS_CHARS = 1000
MAX_TOOLS_LIST_CHARS = 8800

SKIP_DIRS = {
    ".git",
    ".venv",
    "__pycache__",
    "data",
    "logs",
    "backups",
    "dist",
    "build",
}

TEXT_EXTENSIONS = {
    ".py",
    ".sh",
    ".html",
    ".js",
    ".css",
    ".md",
    ".yml",
    ".yaml",
    ".toml",
    ".json",
    ".example",
    ".txt",
}

CDN_PATTERNS = (
    re.compile(r"<script\b[^>]*\bsrc\s*=\s*['\"]https?://[^'\"]+['\"]", re.IGNORECASE),
    re.compile(r"<link\b[^>]*\bhref\s*=\s*['\"]https?://[^'\"]+['\"]", re.IGNORECASE),
    re.compile(r"@import\s+url\(\s*['\"]?https?://", re.IGNORECASE),
)


def _iter_python_comment_targets() -> List[Path]:
    targets: List[Path] = []
    pkg_dir = ROOT / "finereport_mcp"
    if pkg_dir.is_dir():
        targets.extend(
            p for p in sorted(pkg_dir.rglob("*.py")) if "__pycache__" not in p.parts
        )
    core_test = ROOT / "tests" / "test_core_unit.py"
    if core_test.is_file():
        targets.append(core_test)
    scripts_dir = ROOT / "scripts"
    if scripts_dir.is_dir():
        targets.extend(sorted(scripts_dir.glob("*.py")))
    return targets


def check_zero_comments() -> List[str]:
    """Ensure target Python files contain zero hash comments."""
    errors: List[str] = []
    for path in _iter_python_comment_targets():
        text = path.read_text(encoding="utf-8")
        reader = io.StringIO(text).readline
        try:
            for tok in tokenize.generate_tokens(reader):
                if tok.type == tokenize.COMMENT:
                    rel = path.relative_to(ROOT).as_posix()
                    errors.append(f"{rel}:{tok.start[0]}:{tok.start[1]} contains comment: {tok.string!r}")
        except tokenize.TokenError as exc:
            rel = path.relative_to(ROOT).as_posix()
            errors.append(f"{rel}: tokenize error: {exc}")
    return errors


def _iter_keyword_scan_targets() -> Iterable[Path]:
    self_path = Path(__file__).resolve()
    candidates: List[Path] = []
    for subdir in ("finereport_mcp", "tests", "scripts", "static"):
        d = ROOT / subdir
        if not d.is_dir():
            continue
        for p in sorted(d.rglob("*")):
            if not p.is_file():
                continue
            if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in p.parts):
                continue
            if p.suffix.lower() in TEXT_EXTENSIONS or p.name in (".env.example", "Dockerfile"):
                candidates.append(p)
    for fname in ("README.md", "Dockerfile", "docker-compose.yml", ".env.example", "deploy_linux.sh"):
        p = ROOT / fname
        if p.is_file():
            candidates.append(p)
    seen = set()
    for p in candidates:
        rp = p.resolve()
        if rp == self_path or rp in seen:
            continue
        seen.add(rp)
        yield p


def check_sensitive_keywords_and_cdn() -> List[str]:
    """Check for internal IPs, private identifiers, and external CDN references."""
    errors: List[str] = []
    for path in _iter_keyword_scan_targets():
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        rel = path.relative_to(ROOT).as_posix()
        for kw in FORBIDDEN_KEYWORDS:
            if kw in text:
                for lineno, line in enumerate(text.splitlines(), start=1):
                    if kw in line:
                        errors.append(f"{rel}:{lineno} contains forbidden token {kw!r}")
                        break

    index_html = ROOT / "static" / "index.html"
    if index_html.is_file():
        html = index_html.read_text(encoding="utf-8")
        for pat in CDN_PATTERNS:
            for m in pat.finditer(html):
                line = html.count("\n", 0, m.start()) + 1
                errors.append(f"static/index.html:{line} contains external CDN reference: {m.group(0)[:100]}")
    return errors


def _extract_inline_scripts(html: str) -> List[str]:
    blocks: List[str] = []
    for m in re.finditer(r"<script\b([^>]*)>(.*?)</script>", html, re.IGNORECASE | re.DOTALL):
        attrs = m.group(1) or ""
        if re.search(r"\bsrc\s*=", attrs, re.IGNORECASE):
            continue
        type_match = re.search(r"\btype\s*=\s*['\"]([^'\"]+)['\"]", attrs, re.IGNORECASE)
        if type_match:
            stype = type_match.group(1).strip().lower()
            if stype not in ("text/javascript", "application/javascript", "module"):
                continue
        body = m.group(2)
        if body.strip():
            blocks.append(body)
    return blocks


def _resolve_local_static_asset(ref: str, index_html: Path) -> Path | None:
    clean = str(ref or "").split("?", 1)[0].split("#", 1)[0].strip()
    if not clean or re.match(r"^https?://", clean, re.IGNORECASE):
        return None
    static_root = (ROOT / "static").resolve()
    candidate = (ROOT / clean.lstrip("/")) if clean.startswith("/") else (index_html.parent / clean)
    resolved = candidate.resolve()
    try:
        resolved.relative_to(static_root)
    except ValueError:
        return None
    return resolved


def check_index_html() -> Tuple[List[str], str]:
    """Verify SETTINGS_SCHEMA IDs exist in DOM and syntax-check inline and local external JS with node."""
    errors: List[str] = []
    index_html = ROOT / "static" / "index.html"
    if not index_html.is_file():
        return ["static/index.html not found"], "missing"
    html = index_html.read_text(encoding="utf-8")

    script_units: List[Tuple[str, str]] = [
        (f"inline script #{idx}", body) for idx, body in enumerate(_extract_inline_scripts(html))
    ]
    for m in re.finditer(r"<script\b([^>]*)>(.*?)</script>", html, re.IGNORECASE | re.DOTALL):
        attrs = m.group(1) or ""
        src_match = re.search(r"\bsrc\s*=\s*['\"]([^'\"]+)['\"]", attrs, re.IGNORECASE)
        if not src_match:
            continue
        type_match = re.search(r"\btype\s*=\s*['\"]([^'\"]+)['\"]", attrs, re.IGNORECASE)
        if type_match and type_match.group(1).strip().lower() not in ("text/javascript", "application/javascript", "module"):
            continue
        src_ref = src_match.group(1)
        if re.match(r"^https?://", src_ref, re.IGNORECASE):
            continue
        js_path = _resolve_local_static_asset(src_ref, index_html)
        if js_path is None or not js_path.is_file():
            errors.append(f"static/index.html: local external script {src_ref!r} missing or outside static/")
            continue
        script_units.append((src_ref, js_path.read_text(encoding="utf-8")))

    css_links: List[str] = []
    for m in re.finditer(r"<link\b([^>]*)>", html, re.IGNORECASE):
        attrs = m.group(1) or ""
        rel_match = re.search(r"\brel\s*=\s*['\"]stylesheet['\"]", attrs, re.IGNORECASE)
        href_match = re.search(r"\bhref\s*=\s*['\"]([^'\"]+)['\"]", attrs, re.IGNORECASE)
        if not rel_match or not href_match:
            continue
        href_ref = href_match.group(1)
        if re.match(r"^https?://", href_ref, re.IGNORECASE):
            continue
        css_path = _resolve_local_static_asset(href_ref, index_html)
        if css_path is None or not css_path.is_file():
            errors.append(f"static/index.html: local stylesheet {href_ref!r} missing or outside static/")
            continue
        css_links.append(href_ref)

    schema_match = re.search(r"const\s+SETTINGS_SCHEMA\s*=\s*\[(.*?)\];", html, re.DOTALL)
    if not schema_match:
        for _, body in script_units:
            schema_match = re.search(r"const\s+SETTINGS_SCHEMA\s*=\s*\[(.*?)\];", body, re.DOTALL)
            if schema_match:
                break
    if not schema_match:
        errors.append("static/index.html (or local JS): SETTINGS_SCHEMA definition not found")
        schema_count = 0
    else:
        schema_ids = re.findall(r"""\bid\s*:\s*['"](cfg-[^'"]+)['"]""", schema_match.group(1))
        schema_count = len(schema_ids)
        if not schema_ids:
            errors.append("static/index.html: SETTINGS_SCHEMA contains zero cfg-* IDs")
        for cid in schema_ids:
            if not re.search(rf"""\bid\s*=\s*['"]{re.escape(cid)}['"]""", html):
                errors.append(f"static/index.html: SETTINGS_SCHEMA id {cid!r} missing from DOM")

    node_bin = shutil.which("node")
    node_status = "skipped (node not in PATH)"
    if node_bin:
        if not script_units:
            errors.append("static/index.html: no inline or local external <script> found")
            node_status = "no scripts"
        else:
            node_ok = True
            with tempfile.TemporaryDirectory() as tmpdir:
                for idx, (label, body) in enumerate(script_units):
                    js_file = Path(tmpdir) / f"script_unit_{idx}.js"
                    js_file.write_text(body, encoding="utf-8")
                    proc = subprocess.run(
                        [node_bin, "--check", str(js_file)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if proc.returncode != 0:
                        node_ok = False
                        detail = (proc.stderr or proc.stdout).strip()
                        errors.append(f"{label} failed node --check: {detail}")
            node_status = f"ok ({len(script_units)} script file(s))" if node_ok else "failed"

    return errors, f"schema_ids={schema_count}, css_links={len(css_links)}, node_check={node_status}"


def check_mcp_contract() -> Tuple[List[str], str]:
    """Validate MCP tool names, instruction length, and serialized tools/list size."""
    errors: List[str] = []
    from finereport_mcp.mcp_server import mcp_server

    tools = asyncio.run(mcp_server.list_tools())
    names = [t.name for t in tools]
    if names != EXPECTED_TOOLS:
        errors.append(f"MCP tool names mismatch: got {names}, expected {EXPECTED_TOOLS}")

    instructions = getattr(mcp_server, "instructions", "") or ""
    inst_len = len(instructions)
    if inst_len >= MAX_INSTRUCTIONS_CHARS:
        errors.append(f"MCP instructions length {inst_len} >= {MAX_INSTRUCTIONS_CHARS}")

    payload = [t.model_dump(exclude_none=True) for t in tools]
    serialized = json.dumps(payload, ensure_ascii=False)
    tools_len = len(serialized)
    if tools_len >= MAX_TOOLS_LIST_CHARS:
        errors.append(f"Serialized tools/list length {tools_len} >= {MAX_TOOLS_LIST_CHARS}")

    summary = f"tools={len(names)}, instructions_chars={inst_len}/{MAX_INSTRUCTIONS_CHARS}, tools_list_chars={tools_len}/{MAX_TOOLS_LIST_CHARS}"
    return errors, summary


def main() -> int:
    all_errors: List[str] = []

    c_errs = check_zero_comments()
    if c_errs:
        print(f"[FAIL] zero-comments ({len(c_errs)} issue(s))")
        all_errors.extend(c_errs)
    else:
        print(f"[PASS] zero-comments ({len(_iter_python_comment_targets())} python file(s))")

    k_errs = check_sensitive_keywords_and_cdn()
    if k_errs:
        print(f"[FAIL] sensitive-keywords-and-cdn ({len(k_errs)} issue(s))")
        all_errors.extend(k_errs)
    else:
        print("[PASS] sensitive-keywords-and-cdn")

    h_errs, h_info = check_index_html()
    if h_errs:
        print(f"[FAIL] index-html ({h_info})")
        all_errors.extend(h_errs)
    else:
        print(f"[PASS] index-html ({h_info})")

    m_errs, m_info = check_mcp_contract()
    if m_errs:
        print(f"[FAIL] mcp-contract ({m_info})")
        all_errors.extend(m_errs)
    else:
        print(f"[PASS] mcp-contract ({m_info})")

    if all_errors:
        print("\nHygiene violations:")
        for err in all_errors:
            print(f"  - {err}")
        return 1

    print("\nAll OSS hygiene checks PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
