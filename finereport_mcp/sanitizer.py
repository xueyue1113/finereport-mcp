import csv
import io
import re
import shutil
import xml.etree.ElementTree as ET
import zipfile
from typing import Any, AsyncIterator, Callable, Dict, List, Optional, Tuple


_CSV_MAX_RECORD_BUFFER = 16 * 1024 * 1024
_CN_MOBILE_RE = re.compile(r"(?<!\d)(1[3-9]\d{9})(?!\d)")
_CN_IDCARD_RE = re.compile(r"(?<!\d)(\d{17}[\dXx])(?!\d)")
_EMAIL_INLINE_RE = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,32})@([A-Za-z0-9.-]+\.[A-Za-z]{2,12})(?![A-Za-z0-9.-])")
_BANK_CARD_INLINE_RE = re.compile(r"(?<!\d)((?:62|4\d|5[1-5])\d{14,17})(?!\d)")
_CN_ADDR_PREFIX_RE = re.compile(
    r"^((?:[\u4e00-\u9fa5]{2,6}(?:省|自治区|特别行政区|市))?(?:[\u4e00-\u9fa5]{2,8}(?:市|自治州|盟|地区))?(?:[\u4e00-\u9fa5]{2,8}(?:区|县|旗|市))?)"
)


def _mask_email_parts(local: str, domain: str) -> str:
    keep = min(2, max(1, len(local) - 1))
    return f"{local[:keep]}***@{domain}"


def mask_inline_text(value: Any) -> Any:
    return _mask_inline_patterns(value)


def _mask_inline_patterns(value: Any) -> Any:
    if not isinstance(value, str) or len(value) < 6:
        return value
    s = value
    if len(s) >= 11 and any("0" <= ch <= "9" for ch in s):
        s = _CN_MOBILE_RE.sub(lambda m: f"{m.group(1)[:3]}****{m.group(1)[-4:]}", s)
        s = _CN_IDCARD_RE.sub(lambda m: f"{m.group(1)[:6]}********{m.group(1)[-4:]}", s)
        s = _BANK_CARD_INLINE_RE.sub(lambda m: f"{m.group(1)[:4]}****{m.group(1)[-4:]}", s)
    if "@" in s:
        s = _EMAIL_INLINE_RE.sub(lambda m: _mask_email_parts(m.group(1), m.group(2)), s)
    return s


def rows_to_markdown(rows: List[Dict[str, Any]], max_preview: int = 50) -> str:
    """Render structured row dicts as a clean Markdown table."""
    if not rows:
        return "_（无数据行）_"
    preview = rows[:max_preview]
    columns: List[str] = []
    for r in preview:
        if isinstance(r, dict):
            for k in r.keys():
                ks = str(k)
                if ks not in columns:
                    columns.append(ks)
    if not columns:
        return "_（无结构化字段）_"

    def _cell(val: Any) -> str:
        if val is None:
            return ""
        return str(val).replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()

    header = "| " + " | ".join(_cell(c) for c in columns) + " |"
    sep = "| " + " | ".join("---" for _ in columns) + " |"
    body = [
        "| " + " | ".join(_cell(r.get(c, "")) for c in columns) + " |"
        for r in preview
        if isinstance(r, dict)
    ]
    md = "\n".join([header, sep, *body])
    if len(rows) > max_preview:
        md += f"\n\n> 注：仅展示前 {max_preview} 行，共 {len(rows)} 行。"
    return md


DEFAULT_MASK_RULES: List[Dict[str, Any]] = [
    {
        "enabled": True,
        "name": "手机号/电话",
        "keywords": ["手机号", "手机", "电话", "联系电话", "联系方式", "mobile", "phone", "tel"],
        "exclude_keywords": ["销量", "品类", "型号", "数量", "占比", "销售额", "收入"],
        "mode": "phone",
        "keep_head": 3,
        "keep_tail": 4,
    },
    {
        "enabled": True,
        "name": "身份证/证件号",
        "keywords": ["身份证", "证件号码", "证件号", "idcard", "id_card"],
        "exclude_keywords": [],
        "mode": "idcard",
        "keep_head": 6,
        "keep_tail": 4,
    },
    {
        "enabled": True,
        "name": "银行卡/账号",
        "keywords": ["银行卡", "卡号", "银行账号", "bank"],
        "exclude_keywords": ["手续费", "通道", "名称", "类型"],
        "mode": "keep_tail",
        "keep_head": 0,
        "keep_tail": 4,
    },
    {
        "enabled": True,
        "name": "姓名",
        "keywords": ["姓名", "真实姓名", "联系人姓名"],
        "exclude_keywords": [],
        "mode": "name",
        "keep_head": 1,
        "keep_tail": 0,
    },
]

_MASK_MODES = {"phone", "idcard", "name", "email", "address", "amount", "keep_tail", "keep_ends", "full", "hide"}
_XLSX_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"


def _et_setup_ns() -> None:
    ET.register_namespace("", _XLSX_NS)
    ET.register_namespace("r", "http://schemas.openxmlformats.org/officeDocument/2006/relationships")
    ET.register_namespace("mc", "http://schemas.openxmlformats.org/markup-compatibility/2006")
    ET.register_namespace("x14ac", "http://schemas.microsoft.com/office/spreadsheetml/2009/9/ac")


def normalize_mask_rules(raw_rules: Any, cap: int = 80) -> List[Dict[str, Any]]:
    """规范化用户配置的脱敏规则列表，供运行期与设置校验共用；非法项丢弃。"""
    out: List[Dict[str, Any]] = []
    if not isinstance(raw_rules, list):
        return out
    for item in raw_rules[:cap]:
        if not isinstance(item, dict):
            continue
        kws = item.get("keywords") or []
        if isinstance(kws, str):
            kws = [s.strip() for s in re.split(r"[,，]", kws) if s.strip()]
        kws_clean = []
        for k in kws:
            ks = str(k).strip()[:60]
            if ks and ks.lower() not in [x.lower() for x in kws_clean]:
                kws_clean.append(ks)
        if not kws_clean:
            continue
        excl = item.get("exclude_keywords") or []
        if isinstance(excl, str):
            excl = [s.strip() for s in re.split(r"[,，]", excl) if s.strip()]
        excl_clean = []
        if isinstance(excl, list):
            for ek in excl:
                es = str(ek).strip()[:60]
                if es and es.lower() not in [x.lower() for x in excl_clean]:
                    excl_clean.append(es)
        mode = str(item.get("mode") or "full").strip().lower()
        if mode not in _MASK_MODES:
            mode = "full"
        try:
            kh = max(0, min(20, int(item.get("keep_head", 3 if mode == "phone" else 6 if mode == "idcard" else 0))))
        except Exception:
            kh = 0
        try:
            kt = max(0, min(20, int(item.get("keep_tail", 4 if mode in ("phone", "idcard", "keep_tail") else 0))))
        except Exception:
            kt = 0
        out.append({
            "enabled": bool(item.get("enabled", True)),
            "name": str(item.get("name") or kws_clean[0])[:60],
            "keywords": kws_clean[:20],
            "exclude_keywords": excl_clean[:20],
            "mode": mode,
            "keep_head": kh,
            "keep_tail": kt,
        })
    return out


def _keep_mask(s: str, kh: int, kt: int) -> str:
    if len(s) <= kh + kt:
        return "***"
    if kt > 0 and kh > 0:
        return s[:kh] + "****" + s[-kt:]
    if kt > 0:
        return "*" * min(8, max(3, len(s) - kt)) + s[-kt:]
    if kh > 0:
        return s[:kh] + "*" * min(8, max(3, len(s) - kh))
    return "***"


def apply_rule_to_value(value: Any, rule: Dict[str, Any]) -> Any:
    if value is None:
        return value
    s = str(value)
    if not s:
        return s
    mode = str(rule.get("mode") or "full")
    if mode == "hide":
        return ""
    if mode == "full":
        return "***"
    if mode == "name":
        return s[0] + "*" * max(1, min(6, len(s) - 1)) if len(s) > 1 else "**"
    if mode == "email":
        if "@" in s:
            local, domain = s.split("@", 1)
            return _mask_email_parts(local, domain)
        return _keep_mask(s, 2, 2)
    if mode == "address":
        m = _CN_ADDR_PREFIX_RE.match(s)
        prefix = m.group(1) if m else ""
        if len(prefix) >= 3 and len(prefix) < len(s):
            return prefix + "******"
        return _keep_mask(s, min(6, max(2, len(s) // 3)), 0)
    if mode == "amount":
        return "***[已脱敏]***"
    if mode == "phone":
        return _keep_mask(s, int(rule.get("keep_head", 3) or 3), int(rule.get("keep_tail", 4) or 4))
    if mode == "idcard":
        return _keep_mask(s, int(rule.get("keep_head", 6) or 6), int(rule.get("keep_tail", 4) or 4))
    if mode == "keep_tail":
        return _keep_mask(s, 0, int(rule.get("keep_tail", 4) or 4))
    if mode == "keep_ends":
        return _keep_mask(s, int(rule.get("keep_head", 2) or 2), int(rule.get("keep_tail", 2) or 2))
    return _keep_mask(s, 2, 2)


def explain_field_match(field_name: Any, rules: List[Dict[str, Any]]) -> Tuple[Optional[Dict[str, Any]], str]:
    """返回 (命中的规则, 被排除放行的原因)；未命中时第一项为 None。"""
    lower = str(field_name or "").lower()
    if not lower:
        return None, ""
    excluded_reason = ""
    for r in rules or []:
        if not r.get("enabled", True):
            continue
        kw_hit = False
        for k in r.get("keywords") or []:
            if k and str(k).lower() in lower:
                kw_hit = True
                break
        if not kw_hit:
            continue
        excl_hit = ""
        for ek in r.get("exclude_keywords") or []:
            if ek and str(ek).lower() in lower:
                excl_hit = str(ek)
                break
        if excl_hit:
            if not excluded_reason:
                excluded_reason = f"被排除词【{excl_hit}】放行"
            continue
        return r, ""
    return None, excluded_reason


def match_rule_for_field(field_name: Any, rules: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    rule, _ = explain_field_match(field_name, rules)
    return rule


def mask_rows_by_rules(rows: List[Dict[str, Any]], rules: List[Dict[str, Any]], inline: bool = False) -> List[Dict[str, Any]]:
    if not rows or (not rules and not inline):
        return rows
    out = []
    for row in rows:
        if not isinstance(row, dict):
            out.append(row)
            continue
        nr = dict(row)
        for k in list(nr.keys()):
            if nr[k] in (None, ""):
                continue
            rule = match_rule_for_field(k, rules or [])
            if rule:
                nr[k] = apply_rule_to_value(nr[k], rule)
            elif inline:
                nr[k] = _mask_inline_patterns(nr[k])
        out.append(nr)
    return out


def preview_mask_rules(raw_rules: Any, samples: Dict[str, Any], include_inline: bool = False) -> Dict[str, Any]:
    rules = normalize_mask_rules(raw_rules if raw_rules is not None else DEFAULT_MASK_RULES)
    results: Dict[str, Any] = {}
    hits: Dict[str, str] = {}
    excluded_reasons: Dict[str, str] = {}
    for field_name, val in (samples or {}).items():
        fk = str(field_name)
        rule, excl_reason = explain_field_match(fk, rules)
        if rule:
            results[fk] = apply_rule_to_value(val, rule)
            hits[fk] = str(rule.get("name") or "")
            excluded_reasons[fk] = ""
        else:
            if include_inline:
                masked_inline = _mask_inline_patterns(val)
                if masked_inline != val:
                    results[fk] = masked_inline
                    hits[fk] = "文本内嵌敏感信息打码"
                    excluded_reasons[fk] = excl_reason
                    continue
            results[fk] = val
            excluded_reasons[fk] = excl_reason
            hits[fk] = excl_reason if excl_reason else "（未命中规则，原样输出）"
    return {
        "results": results,
        "matched_rules": hits,
        "excluded_reasons": excluded_reasons,
        "rule_count": len(rules),
    }


def _col_letters(cell_ref: str) -> str:
    m = re.match(r"([A-Za-z]+)", str(cell_ref or ""))
    return m.group(1).upper() if m else ""


def _xlsx_cell_text(c: Any, sst: List[str]) -> str:
    t = c.get("t") or ""
    if t == "s":
        v = c.find(f"{{{_XLSX_NS}}}v")
        if v is not None and v.text:
            try:
                idx = int(v.text)
                if 0 <= idx < len(sst):
                    return sst[idx]
            except Exception:
                pass
        return ""
    if t == "inlineStr":
        is_el = c.find(f"{{{_XLSX_NS}}}is")
        if is_el is None:
            return ""
        return "".join(x.text or "" for x in is_el.iter(f"{{{_XLSX_NS}}}t"))
    v = c.find(f"{{{_XLSX_NS}}}v")
    return (v.text or "") if v is not None else ""


_WS_XML_NAME_RE = re.compile(r"^xl/worksheets/[^/]+\.xml$")


def _xlsx_cell_sst_index(c: Any, sst_len: int) -> Optional[int]:
    if (c.get("t") or "") != "s":
        return None
    v = c.find(f"{{{_XLSX_NS}}}v")
    if v is None or not v.text:
        return None
    try:
        idx = int(v.text)
    except Exception:
        return None
    return idx if 0 <= idx < sst_len else None


def _scrub_shared_strings_xml(raw_xml: bytes, scrub_map: Dict[int, str]) -> bytes:
    _et_setup_ns()
    root = ET.fromstring(raw_xml)
    for idx, si in enumerate(root.findall(f"{{{_XLSX_NS}}}si")):
        if idx not in scrub_map:
            continue
        for ch in list(si):
            si.remove(ch)
        t_el = ET.SubElement(si, f"{{{_XLSX_NS}}}t")
        t_el.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
        t_el.text = scrub_map[idx]
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _mask_one_sheet_xml(
    xml_bytes: bytes, sst: List[str], rules: List[Dict[str, Any]]
) -> Tuple[bytes, int, Dict[int, str], set]:
    _et_setup_ns()
    root = ET.fromstring(xml_bytes)
    sheet_data = root.find(f"{{{_XLSX_NS}}}sheetData")
    if sheet_data is None:
        return xml_bytes, 0, {}, set()
    sst_len = len(sst)
    rows_info = []
    row_rules_by_num: Dict[int, Dict[str, Dict[str, Any]]] = {}
    header_candidates: List[Tuple[int, Dict[str, Dict[str, Any]]]] = []
    best_header = None
    best_cols: Dict[str, Dict[str, Any]] = {}
    seq = 0
    for row_el in list(sheet_data):
        seq += 1
        try:
            rnum = int(row_el.get("r") or seq)
        except Exception:
            rnum = seq
        cells = []
        col_rules_here: Dict[str, Dict[str, Any]] = {}
        for c in list(row_el):
            if not c.tag.endswith("c"):
                continue
            col = _col_letters(c.get("r"))
            sst_idx = _xlsx_cell_sst_index(c, sst_len)
            txt = sst[sst_idx] if sst_idx is not None else _xlsx_cell_text(c, sst)
            cells.append((col, txt, c, sst_idx))
            rule = match_rule_for_field(txt, rules)
            if rule and col and col not in col_rules_here:
                col_rules_here[col] = rule
        rows_info.append((rnum, cells))
        if col_rules_here and rnum <= 15:
            row_rules_by_num[rnum] = col_rules_here
        if rnum <= 80 and col_rules_here:
            header_candidates.append((rnum, col_rules_here))
    if not header_candidates:
        kept_all = {
            sst_idx
            for _rnum, cells in rows_info
            for _col, _txt, _c, sst_idx in cells
            if sst_idx is not None
        }
        return xml_bytes, 0, {}, kept_all
    max_matches = max(len(cols) for _rn, cols in header_candidates)
    min_matches = max(1, (max_matches + 1) // 2)
    plausible = [(rn, cols) for rn, cols in header_candidates if len(cols) >= min_matches]
    chosen_pool = plausible if plausible else header_candidates
    best_header = min(rn for rn, _cols in chosen_pool)
    best_cols = dict(dict(chosen_pool).get(best_header, {}))
    header_start = best_header
    header_end = best_header
    if best_header <= 15:
        while header_start > 1 and (best_header - (header_start - 1)) <= 2 and (header_start - 1) in row_rules_by_num:
            header_start -= 1
        while (header_end + 1) <= 15 and (header_end + 1) - header_start < 2 and (header_end + 1) in row_rules_by_num:
            header_end += 1
        merged_cols: Dict[str, Dict[str, Any]] = {}
        for rn in range(header_start, header_end + 1):
            for col, rule in row_rules_by_num.get(rn, {}).items():
                merged_cols[col] = rule
        best_cols = merged_cols
    masked_count = 0
    replaced_sst_map: Dict[int, str] = {}
    kept_sst_indices: set = set()
    for rnum, cells in rows_info:
        if rnum <= header_end:
            for _col, _txt, _c, sst_idx in cells:
                if sst_idx is not None:
                    kept_sst_indices.add(sst_idx)
            continue
        for col, txt, c, sst_idx in cells:
            rule = best_cols.get(col)
            new_txt: Optional[str] = None
            if rule and txt != "":
                cand_txt = str(apply_rule_to_value(txt, rule))
                if cand_txt != txt:
                    new_txt = cand_txt
            elif not rule and txt and not txt.isdigit():
                cand_inline = _mask_inline_patterns(txt)
                if isinstance(cand_inline, str) and cand_inline != txt:
                    new_txt = cand_inline
            if new_txt is None:
                if sst_idx is not None:
                    kept_sst_indices.add(sst_idx)
                continue
            if sst_idx is not None:
                replaced_sst_map[sst_idx] = new_txt
            for tag_suffix in ("v", "is", "f"):
                child = c.find(f"{{{_XLSX_NS}}}{tag_suffix}")
                if child is not None:
                    c.remove(child)
            c.set("t", "inlineStr")
            is_el = ET.SubElement(c, f"{{{_XLSX_NS}}}is")
            t_el = ET.SubElement(is_el, f"{{{_XLSX_NS}}}t")
            t_el.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
            t_el.text = new_txt
            masked_count += 1
    if masked_count == 0:
        return xml_bytes, 0, {}, kept_sst_indices
    return ET.tostring(root, encoding="utf-8", xml_declaration=True), masked_count, replaced_sst_map, kept_sst_indices


def transform_xlsx_bytes(
    data: bytes,
    rules: Optional[List[Dict[str, Any]]] = None,
    mask_enabled: bool = True,
    watermark_text: str = "",
    watermark_sheet_fn: Optional[Callable[[str, str], str]] = None,
) -> Tuple[bytes, int]:
    """单遍处理 xlsx 或内含 xlsx 的 zip：按规则字段级脱敏、擦除 sharedStrings.xml 残留明文，并在同一次写出前注入页脚水印。

    脱敏异常向上抛由调用方 Fail-Closed；仅水印异常会安全保留未加水印的当前 sheet XML。
    """
    norm_rules = normalize_mask_rules(rules if rules is not None else DEFAULT_MASK_RULES) if mask_enabled else []
    do_mask = bool(mask_enabled and norm_rules)
    do_wm = bool(watermark_text and watermark_sheet_fn is not None)
    if not data or (not do_mask and not do_wm):
        return data, 0
    if not data.startswith(b"PK\x03\x04"):
        raise ValueError("导出内容不是有效的 XLSX/ZIP（可能为旧版 OLE2 .xls 或异常响应），已按 Fail-Closed 阻断")
    if not zipfile.is_zipfile(io.BytesIO(data)):
        return data, 0
    with zipfile.ZipFile(io.BytesIO(data), "r") as zin:
        names = set(zin.namelist())
        is_workbook = "xl/workbook.xml" in names or any(_WS_XML_NAME_RE.match(n) for n in names)
        if not is_workbook:
            has_xlsx_entry = any(n.lower().endswith(".xlsx") and not n.startswith("__MACOSX/") for n in zin.namelist())
            if do_mask and not has_xlsx_entry:
                raise ValueError("导出压缩包内未发现可脱敏的 .xlsx 表格文件，已按 Fail-Closed 阻断")
            total_zip_masked = 0
            modified_any = False
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as zout:
                for info in zin.infolist():
                    name = info.filename
                    if name.lower().endswith(".xlsx") and not name.startswith("__MACOSX/"):
                        sub_in = zin.read(name)
                        sub_out, sub_cnt = transform_xlsx_bytes(
                            sub_in,
                            rules=norm_rules,
                            mask_enabled=do_mask,
                            watermark_text=watermark_text,
                            watermark_sheet_fn=watermark_sheet_fn,
                        )
                        total_zip_masked += sub_cnt
                        if sub_out is not sub_in:
                            modified_any = True
                        fresh = zipfile.ZipInfo(name, date_time=info.date_time)
                        fresh.compress_type = zipfile.ZIP_DEFLATED
                        fresh.external_attr = info.external_attr
                        zout.writestr(fresh, sub_out, compress_type=zipfile.ZIP_DEFLATED, compresslevel=1)
                    else:
                        fresh = zipfile.ZipInfo(name, date_time=info.date_time)
                        fresh.compress_type = info.compress_type
                        fresh.external_attr = info.external_attr
                        with zin.open(info) as rf, zout.open(fresh, mode="w", force_zip64=True) as wf:
                            shutil.copyfileobj(rf, wf, length=1024 * 1024)
            return (out.getvalue(), total_zip_masked) if modified_any else (data, 0)

        sst: List[str] = []
        sst_raw: Optional[bytes] = None
        if do_mask and "xl/sharedStrings.xml" in names:
            _et_setup_ns()
            sst_raw = zin.read("xl/sharedStrings.xml")
            sroot = ET.fromstring(sst_raw)
            for si in sroot.findall(f"{{{_XLSX_NS}}}si"):
                sst.append("".join(t.text or "" for t in si.iter(f"{{{_XLSX_NS}}}t")))
            del sroot

        ws_blobs: Dict[str, bytes] = {}
        replaced_sst_all: Dict[int, str] = {}
        kept_sst_all: set = set()
        total_masked = 0
        for name in zin.namelist():
            if not _WS_XML_NAME_RE.match(name):
                continue
            raw_ws = zin.read(name)
            payload = raw_ws
            if do_mask:
                nb, cnt, rep_map, kept_set = _mask_one_sheet_xml(raw_ws, sst, norm_rules)
                payload = nb
                total_masked += cnt
                if rep_map:
                    replaced_sst_all.update(rep_map)
                if kept_set:
                    kept_sst_all.update(kept_set)
            if do_wm and watermark_sheet_fn is not None:
                try:
                    payload = watermark_sheet_fn(payload.decode("utf-8"), watermark_text).encode("utf-8")
                except Exception:
                    pass
            if payload is not raw_ws:
                ws_blobs[name] = payload
        del sst

        scrub_map = (
            {idx: txt for idx, txt in replaced_sst_all.items() if idx not in kept_sst_all}
            if do_mask and replaced_sst_all
            else {}
        )
        if total_masked == 0 and not scrub_map and not ws_blobs:
            return data, 0
        sst_out = _scrub_shared_strings_xml(sst_raw, scrub_map) if (scrub_map and sst_raw is not None) else None
        del sst_raw
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as zout:
            for info in zin.infolist():
                name = info.filename
                fresh = zipfile.ZipInfo(name, date_time=info.date_time)
                fresh.compress_type = info.compress_type
                fresh.external_attr = info.external_attr
                if name in ws_blobs:
                    with zout.open(fresh, mode="w", force_zip64=True) as wf:
                        wf.write(ws_blobs[name])
                elif name == "xl/sharedStrings.xml" and sst_out is not None:
                    with zout.open(fresh, mode="w", force_zip64=True) as wf:
                        wf.write(sst_out)
                else:
                    with zin.open(info) as rf, zout.open(fresh, mode="w", force_zip64=True) as wf:
                        shutil.copyfileobj(rf, wf, length=1024 * 1024)
        return out.getvalue(), total_masked


def mask_xlsx_bytes(data: bytes, rules: Optional[List[Dict[str, Any]]] = None) -> Tuple[bytes, int]:
    """给原生导出 xlsx 按规则做字段级脱敏（按列改 inlineStr、擦除共享表残留明文、保留样式、剔除公式防重算）。异常向上抛由调用方 Fail-Closed。"""
    return transform_xlsx_bytes(data, rules=rules, mask_enabled=True, watermark_text="", watermark_sheet_fn=None)


def mask_csv_text(text: str, rules: Optional[List[Dict[str, Any]]] = None) -> Tuple[str, int]:
    norm_rules = normalize_mask_rules(rules if rules is not None else DEFAULT_MASK_RULES)
    if not text or not norm_rules:
        return text, 0
    reader = csv.reader(io.StringIO(text, newline=""))
    rows = list(reader)
    if not rows:
        return text, 0
    col_map = {}
    for idx, col_name in enumerate(rows[0]):
        rule = match_rule_for_field(col_name, norm_rules)
        if rule:
            col_map[idx] = rule
    if not col_map:
        return text, 0
    masked = 0
    out_s = io.StringIO(newline="")
    w = csv.writer(out_s, lineterminator="\r\n")
    w.writerow(rows[0])
    for r in rows[1:]:
        nr = list(r)
        for idx, rule in col_map.items():
            if idx < len(nr) and nr[idx] != "":
                nv = str(apply_rule_to_value(nr[idx], rule))
                if nv != nr[idx]:
                    nr[idx] = nv
                    masked += 1
        w.writerow(nr)
    return out_s.getvalue(), masked


def _csv_row_line(row: List[str]) -> str:
    s = io.StringIO(newline="")
    w = csv.writer(s, lineterminator="\n")
    w.writerow(row)
    return s.getvalue()[:-1]


def decode_csv_text_strict(data: bytes) -> str:
    """严格解码整段 CSV 文本：UTF-8(含BOM) → 失败回退 GB18030，或按 UTF-16 BOM 解码；绝不使用 errors='replace'。"""
    if not data:
        return ""
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        try:
            return data.decode("utf-16", errors="strict")
        except UnicodeDecodeError as exc:
            raise RuntimeError("CSV UTF-16 文本解码失败，已按 Fail-Closed 终止导出") from exc
    try:
        return data.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError:
        try:
            return data.decode("gb18030", errors="strict")
        except UnicodeDecodeError as exc:
            raise RuntimeError("CSV 编码无法识别（非 UTF-8/GB18030），已按 Fail-Closed 终止导出") from exc


async def mask_csv_chunks_stream(
    chunks: AsyncIterator[bytes],
    rules: Optional[List[Dict[str, Any]]] = None,
    enabled: bool = True,
) -> AsyncIterator[bytes]:
    """流式 CSV 字段脱敏（字节缓冲按行切分、引号配对处理内嵌换行）；未命中敏感列时原字节透传；解码/NUL异常 Fail-Closed。"""
    norm_rules = normalize_mask_rules(rules if rules is not None else DEFAULT_MASK_RULES)
    if not enabled or not norm_rules:
        async for c in chunks:
            yield c
        return
    col_map: Optional[Dict[int, Dict[str, Any]]] = None
    passthrough = False
    charset: Optional[str] = None
    buf = bytearray()
    bom_bytes = b""
    started = False
    in_q = False
    scan_pos = 0

    def _emit_line(seg: bytes, eol: bytes) -> bytes:
        nonlocal col_map, passthrough, charset
        if col_map is None:
            if b"\x00" in seg:
                raise RuntimeError("CSV 表头含 NUL/二进制字节，已按 Fail-Closed 终止导出，拒绝下发未脱敏原文")
            hdr_txt = ""
            if charset is None:
                try:
                    hdr_txt = seg.decode("utf-8", errors="strict")
                    charset = "utf-8"
                except UnicodeDecodeError:
                    try:
                        hdr_txt = seg.decode("gb18030", errors="strict")
                        charset = "gb18030"
                    except UnicodeDecodeError as exc:
                        raise RuntimeError("CSV 表头编码无法识别（非 UTF-8/GB18030），已按 Fail-Closed 终止导出") from exc
            else:
                hdr_txt = seg.decode(charset, errors="strict")
            try:
                hdr = next(csv.reader(io.StringIO(hdr_txt, newline="")))
            except Exception as exc:
                raise RuntimeError("CSV 表头解析失败，已按 Fail-Closed 终止导出，拒绝下发未脱敏原文") from exc
            if hdr:
                hdr[0] = hdr[0].lstrip("\ufeff")
            col_map = {}
            for idx, nm in enumerate(hdr):
                rule = match_rule_for_field(nm, norm_rules)
                if rule:
                    col_map[idx] = rule
            if not col_map:
                passthrough = True
                if charset == "gb18030":
                    return hdr_txt.encode("utf-8") + eol
                return seg + eol
            return _csv_row_line(hdr).encode("utf-8") + eol
        if passthrough:
            if charset == "gb18030":
                try:
                    return seg.decode("gb18030", errors="strict").encode("utf-8") + eol
                except UnicodeDecodeError as exc:
                    raise RuntimeError("CSV 数据行编码异常，已按 Fail-Closed 终止导出") from exc
            return seg + eol
        if b"\x00" in seg:
            raise RuntimeError("CSV 数据行含非法 NUL 字节，已按 Fail-Closed 终止导出，拒绝下发未脱敏原文")
        try:
            row_txt = seg.decode(charset or "utf-8", errors="strict")
            row = next(csv.reader(io.StringIO(row_txt, newline="")))
        except Exception as exc:
            raise RuntimeError("CSV 数据行解码/解析失败，已按 Fail-Closed 终止导出，拒绝下发未脱敏原文") from exc
        nr = list(row)
        for idx, rule in col_map.items():
            if idx < len(nr) and nr[idx] != "":
                nr[idx] = str(apply_rule_to_value(nr[idx], rule))
        return _csv_row_line(nr).encode("utf-8") + eol

    def _drain(final: bool = False):
        nonlocal started, in_q, scan_pos
        out = []
        n = len(buf)
        consumed = 0
        while True:
            if not in_q:
                nl_idx = buf.find(b"\n", scan_pos)
                if nl_idx < 0:
                    break
                q_idx = buf.find(b'"', scan_pos, nl_idx)
                if q_idx < 0:
                    seg = bytes(buf[consumed:nl_idx])
                    consumed = nl_idx + 1
                    scan_pos = consumed
                    if seg.endswith(b"\r"):
                        seg = seg[:-1]
                        eol = b"\r\n"
                    else:
                        eol = b"\n"
                    prefix = bom_bytes if not started else b""
                    started = True
                    out.append(prefix + _emit_line(seg, eol))
                    continue
                pos = q_idx
            else:
                pos = scan_pos
            end_idx = -1
            while pos < n:
                ch_b = buf[pos]
                if ch_b == 0x22:
                    if in_q:
                        if pos + 1 < n:
                            if buf[pos + 1] == 0x22:
                                pos += 2
                                continue
                        else:
                            break
                    in_q = not in_q
                elif ch_b == 0x0A and not in_q:
                    end_idx = pos
                    break
                pos += 1
            if end_idx < 0:
                scan_pos = pos
                break
            in_q = False
            seg = bytes(buf[consumed:end_idx])
            consumed = end_idx + 1
            scan_pos = consumed
            if seg.endswith(b"\r"):
                seg = seg[:-1]
                eol = b"\r\n"
            else:
                eol = b"\n"
            prefix = bom_bytes if not started else b""
            started = True
            out.append(prefix + _emit_line(seg, eol))
        if consumed:
            del buf[:consumed]
            scan_pos -= consumed
        if final and buf:
            seg = bytes(buf)
            buf.clear()
            scan_pos = 0
            in_q = False
            if seg.endswith(b"\r"):
                seg = seg[:-1]
            prefix = bom_bytes if not started else b""
            started = True
            out.append(prefix + _emit_line(seg, b""))
        return out

    bom_checked = False
    utf16_mode = False
    zip_passthrough = False
    try:
        csv.field_size_limit(_CSV_MAX_RECORD_BUFFER)
    except OverflowError:
        pass
    async for chunk in chunks:
        if zip_passthrough:
            if chunk:
                yield chunk
            continue
        if not chunk:
            continue
        buf.extend(chunk)
        if not bom_checked and len(buf) >= 4 and bytes(buf[:4]) == b"PK\x03\x04":
            bom_checked = True
            zip_passthrough = True
            out_raw = bytes(buf)
            buf.clear()
            yield out_raw
            continue
        if utf16_mode:
            if len(buf) > _CSV_MAX_RECORD_BUFFER * 4:
                raise RuntimeError("CSV 内容超过缓冲上限，已按 Fail-Closed 终止导出")
            continue
        if not bom_checked:
            if len(buf) >= 2 and (bytes(buf[:2]) == b"\xff\xfe" or bytes(buf[:2]) == b"\xfe\xff"):
                utf16_mode = True
                continue
            if len(buf) < 3:
                continue
            if bytes(buf[:3]) == b"\xef\xbb\xbf":
                bom_bytes = b"\xef\xbb\xbf"
                del buf[:3]
            bom_checked = True
        for b_out in _drain(False):
            if b_out:
                yield b_out
        if len(buf) > _CSV_MAX_RECORD_BUFFER:
            raise RuntimeError("CSV 单条记录超过 16MB 流式缓冲上限，已按 Fail-Closed 终止导出，拒绝下发未脱敏原文")
    if zip_passthrough:
        if buf:
            yield bytes(buf)
        return
    if utf16_mode:
        try:
            u16_text = bytes(buf).decode("utf-16", errors="strict")
        except Exception as exc:
            raise RuntimeError("CSV UTF-16 解码失败，已按 Fail-Closed 终止导出") from exc
        m_txt, _m_cnt = mask_csv_text(u16_text, norm_rules)
        out_b = (b"\xef\xbb\xbf" + m_txt.encode("utf-8")) if m_txt else b""
        if out_b:
            yield out_b
        return
    if not bom_checked and bytes(buf[:3]) == b"\xef\xbb\xbf":
        bom_bytes = b"\xef\xbb\xbf"
        del buf[:3]
    for b_out in _drain(True):
        if b_out:
            yield b_out
