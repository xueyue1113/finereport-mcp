import bisect
import csv
import datetime
import io
import posixpath
import re
import warnings
import xml.etree.ElementTree as ET
import zipfile
from typing import Any, Dict, List, Optional, Set, Tuple


from openpyxl import Workbook, load_workbook
from openpyxl.styles import Font


try:
    from python_calamine import CalamineWorkbook
    _CALAMINE_AVAILABLE = True
except ImportError:
    CalamineWorkbook = None
    _CALAMINE_AVAILABLE = False


warnings.filterwarnings("ignore", category=UserWarning, module="openpyxl")


_TOTAL_ROW_RE = re.compile(
    r"^(总计|合计|小计|汇总|总汇总|累计|总和|total|grand\s*total|subtotal)\s*[:：]?$",
    re.IGNORECASE,
)
_NUM_STR_RE = re.compile(r"^[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?$")
_CJK_RE = re.compile(r"[\u4e00-\u9fff]")
_YEAR_RE = re.compile(r"^(?:19|20)\d{2}年?$")
_HEADER_HINT_RE = re.compile(
    r"(百分比|占比|分销|零售|小计|合计|总计|同比|环比|均值|平均|金额|数量|单价|等级|销量|销售额|毛利|利润|成本|比例|比率|增长率|完成率|汇总|明细|指标|维度|月份|季度|年度)"
)
_NOTE_PREFIX_RE = re.compile(r"^(概念|说明|注|备注|提示|解释|数据来源|口径|注意)\s*[:：]")
_FORM_LABEL_HINT_RE = re.compile(
    r"(ID|id|名称|日期|时间|地址|城市|电话|数量|单价|金额|号|码|员|商|国家|地区|邮编|运费|客户|订单|产品|货主|姓名|部门|职位|邮箱|备注|类型|状态|类别|编号)\s*[:：]?$"
)
_DATE_STR_RE = re.compile(r"^\d{4}[-/年]\d{1,2}(?:[-/月]\d{1,2}日?)?")


def _clean_cell_value(val: Any) -> Any:
    if isinstance(val, bool):
        return val
    if isinstance(val, datetime.datetime):
        if val.hour == 0 and val.minute == 0 and val.second == 0:
            return val.strftime("%Y-%m-%d")
        return val.strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(val, datetime.date):
        return val.strftime("%Y-%m-%d")
    if isinstance(val, float):
        if val.is_integer():
            return int(val)
        return round(val, 4)
    if isinstance(val, str):
        return val.replace("\r", "").strip()
    return val


def _format_excel_cell(val: Any, number_format: Optional[str]) -> Any:
    if val is None:
        return None
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)) and number_format and "%" in str(number_format):
        pct = f"{val * 100:.2f}".rstrip("0").rstrip(".")
        return f"{pct}%"
    return _clean_cell_value(val)


def _normalize_header_text(text: Any) -> str:
    if text is None:
        return ""
    s = str(text).replace("\r", "").replace("\n", " ").strip()
    if not s:
        return ""
    if _CJK_RE.search(s):
        s = re.sub(r"\s{2,}", "", s)
        s = re.sub(r"([\u4e00-\u9fff])\s+([\u4e00-\u9fffA-Za-z0-9])", r"\1\2", s)
        s = re.sub(r"([A-Za-z0-9])\s+([\u4e00-\u9fff])", r"\1\2", s)
    else:
        s = re.sub(r"\s{2,}", " ", s)
    return s.strip()


def _is_empty_val(val: Any) -> bool:
    return val is None or str(val).strip() == ""


def _is_numeric_like(val: Any) -> bool:
    if isinstance(val, bool) or val is None:
        return False
    if isinstance(val, (int, float)):
        return True
    s = str(val).strip()
    if not s:
        return False
    if s.endswith("%"):
        try:
            float(s[:-1].replace(",", ""))
            return True
        except ValueError:
            return False
    try:
        float(s.replace(",", ""))
        return True
    except ValueError:
        return False


def _is_header_like_row(row: List[Any], has_overlap_merge: bool) -> bool:
    non_empty = [v for v in row if not _is_empty_val(v)]
    if not non_empty:
        return False
    str_vals = [str(v).strip() for v in non_empty]
    num_count = 0
    year_count = 0
    hint_count = 0
    for v, s in zip(non_empty, str_vals):
        if _YEAR_RE.match(s):
            year_count += 1
        elif _is_numeric_like(v):
            num_count += 1
        if _HEADER_HINT_RE.search(s):
            hint_count += 1

    if num_count > 0 and num_count >= len(non_empty) * 0.5:
        return False
    if has_overlap_merge and num_count == 0:
        return True
    if hint_count >= 1 and num_count == 0:
        return True
    if year_count >= 2 and num_count == 0:
        return True
    short_str_count = sum(
        1 for v, s in zip(non_empty, str_vals) if not _is_numeric_like(v) and len(s) <= 20
    )
    if num_count == 0 and short_str_count == len(non_empty) and len(non_empty) < len(row) and has_overlap_merge:
        return True
    return False


def _is_data_like_row(row: List[Any]) -> bool:
    non_empty = [v for v in row if not _is_empty_val(v)]
    if not non_empty:
        return False
    num_count = sum(
        1 for v in non_empty if _is_numeric_like(v) and not _YEAR_RE.match(str(v).strip())
    )
    return num_count >= 1


def _is_form_kv_row(row: List[Any]) -> bool:
    if len(row) < 4:
        return False
    pairs = 0
    strong_val_hits = 0
    label_val_hits = 0
    for i in range(0, len(row) - 1, 2):
        k, v = row[i], row[i + 1]
        if _is_empty_val(k):
            continue
        k_str = str(k).strip()
        if _is_numeric_like(k) or len(k_str) > 16 or "↑" in k_str or "↓" in k_str:
            return False
        pairs += 1
        if _is_empty_val(v):
            continue
        v_str = str(v).strip()
        if "↑" in v_str or "↓" in v_str:
            return False
        if _is_numeric_like(v) or _DATE_STR_RE.match(v_str):
            strong_val_hits += 1
            label_val_hits += 1
        elif _FORM_LABEL_HINT_RE.search(k_str) and not _FORM_LABEL_HINT_RE.search(v_str) and len(v_str) >= 2:
            label_val_hits += 1
    return pairs >= 2 and strong_val_hits >= 1 and label_val_hits >= 2


def _is_total_row(row_dict: Dict[str, Any], columns: List[str]) -> bool:
    """Detect total/subtotal/summary rows by inspecting the first 2 non-empty values."""
    checked = 0
    for col in columns:
        val = row_dict.get(col)
        if val is None or val == "":
            continue
        tv = type(val)
        if tv is int or tv is float or tv is bool:
            checked += 1
            if checked >= 2:
                break
            continue
        if tv is str:
            if val[0] <= " " or val[-1] <= " ":
                s = val.strip()
                if not s:
                    continue
            else:
                s = val
        else:
            s = str(val).strip()
            if not s:
                continue
        if _TOTAL_ROW_RE.match(s):
            return True
        checked += 1
        if checked >= 2:
            break
    return False


def _format_profile_num(val: float) -> Any:
    if abs(val - round(val)) < 1e-9:
        return int(round(val))
    return round(val, 4)


def build_column_profiles(
    columns: List[str],
    rows: List[Dict[str, Any]],
    total_row_indices: Optional[List[int]] = None,
) -> Dict[str, Dict[str, Any]]:
    """Build deterministic numeric/category column profiles excluding total rows."""
    skip_set = set(total_row_indices or [])
    profiles: Dict[str, Dict[str, Any]] = {}
    for col in columns:
        non_null_vals: List[Any] = []
        nums: List[float] = []
        str_vals: List[str] = []
        for idx, row in enumerate(rows):
            if idx in skip_set or not isinstance(row, dict):
                continue
            v = row.get(col)
            if _is_empty_val(v):
                continue
            non_null_vals.append(v)
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                nums.append(float(v))
            else:
                s = str(v).strip()
                str_vals.append(s)
                if not s.endswith("%") and _NUM_STR_RE.match(s):
                    try:
                        nums.append(float(s.replace(",", "")))
                    except ValueError:
                        pass
        if not non_null_vals:
            continue
        if len(nums) >= 1 and len(nums) >= 0.5 * len(non_null_vals):
            n = len(nums)
            profiles[col] = {
                "kind": "numeric",
                "non_null": n,
                "sum": _format_profile_num(sum(nums)),
                "min": _format_profile_num(min(nums)),
                "max": _format_profile_num(max(nums)),
                "avg": _format_profile_num(sum(nums) / n),
            }
        elif str_vals:
            unique_vals: List[str] = list(dict.fromkeys(str_vals))
            if len(unique_vals) <= 15:
                profiles[col] = {
                    "kind": "category",
                    "non_null": len(str_vals),
                    "distinct": len(unique_vals),
                    "sample_values": unique_vals[:8],
                }
    return profiles


def _extract_form_key_values(body_rows: List[List[Any]]) -> Dict[str, Any]:
    """Extract adjacent (label, value) pairs from card/voucher form sheets."""
    kv: Dict[str, Any] = {}
    for row in body_rows:
        i = 0
        n = len(row)
        while i + 1 < n:
            k_raw = row[i]
            v_raw = row[i + 1]
            if _is_empty_val(k_raw):
                i += 1
                continue
            if isinstance(k_raw, (int, float, bool)):
                i += 1
                continue
            k_str = _normalize_header_text(k_raw).rstrip(":：").strip()
            if not (1 <= len(k_str) <= 16) or _NUM_STR_RE.match(k_str):
                i += 1
                continue
            if _is_empty_val(v_raw):
                i += 1
                continue
            v_str = str(v_raw).strip()
            if (v_str.endswith(":") or v_str.endswith("：")) and _FORM_LABEL_HINT_RE.search(v_str):
                i += 1
                continue
            if k_str not in kv:
                kv[k_str] = v_raw
            i += 2
    return kv


def _remap_span_bisect(
    start: int,
    end: int,
    kept_sorted: List[int],
    idx_map: Dict[int, int],
) -> Optional[Tuple[int, int]]:
    """Remap an inclusive [start, end] index span through a sorted kept-index list."""
    if end - start > 16:
        lo = bisect.bisect_left(kept_sorted, start)
        hi = bisect.bisect_right(kept_sorted, end) - 1
        if lo <= hi:
            return lo, hi
        return None
    mapped = [idx_map[i] for i in range(start, end + 1) if i in idx_map]
    if mapped:
        return min(mapped), max(mapped)
    return None


def _header_token_set(headers: List[str]) -> set:
    tokens = set()
    for h in headers:
        sh = str(h).strip()
        if sh:
            tokens.add(sh)
        for part in str(h).split(" / "):
            sp = part.strip()
            if sp:
                tokens.add(sp)
    return tokens


def _dedupe_mirror_columns(headers: List[str], records: List[Dict[str, Any]]) -> Tuple[List[str], List[Dict[str, Any]]]:
    """去除因模板重复打印或合并单元格填充产生的“基名相同且整列取值完全一致”的镜像重复列（如 小票号_2、社群名称_2）。

    仅当存在更早的基名列且每一行取值都相同时才剔除，绝不丢失任何不同数据。
    """
    if not headers or not records:
        return headers, records
    kept: List[Tuple[str, str]] = []
    kept_bases = set()
    drop_cols = set()
    sample_rows = records[:2000]
    for h in headers:
        hs = str(h)
        m = re.match(r"^(.*)_(\d+)$", hs)
        base = m.group(1) if m else hs
        canonical = None
        if base in kept_bases and base != hs:

            for kh, kb in kept:
                if kb == base:
                    canonical = kh
                    break
        if canonical is not None:
            vals_h = [("" if r.get(h) is None else str(r.get(h)).strip()) for r in sample_rows]
            vals_c = [("" if r.get(canonical) is None else str(r.get(canonical)).strip()) for r in sample_rows]
            if vals_h == vals_c:

                tail_ok = True
                if len(records) > len(sample_rows):
                    for r in records[len(sample_rows):]:
                        if ("" if r.get(h) is None else str(r.get(h)).strip()) != ("" if r.get(canonical) is None else str(r.get(canonical)).strip()):
                            tail_ok = False
                            break
                if tail_ok:
                    drop_cols.add(h)
                    continue
        kept.append((hs, base))
        kept_bases.add(base)
    if not drop_cols:
        return headers, records
    new_headers = [h for h in headers if h not in drop_cols]
    new_records = [{k: v for k, v in r.items() if k not in drop_cols} for r in records]
    return new_headers, new_records


def _detect_multi_block(data_rows: List[Any], headers: List[str]) -> bool:
    """检测同一 Sheet 内纵向堆叠了多个不同结构子表（多块复合表），避免压平后按位置错列求和。

    区分主表分页重复表头（所有非空值都属于主表列名，属正常分页特征，直接排除）与内嵌子块表头
    （>=3 个文本单元格、无数值，且部分单元格是不属于主表列名的新表头词，重复出现）。
    """
    if not data_rows or not headers:
        return False
    hset = _header_token_set(headers)
    col_unnamed = sum(1 for h in headers if str(h).startswith("col_"))
    sub_hdr_rows = 0
    single_label_rows = 0
    numeric_rows_total = 0
    for r in data_rows[:3000]:
        if isinstance(r, dict):
            raw_vals = list(r.values())
        elif isinstance(r, (list, tuple)):
            raw_vals = list(r)
        else:
            continue
        vals = [str(v).strip() for v in raw_vals if v is not None and str(v).strip() != ""]
        if not vals:
            continue
        num_vals = [
            v for v in raw_vals
            if (isinstance(v, (int, float)) and not isinstance(v, bool))
            or (isinstance(v, str) and re.fullmatch(r"-?\d+(\.\d+)?", v.strip()) and len(v.strip()) < 12)
        ]
        if num_vals:
            numeric_rows_total += 1
        h_hits = sum(1 for v in vals if v in hset)
        if len(vals) >= 3 and h_hits == len(vals):
            continue
        if len(vals) >= 3 and not num_vals:
            sub_hdr_rows += 1
        elif len(vals) == 1 and not num_vals:
            single_label_rows += 1
    if numeric_rows_total < 1:
        return False
    if sub_hdr_rows >= 2:
        return True
    if sub_hdr_rows >= 1 and col_unnamed >= 1:
        return True
    if col_unnamed >= 2 and single_label_rows >= 1:
        return True
    return False


def _parse_sheet_grid(
    raw_grid: List[List[Any]],
    merges: List[Tuple[int, int, int, int]],
    sheet_title: str,
    fallback_name: str = "sheet1",
    compute_profiles: bool = True,
    single_row_header: bool = False,
) -> Tuple[Optional[Dict[str, Any]], str]:
    max_r = len(raw_grid)
    max_c = len(raw_grid[0]) if max_r else 0
    if not (max_r and max_c):
        return None, ""

    active_col_indices = [
        c for c in range(max_c)
        if any(not _is_empty_val(raw_grid[r][c]) for r in range(max_r))
    ]
    if not active_col_indices:
        return None, ""
    active_width = len(active_col_indices)

    row_first_val: List[str] = []
    row_uniq_count: List[int] = []
    row_is_single_val: List[bool] = []
    for r in range(max_r):
        row = raw_grid[r]
        u1: Optional[str] = None
        u2: Optional[str] = None
        u_count = 0
        for c in range(max_c):
            v = row[c]
            if v is None or v == "":
                continue
            if type(v) is str:
                if v[0] <= " " or v[-1] <= " ":
                    s = v.strip()
                    if not s:
                        continue
                else:
                    s = v
            else:
                s = str(v).strip()
                if not s:
                    continue
            if u_count == 0:
                u1 = s
                u_count = 1
            elif u_count == 1:
                if s != u1:
                    u2 = s
                    u_count = 2
            else:
                if s != u1 and s != u2:
                    u_count = 3
                    break
        row_first_val.append(u1 or "")
        row_uniq_count.append(u_count)
        row_is_single_val.append(u_count == 1)

    wide_merges = [
        m for m in merges
        if (m[3] - m[2] + 1) >= 3 or (m[3] - m[2] + 1) >= active_width * 0.6
    ]
    wide_banner_rows: Set[int] = set()
    if active_width <= 2:
        for r in range(max_r):
            if row_is_single_val[r]:
                wide_banner_rows.add(r)
    elif wide_merges:
        for r in range(max_r):
            if row_is_single_val[r]:
                if any(m_r1 <= r <= m_r2 for (m_r1, m_r2, _c1, _c2) in wide_merges):
                    wide_banner_rows.add(r)

    grid: List[List[Any]] = list(raw_grid)
    copied_rows: Set[int] = set()
    for (m_r1, m_r2, m_c1, m_c2) in merges:
        col_span = m_c2 - m_c1 + 1
        if (col_span >= 3 or col_span >= active_width * 0.6) and all(
            r in wide_banner_rows for r in range(m_r1, m_r2 + 1)
        ):
            continue
        top_left_val = raw_grid[m_r1][m_c1]
        for r in range(m_r1, m_r2 + 1):
            if r in wide_banner_rows:
                continue
            if r not in copied_rows:
                grid[r] = list(grid[r])
                copied_rows.add(r)
            row_ref = grid[r]
            for c in range(m_c1, m_c2 + 1):
                row_ref[c] = top_left_val

    kept_cols = [
        c for c in range(max_c)
        if any(not _is_empty_val(grid[r][c]) for r in range(max_r))
    ]
    if not kept_cols:
        return None, ""
    col_map = {old_c: new_c for new_c, old_c in enumerate(kept_cols)}

    all_cols_kept = len(kept_cols) == max_c
    if all_cols_kept:
        kept_rows = [
            r for r in range(max_r)
            if any(v is not None and v != "" and (type(v) is not str or (v[0] > " " and v[-1] > " ") or v.strip() != "") for v in grid[r])
        ]
    else:
        kept_rows = [
            r for r in range(max_r)
            if any(
                (v := grid[r][c]) is not None and v != "" and (type(v) is not str or (v[0] > " " and v[-1] > " ") or v.strip() != "")
                for c in kept_cols
            )
        ]
    if not kept_rows:
        return None, ""
    row_map = {old_r: new_r for new_r, old_r in enumerate(kept_rows)}

    if all_cols_kept:
        compact_rows: List[List[Any]] = [grid[r] for r in kept_rows]
    else:
        compact_rows = [[grid[r][c] for c in kept_cols] for r in kept_rows]
    compact_is_single = [row_is_single_val[r] for r in kept_rows]
    compact_first_val = [row_first_val[r] for r in kept_rows]
    compact_uniq_count = [0 if r in copied_rows else row_uniq_count[r] for r in kept_rows]
    compact_is_wide_banner = [r in wide_banner_rows for r in kept_rows]

    compact_merges: List[Tuple[int, int, int, int]] = []
    for (m_r1, m_r2, m_c1, m_c2) in merges:
        r_span = _remap_span_bisect(m_r1, m_r2, kept_rows, row_map)
        if r_span is None:
            continue
        c_span = _remap_span_bisect(m_c1, m_c2, kept_cols, col_map)
        if c_span is None:
            continue
        compact_merges.append((r_span[0], r_span[1], c_span[0], c_span[1]))

    banner_lines: List[str] = []
    body_start = 0
    for i in range(len(compact_rows)):
        if compact_is_single[i]:
            txt = compact_first_val[i]
            if txt and txt not in banner_lines:
                banner_lines.append(txt)
            body_start = i + 1
        else:
            break

    if body_start >= len(compact_rows):
        body_start = 0
        banner_lines = []

    notes: List[str] = []
    body_end = len(compact_rows)
    while body_end > body_start + 1:
        idx = body_end - 1
        row_vals = compact_rows[idx]
        non_empty = [str(v).strip() for v in row_vals if not _is_empty_val(v)]
        if not non_empty:
            body_end -= 1
            continue
        uniq_vals = list(dict.fromkeys(non_empty))
        if len(uniq_vals) == 1:
            txt = uniq_vals[0]
            is_note = (
                compact_is_wide_banner[idx]
                or bool(_NOTE_PREFIX_RE.match(txt))
                or (len(txt) > 30 and len(row_vals) >= 3)
            )
            if is_note:
                notes.insert(0, txt)
                body_end -= 1
                continue
        elif len(uniq_vals) == 2 and _NOTE_PREFIX_RE.match(uniq_vals[0]) and len(uniq_vals[1]) >= 12:
            notes.insert(0, f"{uniq_vals[0]}{uniq_vals[1]}")
            body_end -= 1
            continue
        elif len(non_empty) == 1 and len(non_empty[0]) > 30:
            notes.insert(0, non_empty[0])
            body_end -= 1
            continue
        break

    body_rows = compact_rows[body_start:body_end]
    if not body_rows:
        return None, banner_lines[0] if banner_lines else ""

    body_merges: List[Tuple[int, int, int, int]] = []
    for (r1, r2, c1, c2) in compact_merges:
        if r2 < body_start or r1 >= body_end:
            continue
        body_merges.append((max(0, r1 - body_start), min(len(body_rows) - 1, r2 - body_start), c1, c2))

    body_uniq_counts = compact_uniq_count[body_start:body_end]
    filtered_body_rows: List[List[Any]] = []
    kept_body_idx_map: Dict[int, int] = {}
    for b_idx, row_vals in enumerate(body_rows):
        if b_idx > 0 and body_uniq_counts[b_idx] <= 2:
            non_empty = [str(v).strip() for v in row_vals if not _is_empty_val(v)]
            uniq_vals = list(dict.fromkeys(non_empty))
            if (
                len(uniq_vals) == 2
                and _NOTE_PREFIX_RE.match(uniq_vals[0])
                and len(uniq_vals[1]) >= 12
                and len(row_vals) >= 3
            ):
                notes.append(f"{uniq_vals[0]}{uniq_vals[1]}")
                continue
            if len(uniq_vals) == 1 and _NOTE_PREFIX_RE.match(uniq_vals[0]) and len(uniq_vals[0]) >= 12:
                notes.append(uniq_vals[0])
                continue
        kept_body_idx_map[b_idx] = len(filtered_body_rows)
        filtered_body_rows.append(row_vals)

    if len(filtered_body_rows) != len(body_rows):
        body_rows = filtered_body_rows
        kept_body_keys = list(kept_body_idx_map.keys())
        remapped_merges: List[Tuple[int, int, int, int]] = []
        for (r1, r2, c1, c2) in body_merges:
            r_span = _remap_span_bisect(r1, r2, kept_body_keys, kept_body_idx_map)
            if r_span is not None:
                remapped_merges.append((r_span[0], r_span[1], c1, c2))
        body_merges = remapped_merges

    notes = list(dict.fromkeys(notes))

    ncols = len(body_rows[0])
    sheet_banner = banner_lines[0] if banner_lines else ""

    if ncols >= 4 and _is_form_kv_row(body_rows[0]):
        headers = [f"列{i + 1}" for i in range(ncols)]
        records: List[Dict[str, Any]] = [
            {headers[i]: (r[i] if i < len(r) else None) for i in range(ncols)}
            for r in body_rows
        ]
        ds_name = sheet_banner or sheet_title or fallback_name
        dataset: Dict[str, Any] = {
            "name": ds_name,
            "kind": "form",
            "columns": headers,
            "rows": records,
            "row_count": len(records),
            "total_rows": len(records),
            "truncated": False,
        }
        if notes:
            dataset["notes"] = notes
        if banner_lines:
            dataset["banner"] = banner_lines
        kv_pairs = _extract_form_key_values(body_rows)
        if kv_pairs:
            dataset["key_values"] = kv_pairs
        return dataset, sheet_banner

    header_start = 0
    header_end = 0
    max_header_depth = 1 if single_row_header else 3
    while (header_end - header_start + 1) < max_header_depth and (header_end + 1) < len(body_rows):
        next_r = header_end + 1
        if _is_data_like_row(body_rows[next_r]):
            break
        has_overlap_merge = any(
            (m_r1 <= header_end and m_r2 >= next_r)
            or (header_start <= m_r1 <= header_end and m_c2 > m_c1)
            for (m_r1, m_r2, m_c1, m_c2) in body_merges
        )
        has_data_after = any(_is_data_like_row(r) for r in body_rows[next_r + 1 : next_r + 50])
        if _is_header_like_row(body_rows[next_r], has_overlap_merge) and (has_data_after or has_overlap_merge):
            header_end = next_r
        else:
            break

    header_block = body_rows[header_start : header_end + 1]
    data_rows = body_rows[header_end + 1 :]

    raw_headers: List[str] = []
    for c in range(ncols):
        parts: List[str] = []
        for h_row in header_block:
            val = h_row[c] if c < len(h_row) else None
            h_part = _normalize_header_text(val)
            if h_part and h_part not in parts:
                parts.append(h_part)
        raw_headers.append(" / ".join(parts))

    valid_cols = [
        c for c in range(ncols)
        if raw_headers[c] != "" or any(not _is_empty_val(r[c]) for r in data_rows if c < len(r))
    ]
    if not valid_cols:
        return None, sheet_banner

    headers = []
    seen_headers: Dict[str, int] = {}
    for out_i, orig_c in enumerate(valid_cols):
        h_str = raw_headers[orig_c] or f"col_{out_i + 1}"
        if h_str in seen_headers:
            seen_headers[h_str] += 1
            h_str = f"{h_str}_{seen_headers[h_str]}"
        else:
            seen_headers[h_str] = 1
        headers.append(h_str)

    if len(valid_cols) == ncols:
        records = [
            dict(zip(headers, r)) if len(r) == ncols else {headers[i]: (r[i] if i < len(r) else None) for i in range(ncols)}
            for r in data_rows
        ]
    else:
        col_pairs = list(zip(headers, valid_cols))
        records = [
            {h: (r[orig_c] if orig_c < len(r) else None) for h, orig_c in col_pairs}
            for r in data_rows
        ]
    headers, records = _dedupe_mirror_columns(headers, records)

    total_row_indices = [i for i, r in enumerate(records) if _is_total_row(r, headers)]
    summary_rows = [records[i] for i in total_row_indices]
    column_profiles = build_column_profiles(headers, records, total_row_indices) if compute_profiles else {}

    ds_name = sheet_banner or sheet_title or fallback_name
    dataset = {
        "name": ds_name,
        "kind": "table",
        "multi_block": _detect_multi_block(data_rows, headers),
        "columns": headers,
        "rows": records,
        "row_count": len(records),
        "total_rows": len(records),
        "truncated": False,
        "total_row_indices": total_row_indices,
        "summary_rows": summary_rows,
        "column_profiles": column_profiles,
    }
    if notes:
        dataset["notes"] = notes
    if banner_lines:
        dataset["banner"] = banner_lines
    return dataset, sheet_banner


def _read_ws_grid_and_merges(ws) -> Tuple[List[List[Any]], List[Tuple[int, int, int, int]], bool]:
    max_r = ws.max_row or 0
    max_c = ws.max_column or 0
    if not (max_r and max_c):
        return [], [], False
    raw_grid: List[List[Any]] = []
    any_data = False
    for r in range(1, max_r + 1):
        row_vals: List[Any] = []
        for c in range(1, max_c + 1):
            cell = ws.cell(row=r, column=c)
            formatted = _format_excel_cell(cell.value, cell.number_format)
            if not _is_empty_val(formatted):
                any_data = True
            row_vals.append(formatted)
        raw_grid.append(row_vals)
    merges: List[Tuple[int, int, int, int]] = []
    for mrange in ws.merged_cells.ranges:
        min_col, min_row, max_col, max_row = mrange.bounds
        merges.append((min_row - 1, max_row - 1, min_col - 1, max_col - 1))
    return raw_grid, merges, any_data


def _is_pure_text_label_row(row: List[Any]) -> bool:
    non_empty = [v for v in row if not _is_empty_val(v)]
    if len(non_empty) < 2:
        return False
    for v in non_empty:
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return False
        if re.fullmatch(r"-?[\d.,]+%?", str(v).strip()):
            return False
        if len(str(v).strip()) > 30:
            return False
    return True


def _parse_subtable_blocks(
    raw_grid: List[List[Any]],
    merges: List[Tuple[int, int, int, int]],
    sheet_title: str,
    fallback_name: str,
) -> Optional[List[Tuple[Dict[str, Any], str]]]:
    """当同一 Sheet 被完全空行分成多个区段、且每个区段首行都是独立表头（如 主信息/卡号列表/社群列表）时拆成多个独立表。

    任一区段首行不像表头或表头全相同时返回 None，退回普通单表解析，避免误伤正常含空行的报表。
    """
    non_empty_indices = [i for i, row in enumerate(raw_grid) if any(not _is_empty_val(v) for v in row)]
    if not non_empty_indices:
        return None
    blocks: List[Tuple[int, int]] = []
    b_start = b_prev = non_empty_indices[0]
    for idx in non_empty_indices[1:]:
        if idx == b_prev + 1:
            b_prev = idx
        else:
            blocks.append((b_start, b_prev))
            b_start = b_prev = idx
    blocks.append((b_start, b_prev))
    if not (2 <= len(blocks) <= 12):
        return None
    hdr_keys = set()
    for r0, r1 in blocks:
        if r1 - r0 + 1 < 2:
            return None
        if not _is_pure_text_label_row(raw_grid[r0]):
            return None
        hdr_keys.add(tuple(str(v).strip() for v in raw_grid[r0] if not _is_empty_val(v)))
    if len(hdr_keys) < 2:
        return None

    out: List[Tuple[Dict[str, Any], str]] = []
    for i, (r0, r1) in enumerate(blocks):
        seg_grid = [list(row) for row in raw_grid[r0 : r1 + 1]]
        seg_merges = [
            (mr1 - r0, mr2 - r0, mc1, mc2)
            for (mr1, mr2, mc1, mc2) in merges
            if mr1 >= r0 and mr2 <= r1
        ]
        ds, banner = _parse_sheet_grid(
            seg_grid, seg_merges, sheet_title=sheet_title, fallback_name=fallback_name, compute_profiles=False, single_row_header=True
        )
        if not ds or not ds.get("rows"):
            return None
        first_label = next((str(v).strip() for v in raw_grid[r0] if not _is_empty_val(v)), f"区段{i+1}")
        if i == 0:
            ds["name"] = (banner or first_label or sheet_title or fallback_name)[:60]
        else:
            ds["name"] = f"子表{i+1}·{first_label}"[:60]
        out.append((ds, banner))
    return out


def _parse_sheet_entries(ws, fallback_name: str = "sheet1", compute_profiles: bool = True) -> Tuple[List[Tuple[Dict[str, Any], str]], str]:
    raw_grid, merges, any_data = _read_ws_grid_and_merges(ws)
    if not any_data:
        return [], ""
    title = ws.title or ""
    sub = _parse_subtable_blocks(raw_grid, merges, title, fallback_name)
    if sub is not None:
        first_banner = sub[0][1] if sub else ""
        return sub, first_banner
    ds, banner = _parse_sheet_grid(raw_grid, merges, sheet_title=title, fallback_name=fallback_name, compute_profiles=compute_profiles)
    return ([(ds, banner)] if ds is not None else []), banner


def _parse_single_sheet(ws, fallback_name: str = "sheet1") -> Tuple[Optional[Dict[str, Any]], str]:
    raw_grid, merges, any_data = _read_ws_grid_and_merges(ws)
    if not any_data:
        return None, ""
    return _parse_sheet_grid(raw_grid, merges, sheet_title=ws.title or "", fallback_name=fallback_name)


def _col_letters_to_idx(letters: str) -> int:
    idx = 0
    for ch in letters:
        if "A" <= ch <= "Z":
            idx = idx * 26 + (ord(ch) - 64)
        elif "a" <= ch <= "z":
            idx = idx * 26 + (ord(ch) - 96)
        else:
            break
    return idx - 1


def _detect_xlsx_percent_cols(raw_bytes: bytes) -> Dict[int, Set[int]]:
    """Lightweight XML inspection to detect percentage-formatted columns per sheet index."""
    result: Dict[int, Set[int]] = {}
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            names = set(zf.namelist())
            if "xl/styles.xml" not in names:
                return result

            styles_root = ET.fromstring(zf.read("xl/styles.xml"))
            ns = ""
            if styles_root.tag.startswith("{"):
                ns = styles_root.tag.split("}")[0] + "}"

            pct_fmt_ids: Set[int] = {9, 10}
            num_fmts = styles_root.find(f"{ns}numFmts")
            if num_fmts is not None:
                for nf in num_fmts.findall(f"{ns}numFmt"):
                    code = nf.attrib.get("formatCode", "")
                    if "%" in code:
                        try:
                            pct_fmt_ids.add(int(nf.attrib.get("numFmtId", -1)))
                        except ValueError:
                            pass

            pct_xf_indices: Set[int] = set()
            cell_xfs = styles_root.find(f"{ns}cellXfs")
            if cell_xfs is not None:
                for idx, xf in enumerate(cell_xfs.findall(f"{ns}xf")):
                    try:
                        fmt_id = int(xf.attrib.get("numFmtId", -1))
                        if fmt_id in pct_fmt_ids:
                            pct_xf_indices.add(idx)
                    except ValueError:
                        pass

            if not pct_xf_indices:
                return result

            sheet_entries: List[Tuple[int, str]] = []
            try:
                wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
                rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
                rel_map: Dict[str, str] = {}
                for rel_el in rels_root.iter():
                    rid = rel_el.attrib.get("Id")
                    tgt = rel_el.attrib.get("Target")
                    if rid and tgt:
                        rel_map[rid] = tgt
                wb_ns = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
                rid_attr = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"
                sheets_el = wb_root.find(f"{wb_ns}sheets")
                if sheets_el is not None:
                    for tab_idx, sh_el in enumerate(sheets_el.findall(f"{wb_ns}sheet")):
                        rid = sh_el.attrib.get(rid_attr) or sh_el.attrib.get("r:id")
                        target = rel_map.get(rid or "", "")
                        if not target:
                            continue
                        target = target.replace("\\", "/").split("#", 1)[0].strip()
                        if target.startswith("/"):
                            entry_path = posixpath.normpath(target.lstrip("/"))
                        else:
                            entry_path = posixpath.normpath(posixpath.join("xl", target))
                        if entry_path in names:
                            sheet_entries.append((tab_idx, entry_path))
            except Exception:
                sheet_entries = []
            if not sheet_entries:
                for n in names:
                    m = re.fullmatch(r"xl/worksheets/sheet(\d+)\.xml", n)
                    if m:
                        sheet_entries.append((int(m.group(1)) - 1, n))
                sheet_entries.sort()

            row_tag = f"{ns}row"
            col_tag = f"{ns}col"
            cell_tag = f"{ns}c"

            for sheet_idx, sheet_path in sheet_entries:
                pct_cols: Set[int] = set()
                col_pct_hits: Dict[int, int] = {}
                col_num_hits: Dict[int, int] = {}
                with zf.open(sheet_path) as fp:
                    for _event, elem in ET.iterparse(fp, events=("end",)):
                        tag = elem.tag
                        if tag == col_tag:
                            style_attr = elem.attrib.get("style")
                            if style_attr is not None:
                                try:
                                    if int(style_attr) in pct_xf_indices:
                                        c_min = int(elem.attrib.get("min", 1)) - 1
                                        c_max = int(elem.attrib.get("max", c_min + 1)) - 1
                                        for c_i in range(max(0, c_min), min(c_max + 1, 512)):
                                            pct_cols.add(c_i)
                                except ValueError:
                                    pass
                            elem.clear()
                        elif tag == cell_tag:
                            cell_type = elem.attrib.get("t")
                            style_attr = elem.attrib.get("s")
                            if (cell_type is None or cell_type == "n") and style_attr is not None:
                                ref = elem.attrib.get("r", "")
                                col_i = _col_letters_to_idx(ref)
                                if col_i >= 0:
                                    col_num_hits[col_i] = col_num_hits.get(col_i, 0) + 1
                                    try:
                                        if int(style_attr) in pct_xf_indices:
                                            col_pct_hits[col_i] = col_pct_hits.get(col_i, 0) + 1
                                    except ValueError:
                                        pass
                            elem.clear()
                        elif tag == row_tag:
                            r_attr = elem.attrib.get("r")
                            elem.clear()
                            if r_attr is not None:
                                try:
                                    if int(r_attr) > 35:
                                        break
                                except ValueError:
                                    pass

                for col_i, p_hits in col_pct_hits.items():
                    total_hits = col_num_hits.get(col_i, 0)
                    if p_hits >= 1 and p_hits >= total_hits * 0.5:
                        pct_cols.add(col_i)
                if pct_cols:
                    result[sheet_idx] = pct_cols
    except Exception:
        return {}
    return result


def _load_sheets_openpyxl(
    raw_bytes: bytes,
    fallback_name: str = "sheet1",
    compute_profiles: bool = True,
) -> Tuple[List[Dict[str, Any]], str]:
    wb = load_workbook(io.BytesIO(raw_bytes), data_only=True)
    datasets: List[Dict[str, Any]] = []
    first_title = ""
    for ws in wb.worksheets:
        entries, banner = _parse_sheet_entries(ws, fallback_name=fallback_name, compute_profiles=compute_profiles)
        for ds, _ in entries:
            datasets.append(ds)
        if not first_title and banner:
            first_title = banner
    return datasets, first_title


def _load_sheets_calamine(
    raw_bytes: bytes,
    fallback_name: str = "sheet1",
    compute_profiles: bool = True,
) -> Tuple[List[Dict[str, Any]], str]:
    if not _CALAMINE_AVAILABLE or CalamineWorkbook is None:
        return _load_sheets_openpyxl(raw_bytes, fallback_name=fallback_name, compute_profiles=compute_profiles)

    wb = CalamineWorkbook.from_filelike(io.BytesIO(raw_bytes))
    pct_cols_map = _detect_xlsx_percent_cols(raw_bytes)
    datasets: List[Dict[str, Any]] = []
    first_title = ""

    for idx, sheet_name in enumerate(wb.sheet_names):
        sh = wb.get_sheet_by_index(idx)
        rows = sh.to_python(skip_empty_area=False)
        if not rows:
            continue
        max_r = len(rows)
        max_c = max((len(r) for r in rows), default=0)
        if max_c == 0:
            continue

        pct_cols = pct_cols_map.get(idx, set())
        has_pct = bool(pct_cols)
        raw_grid: List[List[Any]] = []
        any_data = False
        for r in rows:
            cleaned_row: List[Any] = [None] * max_c
            for c, val in enumerate(r):
                if val is None:
                    continue
                tv = type(val)
                if tv is str:
                    if not val:
                        continue
                    if "\r" in val:
                        val = val.replace("\r", "")
                    if val and (val[0] <= " " or val[-1] <= " "):
                        val = val.strip()
                    if not val:
                        continue
                    cleaned_row[c] = val
                    any_data = True
                elif tv is float:
                    if has_pct and c in pct_cols:
                        pct = f"{val * 100:.2f}".rstrip("0").rstrip(".")
                        cleaned_row[c] = f"{pct}%"
                    elif val.is_integer():
                        cleaned_row[c] = int(val)
                    else:
                        cleaned_row[c] = round(val, 4)
                    any_data = True
                elif tv is int:
                    if has_pct and c in pct_cols:
                        pct = f"{val * 100:.2f}".rstrip("0").rstrip(".")
                        cleaned_row[c] = f"{pct}%"
                    else:
                        cleaned_row[c] = val
                    any_data = True
                else:
                    if has_pct and c in pct_cols and isinstance(val, (int, float)) and not isinstance(val, bool):
                        pct = f"{val * 100:.2f}".rstrip("0").rstrip(".")
                        cleaned_row[c] = f"{pct}%"
                        any_data = True
                    else:
                        cv = _clean_cell_value(val)
                        if cv == "":
                            continue
                        cleaned_row[c] = cv
                        if not any_data and not _is_empty_val(cv):
                            any_data = True
            raw_grid.append(cleaned_row)

        if not any_data:
            continue

        merges: List[Tuple[int, int, int, int]] = []
        for mr in sh.merged_cell_ranges:
            (r1, c1), (r2, c2) = mr
            if 0 <= r1 <= r2 < max_r and 0 <= c1 <= c2 < max_c:
                merges.append((r1, r2, c1, c2))

        sub = _parse_subtable_blocks(raw_grid, merges, sheet_name, fallback_name)
        if sub is not None:
            for ds_sub, b_sub in sub:
                datasets.append(ds_sub)
            if not first_title and sub and sub[0][1]:
                first_title = sub[0][1]
            continue

        ds, banner = _parse_sheet_grid(
            raw_grid,
            merges,
            sheet_title=sheet_name,
            fallback_name=fallback_name,
            compute_profiles=compute_profiles,
        )
        if ds is not None:
            datasets.append(ds)
            if not first_title and banner:
                first_title = banner
    return datasets, first_title


def parse_excel_datasets(
    raw_bytes: bytes,
    fallback_name: str = "sheet1",
    engine: str = "auto",
    compute_profiles: bool = True,
) -> Tuple[List[Dict[str, Any]], str]:
    """Parse an exported FineReport .xlsx workbook into structured datasets.

    compute_profiles=False 供后续自行做精确汇总且不需要 parser 预画像的调用方省去一遍全表扫描。
    """
    if not raw_bytes or not raw_bytes.startswith(b"PK\x03\x04"):
        raise ValueError("FineReport 导出的不是有效的 .xlsx 文件")

    if engine == "openpyxl":
        return _load_sheets_openpyxl(raw_bytes, fallback_name=fallback_name, compute_profiles=compute_profiles)
    if _CALAMINE_AVAILABLE:
        try:
            return _load_sheets_calamine(raw_bytes, fallback_name=fallback_name, compute_profiles=compute_profiles)
        except Exception:
            if engine == "calamine":
                raise
    return _load_sheets_openpyxl(raw_bytes, fallback_name=fallback_name, compute_profiles=compute_profiles)


def datasets_to_csv_text(datasets: List[Dict[str, Any]]) -> str:
    """Serialize structured datasets to UTF-8 CSV text (with section headers for multi-sheet)."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    multi = len(datasets) > 1
    for idx, ds in enumerate(datasets):
        if multi:
            if idx > 0:
                writer.writerow([])
            writer.writerow([f"# {ds.get('name') or f'Sheet{idx + 1}'}"])
        rows = ds.get("rows") or []
        cols = list(ds.get("columns") or [])
        if not cols and rows and isinstance(rows[0], dict):
            cols = list(rows[0].keys())
        if cols:
            writer.writerow(cols)
            for r in rows:
                if isinstance(r, dict):
                    writer.writerow([r.get(c, "") if r.get(c, "") is not None else "" for c in cols])
                else:
                    writer.writerow([r])
    return buf.getvalue()


def datasets_to_xlsx_bytes(report_name: str, datasets: List[Dict[str, Any]]) -> bytes:
    """Serialize structured datasets back into a clean .xlsx workbook."""
    wb = Workbook()
    default_ws = wb.active
    if not datasets:
        default_ws.title = "数据"
        default_ws.append(["无数据"])
    else:
        for idx, ds in enumerate(datasets):
            raw_title = str(ds.get("name") or f"Sheet{idx + 1}")
            clean_title = re.sub(r"[\\/*?:\[\]]", "_", raw_title)[:31] or f"Sheet{idx + 1}"
            ws = default_ws if idx == 0 else wb.create_sheet(title=clean_title)
            ws.title = clean_title
            rows = ds.get("rows") or []
            cols = list(ds.get("columns") or [])
            if not cols and rows and isinstance(rows[0], dict):
                cols = list(rows[0].keys())
            if cols:
                ws.append(cols)
                bold_font = Font(bold=True)
                for col_i in range(1, len(cols) + 1):
                    ws.cell(row=1, column=col_i).font = bold_font
                for r in rows:
                    if isinstance(r, dict):
                        ws.append([r.get(c, "") for c in cols])
                    else:
                        ws.append([r])
            else:
                ws.append(["无数据"])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
