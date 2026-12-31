from collections import Counter
from decimal import Decimal, InvalidOperation
import math
import re
from typing import Any, Dict, List, Optional, Set, Tuple, Union


from .sanitizer import mask_inline_text, mask_rows_by_rules, match_rule_for_field


_DATE_ONLY_RE = re.compile(r"^\d{4}[-/年]\d{1,2}(?:[-/月]\d{1,2}日?)?(?:\s+\d{1,2}:\d{2}(?::\d{2})?)?$")
_PRIMARY_METRIC_HINTS = (
    "金额",
    "销售",
    "收入",
    "利润",
    "数量",
    "amount",
    "sales",
    "revenue",
    "total",
)
_SUPPORTED_AGGS = frozenset({"sum", "avg", "min", "max", "count", "distinct_count"})
_OP_ALIASES = {
    "=": "eq",
    "==": "eq",
    "eq": "eq",
    "!=": "neq",
    "<>": "neq",
    "neq": "neq",
    ">": "gt",
    "gt": "gt",
    ">=": "gte",
    "gte": "gte",
    "<": "lt",
    "lt": "lt",
    "<=": "lte",
    "lte": "lte",
    "contains": "contains",
    "not_contains": "not_contains",
    "in": "in",
    "between": "between",
    "is_null": "is_null",
    "not_null": "not_null",
}


def _is_empty(val: Any) -> bool:
    return val is None or (isinstance(val, str) and val.strip() == "")


def _to_float(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        f = float(val)
        return f if math.isfinite(f) else None
    s = str(val).strip()
    if not s:
        return None
    if s.endswith("%"):
        s = s[:-1].strip()
    try:
        f = float(s.replace(",", ""))
        return f if math.isfinite(f) else None
    except ValueError:
        return None


def _format_num(val: float) -> Optional[Union[int, float]]:
    if not math.isfinite(val):
        return None
    if abs(val - round(val)) < 1e-9:
        return int(round(val))
    return round(val, 4)


def get_sensitive_columns(
    columns: List[str],
    mask_enabled: bool,
    mask_rules: Optional[List[Dict[str, Any]]] = None,
) -> Set[str]:
    """Return the set of column names that match any enabled field masking rule."""
    if not mask_enabled or not columns or not mask_rules:
        return set()
    return {col for col in columns if match_rule_for_field(col, mask_rules)}


def _safe_cmp_float(val: Any) -> Optional[float]:
    """仅对不会丢失有效精度的数值做浮点比较；超过 15 位有效数字的长编号按字符串比较防串号。"""
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return float(val) if abs(val) <= 999999999999999 else None
    s = str(val).strip()
    if re.fullmatch(r"[+-]?\d+", s):
        digits = s.lstrip("+-").lstrip("0") or "0"
        if len(digits) > 15:
            return None
        try:
            return float(s)
        except ValueError:
            return None
    f = _to_float(s)
    if f is not None and math.isfinite(f) and abs(f) < 1e15:
        return f
    return None


_DATE_YMD8_RE = re.compile(r"(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])")
_CODE_NAME_KEYWORDS = (
    "编码", "代码", "编号", "单号", "工号", "卡号", "账号", "手机号", "手机", "电话",
    "身份证", "证件", "通行证", "流水号", "年份", "年度", "月份", "日期", "时间", "年月",
    "序号", "时段", "小时",
)


_NON_ADDITIVE_KEYWORDS = ("客单价", "单价", "均价", "占比", "完成率", "达成率", "环比", "同比", "折扣", "均值", "平均", "转化率", "年龄", "工龄")


def _is_non_additive_col(col: str) -> bool:
    s = str(col)
    if any(k in s for k in _NON_ADDITIVE_KEYWORDS):
        return True
    return ("率" in s and "效率" not in s) or ("利润率" in s)


def _is_code_like_col(col: str) -> bool:
    s = str(col)
    if any(k in s for k in _CODE_NAME_KEYWORDS):
        return True
    return bool(re.search(r"(?i)(^|_)(id|code|no)$", s))


_NUM_START_CHARS = frozenset("0123456789+-.")
_DIGIT_CHARS = frozenset("0123456789")


def _compute_safe_profiles(
    safe_columns: List[str],
    detail_rows: List[Dict[str, Any]],
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Counter], Dict[str, int]]:
    """Single-pass profile & distinct-value calculation over detail rows for safe columns."""
    non_null_cnt: Dict[str, int] = {}
    profiles: Dict[str, Dict[str, Any]] = {}
    dim_counts: Dict[str, Counter] = {}

    date_only_match = _DATE_ONLY_RE.match
    ymd8_match = _DATE_YMD8_RE.match
    isfinite = math.isfinite
    num_start = _NUM_START_CHARS
    digits = _DIGIT_CHARS

    for col in safe_columns:
        is_code = _is_code_like_col(col)
        nn = 0
        nc = 0
        nsum = 0.0
        nmin = math.inf
        nmax = -math.inf
        cnt: Dict[str, int] = {}
        cnt_get = cnt.get
        too_many = False
        dh = 0

        for row in detail_rows:
            v = row.get(col)
            if v is None:
                continue
            tv = type(v)
            if tv is int or tv is float:
                nn += 1
                if not is_code:
                    fv = float(v)
                    if isfinite(fv):
                        nc += 1
                        nsum += fv
                        if fv < nmin:
                            nmin = fv
                        if fv > nmax:
                            nmax = fv
                        continue
                s = str(v)
            elif tv is str:
                if not v:
                    continue
                if v[0] <= " " or v[-1] <= " ":
                    s = v.strip()
                    if not s:
                        continue
                else:
                    s = v
                nn += 1
                if not is_code and s[0] in num_start and s[-1] != "%":
                    try:
                        fv = float(s.replace(",", "") if "," in s else s)
                    except ValueError:
                        fv = None
                    if fv is not None and isfinite(fv):
                        nc += 1
                        nsum += fv
                        if fv < nmin:
                            nmin = fv
                        if fv > nmax:
                            nmax = fv
                        continue
            else:
                if tv is bool:
                    nn += 1
                    s = str(v)
                else:
                    s = str(v).strip()
                    if not s:
                        continue
                    nn += 1
                    if not is_code and s[-1] != "%":
                        try:
                            fv = float(s.replace(",", "") if "," in s else s)
                        except ValueError:
                            fv = None
                        if fv is not None and isfinite(fv):
                            nc += 1
                            nsum += fv
                            if fv < nmin:
                                nmin = fv
                            if fv > nmax:
                                nmax = fv
                            continue

            if len(s) >= 6 and s[0] in digits and s[-1] != "%":
                if date_only_match(s) or (len(s) >= 8 and ymd8_match(s)):
                    dh += 1
            if not too_many:
                prev = cnt_get(s)
                if prev is not None:
                    cnt[s] = prev + 1
                elif len(cnt) < 501:
                    cnt[s] = 1
                else:
                    too_many = True

        non_null_cnt[col] = nn
        if nn == 0:
            continue
        if not is_code and nc >= 1 and nc >= 0.5 * nn:
            profiles[col] = {
                "kind": "numeric",
                "non_additive": _is_non_additive_col(col),
                "non_null": nc,
                "sum": _format_num(nsum),
                "min": _format_num(nmin),
                "max": _format_num(nmax),
                "avg": _format_num(nsum / nc),
            }
            continue
        if not too_many and cnt:
            counter_obj = Counter(cnt)
            distinct = len(counter_obj)
            if distinct <= 15:
                profiles[col] = {
                    "kind": "category",
                    "non_null": sum(cnt.values()),
                    "distinct": distinct,
                    "sample_values": [k for k, _ in counter_obj.most_common(8)],
                }
            if dh < 0.8 * nn:
                dim_counts[col] = counter_obj

    return profiles, dim_counts, non_null_cnt


def _pick_primary_numeric_col(
    safe_columns: List[str],
    profiles: Dict[str, Dict[str, Any]],
) -> Optional[str]:
    numeric_cols = [c for c in safe_columns if profiles.get(c, {}).get("kind") == "numeric" and not profiles.get(c, {}).get("non_additive")]
    if not numeric_cols:
        return None
    for kw in _PRIMARY_METRIC_HINTS:
        for c in numeric_cols:
            if kw in c.lower():
                return c
    return numeric_cols[0]


def _mask_profiles_inline(profiles: Dict[str, Dict[str, Any]], enabled: bool) -> Dict[str, Dict[str, Any]]:
    if not enabled:
        return profiles
    out: Dict[str, Dict[str, Any]] = {}
    for k, prof in profiles.items():
        if isinstance(prof, dict) and isinstance(prof.get("sample_values"), list):
            p2 = dict(prof)
            p2["sample_values"] = [mask_inline_text(v) if isinstance(v, str) else v for v in prof["sample_values"]]
            out[k] = p2
        else:
            out[k] = prof
    return out


def compute_full_dataset_summary(
    columns: List[str],
    all_rows: List[Dict[str, Any]],
    total_row_indices: Optional[List[int]] = None,
    sensitive_columns: Optional[Set[str]] = None,
    max_dim_cols: int = 4,
    top_k: int = 8,
    mask_inline_values: bool = False,
) -> Dict[str, Any]:
    """Compute exact full-dataset column profiles and Top-K dimension overviews.

    Excludes total/summary rows and skips sensitive columns completely.
    """
    skip_set = set(total_row_indices or [])
    sens_set = sensitive_columns or set()
    safe_columns = [c for c in columns if c not in sens_set]

    detail_rows = [
        r for idx, r in enumerate(all_rows)
        if idx not in skip_set and isinstance(r, dict)
    ]
    detail_count = len(detail_rows)

    if not safe_columns or detail_count == 0:
        return {
            "detail_row_count": detail_count,
            "column_profiles": {},
            "dimension_overviews": [],
        }

    profiles, dim_counts, _ = _compute_safe_profiles(safe_columns, detail_rows)
    primary_metric = _pick_primary_numeric_col(safe_columns, profiles)

    max_distinct_allowed = max(50, int(detail_count * 0.5))
    dim_candidates: List[str] = []
    for col in safe_columns:
        cnt = dim_counts.get(col)
        if not cnt:
            continue
        distinct_cnt = len(cnt)
        if 2 <= distinct_cnt <= 500 and distinct_cnt <= max_distinct_allowed:
            dim_candidates.append(col)
            if len(dim_candidates) >= max_dim_cols:
                break

    overviews: List[Dict[str, Any]] = []
    if dim_candidates:
        metric_sums: Dict[str, Dict[str, float]] = {c: {} for c in dim_candidates}
        if primary_metric:
            isfinite = math.isfinite
            col_dicts = [(c, metric_sums[c]) for c in dim_candidates]
            for row in detail_rows:
                mv_raw = row.get(primary_metric)
                if mv_raw is None:
                    continue
                tmv = type(mv_raw)
                if tmv is float or tmv is int:
                    mv = float(mv_raw)
                    if not isfinite(mv):
                        continue
                else:
                    mv = _to_float(mv_raw)
                    if mv is None:
                        continue
                for col, d in col_dicts:
                    dv = row.get(col)
                    if dv is None or dv == "":
                        continue
                    if type(dv) is str:
                        if dv[0] <= " " or dv[-1] <= " ":
                            key = dv.strip()
                            if not key:
                                continue
                        else:
                            key = dv
                    else:
                        key = str(dv).strip()
                        if not key:
                            continue
                    d[key] = d.get(key, 0.0) + mv

        for col in dim_candidates:
            cnt = dim_counts[col]
            distinct_cnt = len(cnt)
            if primary_metric:
                ms = metric_sums[col]
                ordered = sorted(
                    cnt.items(),
                    key=lambda kv: (ms.get(kv[0], 0.0), kv[1]),
                    reverse=True,
                )
            else:
                ordered = cnt.most_common()

            top_items: List[Dict[str, Any]] = []
            for val_str, c_val in ordered[:top_k]:
                item: Dict[str, Any] = {
                    "value": val_str,
                    "count": c_val,
                    "share_pct": round(c_val / detail_count * 100, 1),
                    "metric_sum": round(metric_sums[col].get(val_str, 0.0), 2) if primary_metric else None,
                }
                top_items.append(item)

            overviews.append(
                {
                    "column": col,
                    "distinct_count": distinct_cnt,
                    "primary_metric": primary_metric or "",
                    "top_values": ([dict(it, value=mask_inline_text(it["value"]) if isinstance(it["value"], str) else it["value"]) for it in top_items] if mask_inline_values else top_items),
                }
            )

    return {
        "detail_row_count": detail_count,
        "column_profiles": _mask_profiles_inline(profiles, mask_inline_values),
        "dimension_overviews": overviews,
    }


def _check_sensitive(col: str, sensitive_cols: Set[str]) -> None:
    if col in sensitive_cols:
        raise ValueError(f"列【{col}】属于敏感脱敏字段，禁止用于筛选、分组或聚合计算")


def _check_column_exists(col: str, available_cols: Set[str], columns: List[str]) -> None:
    if col not in available_cols:
        import difflib
        close = difflib.get_close_matches(col, sorted(available_cols), n=6, cutoff=0.25)
        if close:
            raise ValueError(f"列【{col}】不存在。相近可用列：{', '.join(close)}。请改用完整列名。")
        preview = ", ".join(columns[:16])
        suffix = f" 等（共 {len(columns)} 列）" if len(columns) > 16 else ""
        raise ValueError(f"列【{col}】不存在。部分可用列：{preview}{suffix}。请从上述完整列名中选择。")


def _compare_values(left: Any, right: Any) -> int:
    """Numeric-aware comparison returning -1, 0, or 1."""
    lf = _to_float(left)
    rf = _to_float(right)
    if lf is not None and rf is not None:
        try:
            dl = Decimal(str(left).strip().rstrip("%").strip().replace(",", ""))
            dr = Decimal(str(right).strip().rstrip("%").strip().replace(",", ""))
            if dl < dr:
                return -1
            if dl > dr:
                return 1
            return 0
        except (InvalidOperation, ValueError):
            pass
        if lf < rf:
            return -1
        if lf > rf:
            return 1
        return 0
    ls = str(left).strip()
    rs = str(right).strip()
    if ls < rs:
        return -1
    if ls > rs:
        return 1
    return 0


def _compile_filter(flt: Dict[str, Any], available_cols: Set[str], columns: List[str], sensitive_cols: Set[str]):
    col = str(flt.get("column") or "").strip()
    if not col:
        raise ValueError("筛选条件缺少 column 字段")
    _check_sensitive(col, sensitive_cols)
    _check_column_exists(col, available_cols, columns)

    raw_op = str(flt.get("op") or "eq").strip().lower()
    op = _OP_ALIASES.get(raw_op)
    if not op:
        raise ValueError(f"不支持的筛选操作符: {raw_op}（支持: {', '.join(sorted(set(_OP_ALIASES.values())))}）")

    val = flt.get("value")
    if op == "is_null":
        return lambda row: _is_empty(row.get(col)), {"column": col, "op": op, "value": None}
    if op == "not_null":
        return lambda row: not _is_empty(row.get(col)), {"column": col, "op": op, "value": None}

    if op == "eq":
        rf = _safe_cmp_float(val)
        vs = str(val).strip() if val is not None else ""
        def _pred(row: Dict[str, Any]) -> bool:
            lv = row.get(col)
            if _is_empty(lv):
                return False
            if str(lv).strip() == vs:
                return True
            if rf is not None:
                lf = _safe_cmp_float(lv)
                if lf is not None:
                    return abs(lf - rf) < 1e-9
            return False
        return _pred, {"column": col, "op": op, "value": val}

    if op == "neq":
        rf = _safe_cmp_float(val)
        vs = str(val).strip() if val is not None else ""
        def _pred(row: Dict[str, Any]) -> bool:
            lv = row.get(col)
            if _is_empty(lv):
                return True
            if str(lv).strip() == vs:
                return False
            if rf is not None:
                lf = _safe_cmp_float(lv)
                if lf is not None:
                    return abs(lf - rf) >= 1e-9
            return True
        return _pred, {"column": col, "op": op, "value": val}

    if op in ("gt", "gte", "lt", "lte"):
        numeric_bound = _to_float(val) is not None
        def _pred(row: Dict[str, Any]) -> bool:
            lv = row.get(col)
            if _is_empty(lv) or val is None:
                return False
            if numeric_bound and _to_float(lv) is None:
                return False
            cmp = _compare_values(lv, val)
            if op == "gt":
                return cmp > 0
            if op == "gte":
                return cmp >= 0
            if op == "lt":
                return cmp < 0
            return cmp <= 0
        return _pred, {"column": col, "op": op, "value": val}

    if op == "contains":
        needle = str(val or "").strip().lower()
        return lambda row: (not _is_empty(row.get(col))) and (needle in str(row.get(col)).lower()), {"column": col, "op": op, "value": val}

    if op == "not_contains":
        needle = str(val or "").strip().lower()
        return lambda row: _is_empty(row.get(col)) or (needle not in str(row.get(col)).lower()), {"column": col, "op": op, "value": val}

    if op == "in":
        items = val if isinstance(val, (list, tuple, set)) else [val]
        str_set = {str(x).strip() for x in items if x is not None}
        num_set = sorted({f for f in (_safe_cmp_float(x) for x in items) if f is not None})
        def _pred(row: Dict[str, Any]) -> bool:
            lv = row.get(col)
            if _is_empty(lv):
                return False
            if str(lv).strip() in str_set:
                return True
            if num_set:
                lf = _safe_cmp_float(lv)
                if lf is not None and any(abs(lf - nf) < 1e-9 for nf in num_set):
                    return True
            return False
        return _pred, {"column": col, "op": op, "value": list(items)}

    if op == "between":
        if not isinstance(val, (list, tuple)) or len(val) != 2:
            raise ValueError(f"between 操作符需要 2 元列表/元组，实际收到: {val!r}")
        lo, hi = val[0], val[1]
        numeric_range = _to_float(lo) is not None or _to_float(hi) is not None
        def _pred(row: Dict[str, Any]) -> bool:
            lv = row.get(col)
            if _is_empty(lv):
                return False
            if numeric_range and _to_float(lv) is None:
                return False
            return _compare_values(lv, lo) >= 0 and _compare_values(lv, hi) <= 0
        return _pred, {"column": col, "op": op, "value": [lo, hi]}

    raise ValueError(f"不支持的筛选操作符: {raw_op}（支持: {', '.join(sorted(set(_OP_ALIASES.values())))}）")


def _normalize_metrics(
    metrics: Any,
    group_by: List[str],
    columns: List[str],
    matched_rows: List[Dict[str, Any]],
    available_cols: Set[str],
    sensitive_cols: Set[str],
) -> List[Dict[str, str]]:
    """Normalize metric specs into list of {'column': str, 'agg': str, 'alias': str}."""
    specs: List[Dict[str, str]] = []
    if isinstance(metrics, dict):
        for col, agg in metrics.items():
            specs.append({"column": str(col).strip(), "agg": str(agg).strip().lower(), "alias": ""})
    elif isinstance(metrics, list):
        for item in metrics:
            if not isinstance(item, dict):
                raise ValueError(f"无效的 metric 配置: {item!r}")
            specs.append(
                {
                    "column": str(item.get("column") or "*").strip(),
                    "agg": str(item.get("agg") or "sum").strip().lower(),
                    "alias": str(item.get("alias") or "").strip(),
                }
            )
    elif metrics is not None:
        raise ValueError("metrics 必须是 list[dict] 或 dict[str, str]")

    if not specs and group_by:

        specs.append({"column": "*", "agg": "count", "alias": "记录数"})
        sample = matched_rows[:200]
        num_picked = 0
        for col in columns:
            if col in sensitive_cols or col in group_by or _is_code_like_col(col):
                continue
            nn = 0
            nc = 0
            for r in sample:
                v = r.get(col)
                if _is_empty(v):
                    continue
                nn += 1
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    nc += 1
                elif isinstance(v, str) and not v.strip().endswith("%") and _to_float(v) is not None:
                    nc += 1
            if nc >= 1 and nc >= 0.5 * nn:
                agg = "avg" if _is_non_additive_col(col) else "sum"
                specs.append({"column": col, "agg": agg, "alias": f"{col}_{agg}"})
                num_picked += 1
                if num_picked >= 5:
                    break
        return specs

    normalized: List[Dict[str, str]] = []
    for sp in specs:
        col = sp["column"]
        agg = sp["agg"]
        if agg not in _SUPPORTED_AGGS:
            raise ValueError(f"不支持的聚合函数: {agg}（支持: {sorted(_SUPPORTED_AGGS)}）")
        if not (agg == "count" and col in ("*", "")):
            _check_sensitive(col, sensitive_cols)
            _check_column_exists(col, available_cols, columns)
        alias = sp["alias"] or (
            "记录数" if agg == "count" and col in ("*", "") else f"{col}_{agg}"
        )
        normalized.append({"column": col, "agg": agg, "alias": alias})
    return normalized


def _sort_rows(rows: List[Dict[str, Any]], sort_by: str, sort_order: str) -> List[Dict[str, Any]]:
    if not sort_by or not rows:
        return rows
    desc = str(sort_order or "desc").strip().lower() != "asc"

    non_null_rows: List[Tuple[Any, int, Dict[str, Any]]] = []
    null_rows: List[Dict[str, Any]] = []
    all_numeric = True
    for idx, r in enumerate(rows):
        v = r.get(sort_by)
        if _is_empty(v):
            null_rows.append(r)
            continue
        fv = _to_float(v)
        if fv is None:
            all_numeric = False
        non_null_rows.append((fv if fv is not None else v, idx, r))

    if all_numeric:
        non_null_rows.sort(key=lambda t: (t[0], t[1]), reverse=desc)
    else:
        non_null_rows.sort(key=lambda t: (str(t[2].get(sort_by, "")).strip(), t[1]), reverse=desc)

    return [t[2] for t in non_null_rows] + null_rows


def analyze_dataset(
    dataset: Dict[str, Any],
    filters: Optional[List[Dict[str, Any]]] = None,
    group_by: Optional[List[str]] = None,
    metrics: Optional[Union[List[Dict[str, Any]], Dict[str, str]]] = None,
    sort_by: str = "",
    sort_order: str = "desc",
    limit: int = 50,
    offset: int = 0,
    include_total_rows: bool = False,
    mask_enabled: bool = True,
    mask_rules: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Run server-side filtering, grouping, aggregation, sorting, and pagination on a dataset."""
    columns: List[str] = list(dataset.get("columns") or [])
    all_rows: List[Dict[str, Any]] = list(dataset.get("rows") or [])
    if not columns and all_rows and isinstance(all_rows[0], dict):
        columns = list(all_rows[0].keys())
    available_cols = set(columns)
    sensitive_cols = get_sensitive_columns(columns, mask_enabled, mask_rules)

    dataset_name = str(dataset.get("name") or "")
    source_total_rows = int(dataset.get("total_rows", len(all_rows)))
    limit = max(1, min(200, int(limit)))
    offset = max(0, int(offset))

    norm_group_by = [str(c).strip() for c in (group_by or []) if str(c).strip()]
    for col in norm_group_by:
        _check_sensitive(col, sensitive_cols)
        _check_column_exists(col, available_cols, columns)

    norm_sort_by = str(sort_by or "").strip()
    if norm_sort_by:
        _check_sensitive(norm_sort_by, sensitive_cols)

    predicates = []
    filters_applied: List[Dict[str, Any]] = []
    for flt in (filters or []):
        pred, meta = _compile_filter(flt, available_cols, columns, sensitive_cols)
        predicates.append(pred)
        filters_applied.append(meta)

    skip_set = set() if include_total_rows else set(dataset.get("total_row_indices") or [])
    n_preds = len(predicates)
    if not skip_set:
        if n_preds == 0:
            matched_rows = [row for row in all_rows if isinstance(row, dict)]
        elif n_preds == 1:
            p0 = predicates[0]
            matched_rows = [row for row in all_rows if isinstance(row, dict) and p0(row)]
        else:
            matched_rows = []
            for row in all_rows:
                if not isinstance(row, dict):
                    continue
                ok = True
                for p in predicates:
                    if not p(row):
                        ok = False
                        break
                if ok:
                    matched_rows.append(row)
    else:
        matched_rows = []
        for idx, row in enumerate(all_rows):
            if idx in skip_set or not isinstance(row, dict):
                continue
            if n_preds:
                ok = True
                for p in predicates:
                    if not p(row):
                        ok = False
                        break
                if not ok:
                    continue
            matched_rows.append(row)

    has_agg = bool(norm_group_by) or (metrics is not None and len(metrics) > 0)

    if has_agg:
        metric_specs = _normalize_metrics(
            metrics,
            norm_group_by,
            columns,
            matched_rows,
            available_cols,
            sensitive_cols,
        )

        n_metrics = len(metric_specs)

        groups: Dict[Tuple[Any, ...], List[Any]] = {}

        def _init_states() -> List[Any]:
            st: List[Any] = []
            for ms in metric_specs:
                agg = ms["agg"]
                if agg == "sum":
                    st.append(0.0)
                elif agg == "avg":
                    st.append([0.0, 0])
                elif agg in ("min", "max"):
                    st.append(None)
                elif agg == "count":
                    st.append(0)
                elif agg == "distinct_count":
                    st.append(set())
            return st

        n_grp = len(norm_group_by)
        gc0 = norm_group_by[0] if n_grp >= 1 else ""
        gc1 = norm_group_by[1] if n_grp >= 2 else ""
        isfinite = math.isfinite
        ms_items = [(ms["agg"], ms["column"]) for ms in metric_specs]
        if n_grp == 1:
            for row in matched_rows:
                gv0 = row.get(gc0)
                if gv0 is None or gv0 == "":
                    g_key_1: Any = ""
                elif type(gv0) is str:
                    g_key_1 = gv0.strip() if (gv0[0] <= " " or gv0[-1] <= " ") else gv0
                else:
                    g_key_1 = str(gv0).strip()
                states = groups.get(g_key_1)
                if states is None:
                    states = _init_states()
                    groups[g_key_1] = states
                for i in range(n_metrics):
                    agg, col = ms_items[i]
                    if agg == "count":
                        if col in ("*", ""):
                            states[i] += 1
                        else:
                            cv = row.get(col)
                            if cv is not None and cv != "" and (type(cv) is not str or cv.strip() != ""):
                                states[i] += 1
                    elif agg == "distinct_count":
                        v = row.get(col)
                        if v is not None and v != "":
                            s_v = v.strip() if (type(v) is str and (v[0] <= " " or v[-1] <= " ")) else (v if type(v) is str else str(v).strip())
                            if s_v:
                                states[i].add(s_v)
                    else:
                        rv = row.get(col)
                        if rv is None:
                            continue
                        trv = type(rv)
                        if trv is float or trv is int:
                            fv = float(rv)
                            if not isfinite(fv):
                                continue
                        else:
                            fv = _to_float(rv)
                            if fv is None:
                                continue
                        if agg == "sum":
                            states[i] += fv
                        elif agg == "avg":
                            states[i][0] += fv
                            states[i][1] += 1
                        elif agg == "min":
                            if states[i] is None or fv < states[i]:
                                states[i] = fv
                        elif agg == "max":
                            if states[i] is None or fv > states[i]:
                                states[i] = fv
        else:
            for row in matched_rows:
                if n_grp == 0:
                    g_key: Tuple[Any, ...] = ()
                elif n_grp == 2:
                    gv0 = row.get(gc0)
                    if gv0 is None or gv0 == "":
                        k0 = ""
                    elif type(gv0) is str:
                        k0 = gv0.strip() if (gv0[0] <= " " or gv0[-1] <= " ") else gv0
                    else:
                        k0 = str(gv0).strip()
                    gv1 = row.get(gc1)
                    if gv1 is None or gv1 == "":
                        k1 = ""
                    elif type(gv1) is str:
                        k1 = gv1.strip() if (gv1[0] <= " " or gv1[-1] <= " ") else gv1
                    else:
                        k1 = str(gv1).strip()
                    g_key = (k0, k1)
                else:
                    g_list: List[str] = []
                    for gc in norm_group_by:
                        gv = row.get(gc)
                        if gv is None or gv == "":
                            g_list.append("")
                        elif type(gv) is str:
                            g_list.append(gv.strip() if (gv[0] <= " " or gv[-1] <= " ") else gv)
                        else:
                            g_list.append(str(gv).strip())
                    g_key = tuple(g_list)
                states = groups.get(g_key)
                if states is None:
                    states = _init_states()
                    groups[g_key] = states
                for i in range(n_metrics):
                    agg, col = ms_items[i]
                    if agg == "count":
                        if col in ("*", ""):
                            states[i] += 1
                        else:
                            cv = row.get(col)
                            if cv is not None and cv != "" and (type(cv) is not str or cv.strip() != ""):
                                states[i] += 1
                    elif agg == "distinct_count":
                        v = row.get(col)
                        if v is not None and v != "":
                            s_v = v.strip() if (type(v) is str and (v[0] <= " " or v[-1] <= " ")) else (v if type(v) is str else str(v).strip())
                            if s_v:
                                states[i].add(s_v)
                    else:
                        rv = row.get(col)
                        if rv is None:
                            continue
                        trv = type(rv)
                        if trv is float or trv is int:
                            fv = float(rv)
                            if not isfinite(fv):
                                continue
                        else:
                            fv = _to_float(rv)
                            if fv is None:
                                continue
                        if agg == "sum":
                            states[i] += fv
                        elif agg == "avg":
                            states[i][0] += fv
                            states[i][1] += 1
                        elif agg == "min":
                            if states[i] is None or fv < states[i]:
                                states[i] = fv
                        elif agg == "max":
                            if states[i] is None or fv > states[i]:
                                states[i] = fv

        if not norm_group_by and not groups:
            groups[()] = _init_states()

        out_columns = list(norm_group_by) + [ms["alias"] for ms in metric_specs]
        out_rows: List[Dict[str, Any]] = []
        for g_key, states in groups.items():
            rec: Dict[str, Any] = {}
            if n_grp == 1:
                rec[gc0] = g_key
            else:
                for gi, gc in enumerate(norm_group_by):
                    rec[gc] = g_key[gi]
            for i, ms in enumerate(metric_specs):
                agg = ms["agg"]
                alias = ms["alias"]
                st_val = states[i]
                if agg == "sum":
                    rec[alias] = _format_num(st_val)
                elif agg == "avg":
                    rec[alias] = _format_num(st_val[0] / st_val[1]) if st_val[1] > 0 else None
                elif agg in ("min", "max"):
                    rec[alias] = _format_num(st_val) if st_val is not None else None
                elif agg == "count":
                    rec[alias] = st_val
                elif agg == "distinct_count":
                    rec[alias] = len(st_val)
            out_rows.append(rec)

        default_sort = metric_specs[0]["alias"] if metric_specs else (norm_group_by[0] if norm_group_by else "")
        effective_sort = norm_sort_by or default_sort
        if effective_sort:
            if effective_sort not in out_columns:
                raise ValueError(f"排序列【{effective_sort}】不在聚合结果列中: {out_columns}")
            out_rows = _sort_rows(out_rows, effective_sort, sort_order)

        total_groups = len(out_rows)
        paged = out_rows[offset : offset + limit]
        if mask_enabled:
            paged = mask_rows_by_rules(paged, mask_rules or [], inline=True)

        return {
            "mode": "aggregate",
            "dataset_name": dataset_name,
            "source_total_rows": source_total_rows,
            "matched_rows": len(matched_rows),
            "total_groups": total_groups,
            "returned_rows": len(paged),
            "offset": offset,
            "limit": limit,
            "truncated": (offset + len(paged)) < total_groups,
            "columns": out_columns,
            "rows": paged,
            "group_by": norm_group_by,
            "filters_applied": filters_applied,
            "metrics_applied": metric_specs,
        }

    if norm_sort_by:
        _check_column_exists(norm_sort_by, available_cols, columns)

    safe_columns = [c for c in columns if c not in sensitive_cols]
    matched_profiles, _, _ = _compute_safe_profiles(safe_columns, matched_rows)
    matched_profiles = _mask_profiles_inline(matched_profiles, mask_enabled)

    sorted_rows = _sort_rows(matched_rows, norm_sort_by, sort_order) if norm_sort_by else matched_rows
    paged = sorted_rows[offset : offset + limit]
    if mask_enabled:
        paged = mask_rows_by_rules(paged, mask_rules or [], inline=True)

    return {
        "mode": "detail",
        "dataset_name": dataset_name,
        "source_total_rows": source_total_rows,
        "matched_rows": len(matched_rows),
        "returned_rows": len(paged),
        "offset": offset,
        "limit": limit,
        "truncated": (offset + len(paged)) < len(matched_rows),
        "columns": columns,
        "rows": paged,
        "matched_column_profiles": matched_profiles,
        "filters_applied": filters_applied,
    }
