(() => {
  'use strict';

  const TOKEN_KEY = 'fr_mcp_token';
  let auditTokenFilter = '';
  let auditPage = 1;
  let auditPageSize = 50;
  let auditQuickTime = '';
  const state = {
    token: sessionStorage.getItem(TOKEN_KEY) || '',
    user: null,
    sessionEpoch: 0,
    publicServers: [],
    loginMode: 'password',
    reports: [],
    typeFilter: '',
    searchKeyword: '',
    selectedReport: null,
    stageMode: 'frame',
    currentParamsDef: [],
    lastQueryPayload: null,
    lastQueryFormSig: '',
    activeSubTab: 'table',
    publicBaseUrl: '',
    watermark: { enabled: false, opacity: 0.08, text: '' },
    watermarkLoaded: false,
    watermarkObserver: null,
    watermarkRestoreAt: 0,
    clientAuditEnabled: true,
    reportEnteredAt: 0,
    dwellReport: null,
    eventCooldowns: {},
    auditTimer: null,
    auditSubTab: 'overview',
    auditCategory: 'all',
    auditRows: [],
    auditTotal: 0,
    auditSummary: null,
    auditFilterSig: '',
    auditAbort: null,
    settingsTab: 'access',
    auditLoading: false,
    auditSeq: 0,
    monitorSeq: 0,
    myLogsSeq: 0,
    settingsSeq: 0,
    updatesLoading: false,
    updatesFailCount: 0,
    adminServers: [],
    editingServerId: null,
    paramsSeq: 0,
    querySeq: 0,
    paramsAbort: null,
    queryAbort: null,
    settingsOriginal: null,
    settingsDirty: false,
    settingsVersion: 0,
    maskPreviewSeq: 0,
    reportsSeq: 0,
    iframeTimer: null,
  };

  const $ = (id) => document.getElementById(id);

  function esc(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function beuiReducedMotion() {
    return window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  }

  function toast(msg, kind = 'info') {
    const stack = $('toast-stack');
    const maxKeep = window.innerWidth < 720 ? 3 : 5;
    while (stack.children.length >= maxKeep) stack.firstElementChild.remove();
    const el = document.createElement('div');
    el.className = `toast beui-toast-enter ${kind !== 'info' ? 'toast-' + kind : ''}`;
    el.setAttribute('role', kind === 'error' ? 'alert' : 'status');
    const txt = document.createElement('span');
    txt.textContent = msg;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'toast-close';
    btn.setAttribute('aria-label', '关闭');
    btn.innerHTML = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><path d="M18 6 6 18M6 6l12 12"/></svg>';
    el.append(txt, btn);
    stack.appendChild(el);
    const ttl = kind === 'error' ? 8000 : (kind === 'warn' ? 6000 : 3500);
    let remaining = ttl;
    let startedAt = Date.now();
    let timer = null;
    let closed = false;
    const dismiss = () => {
      if (closed) return;
      closed = true;
      if (timer) clearTimeout(timer);
      el.classList.remove('beui-toast-enter');
      el.classList.add('beui-toast-leave');
      setTimeout(() => el.remove(), beuiReducedMotion() ? 0 : 200);
    };
    timer = setTimeout(dismiss, remaining);
    el.addEventListener('mouseenter', () => {
      if (closed || !timer) return;
      clearTimeout(timer);
      timer = null;
      remaining = Math.max(500, remaining - (Date.now() - startedAt));
    });
    el.addEventListener('mouseleave', () => {
      if (closed || timer) return;
      startedAt = Date.now();
      timer = setTimeout(dismiss, remaining);
    });
    btn.addEventListener('click', dismiss);
  }

  function getPublicBaseUrl() {
    const cfg = (state.publicBaseUrl || '').trim().replace(/\/+$/, '');
    return cfg || window.location.origin;
  }

  async function apiFetch(path, options = {}) {
    const opts = { ...options };
    const skipAuthRedirect = Boolean(opts.skipAuthRedirect);
    delete opts.skipAuthRedirect;
    const sentToken = state.token || '';
    const headers = Object.assign({}, opts.headers || {});
    if (typeof path === 'string' && path.startsWith('/api/') && !headers['X-FR-Client']) {
      headers['X-FR-Client'] = 'portal';
    }
    if (state.token && !headers.Authorization) headers.Authorization = `Bearer ${state.token}`;
    if (opts.body && typeof opts.body === 'object' && !(opts.body instanceof FormData)) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    const resp = await fetch(path, { ...opts, headers });
    const contentType = resp.headers.get('content-type') || '';
    const data = contentType.includes('application/json')
      ? await resp.json().catch(() => ({}))
      : await resp.text().catch(() => '');
    if (!resp.ok) {
      const statusHints = { 429: '请求过于频繁（限流）', 502: '上游服务异常', 503: '服务暂时不可用', 504: '请求处理超时' };
      const rawDetail = (data && typeof data === 'object')
        ? (data.detail !== undefined && data.detail !== null && data.detail !== '' ? data.detail : data.message)
        : (typeof data === 'string' && data.trim() ? data.trim().slice(0, 220) : '');
      let detail = '';
      if (typeof rawDetail === 'string') {
        detail = rawDetail.trim();
      } else if (Array.isArray(rawDetail)) {
        detail = rawDetail.map((item) => {
          if (item && typeof item === 'object') {
            const loc = Array.isArray(item.loc) ? item.loc.join('.') : (item.loc != null ? String(item.loc) : '');
            const msg = item.msg ?? item.message;
            const text = msg != null ? String(msg) : JSON.stringify(item);
            return loc ? `${loc}: ${text}` : text;
          }
          if (typeof item === 'string') return item;
          try { return JSON.stringify(item); } catch (_e) { return String(item); }
        }).filter(Boolean).join('; ');
      } else if (rawDetail !== undefined && rawDetail !== null) {
        try { detail = JSON.stringify(rawDetail); } catch (_e) { detail = String(rawDetail); }
      }
      detail = detail || statusHints[resp.status] || `HTTP ${resp.status}`;
      const err = new Error(detail);
      err.status = resp.status;
      err.data = data;
      if (resp.status === 401 && state.user && !skipAuthRedirect && state.token === sentToken) {
        resetSessionLocal();
        toast('登录已过期，请重新登录', 'warn');
      }
      throw err;
    }
    return data;
  }

  async function downloadWithAuth(url, fallbackName, btn) {
    const origText = btn ? btn.textContent : '';
    if (btn) { btn.disabled = true; btn.textContent = '导出中…'; }
    try {
      const headers = {};
      if (state.token) headers.Authorization = `Bearer ${state.token}`;
      const resp = await fetch(url, { headers });
      if (!resp.ok) {
        let detail = `HTTP ${resp.status}`;
        try {
          const d = await resp.json();
          detail = d.detail || detail;
        } catch {
          const t = await resp.text().catch(() => '');
          if (t) detail = t.slice(0, 200);
        }
        throw new Error(detail);
      }
      const blob = await resp.blob();
      const cd = resp.headers.get('content-disposition') || '';
      const mStar = cd.match(/filename\*=utf-8''([^;]+)/i);
      const mPlain = cd.match(/filename="?([^";]+)"?/i);
      const fname = mStar ? decodeURIComponent(mStar[1]) : (mPlain ? mPlain[1] : fallbackName);
      const objUrl = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = objUrl;
      a.download = fname;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(objUrl), 10000);
      toast(`开始下载 ${fname}`, 'success');
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = origText; }
    }
  }

  async function copyText(text, label = '已复制到剪贴板') {
    try {
      await navigator.clipboard.writeText(text);
      toast(label, 'success');
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      toast(label, 'success');
    }
  }

  const AUDIT_CHANNEL_LABELS = {
    MCP: 'MCP调用', MCP_EXPORT: 'MCP导出下载', MCP_RESOURCE: 'MCP资源读取', MCP_AUTH: 'MCP认证',
    WEB_VIEW: '网页查看报表', WEB_QUERY: '网页查询数据', WEB_ACTION: '网页操作行为', WEB_EXPORT: '网页导出文件',
    WEB_WRITE: '网页填报写入', REST: '接口调用', EXPORT: '文件导出', AUTH: '登录认证', OAUTH_AUTH: '授权登录', ADMIN: '后台管理'
  };
  const AUDIT_ACTION_LABELS = {
    query: '查询报表', query_cached: '查询报表(缓存)', query_failed: '查询失败', query_oversized: '数据超大转导出',
    analyze_report: '分组分析报表', inspect_params: '查看报表参数', list_reports: '搜索报表目录',
    export_link_issued: '生成导出链接', export: '导出文件', export_excel_native_stream: '下载Excel导出',
    export_csv_native_stream: '下载CSV导出', download: '下载文件', view: '查看报表页', report_dwell: '页面停留时长',
    fr_param_query: '网页参数查询', fr_page_nav: '网页翻页浏览', fr_toolbar_export: '工具栏导出',
    fr_write_submit: '提交填报写入', rate_limit: '触发访问限流', anti_scrape_block: '触发防爬拦截',
    priv_escalation: '越权访问拦截', empty_result_loop: '空结果重复重试提醒', upstream_session_renewed: '上游会话自动续期',
    upstream_auth_expired: '上游会话失效需重新登录', login: '登录成功', login_failed: '登录失败', authorize: '授权确认',
    token_exchange: '凭证兑换', update_settings: '修改系统配置', copy: '复制内容', fvs_data_query: '大屏数据请求',
    watermark_tamper: '水印篡改告警', browser_print: '浏览器打印', screenshot_suspect: '疑似截图行为',
    devtools_shortcut: '开发者工具快捷键', fr_toolbar_print: '工具栏打印', fr_drill_down: '报表钻取联动',
    export_excel_fvs: '大屏Excel导出', upsert_server: '新增或修改服务器', delete_server: '删除服务器',
    client_event: '网页行为上报', whoami: '查看登录身份', ask_not_found: '智能找表未命中',
    ask_confirm: '智能找表待用户确认', multi_table_blocked: '多表连查拦截', tool_error: '工具调用失败',
    read_meta: '读取报表元信息', view_link_opened: '打开MCP预览链接'
  };
  function channelLabel(c) { return AUDIT_CHANNEL_LABELS[c] || c || '—'; }
  function actionLabel(a) { return AUDIT_ACTION_LABELS[a] || a || '—'; }
  function riskBadge(level) {
    const lv = String(level || 'NORMAL').toUpperCase();
    if (lv === 'HIGH') return '<span class="badge badge-red">高风险</span>';
    if (lv === 'WARN') return '<span class="badge badge-amber">需关注</span>';
    return '<span class="badge badge-green">正常</span>';
  }
  function reportNameOf(r) {
    const skipTags = new Set(['portal', 'iframe', 'mcp', 'rest', 'web', 'api', 'analyze', 'query', 'export', 'view']);
    const ce = String(r.clicked_element || '').trim();
    if (ce && !skipTags.has(ce.toLowerCase())) {
      if (ce.includes(':')) {
        const tail = ce.split(':').pop().trim();
        if (tail && !skipTags.has(tail.toLowerCase())) return tail;
      } else {
        return ce;
      }
    }
    const detail = String(r.detail || '');
    const m = detail.match(/【([^】]+)】/) || detail.match(/\[([^\]]+)\]/);
    if (m && m[1] && !skipTags.has(m[1].trim().toLowerCase())) return m[1].trim();
    const t = String(r.target || '').trim();
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(t)) return `报表(${t.slice(0, 8)}…)`;
    return t || '—';
  }
  function parseJsonMaybe(v) {
    if (!v) return null;
    if (typeof v === 'object') return v;
    try { return JSON.parse(v); } catch (e) { return { raw: String(v) }; }
  }
  function paramsBriefHtml(r) {
    const raw = parseJsonMaybe(r.raw_params) || {};
    const inj = parseJsonMaybe(r.injected_params);
    const skip = ['source', 'client', 'trigger', 'meta'];
    const pool = (raw.params && typeof raw.params === 'object' && !Array.isArray(raw.params)) ? raw.params : raw;
    const pairs = [];
    for (const [k, v] of Object.entries(pool)) {
      if (skip.includes(k)) continue;
      if (v === '' || v === null || v === undefined || (Array.isArray(v) && v.length === 0)) continue;
      const vs = Array.isArray(v) ? v.join(',') : (typeof v === 'object' ? JSON.stringify(v) : String(v));
      pairs.push(`${k}=${vs.length > 14 ? vs.slice(0, 14) + '…' : vs}`);
    }
    const hasFilters = Array.isArray(raw.filters) && raw.filters.length > 0;
    const hasInj = inj && typeof inj === 'object'
      ? (Array.isArray(inj) ? inj.length > 0 : Object.keys(inj).length > 0)
      : Boolean(inj);
    const hasOtherRaw = Object.entries(raw).some(([k, v]) => {
      if (skip.includes(k) || k === 'filters' || k === 'params') return false;
      if (v === '' || v === null || v === undefined) return false;
      if (typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === 0) return false;
      return true;
    });
    if (!pairs.length && !hasFilters && !hasInj && !hasOtherRaw) {
      return '<span class="muted">—</span>';
    }
    let summary = pairs.slice(0, 2).join('，') + (pairs.length > 2 ? ` 等${pairs.length}项` : '');
    if (!summary && hasFilters) summary = `筛选条件 ${raw.filters.length} 项`;
    if (!summary && hasInj) summary = '查看生效参数';
    if (!summary) summary = '查看条件详情';
    const detailObj = { 传入参数: raw, 实际生效参数: inj || '—' };
    const metaLine = `IP: ${r.client_ip || '-'} · 连接标识: ${r.token_prefix || '-'} · 目标ID: ${r.target || '-'}`;
    return `<details data-aid="${esc(r.id || '')}" style="max-width:280px;">
      <summary style="cursor:pointer;color:var(--accent,var(--c-u02));" class="text-xs">${esc(summary)}</summary>
      <div class="text-xs" style="margin-top:6px;padding:8px;background:var(--bg-soft,var(--c-u06));border-radius: var(--radius-sm);line-height:1.5;">
        <div class="mono" style="word-break:break-all;color:var(--text-muted,var(--c-u03));">${esc(metaLine)}</div>
        <pre class="mono" style="font-size:var(--t-12);background:transparent;border:0;padding:0;color:var(--slate-700);white-space:pre-wrap;word-break:break-all;margin:8px 0 0;">${esc(JSON.stringify(detailObj, null, 2))}</pre>
      </div>
    </details>`;
  }
  function actionCellHtml(r) {
    const isFail = r.action === 'query_failed' || r.action === 'upstream_auth_expired';
    const label = r.action_label || actionLabel(r.action);
    return isFail
      ? `<span style="color:var(--red-700);font-weight:600;">${esc(label)}</span>`
      : `<span class="fw-600">${esc(label)}</span>`;
  }

  async function loadHealth() {
    try {
      const resp = await fetch('/api/health');
      if (!resp.ok) throw new Error('health');
      const h = await resp.json();
      const badge = $('health-badge');
      badge.className = 'badge badge-green';
      badge.innerHTML = '<span class="dot dot-green"></span>服务正常';
      $('login-health-foot').textContent = h.time ? `服务正常 · ${h.time}` : '服务正常';
    } catch {
      const badge = $('health-badge');
      badge.className = 'badge badge-red';
      badge.innerHTML = '<span class="dot dot-red"></span>不可达';
      $('login-health-foot').textContent = '服务连接失败';
    }
  }

  async function loadPublicServers() {
    try {
      const resp = await fetch('/api/servers/public');
      if (!resp.ok) throw new Error('servers');
      const list = await resp.json();
      state.publicServers = Array.isArray(list) ? list : [];
      const wrap = $('server-select-wrap');
      const sel = $('login-server');
      sel.innerHTML = state.publicServers
        .map((s) => `<option value="${esc(s.id)}" ${s.is_default ? 'selected' : ''}>${esc(s.name)}${s.auth_mode === 'token_only' ? '（仅 Token）' : ''}</option>`)
        .join('');
      wrap.classList.toggle('hidden', state.publicServers.length < 2);
      syncLoginServerMode();
    } catch {
      state.publicServers = [];
      $('server-select-wrap').classList.add('hidden');
    }
  }

  function setLoginMode(mode) {
    const srv = getSelectedLoginServer();
    const tokenOnly = Boolean(srv && srv.auth_mode === 'token_only');
    state.loginMode = tokenOnly ? 'token' : 'password';
    const isTok = state.loginMode === 'token';
    $('tab-login-pwd').classList.toggle('active', !isTok);
    $('tab-login-pwd').setAttribute('aria-selected', String(!isTok));
    $('tab-login-token').classList.toggle('active', isTok);
    $('tab-login-token').setAttribute('aria-selected', String(isTok));
    $('form-login-password').classList.toggle('hidden', isTok);
    $('form-login-token').classList.toggle('hidden', !isTok);
    showLoginError('');
  }

  function syncLoginServerMode() {
    const srv = getSelectedLoginServer();
    const tokenOnly = Boolean(srv && srv.auth_mode === 'token_only');

    const hint = $('login-server-mode-hint');
    hint.classList.toggle('hidden', !tokenOnly);
    hint.textContent = tokenOnly ? `实例「${srv.name}」仅支持 Token 认证，暂不支持账号密码登录` : '';
    setLoginMode('password');
  }

  function getSelectedLoginServer() {
    const id = $('login-server').value;
    return state.publicServers.find((s) => s.id === id) || state.publicServers[0] || null;
  }

  function showLoginError(msg) {
    const el = $('login-error');
    if (!msg) {
      el.classList.add('hidden');
      el.textContent = '';
      return;
    }
    el.textContent = msg;
    el.classList.remove('hidden');
  }

  function showAppView(isLoggedIn) {
    $('login-view').classList.toggle('hidden', isLoggedIn);
    $('app-view').classList.toggle('hidden', !isLoggedIn);
  }

  function userRoles(user) {
    return Array.isArray(user?.roles) ? user.roles : [];
  }
  function isAuditor(user) {
    return userRoles(user).includes('auditor');
  }
  function canAccessAudit(user) {
    return Boolean(user?.is_admin || isAuditor(user));
  }

  function roleLabel(user) {
    if (!user) return '普通员工';
    if (user.is_admin) {
      const src = String(user.admin_source || '');
      if (src.includes('config')) return '管理员 (白名单)';
      return '管理员 (帆软原生)';
    }
    if (isAuditor(user)) return '审计员 (名单)';
    return '普通员工';
  }

  async function enterApp(user) {
    state.user = user;
    const isAdmin = Boolean(user.is_admin);
    const canAudit = canAccessAudit(user);
    document.querySelectorAll('.admin-only').forEach((el) => {
      el.classList.toggle('hidden', !isAdmin);
    });
    document.querySelectorAll('.auditor-only').forEach((el) => {
      el.classList.toggle('hidden', !canAudit);
    });
    $('uc-name').textContent = user.user_name || user.user_id || '-';
    const roleEl = $('uc-role');
    roleEl.textContent = roleLabel(user);
    roleEl.className = `badge uc-extra ${isAdmin ? 'badge-blue' : (isAuditor(user) ? 'badge-green' : 'badge-slate')}`;
    showAppView(true);
    switchView('portal');

    await Promise.allSettled([
      loadWatermarkConfig(),
      loadReports(false),
      isAdmin ? fetchSettingsSilent() : Promise.resolve(),
    ]);
  }

  async function fetchSettingsSilent() {
    const epoch = state.sessionEpoch;
    try {
      const cfg = await apiFetch('/api/settings');
      if (epoch !== state.sessionEpoch) return;
      if (cfg && typeof cfg.public_base_url === 'string') {
        state.publicBaseUrl = cfg.public_base_url;
      }
    } catch {
    }
  }

  async function checkExistingSession() {
    try {
      const me = await apiFetch('/api/auth/me', { skipAuthRedirect: true });
      await enterApp(me);
    } catch {
      if (state.token) {
        state.token = '';
        sessionStorage.removeItem(TOKEN_KEY);
      }
      showAppView(false);
    }
  }

  function resetSessionLocal() {
    state.sessionEpoch += 1;
    state.token = '';
    state.user = null;
    state.reports = [];
    state.selectedReport = null;
    state.dwellReport = null;
    state.reportEnteredAt = 0;
    state.settingsDirty = false;
    state.settingsOriginal = null;
    state.lastQueryPayload = null;
    state.currentParamsDef = [];
    state.stageMode = 'frame';
    state.auditRows = [];
    state.auditTotal = 0;
    state.auditSummary = null;
    state.auditLoading = false;
    state.auditFilterSig = '';
    state.settingsSeq += 1;
    state.updatesLoading = false;
    state.updatesFailCount = 0;
    auditTokenFilter = '';
    auditPage = 1;
    auditQuickTime = '';
    sessionStorage.removeItem(TOKEN_KEY);
    stopAuditPolling();
    const autoRefresh = $('audit-auto-refresh');
    if (autoRefresh) autoRefresh.checked = false;
    if (state.auditAbort) { state.auditAbort.abort(); state.auditAbort = null; }
    state.auditSeq += 1;
    state.monitorSeq += 1;
    state.myLogsSeq += 1;
    if (state.paramsAbort) { state.paramsAbort.abort(); state.paramsAbort = null; }
    if (state.queryAbort) { state.queryAbort.abort(); state.queryAbort = null; }
    hideIframeOverlay();
    if (state.watermarkObserver) {
      state.watermarkObserver.disconnect();
      state.watermarkObserver = null;
    }
    const qrWrap = $('query-result-wrap');
    if (qrWrap) qrWrap.classList.add('hidden');
    const subTable = $('subtab-table');
    if (subTable) subTable.innerHTML = '';
    const subTbody = document.querySelector('#subtab-table tbody');
    if (subTbody) subTbody.innerHTML = '';
    if ($('query-markdown-pre')) $('query-markdown-pre').textContent = '';
    if ($('query-json-pre')) { $('query-json-pre').textContent = ''; $('query-json-pre').dataset.jsonReady = '0'; }
    if ($('query-summary-banner')) { $('query-summary-banner').innerHTML = ''; $('query-summary-banner').classList.add('hidden'); }
    if ($('query-inline-error')) { $('query-inline-error').innerHTML = ''; $('query-inline-error').classList.add('hidden'); }
    if ($('dynamic-params-fields')) $('dynamic-params-fields').innerHTML = '';
    if ($('audit-logs-tbody')) $('audit-logs-tbody').innerHTML = '<tr><td colspan="7" class="muted" style="text-align:center;padding:24px;">暂无审计记录</td></tr>';
    if ($('my-logs-tbody')) $('my-logs-tbody').innerHTML = '<tr><td colspan="9" class="muted" style="text-align:center;padding:24px;">暂无记录</td></tr>';
    if ($('audit-count-label')) $('audit-count-label').textContent = '共 0 条';
    if ($('audit-page-label')) $('audit-page-label').textContent = '第 0 / 0 页';
    if ($('btn-audit-prev')) $('btn-audit-prev').disabled = true;
    if ($('btn-audit-next')) $('btn-audit-next').disabled = true;
    const auditSummaryEl = $('audit-summary-metrics');
    if (auditSummaryEl) auditSummaryEl.textContent = 'AI取数 0 · 文件导出 0 · 告警/高危 0 · 慢请求(≥3s) 0';
    resetAuditFilters(false);
    if ($('report-iframe')) $('report-iframe').src = 'about:blank';
    showAppView(false);
  }

  async function doLogout() {
    const oldTok = state.token || '';
    flushReportDwell(true);
    resetSessionLocal();
    try {
      const headers = { 'X-FR-Client': 'portal' };
      if (oldTok) headers.Authorization = `Bearer ${oldTok}`;
      await fetch('/api/token/revoke', { method: 'POST', credentials: 'same-origin', headers });
    } catch {}
    toast('已退出', 'info');
  }

  async function loadAppVersion() {
    try {
      const resp = await fetch('/api/version');
      if (!resp.ok) return;
      const d = await resp.json();
      const v = String(d.version || '').trim();
      if (!v) return;
      $('topbar-version').textContent = `v${v}`;
      $('login-version-foot').textContent = `版本 ${v}`;
    } catch (_) {}
  }

  function stopUpdatesPolling() {
    if (state.updatesTimer) {
      clearInterval(state.updatesTimer);
      state.updatesTimer = null;
    }
  }

  function startUpdatesPolling() {
    stopUpdatesPolling();
    state.updatesTimer = setInterval(() => {
      if ($('view-updates')?.classList.contains('hidden')) {
        stopUpdatesPolling();
        return;
      }
      if (document.hidden) return;
      loadUpdatesStatus(true);
    }, 2500);
  }

  function escHtml(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
  }

  function renderUpdatesJob(job) {
    const box = $('upd-progress-box');
    if (!box) return;
    if (!job) {
      box.innerHTML = '<div class="text-xs muted">暂无正在执行或最近完成的更新任务。</div>';
      return;
    }
    const stepNames = {
      queued: '排队准备', downloading: '下载安装包', validating: '解压与语法预检',
      backing_up: '备份当前代码', restarting: '停止并重启服务', health_check: '健康检查',
      done: '已完成', failed: '失败', rolling_back: '自动回滚',
    };
    const active = ['running', 'queued', 'rolling_back'].includes(job.status);
    const pct = Math.max(0, Math.min(100, Number(job.progress || 0)));
    const colorMap = { success: 'callout callout-green', rolled_back: 'callout callout-amber', failed: 'callout callout-red', running: 'callout callout-blue', queued: 'callout callout-blue', rolling_back: 'callout callout-amber' };
    const cls = colorMap[job.status] || 'callout';
    const logs = Array.isArray(job.logs) ? job.logs.slice(-10) : [];
    box.innerHTML = `
      <div class="${cls}" style="margin-bottom:8px;">${escHtml(job.message || job.status)}</div>
      ${active ? `<div class="upd-bar-track"><div class="upd-bar-fill" style="width:${pct}%"></div></div>` : ''}
      <div class="text-xs muted" style="margin-top:6px;">任务 ${escHtml(job.id)} · 当前阶段：${escHtml(stepNames[job.step] || job.step || '—')} · 目标版本：${escHtml(job.target_version || '—')} · 更新于 ${escHtml(job.updated_at || '')}</div>
      ${logs.length ? `<div class="upd-steps">${logs.map((l) => `<div>${escHtml(l)}</div>`).join('')}</div>` : ''}`;
  }

  async function loadUpdatesStatus(silent) {
    if (!state.user?.is_admin) return;
    if (state.updatesLoading) return;
    if (silent && document.hidden) return;
    state.updatesLoading = true;
    try {
      const d = await apiFetch('/api/admin/updates/status', { skipAuthRedirect: silent });
      state.updatesFailCount = 0;
      $('upd-current-ver').textContent = d.current_version || '1.0';
      const si = d.server_info || {};
      $('upd-python-ver').textContent = si.python || '—';
      $('upd-app-root').textContent = si.app_root || '—';
      const urlInput = $('upd-manifest-url');
      if (document.activeElement !== urlInput) urlInput.value = d.config?.manifest_url || '';
      renderUpdatesJob(d.job);
      const hist = Array.isArray(d.history) ? d.history : [];
      $('upd-history-tbody').innerHTML = hist.length ? hist.map((h) => `
        <tr>
          <td class="mono text-xs">${escHtml(h.time)}</td>
          <td class="mono text-xs">${escHtml(h.from_version)} → ${escHtml(h.to_version)}</td>
          <td>${escHtml(h.mode)}</td>
          <td>${escHtml(h.result)}</td>
          <td class="text-xs">${escHtml(h.detail || '')}</td>
        </tr>`).join('') : '<tr><td colspan="5" class="muted" style="text-align:center;padding:16px;">暂无更新记录</td></tr>';
    } catch (err) {
      state.updatesFailCount = (state.updatesFailCount || 0) + 1;
      if (silent && state.updatesFailCount >= 3) {
        const box = $('upd-progress-box');
        if (box) box.innerHTML = '<div class="callout callout-amber">服务正在重启或暂时不可达，正在等待恢复连接…</div>';
      }
    } finally {
      state.updatesLoading = false;
    }
  }

  function renderUpdateCheckResult(d) {
    state.lastUpdateCheck = d;
    $('upd-checked-at') && ($('upd-checked-at').textContent = d.checked_at || '');
    const hasUpd = Boolean(d.has_update && d.download_url);
    $('upd-latest-badge').innerHTML = d.has_update
      ? '<span style="color:var(--blue-700);font-weight:600;">发现新版本</span>'
      : '<span style="color:var(--green-700, var(--slate-600));">已是最新版本</span>';
    const notesHtml = (d.notes || []).length ? `<ul style="margin:8px 0 0; padding-left:20px;">${d.notes.map((n) => `<li>${escHtml(n)}</li>`).join('')}</ul>` : '<div class="text-xs muted" style="margin-top:6px;">发布方未填写更新说明</div>';
    $('upd-check-result').innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
        <div>
          <span class="text-sm">当前版本 <strong class="mono">${escHtml(d.current_version)}</strong></span>
          <span class="muted" style="margin:0 8px;">→</span>
          <span class="text-sm">最新版本 <strong class="mono">${escHtml(d.latest_version)}</strong></span>
          ${d.published_at ? `<span class="text-xs muted" style="margin-left:12px;">发布于 ${escHtml(d.published_at)}</span>` : ''}
        </div>
        ${hasUpd ? `<button type="button" id="btn-apply-online" class="btn btn-primary">立即在线更新</button>` : ''}
      </div>
      <div class="text-xs ${d.has_update ? '' : 'muted'}" style="margin-top:8px;">${escHtml(d.hint || '')}</div>
      ${notesHtml}`;
    const btn = $('btn-apply-online');
    if (btn) {
      btn.addEventListener('click', async () => {
        if (!confirm(`确认从外网下载并更新到版本 ${d.latest_version} 吗？\n\n更新期间服务将短暂重启数秒，若新版本未通过健康检查会自动回滚到 ${d.current_version}。`)) return;
        btn.disabled = true;
        try {
          await apiFetch('/api/admin/updates/apply-online', {
            method: 'POST',
            body: { version: d.latest_version, download_url: d.download_url, sha256: d.sha256 || '' },
          });
          toast('已开始在线更新，页面将自动跟踪进度', 'success');
          await loadUpdatesStatus(true);
        } catch (err) {
          toast(err.message || '启动更新失败', 'error');
          btn.disabled = false;
        }
      });
    }
  }

  function bindUpdatesPageEvents() {
    if (state.updatesBound) return;
    state.updatesBound = true;

    $('btn-check-update')?.addEventListener('click', async () => {
      const btn = $('btn-check-update');
      btn.disabled = true;
      btn.textContent = '检查中…';
      try {
        const url = $('upd-manifest-url').value.trim();
        const d = await apiFetch('/api/admin/updates/check', {
          method: 'POST',
          body: { manifest_url: url || null },
        });
        renderUpdateCheckResult(d);
      } catch (err) {
        $('upd-check-result').innerHTML = `<div class="callout callout-red">${escHtml(err.message || '检查更新失败')}</div>`;
      } finally {
        btn.disabled = false;
        btn.textContent = '检查更新';
      }
    });

    $('btn-save-upd-config')?.addEventListener('click', async () => {
      try {
        await apiFetch('/api/admin/updates/config', {
          method: 'POST',
          body: { manifest_url: $('upd-manifest-url').value.trim() },
        });
        toast('更新源已保存', 'success');
      } catch (err) {
        toast(err.message || '保存失败', 'error');
      }
    });

    const autoFillUpdateSha = async () => {
      const f = $('upd-package-file')?.files?.[0];
      if (!f) return;
      const verInput = $('upd-target-version');
      if (verInput && !verInput.value.trim()) {
        const m = f.name.match(/(\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?)/);
        if (m && m[1]) verInput.value = m[1];
      }
      if (!window.crypto?.subtle) return;
      try {
        const buf = await f.arrayBuffer();
        const digest = await window.crypto.subtle.digest('SHA-256', buf);
        const hex = Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
        if ($('upd-package-file')?.files?.[0] === f) $('upd-package-sha').value = hex;
      } catch {}
    };
    $('upd-package-file')?.addEventListener('change', autoFillUpdateSha);
    $('btn-apply-upload')?.addEventListener('click', async () => {
      const fileInput = $('upd-package-file');
      const file = fileInput?.files?.[0];
      if (!file) {
        toast('请先选择安装包文件（.tar.gz 或 .zip）', 'warn');
        return;
      }
      if (!$('upd-package-sha').value.trim()) await autoFillUpdateSha();
      if (!$('upd-package-sha').value.trim()) {
        toast('缺少安装包 SHA-256 摘要，请手动填入或重新选择文件', 'warn');
        return;
      }
      const targetVer = ($('upd-target-version')?.value || '').trim();
      const allowDowngrade = Boolean($('upd-allow-downgrade')?.checked);
      let confirmMsg = `确认上传并安装「${file.name}」吗？\n\n上传后会先做代码语法与路径预检，预检通过后才会重启服务更新，失败自动回滚。`;
      if (allowDowngrade) confirmMsg += '\n\n将允许覆盖当前版本安装。';
      if (!confirm(confirmMsg)) return;
      const btn = $('btn-apply-upload');
      btn.disabled = true;
      btn.textContent = '上传中…';
      try {
        const sha = $('upd-package-sha').value.trim();
        const qs = new URLSearchParams();
        if (sha) qs.set('sha256', sha);
        if (targetVer) qs.set('version', targetVer);
        if (allowDowngrade) qs.set('allow_downgrade', 'true');
        const headers = { 'Content-Type': 'application/octet-stream' };
        if (state.token) headers.Authorization = `Bearer ${state.token}`;
        const resp = await fetch(`/api/admin/updates/apply-upload?${qs.toString()}`, {
          method: 'POST', headers, body: file,
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) throw new Error(data.detail || `上传失败 HTTP ${resp.status}`);
        toast('安装包预检通过，已开始后台更新', 'success');
        fileInput.value = '';
        await loadUpdatesStatus(true);
      } catch (err) {
        toast(err.message || '上传更新失败', 'error');
      } finally {
        btn.disabled = false;
        btn.textContent = '上传并安装';
      }
    });
  }

  bindUpdatesPageEvents();
  loadAppVersion();

  function switchView(viewName, opts = {}) {
    let initialSubTab = opts.subTab || '';
    if (viewName === 'monitor') { viewName = 'audit'; initialSubTab = initialSubTab || 'overview'; }
    const isAdmin = Boolean(state.user?.is_admin);
    if (viewName === 'settings' && !isAdmin) viewName = 'portal';
    if (viewName === 'updates' && !isAdmin) viewName = 'portal';
    if (viewName === 'audit' && !canAccessAudit(state.user)) viewName = 'portal';
    const prevView = ['portal', 'my-logs', 'audit', 'settings', 'updates']
      .find((v) => !$(`view-${v}`)?.classList.contains('hidden')) || '';
    if (prevView === 'portal' && viewName !== 'portal') {
      flushReportDwell(true);
      state.dwellReport = null;
      state.reportEnteredAt = 0;
    } else if (viewName === 'portal' && prevView !== 'portal' && state.selectedReport) {
      state.dwellReport = state.selectedReport;
      state.reportEnteredAt = Date.now();
    }
    document.querySelectorAll('#main-nav .nav-tab').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    ['portal', 'my-logs', 'audit', 'settings', 'updates'].forEach((v) => {
      const el = $(`view-${v}`);
      if (!el) return;
      el.classList.toggle('hidden', v !== viewName);
    });
    stopAuditPolling();
    stopUpdatesPolling();
    if (viewName === 'my-logs') loadMyLogs();
    if (viewName === 'audit') {
      switchAuditTab(initialSubTab || state.auditSubTab || 'overview');
    }
    if (viewName === 'settings') {
      switchSettingsTab(state.settingsTab || 'access');
      renderMcpSnippet();
      loadAdminServers();
      if (!state.settingsDirty) loadSettingsForm();
      else $('settings-save-hint').textContent = '有未保存的修改，保存后生效';
    }
    if (viewName === 'updates') {
      loadUpdatesStatus(false);
      startUpdatesPolling();
    }
  }

  function switchAuditTab(tab) {
    const t = tab === 'logs' ? 'logs' : 'overview';
    state.auditSubTab = t;
    document.querySelectorAll('#audit-sub-tabs .sub-tab').forEach((b) => {
      const active = b.dataset.auditSubtab === t;
      b.classList.toggle('active', active);
      b.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    $('audit-pane-overview')?.classList.toggle('hidden', t !== 'overview');
    $('audit-pane-logs')?.classList.toggle('hidden', t !== 'logs');
    $('monitor-overview-controls')?.classList.toggle('hidden', t !== 'overview');
    stopAuditPolling();
    if ($('view-audit').classList.contains('hidden')) return;
    refreshActiveAuditPane();
    if ($('audit-auto-refresh').checked) scheduleAuditPolling();
  }

  function refreshActiveAuditPane() {
    if (state.auditSubTab === 'logs') {
      return Promise.allSettled([loadDashboardStats(), loadAuditLogs()]);
    }
    return loadMcpMonitor();
  }

  function buildWatermarkSvgDataUrl(text, opacity) {
    const safeText = esc(text || 'finereport-mcp');
    const alpha = Math.min(0.5, Math.max(0.01, Number(opacity) || 0.08));
    const width = Math.max(340, Math.min(560, safeText.length * 11 + 180));
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="220">` +
      `<text x="20" y="96" transform="rotate(-22 ${width / 2} 90)" fill="rgba(15,23,42,${alpha})" font-family="Microsoft YaHei, PingFang SC, sans-serif" font-size="13">${safeText}</text>` +
      `</svg>`;
    return `url("data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}")`;
  }

  function applyWatermarkOverlay() {
    const container = $('report-stage-body');
    if (!container) return;
    let layer = container.querySelector('#fr-wm-layer');
    if (!state.watermark.enabled || !state.watermark.text) {
      if (layer) layer.remove();
      return;
    }
    if (!layer) {
      layer = document.createElement('div');
      layer.id = 'fr-wm-layer';
      layer.className = 'watermark-layer';
      container.appendChild(layer);
    }
    const bg = buildWatermarkSvgDataUrl(state.watermark.text, state.watermark.opacity);
    layer.setAttribute(
      'style',
      `position:absolute;inset:0;pointer-events:none;z-index:25;display:block;opacity:1;visibility:visible;background-repeat:repeat;background-image:${bg};`
    );
  }

  function setupWatermarkObserver() {
    const container = $('report-stage-body');
    if (!container) return;
    if (state.watermarkObserver) state.watermarkObserver.disconnect();
    state.watermarkObserver = new MutationObserver(() => {
      if (!state.watermark.enabled) return;
      const layer = container.querySelector('#fr-wm-layer');
      const cs = layer ? getComputedStyle(layer) : null;
      const hidden = !layer || layer.hidden || layer.classList.contains('hidden')
        || (cs && (cs.display === 'none' || cs.visibility === 'hidden' || Number(cs.opacity) === 0));
      if (hidden) {
        const now = Date.now();
        if (now - state.watermarkRestoreAt < 800) return;
        state.watermarkRestoreAt = now;
        if (layer) layer.remove();
        applyWatermarkOverlay();
        reportClientEvent('watermark_tamper', { reason: 'layer_hidden_or_removed' }, { source: 'portal' });
      }
    });
    state.watermarkObserver.observe(container, { childList: true, attributes: true, subtree: true, attributeFilter: ['style', 'class', 'hidden'] });
  }

  async function loadWatermarkConfig() {
    const epoch = state.sessionEpoch;
    try {
      const wm = await apiFetch('/api/v1/watermark-config');
      if (epoch !== state.sessionEpoch) return;
      state.watermark = {
        enabled: Boolean(wm.enabled),
        opacity: Number(wm.opacity ?? 0.08),
        text: wm.text || '',
      };
      state.clientAuditEnabled = Boolean(wm.client_behavior_audit_enabled ?? true);
      state.watermarkLoaded = true;
    } catch (err) {
      if (epoch !== state.sessionEpoch) return;
      if (state.watermarkLoaded && state.watermark) {
        console.warn('水印配置获取失败，保留上一份已生效配置：', err?.message || err);
      } else {
        console.warn('首次加载水印配置失败：', err?.message || err);
      }
    }
    applyWatermarkOverlay();
    setupWatermarkObserver();
  }

  function reportClientEvent(eventType, meta = {}, opts = {}) {
    if ((!state.token && !state.user) || !state.clientAuditEnabled) return;
    if (eventType !== 'dwell') {
      const now = Date.now();
      const cooldown = Number(opts.cooldownMs ?? 1500);
      const last = state.eventCooldowns[eventType] || 0;
      if (now - last < cooldown) return;
      state.eventCooldowns[eventType] = now;
    }
    const rep = opts.report || state.selectedReport || {};
    const payload = {
      event_type: eventType,
      target: rep.entry_id || '',
      report_name: rep.name || '',
      source: opts.source || 'portal',
      meta,
    };
    if (opts.beacon === true && navigator.sendBeacon) {
      try {
        navigator.sendBeacon(
          '/api/v1/audit/client-event',
          new Blob([JSON.stringify(payload)], { type: 'application/json' })
        );
        return;
      } catch {
      }
    }
    const headers = { 'Content-Type': 'application/json', 'X-FR-Client': 'portal' };
    if (state.token) headers.Authorization = `Bearer ${state.token}`;
    fetch('/api/v1/audit/client-event', {
      method: 'POST',
      credentials: 'same-origin',
      headers,
      body: JSON.stringify(payload),
      keepalive: true,
    }).catch(() => {});
  }

  function flushReportDwell(useBeacon = false) {
    if (!state.dwellReport || !state.reportEnteredAt) return;
    const elapsedSec = Math.floor((Date.now() - state.reportEnteredAt) / 1000);
    const rep = state.dwellReport;
    state.reportEnteredAt = Date.now();
    if (elapsedSec < 2) return;
    reportClientEvent('dwell', { duration_sec: elapsedSec }, { source: 'portal', report: rep, beacon: useBeacon });
  }

  function attachBehaviorListeners(win, doc, source) {
    if (!win || !doc || doc.__frAuditBound) return;
    doc.__frAuditBound = true;
    doc.addEventListener('copy', () => {
      let charCount = 0;
      try {
        charCount = String(win.getSelection ? win.getSelection() : '').length;
      } catch {
        charCount = 0;
      }
      reportClientEvent('copy', { char_count: charCount }, { source });
    });
    win.addEventListener('beforeprint', () => {
      reportClientEvent('browser_print', { trigger: 'beforeprint' }, { source });
    });
    doc.addEventListener('keydown', (e) => {
      const k = String(e.key || '').toLowerCase();
      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && k === 'p') {
        reportClientEvent('browser_print', { shortcut: 'Ctrl/Cmd+P' }, { source });
      } else if ((e.ctrlKey || e.metaKey) && e.shiftKey && k === 's') {
        reportClientEvent('screenshot_suspect', { shortcut: 'Ctrl/Cmd+Shift+S' }, { source });
      } else if (e.altKey && !e.ctrlKey && !e.metaKey && k === 'a') {
        reportClientEvent('screenshot_suspect', { shortcut: 'Alt+A' }, { source });
      } else if (e.key === 'F12' || ((e.ctrlKey || e.metaKey) && e.shiftKey && ['i', 'j', 'c'].includes(k))) {
        reportClientEvent('devtools_shortcut', { shortcut: e.key === 'F12' ? 'F12' : `Ctrl/Cmd+Shift+${k.toUpperCase()}` }, { source });
      }
    });
    doc.addEventListener('keyup', (e) => {
      if (e.key === 'PrintScreen') {
        reportClientEvent('screenshot_suspect', { shortcut: 'PrintScreen' }, { source });
      }
    });
  }

  async function loadReports(forceRefresh = false) {
    const epoch = state.sessionEpoch;
    const seq = ++state.reportsSeq;
    $('report-tree').innerHTML = '<div class="tree-empty">正在加载目录树…</div>';
    try {
      const qs = forceRefresh ? '?force_refresh=true' : '';
      const res = await apiFetch(`/api/v1/reports${qs}`);
      if (epoch !== state.sessionEpoch || seq !== state.reportsSeq) return;
      state.reports = Array.isArray(res.reports) ? res.reports : [];
      $('uc-count').textContent = `可见报表 ${res.count ?? state.reports.length} 张`;
      if (state.selectedReport) {
        const refreshed = state.reports.find((r) => r.entry_id === state.selectedReport.entry_id);
        if (refreshed) {
          state.selectedReport = refreshed;
          if (state.dwellReport && state.dwellReport.entry_id === refreshed.entry_id) state.dwellReport = refreshed;
        }
      }
      renderReportTree();
      if (state.reports.length > 0 && !state.selectedReport) {
        selectReport(state.reports[0]);
      } else if (state.selectedReport) {
        const refreshed = state.selectedReport;
        $('stage-report-title').textContent = refreshed.name || refreshed.entry_id;
        $('stage-report-crumb').textContent = refreshed.folder ? `· ${refreshed.folder}` : '· 根目录';
        const typeEl = $('stage-report-type');
        typeEl.textContent = String(refreshed.report_type || 'cpt').toUpperCase();
        document.querySelectorAll('#report-tree .tree-item').forEach((el) => {
          el.classList.toggle('active', el.dataset.entryId === refreshed.entry_id);
        });
      }
    } catch (err) {
      if (epoch !== state.sessionEpoch || seq !== state.reportsSeq) return;
      $('report-tree').innerHTML = `<div class="tree-empty" style="color:var(--red-700);">加载失败：${esc(err.message)}</div>`;
    }
  }

  function renderReportTree() {
    const kw = state.searchKeyword.trim().toLowerCase();
    const tf = state.typeFilter.toLowerCase();
    const filtered = state.reports.filter((r) => {
      if (tf && String(r.report_type || '').toLowerCase() !== tf) return false;
      if (kw) {
        const hay = `${r.name || ''} ${r.folder || ''} ${r.path || ''}`.toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      $('report-tree').innerHTML = '<div class="tree-empty">没有匹配的报表</div>';
      return;
    }

    const root = { children: new Map(), items: [] };
    for (const r of filtered) {
      const parts = String(r.folder || '').split('/').map((s) => s.trim()).filter(Boolean);
      let node = root;
      for (const p of parts) {
        if (!node.children.has(p)) node.children.set(p, { children: new Map(), items: [] });
        node = node.children.get(p);
      }
      node.items.push(r);
    }

    function renderNode(node) {
      let html = '';
      for (const [name, child] of node.children.entries()) {
        html += `<div class="tree-folder">
          <button type="button" class="tree-folder-btn">
            <svg class="tree-caret" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="m6 9 6 6 6-6"/></svg>
            <span class="truncate">${esc(name)}</span>
          </button>
          <div class="tree-folder-children">${renderNode(child)}</div>
        </div>`;
      }
      for (const item of node.items) {
        const active = state.selectedReport?.entry_id === item.entry_id ? 'active' : '';
        const t = String(item.report_type || 'cpt').toUpperCase();
        html += `<button type="button" class="tree-item ${active}" data-entry-id="${esc(item.entry_id)}" title="${esc(item.name)} (${esc(item.folder || '根目录')})">
          <span class="truncate">${esc(item.name)}</span>
          <span class="ti-type">${esc(t)}</span>
        </button>`;
      }
      return html;
    }

    const treeEl = $('report-tree');
    treeEl.innerHTML = renderNode(root);
    treeEl.querySelectorAll('.tree-folder-btn').forEach((btn) => {
      btn.addEventListener('click', () => btn.parentElement.classList.toggle('collapsed'));
    });
    treeEl.querySelectorAll('.tree-item').forEach((btn) => {
      btn.addEventListener('click', () => {
        const target = state.reports.find((r) => r.entry_id === btn.dataset.entryId);
        if (target) selectReport(target);
      });
    });
  }

  function buildViewUrl(entryId, params = null) {
    const qs = new URLSearchParams();
    if (params) {
      Object.entries(params).forEach(([k, v]) => {
        if (v !== '' && v !== null && v !== undefined) qs.set(k, String(v));
      });
    }
    const s = qs.toString();
    return `/api/v1/view/${encodeURIComponent(entryId)}${s ? `?${s}` : ''}`;
  }

  function buildExportUrl(entryId, format, params = null, absolute = false) {
    const qs = new URLSearchParams({ format });
    if (params) {
      Object.entries(params).forEach(([k, v]) => {
        if (v !== null && v !== undefined) qs.set(k, Array.isArray(v) ? v.join(',') : String(v));
      });
    }
    const path = `/api/v1/export/${encodeURIComponent(entryId)}?${qs.toString()}`;
    return absolute ? `${getPublicBaseUrl()}${path}` : path;
  }

  function selectReport(report, opts = {}) {
    if (state.dwellReport && state.dwellReport.entry_id !== report.entry_id) {
      flushReportDwell(false);
    }
    state.selectedReport = report;
    state.dwellReport = report;
    state.reportEnteredAt = Date.now();
    if (state.paramsAbort) { state.paramsAbort.abort(); state.paramsAbort = null; }
    if (state.queryAbort) { state.queryAbort.abort(); state.queryAbort = null; }
    state.paramsSeq += 1;
    state.querySeq += 1;
    const btnQ = $('btn-run-query');
    btnQ.disabled = false;
    btnQ.textContent = '查询';
    const t = String(report.report_type || 'cpt').toUpperCase();
    const typeEl = $('stage-report-type');
    typeEl.textContent = t;
    typeEl.className = 'badge badge-blue';
    $('stage-report-title').textContent = report.name || report.entry_id;
    $('stage-report-crumb').textContent = report.folder ? `· ${report.folder}` : '· 根目录';

    document.querySelectorAll('[data-export]').forEach((b) => { b.disabled = false; });
    $('btn-open-new-win').disabled = false;
    $('btn-apply-frame').disabled = false;
    $('stage-empty').classList.add('hidden');

    document.querySelectorAll('#report-tree .tree-item').forEach((el) => {
      el.classList.toggle('active', el.dataset.entryId === report.entry_id);
    });

    if (!opts.keepQuery) {
      state.lastQueryPayload = null;
      state.lastQueryFormSig = '';
      $('query-result-wrap').classList.add('hidden');
      $('subtab-table').classList.remove('stale-result');
      loadReportParams(report.entry_id);
    }
    applyStageMode(state.stageMode, true);
  }

  function hideIframeOverlay() {
    if (state.iframeTimer) {
      clearInterval(state.iframeTimer);
      state.iframeTimer = null;
    }
    $('iframe-overlay').classList.add('hidden');
  }

  function showIframeOverlay() {
    hideIframeOverlay();
    const ov = $('iframe-overlay');
    const txt = $('iframe-overlay-text');
    const t0 = Date.now();
    txt.textContent = '正在加载报表画面…';
    ov.classList.remove('hidden');
    state.iframeTimer = setInterval(() => {
      const sec = Math.floor((Date.now() - t0) / 1000);
      txt.textContent = sec >= 25
        ? `帆软响应较慢，已等待 ${sec} 秒。可继续等待、重新加载或新窗口打开查看。`
        : `正在加载报表画面… 已等待 ${sec} 秒`;
      if (sec >= 50) hideIframeOverlay();
    }, 1000);
  }

  function applyStageMode(mode, reloadFrame = false) {
    state.stageMode = mode === 'data' ? 'data' : 'frame';
    document.querySelectorAll('#stage-mode-toggle .seg-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.mode === state.stageMode);
    });
    if (!state.selectedReport) return;
    const iframe = $('report-iframe');
    const dataPane = $('stage-data-pane');
    if (state.stageMode === 'frame') {
      dataPane.classList.add('hidden');
      iframe.classList.remove('hidden');
      if (reloadFrame || !iframe.getAttribute('src') || iframe.getAttribute('src') === 'about:blank') {
        showIframeOverlay();
        iframe.src = buildViewUrl(state.selectedReport.entry_id);
      }
    } else {
      hideIframeOverlay();
      iframe.classList.add('hidden');
      dataPane.classList.remove('hidden');
    }
    applyWatermarkOverlay();
  }

  async function loadReportParams(entryId) {
    if (state.paramsAbort) state.paramsAbort.abort();
    const ctrl = new AbortController();
    state.paramsAbort = ctrl;
    const seq = ++state.paramsSeq;
    $('params-status').textContent = '正在探测参数定义…';
    $('dynamic-params-fields').innerHTML = '<span class="text-xs muted">参数探测中…</span>';
    try {
      const res = await apiFetch(`/api/v1/reports/${encodeURIComponent(entryId)}/params`, { signal: ctrl.signal });
      if (seq !== state.paramsSeq || state.selectedReport?.entry_id !== entryId) return;
      const params = Array.isArray(res.parameters) ? res.parameters : [];
      state.currentParamsDef = params;
      $('params-status').textContent = params.length > 0 ? `共 ${params.length} 个参数` : '无动态参数，可直接查询';
      renderDynamicParamsForm(params);
    } catch (err) {
      if (err.name === 'AbortError' || seq !== state.paramsSeq || state.selectedReport?.entry_id !== entryId) return;
      state.currentParamsDef = [];
      $('params-status').textContent = '参数探测失败';
      $('dynamic-params-fields').innerHTML = `<div class="callout callout-amber" style="width:100%;margin-bottom:0;">未能获取参数定义：${esc(err.message)} <button type="button" id="btn-retry-params" class="btn btn-sm" style="margin-left:8px;">重试探测</button> 也可直接点击查询尝试。</div>`;
      $('btn-retry-params')?.addEventListener('click', () => loadReportParams(entryId));
    }
  }

  function renderDynamicParamsForm(params) {
    const wrap = $('dynamic-params-fields');
    if (!params.length) {
      wrap.innerHTML = '<span class="text-xs muted">该报表没有定义动态查询参数，点击右侧按钮直接取数。</span>';
      return;
    }
    wrap.innerHTML = params.map((p, idx) => {
      const name = String(p.name || '');
      const label = p.label || name;
      const wm = String(p.watermark || '');
      const req = Boolean(p.required || wm.includes('必输'));
      const defVal = p.default_value ?? '';
      const opts = Array.isArray(p.options) ? p.options : [];
      const listId = opts.length ? `param-dl-${idx}` : '';
      const dlHtml = opts.length
        ? `<datalist id="${listId}">${opts.map((o) => {
            const v = typeof o === 'object' ? (o.value ?? '') : o;
            const txt = typeof o === 'object' ? (o.text || v) : o;
            return `<option value="${esc(v)}">${esc(txt)}</option>`;
          }).join('')}</datalist>`
        : '';
      const hints = [];
      if (p.multi_select) hints.push('多选：逗号分隔编码或名称');
      if (p.date_format) hints.push(`格式 ${p.date_format}`);
      if (opts.length && (p.options_count > opts.length || p.options_truncated)) {
        hints.push(`选项共 ${p.options_count || opts.length} 项，列表仅预览前 ${opts.length} 项，可直接输入编码或关键词`);
      }
      if (wm) hints.push(wm);
      if (p.options_note) hints.push(p.options_note);
      const labelCode = name && name !== label ? `<span class="muted mono" style="font-weight:400;margin-left:4px;">${esc(name)}</span>` : '';
      return `<div class="field param-field" style="max-width:280px;">
        <label for="param-in-${idx}">${esc(label)}${labelCode}${req ? '<span class="req-star">*</span>' : ''}</label>
        <input id="param-in-${idx}" class="input input-sm" type="text" data-param-name="${esc(name)}" value="${esc(defVal)}" ${listId ? `list="${listId}"` : ''}  placeholder="${esc(p.date_format || wm || name)}" />
        ${hints.length ? `<span class="hint" style="font-weight:400;">${esc(hints.join('；'))}</span>` : ''}
        ${dlHtml}
      </div>`;
    }).join('');
  }

  function collectFormParams() {
    const params = {};
    document.querySelectorAll('#dynamic-params-fields [data-param-name]').forEach((input) => {
      params[input.dataset.paramName] = input.value.trim();
    });
    return params;
  }

  function formatMs(ms) {
    const n = Number(ms || 0);
    return n >= 1000 ? `${(n / 1000).toFixed(2)}s` : `${n}ms`;
  }

  async function runStructuredQuery(e) {
    if (e) e.preventDefault();
    if (!state.selectedReport) return;
    const rep = state.selectedReport;
    const entryId = rep.entry_id;
    const params = collectFormParams();
    if (state.queryAbort) state.queryAbort.abort();
    const ctrl = new AbortController();
    state.queryAbort = ctrl;
    const seq = ++state.querySeq;
    const btn = $('btn-run-query');
    const t0 = Date.now();
    btn.disabled = true;
    btn.textContent = '查询中… 0s';
    const tick = setInterval(() => {
      btn.textContent = `查询中… ${Math.floor((Date.now() - t0) / 1000)}s`;
    }, 1000);
    try {
      const res = await apiFetch('/api/v1/query', {
        method: 'POST',
        body: { entry_id: entryId, params },
        signal: ctrl.signal,
      });
      if (seq !== state.querySeq || state.selectedReport?.entry_id !== entryId) return;
      state.lastQueryPayload = res;
      state.lastQueryFormSig = JSON.stringify(params);
      renderQueryResult(res);
      toast(Number(res.row_count || 0) > 0 ? `已返回 ${res.row_count} 行` : '查询完成，共 0 行', Number(res.row_count || 0) > 0 ? 'success' : 'info');
    } catch (err) {
      if (err.name === 'AbortError' || seq !== state.querySeq || state.selectedReport?.entry_id !== entryId) return;
      const errBox = $('query-inline-error');
      errBox.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap;">
        <div><strong>本次查询未成功${err.status ? `（HTTP ${esc(err.status)}）` : ''}</strong><div style="margin-top:4px;">${esc(err.message)}</div>${state.lastQueryPayload ? '<div style="margin-top:4px;">下方表格为上一次成功的结果，已置灰标注，请勿当作本次条件的查询结果。</div>' : ''}</div>
        <button type="button" id="btn-retry-inline-q" class="btn btn-sm">重试查询</button>
      </div>`;
      errBox.classList.remove('hidden');
      $('btn-retry-inline-q')?.addEventListener('click', () => runStructuredQuery());
      if (state.lastQueryPayload) {
        $('query-result-wrap').classList.remove('hidden');
        $('subtab-table').classList.add('stale-result');
      } else {
        $('query-summary-banner').classList.add('hidden');
        $('query-applied-params').textContent = '';
        $('query-result-wrap').classList.remove('hidden');
      }
    } finally {
      clearInterval(tick);
      if (seq === state.querySeq) {
        btn.disabled = false;
        btn.textContent = '查询';
      }
    }
  }

  function renderQueryResult(res) {
    $('query-result-wrap').classList.remove('hidden');
    $('query-summary-banner').classList.remove('hidden');
    $('subtab-table').classList.remove('stale-result');
    const errBox = $('query-inline-error');
    errBox.classList.add('hidden');
    errBox.innerHTML = '';

    const summaryClean = String(res.summary || '查询完成').replace(/\*\*/g, '');
    const cacheBadge = res.cache_stale
      ? '<span class="badge badge-amber">近期缓存秒回 · 后台刷新中</span>'
      : (res.cache_hit ? '<span class="badge badge-green">缓存命中</span>' : '<span class="badge badge-blue">实时查询</span>');
    $('query-summary-banner').innerHTML = `<div style="white-space:pre-wrap;font-weight:400;color:var(--navy-900);">${esc(summaryClean)}</div>
      <div class="filter-bar" style="margin-top:8px;gap:8px;">${cacheBadge}<span class="badge badge-slate">耗时 ${esc(formatMs(res.latency_ms))}</span><span class="text-xs muted">审计 ID #${esc(res.audit_id ?? '-')}</span></div>`;

    const loopEl = $('query-loop-warning');
    loopEl.textContent = res.empty_loop_warning || '';
    loopEl.classList.toggle('hidden', !res.empty_loop_warning);

    const notesEl = $('query-warn-notes');
    const pNotes = Array.isArray(res.param_notes) ? res.param_notes.filter(Boolean) : [];
    if (pNotes.length) {
      const show = pNotes.slice(0, 4).map((n) => `<div style="white-space:pre-wrap;">${esc(n)}</div>`).join('');
      const more = pNotes.length > 4
        ? `<details style="margin-top:4px;"><summary class="text-xs" style="cursor:pointer;">展开其余 ${pNotes.length - 4} 条提示</summary>${pNotes.slice(4).map((n) => `<div style="white-space:pre-wrap;">${esc(n)}</div>`).join('')}</details>`
        : '';
      notesEl.innerHTML = show + more;
      notesEl.classList.remove('hidden');
    } else {
      notesEl.classList.add('hidden');
      notesEl.innerHTML = '';
    }

    const hintEl = $('query-empty-hint');
    if (res.empty_hint) {
      hintEl.textContent = res.empty_hint;
      hintEl.classList.remove('hidden');
    } else {
      hintEl.classList.add('hidden');
    }

    $('query-applied-params').textContent = `实际生效参数：${JSON.stringify(res.applied_params || {})}`;
    $('query-markdown-pre').textContent = res.markdown || '';
    const jsonPre = $('query-json-pre');
    jsonPre.textContent = '';
    jsonPre.dataset.jsonReady = '0';

    const datasets = Array.isArray(res.datasets) ? res.datasets : [];
    if (!datasets.length) {
      $('subtab-table').innerHTML = res.oversized
        ? '<div class="callout callout-amber" style="margin-bottom:0;">数据量超出 AI 内联解析上限，请点击顶部「导出 Excel」下载原生全量文件。</div>'
        : '<div class="empty-stage" style="height:auto;padding:32px 16px;"><strong>未返回数据集</strong><span class="text-xs muted">可检查参数条件后重试，或新窗口打开原生画面确认数据。</span></div>';
    } else {
      $('subtab-table').innerHTML = datasets.map((ds, dsIdx) => {
        const kvEntries = ds.key_values && typeof ds.key_values === 'object' ? Object.entries(ds.key_values) : [];
        const kvHtml = kvEntries.length
          ? `<div class="kv-grid" style="margin-bottom:10px;">${kvEntries.map(([k, v]) => `<div class="kv-card"><div class="kv-k">${esc(k)}</div><div class="kv-v">${esc(v)}</div></div>`).join('')}</div>`
          : '';

        const colProfiles = ds.column_profiles && typeof ds.column_profiles === 'object' ? Object.entries(ds.column_profiles) : [];
        const numProfiles = colProfiles.filter(([, p]) => p && p.kind === 'numeric');
        const scopeRows = ds.profile_scope_rows ?? ds.total_rows ?? (Array.isArray(ds.rows) ? ds.rows.length : 0);
        const profileHtml = numProfiles.length
          ? `<div class="profile-strip" style="margin-bottom:10px;">
              <span class="text-xs fw-600" style="color:var(--blue-700);">全量精确汇总（基于 ${esc(scopeRows)} 行明细${(ds.full_total_row_count || (ds.total_row_indices || []).length) ? '，已排除合计行' : ''}）：</span>
              ${numProfiles.map(([col, p]) => `<span class="profile-chip"><strong>${esc(col)}</strong> 合计 ${esc(p.sum)} · 均值 ${esc(p.avg)} · [${esc(p.min)}, ${esc(p.max)}]</span>`).join('')}
            </div>`
          : '';

        const dimOverviews = Array.isArray(ds.dimension_overviews) ? ds.dimension_overviews : [];
        const dimHtml = dimOverviews.length
          ? `<div class="profile-strip" style="margin-bottom:10px;">
              <span class="text-xs fw-600">核心维度 Top 分布：</span>
              ${dimOverviews.map((d) => {
                const topStr = (d.top_values || []).slice(0, 4).map((tv) => `${tv.value}(${tv.share_pct}%${tv.metric_sum != null ? `, ${tv.metric_sum}` : ''})`).join(' · ');
                return `<span class="profile-chip"><strong>${esc(d.column)}</strong>(${esc(d.distinct_count)}项): ${esc(topStr)}</span>`;
              }).join('')}
            </div>`
          : '';

        const notes = Array.isArray(ds.notes) ? ds.notes : [];
        const notesHtml = notes.length
          ? `<div class="callout callout-amber" style="margin-bottom:10px;">${notes.map((n) => `<div>${esc(n)}</div>`).join('')}</div>`
          : '';

        const rows = Array.isArray(ds.rows) ? ds.rows : [];
        const totalSet = new Set(Array.isArray(ds.total_row_indices) ? ds.total_row_indices : []);
        let tableHtml = '<div class="muted text-xs">无明细行</div>';
        if (rows.length > 0) {
          const cols = Array.isArray(ds.columns) && ds.columns.length ? ds.columns : Object.keys(rows[0]);
          const isNumCol = cols.map((c) => {
            const vals = rows.slice(0, 30).map((r) => r[c]).filter((v) => v !== null && v !== undefined && v !== '');
            return vals.length > 0 && vals.filter((v) => typeof v === 'number' || (/^-?\d+(\.\d+)?$/.test(String(v).trim()) && !/^0\d{2,}$/.test(String(v).trim()))).length >= vals.length * 0.8;
          });
          const head = cols.map((c, ci) => `<th class="${isNumCol[ci] ? 'num-cell' : ''}">${esc(c)}</th>`).join('');
          const body = rows.map((r, rIdx) => `<tr class="${totalSet.has(rIdx) ? 'total-row' : ''}">${cols.map((c, ci) => `<td class="${isNumCol[ci] ? 'num-cell' : ''}">${esc(r[c] ?? '')}</td>`).join('')}</tr>`).join('');
          tableHtml = `<div class="table-wrap" style="max-height:440px;overflow:auto;"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
        }

        const shownN = rows.length;
        const inlineN = Number(ds.row_count ?? rows.length);
        const rangeBadge = ds.truncated
          ? `<span class="badge badge-amber">内联展示 ${shownN} / 共 ${inlineN} 行（帆软原始 ${esc(ds.total_rows)} 行）</span>`
          : `<span class="badge badge-slate">${shownN} 行</span>`;
        return `<div style="margin-bottom:18px;" data-ds-table="${dsIdx}">
          <div class="filter-bar" style="gap:8px;margin-bottom:8px;">
            <strong style="font-size: var(--t-14);">${esc(ds.name || '数据集')}</strong>
            ${rangeBadge}
          </div>
          ${kvHtml}
          ${profileHtml}
          ${dimHtml}
          ${tableHtml}
          ${notesHtml}
        </div>`;
      }).join('');
    }
    switchDataSubTab(state.activeSubTab);
  }

  function _ensureQueryJsonRendered() {
    const pre = $('query-json-pre');
    if (!pre || pre.dataset.jsonReady === '1') return;
    pre.textContent = state.lastQueryPayload ? JSON.stringify(state.lastQueryPayload, null, 2) : '';
    pre.dataset.jsonReady = '1';
  }

  function switchDataSubTab(tab) {
    state.activeSubTab = tab;
    document.querySelectorAll('#data-sub-tabs .sub-tab').forEach((b) => {
      b.classList.toggle('active', b.dataset.subtab === tab);
    });
    ['table', 'markdown', 'json'].forEach((t) => {
      $(`subtab-${t}`).classList.toggle('hidden', t !== tab);
    });
    if (tab === 'json') _ensureQueryJsonRendered();
    const btn = $('btn-copy-query-payload');
    if (btn) btn.textContent = tab === 'json' ? '复制 JSON' : (tab === 'markdown' ? '复制 Markdown' : '复制表格（可粘贴 Excel）');
  }

  function switchSettingsTab(tab) {
    const valid = ['access', 'rbac', 'perf', 'export', 'mask', 'security', 'alerts', 'style'];
    const t = valid.includes(tab) ? tab : 'access';
    state.settingsTab = t;
    const saveBar = $('settings-save-bar');
    if (saveBar) saveBar.classList.toggle('hidden', t === 'style');
    document.querySelectorAll('.settings-nav-item[data-settings-tab]').forEach((b) => {
      const on = b.dataset.settingsTab === t;
      b.classList.toggle('active', on);
      if (on) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
    });
    document.querySelectorAll('.settings-pane[data-spane]').forEach((p) => {
      p.classList.toggle('hidden', p.dataset.spane !== t);
    });
  }

  function renderMcpSnippet() {
    const pre = $('ai-mcp-oauth-json');
    if (!pre) return;
    const inputVal = ($('cfg-public-base-url')?.value || '').trim().replace(/\/+$/, '');
    const base = inputVal || getPublicBaseUrl();
    const url = `${base}/mcp`;
    $('mcp-url-text').textContent = url;
    pre.textContent = JSON.stringify({
      mcpServers: {
        'finereport-mcp': {
          type: 'streamableHttp',
          url,
          timeout: 60000,
        },
      },
    }, null, 2);
  }

  async function loadMyLogs() {
    const seq = ++state.myLogsSeq;
    const epoch = state.sessionEpoch;
    try {
      const qs = new URLSearchParams({ limit: '100' });
      const kw = $('my-log-keyword')?.value.trim();
      const st = $('my-log-status')?.value;
      if (kw) qs.set('keyword', kw);
      if (st) qs.set('result_status', st);
      const rows = await apiFetch(`/api/my/audit/logs?${qs.toString()}`);
      if (seq !== state.myLogsSeq || epoch !== state.sessionEpoch) return;
      const tbody = $('my-logs-tbody');
      $('my-log-count-label').textContent = `共 ${Array.isArray(rows) ? rows.length : 0} 条`;
      if (!Array.isArray(rows) || !rows.length) {
        tbody.innerHTML = '<tr><td colspan="9" class="muted" style="text-align:center;padding:24px;">无匹配记录</td></tr>';
        return;
      }
      tbody.innerHTML = rows.map((r) => `<tr>
        <td class="mono text-xs">${esc(r.event_time)}</td>
        <td><span class="badge badge-slate">${esc(r.channel_label || channelLabel(r.channel))}</span></td>
        <td>${actionCellHtml(r)}</td>
        <td class="text-xs fw-600">${esc(r.report_name || reportNameOf(r))}</td>
        <td class="text-xs">${paramsBriefHtml(r)}</td>
        <td>${esc(r.row_count ?? '-')}</td>
        <td class="text-xs">${esc(r.latency_ms != null ? r.latency_ms + 'ms' : '-')}</td>
        <td>${riskBadge(r.risk_level)}</td>
        <td class="cell-detail text-xs">${esc(r.detail)}</td>
      </tr>`).join('');
    } catch (err) {
      if (seq !== state.myLogsSeq || epoch !== state.sessionEpoch) return;
      toast(`加载我的记录失败：${err.message}`, 'error');
    }
  }

  function renderDashboardStats(s) {
    if (!s) return;
    setBeuiNumber('kpi-view-users', s.today_view_users ?? 0);
    setBeuiNumber('kpi-mcp-calls', s.today_mcp_calls ?? 0);
    setBeuiNumber('kpi-high-risk', s.today_high_risk ?? 0);
    setBeuiNumber('kpi-downloads', s.today_download_events ?? 0);
  }

  async function loadDashboardStats() {
    try {
      const s = await apiFetch('/api/dashboard/stats');
      renderDashboardStats(s);
    } catch (err) {
      toast(`加载统计指标失败：${err.message}`, 'error');
    }
  }

  async function loadMcpMonitor() {
    const hours = Number($('monitor-window')?.value || 24);
    const seq = ++state.monitorSeq;
    const epoch = state.sessionEpoch;
    try {
      const incTest = $('monitor-include-test')?.checked ? '&include_test=1' : '';
      const d = await apiFetch(`/api/admin/mcp/monitor?hours=${hours}${incTest}`);
      if (seq !== state.monitorSeq || epoch !== state.sessionEpoch) return;
      const s = d.stats || {};
      const alerts = d.alerts || [];
      const act = d.activity || [];
      const rank = Array.isArray(d.user_rank) ? d.user_rank : [];
      const byCh = s.today_by_channel || [];

      renderDashboardStats(s);
      $('kpi-active-tokens').textContent = s.today_active_tokens ?? 0;
      $('kpi-alert-count').textContent = alerts.length;

      const ab = $('monitor-alerts');
      if (!alerts.length) {
        ab.innerHTML = '<div class="callout callout-green" style="margin-bottom:0;">当前无命中规则的异常行为。</div>';
      } else {
        ab.innerHTML = alerts.map((a) => {
          const canJump = Boolean(a.user_id || a.token_prefix || a.client_ip);
          return `<div class="callout ${a.level === 'HIGH' ? 'callout-red' : 'callout-amber'}" style="margin-bottom:8px;">
          <div style="display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:center;">
            <strong style="font-size: var(--t-13);">${esc(a.title)}</strong>
            <span class="mono text-xs muted">${esc(a.time || '')}</span>
          </div>
          <div style="display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:center;margin-top:4px;">
            <span class="text-xs">${esc(a.detail || '')}</span>
            ${canJump ? `<button type="button" class="btn btn-sm" data-alert-jump="1" data-alert-user="${esc(a.user_id || '')}" data-alert-token="${esc(a.token_prefix || '')}" data-alert-type="${esc(a.type || '')}" data-alert-ip="${esc(a.client_ip || '')}">查流水</button>` : ''}
          </div>
        </div>`;
        }).join('');
        ab.querySelectorAll('button[data-alert-jump]').forEach((btn) => {
          btn.addEventListener('click', () => {
            resetAuditFilters(false);
            const alertType = btn.dataset.alertType || '';
            const userVal = btn.dataset.alertUser || '';
            const tokVal = btn.dataset.alertToken || '';
            const ipVal = btn.dataset.alertIp || '';
            if (userVal && $('audit-user')) $('audit-user').value = userVal;
            if (tokVal) auditTokenFilter = tokVal;
            if (alertType === 'high_frequency') {
              const now = new Date();
              auditQuickTime = '';
              setActiveTimePill('');
              if ($('audit-time-from')) $('audit-time-from').value = fmtLocalMinute(new Date(now.getTime() - 5 * 60 * 1000));
              if ($('audit-time-to')) $('audit-time-to').value = fmtLocalMinute(now);
            } else if (alertType === 'risk_event') {
              if ($('audit-risk')) $('audit-risk').value = 'HIGH';
              auditQuickTime = '24';
              setActiveTimePill('24');
              applyQuickTimeToInputs('24');
            } else if (alertType === 'bulk_export') {
              if ($('audit-status')) $('audit-status').value = 'export';
              applyMonitorWindowToTimeFilter();
            } else if (alertType === 'login_bruteforce') {
              if ($('audit-action')) $('audit-action').value = 'login,login_failed';
              if (ipVal && $('audit-keyword')) $('audit-keyword').value = ipVal;
              applyMonitorWindowToTimeFilter();
            } else {
              applyMonitorWindowToTimeFilter();
            }
            auditPage = 1;
            updateAuditAdvBadge();
            switchView('audit', { subTab: 'logs' });
          });
        });
      }

      const ub = $('monitor-user-body');
      ub.innerHTML = rank.length
        ? rank.map((u) => `<tr>
            <td><strong>${esc(u.user_name || u.user_id)}</strong>${u.user_name && u.user_name !== u.user_id ? `<div class="text-xs muted mono">${esc(u.user_id)}</div>` : ''}</td>
            <td>${u.calls || 0}</td>
            <td>${u.mcp_calls || 0}</td>
            <td>${u.failures > 0 ? `<span class="badge badge-red">${u.failures}</span>` : 0}</td>
            <td>${u.exports || 0}</td>
            <td>${u.slow_calls > 0 ? `<span class="badge badge-amber">${u.slow_calls}</span>` : 0}</td>
            <td>${u.avg_ms != null ? u.avg_ms + 'ms' : '—'}</td>
            <td class="mono text-xs muted">${esc(u.last_seen || '')}</td>
            <td><button type="button" class="btn btn-sm" data-jump-user="${esc(u.user_id)}">查流水</button></td>
          </tr>`).join('')
        : '<tr><td colspan="9" class="muted" style="text-align:center;padding:20px;">窗口内暂无用户行为数据</td></tr>';
      ub.querySelectorAll('button[data-jump-user]').forEach((btn) => {
        btn.addEventListener('click', () => {
          resetAuditFilters(false);
          auditTokenFilter = '';
          $('audit-user').value = btn.dataset.jumpUser || '';
          applyMonitorWindowToTimeFilter();
          updateAuditAdvBadge();
          switchView('audit', { subTab: 'logs' });
        });
      });

      $('monitor-channel-body').innerHTML = byCh.length
        ? byCh.map((c) => `<tr>
            <td><span class="badge badge-slate">${esc(channelLabel(c.channel))}</span></td>
            <td>${c.calls}</td><td>${c.users}</td><td>${c.tokens}</td>
          </tr>`).join('')
        : '<tr><td colspan="4" class="muted" style="text-align:center;padding:20px;">今日暂无调用记录</td></tr>';

      const tb = $('monitor-activity-body');
      tb.innerHTML = act.length
        ? act.map((r) => `<tr>
            <td class="mono text-xs">${esc(r.token_prefix || '—')}</td>
            <td>${esc(r.user_name || r.user_id || '—')}</td>
            <td><span class="badge badge-slate">${esc(channelLabel(r.channel))}</span></td>
            <td>${r.calls}</td>
            <td>${r.rows_out || 0}</td>
            <td>${r.high_risk > 0 ? `<span class="badge badge-red">${r.high_risk}</span>` : 0}</td>
            <td class="mono text-xs muted">${esc(r.last_seen || '')}</td>
            <td>${r.token_prefix ? `<button type="button" class="btn btn-sm" data-token="${esc(r.token_prefix)}">查流水</button>` : ''}</td>
          </tr>`).join('')
        : '<tr><td colspan="8" class="muted" style="text-align:center;padding:20px;">窗口内无连接归因记录（早期未带连接标识的历史记录属正常）</td></tr>';

      tb.querySelectorAll('button[data-token]').forEach((btn) => {
        btn.addEventListener('click', () => {
          resetAuditFilters(false);
          auditTokenFilter = btn.dataset.token;
          applyMonitorWindowToTimeFilter();
          updateAuditAdvBadge();
          switchView('audit', { subTab: 'logs' });
        });
      });
    } catch (err) {
      if (seq !== state.monitorSeq || epoch !== state.sessionEpoch) return;
      toast(`加载 AI 助手监控失败：${err.message}`, 'error');
    }
  }

  function updateAuditAdvBadge() {
    let cnt = 0;
    ['audit-channel', 'audit-action', 'audit-status', 'audit-risk', 'audit-user', 'audit-report', 'audit-time-from', 'audit-time-to'].forEach((id) => {
      if ($(id)?.value?.trim()) cnt++;
    });
    if (Number($('audit-slow')?.value || 0) > 0) cnt++;
    if ($('audit-mcp-only')?.checked) cnt++;
    if ($('audit-hide-noise') && !$('audit-hide-noise').checked) cnt++;
    const badge = $('audit-adv-badge');
    if (badge) {
      badge.textContent = String(cnt);
      badge.classList.toggle('hidden', cnt === 0);
    }
  }

  function setActiveTimePill(val) {
    document.querySelectorAll('button[data-quick-time]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.quickTime === String(val || ''));
    });
  }

  function resetAuditFilters(reload) {
    state.auditCategory = 'all';
    document.querySelectorAll('#audit-cat-tabs .audit-cat-tab').forEach((btn) => {
      const act = btn.dataset.auditCat === 'all';
      btn.classList.toggle('active', act);
      btn.setAttribute('aria-selected', String(act));
    });
    ['audit-channel', 'audit-action', 'audit-status', 'audit-risk', 'audit-slow'].forEach((id) => {
      if ($(id)) $(id).value = id === 'audit-slow' ? '0' : '';
    });
    ['audit-user', 'audit-report', 'audit-keyword', 'audit-time-from', 'audit-time-to'].forEach((id) => {
      if ($(id)) $(id).value = '';
    });
    if ($('audit-mcp-only')) $('audit-mcp-only').checked = false;
    if ($('audit-hide-noise')) $('audit-hide-noise').checked = true;
    auditTokenFilter = '';
    auditQuickTime = '';
    setActiveTimePill('all');
    updateAuditAdvBadge();
    if (reload) loadAuditLogs();
  }

  function fmtLocalMinute(d) {
    const pad = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function computeQuickTimeRange(key, now = new Date()) {
    if (!key || key === 'all') return null;
    const start = key === 'today'
      ? new Date(now.getFullYear(), now.getMonth(), now.getDate())
      : new Date(now.getTime() - Number(key || 1) * 3600 * 1000);
    return { from: fmtLocalMinute(start), to: fmtLocalMinute(now) };
  }

  function applyQuickTimeToInputs(key) {
    const range = computeQuickTimeRange(key);
    if (!range) return;
    if ($('audit-time-from')) $('audit-time-from').value = range.from;
    if ($('audit-time-to')) $('audit-time-to').value = range.to;
  }

  function applyMonitorWindowToTimeFilter() {
    const hours = Number($('monitor-window')?.value || 24) || 24;
    const now = new Date();
    auditQuickTime = '';
    setActiveTimePill('');
    if ($('audit-time-from')) $('audit-time-from').value = fmtLocalMinute(new Date(now.getTime() - hours * 3600 * 1000));
    if ($('audit-time-to')) $('audit-time-to').value = fmtLocalMinute(now);
  }

  function auditLocalInputToIso(val, isEnd) {
    const s = String(val || '').trim();
    const m = s.match(/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/);
    if (!m) return s;
    const sec = m[6] !== undefined ? Number(m[6]) : (isEnd ? 59 : 0);
    const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), sec, 0);
    return d.toISOString().replace(/\.000Z$/, 'Z');
  }

  function buildAuditQueryParams() {
    const qs = new URLSearchParams();
    if (state.auditCategory && state.auditCategory !== 'all') qs.set('category', state.auditCategory);
    const mapping = [
      ['audit-channel', 'channel'], ['audit-action', 'action'], ['audit-status', 'result_status'],
      ['audit-risk', 'risk_level'], ['audit-user', 'user'], ['audit-report', 'report'],
      ['audit-keyword', 'keyword'],
    ];
    for (const [id, key] of mapping) {
      const v = $(id)?.value?.trim();
      if (v) qs.set(key, v);
    }
    const timeFrom = $('audit-time-from')?.value?.trim();
    const timeTo = $('audit-time-to')?.value?.trim();
    if (timeFrom) qs.set('time_from', auditLocalInputToIso(timeFrom, false));
    if (timeTo) qs.set('time_to', auditLocalInputToIso(timeTo, true));
    const slow = Number($('audit-slow')?.value || 0);
    if (slow > 0) qs.set('min_latency_ms', String(slow));
    if ($('audit-mcp-only')?.checked) qs.set('mcp_only', 'true');
    if ($('audit-hide-noise')?.checked) qs.set('hide_noise', 'true');
    if (auditTokenFilter) qs.set('token_prefix', auditTokenFilter);
    return qs;
  }

  function fmtAuditJson(raw) {
    if (raw === null || raw === undefined || raw === '') return '';
    try {
      const obj = typeof raw === 'string' ? JSON.parse(raw) : raw;
      if (obj && typeof obj === 'object'
        && (Array.isArray(obj) ? obj.length === 0 : Object.keys(obj).length === 0)) {
        return '';
      }
      return JSON.stringify(obj, null, 2);
    } catch (_e) {
      const s = String(raw || '').trim();
      return s === '{}' || s === '[]' ? '' : String(raw);
    }
  }

  function openAuditDetailModal(idx) {
    const r = state.auditRows[idx];
    if (!r) return;
    const body = $('audit-detail-body');
    if (!body) return;
    const fields = [
      ['时间', r.event_time || '-'],
      ['用户', `${r.user_name || '-'} (${r.user_id || '-'})`],
      ['来源渠道', `${r.channel_label || channelLabel(r.channel)} (${r.channel || '-'})`],
      ['行为动作', `${r.action_label || r.action || '-'} (${r.action || '-'})`],
      ['报表', `${r.report_name || reportNameOf(r)} (${r.target || '-'})`],
      ['数据 / 耗时', `${r.row_count ?? '-'} 行 · ${formatMs(r.latency_ms)}`],
      ['风险等级', r.risk_label || r.risk_level || '-'],
      ['来源 IP', r.client_ip || '-'],
      ['连接标识', r.token_prefix || '-'],
      ['客户端 UA', r.user_agent || '-'],
    ];
    const rawStr = fmtAuditJson(r.raw_params);
    const injStr = fmtAuditJson(r.injected_params);
    const paramBlock = (val) => val
      ? `<pre class="code-block" style="max-height:160px;">${esc(val)}</pre>`
      : '<div class="audit-detail-v muted" style="padding:6px 0;">（无参数）</div>';
    body.innerHTML = `<div class="audit-detail-grid">${fields.map(([k, v]) => `
      <div class="audit-detail-item"><div class="audit-detail-k">${esc(k)}</div><div class="audit-detail-v mono">${esc(v)}</div></div>
    `).join('')}</div>
    <div class="audit-detail-item"><div class="audit-detail-k">结果详情</div><div class="audit-detail-v">${esc(r.detail || '-')}</div></div>
    <div><div class="audit-detail-k">传入参数 (raw_params)</div>${paramBlock(rawStr)}</div>
    <div><div class="audit-detail-k">实际生效参数 (injected_params)</div>${paramBlock(injStr)}</div>`;
    $('modal-audit-detail')?.classList.remove('hidden');
  }

  function renderAuditSummaryStrip() {
    const total = Math.max(0, Number(state.auditTotal || 0));
    const label = $('audit-count-label');
    if (label) {
      if (auditTokenFilter) {
        label.innerHTML = `共 ${total} 条 · 限定连接标识 <span class="mono">${esc(auditTokenFilter)}</span>` +
          ` <button type="button" id="btn-clear-token-filter" class="btn btn-sm" style="height:22px;padding:0 8px;margin-left:6px;">清除</button>`;
        $('btn-clear-token-filter')?.addEventListener('click', () => {
          auditTokenFilter = '';
          auditPage = 1;
          loadAuditLogs();
        });
      } else {
        label.textContent = `共 ${total} 条`;
      }
    }
    const metricsEl = $('audit-summary-metrics');
    if (metricsEl) {
      const sm = state.auditSummary || {};
      metricsEl.textContent = `全部匹配：AI取数 ${Number(sm.ai || 0)} · 文件导出 ${Number(sm.export || 0)} · 告警/高危 ${Number(sm.risk || 0)} · 慢请求(≥3s) ${Number(sm.slow || 0)}`;
    }
  }

  function renderAuditTablePage() {
    const tbody = $('audit-logs-tbody');
    const list = Array.isArray(state.auditRows) ? state.auditRows : [];
    const total = Math.max(0, Number(state.auditTotal || 0));
    renderAuditSummaryStrip();
    if (!total || !list.length) {
      if (tbody) tbody.innerHTML = '<tr><td colspan="7" class="muted" style="text-align:center;padding:24px;">无匹配审计记录</td></tr>';
      if (total > 0) {
        const pages = Math.max(1, Math.ceil(total / auditPageSize));
        if ($('audit-page-label')) $('audit-page-label').textContent = `第 ${auditPage} / ${pages} 页`;
        if ($('btn-audit-prev')) $('btn-audit-prev').disabled = auditPage <= 1;
        if ($('btn-audit-next')) $('btn-audit-next').disabled = auditPage >= pages;
      } else {
        if ($('audit-page-label')) $('audit-page-label').textContent = '第 0 / 0 页';
        if ($('btn-audit-prev')) $('btn-audit-prev').disabled = true;
        if ($('btn-audit-next')) $('btn-audit-next').disabled = true;
      }
      return;
    }
    const pages = Math.max(1, Math.ceil(total / auditPageSize));
    if (auditPage < 1) auditPage = 1;
    if ($('audit-page-label')) $('audit-page-label').textContent = `第 ${auditPage} / ${pages} 页`;
    if ($('btn-audit-prev')) $('btn-audit-prev').disabled = auditPage <= 1;
    if ($('btn-audit-next')) $('btn-audit-next').disabled = auditPage >= pages;
    tbody.innerHTML = list.map((r, i) => {
      const uVal = r.user_id || r.user_name || '';
      const uLabel = r.user_name || r.user_id || '-';
      const repLabel = r.report_name || reportNameOf(r);
      const repVal = r.report_filter || r.target || (repLabel && repLabel !== '-' ? repLabel : '');
      return `<tr>
        <td class="mono text-xs" style="white-space:nowrap;">${esc(r.event_time)}</td>
        <td>${uVal ? `<button type="button" class="audit-chip-link" data-audit-pick-user="${esc(uVal)}">${esc(uLabel)}</button>` : '-'}${r.user_name && r.user_name !== r.user_id ? `<div class="text-xs muted">${esc(r.user_id)}</div>` : ''}</td>
        <td><div>${actionCellHtml(r)}</div><div style="margin-top:2px;"><span class="badge badge-slate" title="${esc(r.channel)}">${esc(r.channel_label || channelLabel(r.channel))}</span></div></td>
        <td class="text-xs" style="max-width:190px;word-break:break-all;">${repVal ? `<button type="button" class="audit-chip-link" data-audit-pick-report="${esc(repVal)}">${esc(repLabel)}</button>` : '-'}</td>
        <td class="text-xs">${paramsBriefHtml(r)}</td>
        <td class="text-xs" style="white-space:nowrap;"><div>${esc(r.row_count ?? '-')} 行</div><div class="muted">${esc(formatMs(r.latency_ms))}</div></td>
        <td style="white-space:nowrap;"><div style="display:flex;align-items:center;gap:6px;">${riskBadge(r.risk_level)}<button type="button" class="btn btn-sm" style="height:24px;padding:0 8px;" data-audit-detail-idx="${i}">详情</button></div></td>
      </tr>`;
    }).join('');
    tbody.querySelectorAll('[data-audit-pick-user]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if ($('audit-user')) $('audit-user').value = btn.dataset.auditPickUser;
        auditPage = 1;
        loadAuditLogs();
      });
    });
    tbody.querySelectorAll('[data-audit-pick-report]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if ($('audit-report')) $('audit-report').value = btn.dataset.auditPickReport;
        auditPage = 1;
        loadAuditLogs();
      });
    });
    tbody.querySelectorAll('[data-audit-detail-idx]').forEach((btn) => {
      btn.addEventListener('click', () => openAuditDetailModal(Number(btn.dataset.auditDetailIdx)));
    });
  }

  async function loadAuditLogs() {
    const baseParams = buildAuditQueryParams();
    const filterSig = baseParams.toString();
    if (filterSig !== state.auditFilterSig) {
      state.auditFilterSig = filterSig;
      auditPage = 1;
    }
    const qs = new URLSearchParams(baseParams);
    qs.set('limit', String(auditPageSize));
    qs.set('offset', String((auditPage - 1) * auditPageSize));
    if (state.auditAbort) state.auditAbort.abort();
    const ctrl = new AbortController();
    state.auditAbort = ctrl;
    state.auditLoading = true;
    const seq = ++state.auditSeq;
    const epoch = state.sessionEpoch;
    updateAuditAdvBadge();
    try {
      const res = await apiFetch(`/api/audit/page?${qs.toString()}`, { signal: ctrl.signal });
      if (seq !== state.auditSeq || epoch !== state.sessionEpoch) return;
      const list = Array.isArray(res?.items) ? res.items : (Array.isArray(res) ? res : []);
      state.auditRows = list;
      state.auditTotal = Math.max(0, Number(res?.total ?? list.length) || 0);
      state.auditSummary = (res && res.summary && typeof res.summary === 'object') ? res.summary : null;
      renderAuditTablePage();
    } catch (err) {
      if (err && err.name === 'AbortError') return;
      if (seq !== state.auditSeq || epoch !== state.sessionEpoch) return;
      toast(`加载审计日志失败：${err.message}`, 'error');
    } finally {
      if (state.auditAbort === ctrl) state.auditAbort = null;
      if (seq === state.auditSeq) state.auditLoading = false;
    }
  }

  async function loadAdminServers() {
    try {
      const rows = await apiFetch('/api/admin/servers');
      state.adminServers = Array.isArray(rows) ? rows : [];
      renderServersTable();
    } catch (err) {
      $('servers-tbody').innerHTML = `<tr><td colspan="7" style="color:var(--red-700);text-align:center;padding:20px;">加载失败：${esc(err.message)}</td></tr>`;
    }
  }

  function renderServersTable() {
    const tbody = $('servers-tbody');
    if (!state.adminServers.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="muted" style="text-align:center;padding:20px;">暂未配置服务实例</td></tr>';
      return;
    }
    tbody.innerHTML = state.adminServers.map((s) => `<tr>
      <td><strong>${esc(s.name)}</strong><div class="text-xs muted mono">${esc(s.id)}</div></td>
      <td class="mono text-xs">${esc(s.base_url)}</td>
      <td><span class="badge badge-blue">${esc(s.auth_mode)}</span></td>
      <td>${s.has_open_secret ? '<span class="badge badge-green">已加密存储</span>' : '<span class="badge badge-slate">未配置</span>'}</td>
      <td>${s.enabled ? '<span class="badge badge-green">启用</span>' : '<span class="badge badge-red">禁用</span>'}</td>
      <td>${s.is_default ? '<span class="badge badge-blue">默认</span>' : '-'}</td>
      <td style="white-space:nowrap;">
        <button type="button" class="btn btn-sm" data-srv-test="${esc(s.id)}">测连通</button>
        <button type="button" class="btn btn-sm" data-srv-edit="${esc(s.id)}">编辑</button>
        <button type="button" class="btn btn-sm btn-danger" data-srv-del="${esc(s.id)}">删除</button>
      </td>
    </tr>`).join('');

    tbody.querySelectorAll('[data-srv-test]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const srv = state.adminServers.find((x) => x.id === btn.dataset.srvTest);
        if (!srv) return;
        btn.disabled = true;
        btn.textContent = '探测中';
        try {
          const r = await apiFetch('/api/admin/servers/test', { method: 'POST', body: { base_url: srv.base_url } });
          toast(`${srv.name}：${r.reachable ? '可达' : '不可达'} · ${r.latency_ms}ms · ${r.detail}`, r.reachable ? 'success' : 'error');
        } catch (err) {
          toast(`测连通失败：${err.message}`, 'error');
        } finally {
          btn.disabled = false;
          btn.textContent = '测连通';
        }
      });
    });
    tbody.querySelectorAll('[data-srv-edit]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const srv = state.adminServers.find((x) => x.id === btn.dataset.srvEdit);
        if (srv) openServerModal(srv);
      });
    });
    tbody.querySelectorAll('[data-srv-del]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.srvDel;
        const srv = state.adminServers.find((x) => x.id === id);
        if (!confirm(`删除服务实例「${srv?.name || id}」？\n\n删除后需要重新添加才能恢复。`)) return;
        try {
          await apiFetch(`/api/admin/servers/${encodeURIComponent(id)}`, { method: 'DELETE' });
          toast('已删除服务实例', 'success');
          loadAdminServers();
          loadPublicServers();
        } catch (err) {
          toast(`删除失败：${err.message}`, 'error');
        }
      });
    });
  }

  function openServerModal(srv = null) {
    state.editingServerId = srv ? srv.id : null;
    $('server-modal-title').textContent = srv ? `编辑服务实例：${srv.name}` : '新增 FineReport 服务实例';
    $('srv-form-error').classList.add('hidden');
    $('srv-test-result').classList.add('hidden');
    $('srv-id').value = srv ? srv.id : '';
    $('srv-id').disabled = Boolean(srv);
    $('srv-name').value = srv ? srv.name : '';
    $('srv-base-url').value = srv ? srv.base_url : '';
    $('srv-auth-mode').value = srv ? srv.auth_mode : 'auto';
    $('srv-sign-alg').value = srv ? (srv.open_sign_alg || 'SHA256') : 'SHA256';
    $('srv-client-id').value = srv ? (srv.open_client_id || '') : '';
    $('srv-open-secret').value = '';
    $('srv-clear-secret').checked = false;
    $('srv-clear-secret-wrap').classList.toggle('hidden', !(srv && srv.has_open_secret));
    $('srv-enabled').checked = srv ? Boolean(srv.enabled) : true;
    $('srv-default').checked = srv ? Boolean(srv.is_default) : false;
    $('srv-remark').value = srv ? (srv.remark || '') : '';
    $('server-modal').classList.remove('hidden');
  }

  async function saveServerForm(e) {
    e.preventDefault();
    const errEl = $('srv-form-error');
    errEl.classList.add('hidden');
    const payload = {
      id: $('srv-id').value.trim() || undefined,
      name: $('srv-name').value.trim(),
      base_url: $('srv-base-url').value.trim(),
      auth_mode: $('srv-auth-mode').value,
      open_client_id: $('srv-client-id').value.trim(),
      open_secret: $('srv-open-secret').value,
      open_sign_alg: $('srv-sign-alg').value,
      clear_open_secret: $('srv-clear-secret').checked,
      enabled: $('srv-enabled').checked,
      is_default: $('srv-default').checked,
      remark: $('srv-remark').value.trim(),
    };
    const btn = $('btn-save-server');
    btn.disabled = true;
    try {
      await apiFetch('/api/admin/servers', { method: 'POST', body: payload });
      $('srv-open-secret').value = '';
      $('server-modal').classList.add('hidden');
      toast('服务实例已保存', 'success');
      loadAdminServers();
      loadPublicServers();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    } finally {
      btn.disabled = false;
    }
  }

  async function testServerInModal() {
    const url = $('srv-base-url').value.trim();
    const resEl = $('srv-test-result');
    if (!url) {
      resEl.textContent = '请填写服务地址';
      resEl.style.color = 'var(--red-700)';
      resEl.classList.remove('hidden');
      return;
    }
    const btn = $('btn-test-srv-modal');
    btn.disabled = true;
    resEl.textContent = '测试中…';
    resEl.style.color = 'var(--slate-600)';
    resEl.classList.remove('hidden');
    try {
      const r = await apiFetch('/api/admin/servers/test', { method: 'POST', body: { base_url: url } });
      resEl.textContent = `${r.reachable ? '连通正常' : '不可达'} · 延迟 ${r.latency_ms}ms · ${r.detail}`;
      resEl.style.color = r.reachable ? 'var(--green-700)' : 'var(--red-700)';
    } catch (err) {
      resEl.textContent = `测试失败：${err.message}`;
      resEl.style.color = 'var(--red-700)';
    } finally {
      btn.disabled = false;
    }
  }

  const DEFAULT_MASK_RULES_JS = [
    { enabled: true, name: '手机号/电话', keywords: ['手机号', '手机', '电话', '联系电话', '联系方式', 'mobile', 'phone', 'tel'], exclude_keywords: ['销量', '品类', '型号', '数量', '占比', '销售额', '收入'], mode: 'phone', keep_head: 3, keep_tail: 4 },
    { enabled: true, name: '身份证/证件号', keywords: ['身份证', '证件号码', '证件号', 'idcard', 'id_card'], exclude_keywords: [], mode: 'idcard', keep_head: 6, keep_tail: 4 },
    { enabled: true, name: '银行卡/账号', keywords: ['银行卡', '卡号', '银行账号', 'bank'], exclude_keywords: ['手续费', '通道', '名称', '类型'], mode: 'keep_tail', keep_head: 0, keep_tail: 4 },
    { enabled: true, name: '姓名', keywords: ['姓名', '真实姓名', '联系人姓名'], exclude_keywords: [], mode: 'name', keep_head: 1, keep_tail: 0 },
  ];
  const MASK_PRESETS_JS = {
    email: { enabled: true, name: '邮箱', keywords: ['邮箱', 'email', 'e-mail', '邮件地址'], exclude_keywords: ['数量', '类型', '状态'], mode: 'email', keep_head: 2, keep_tail: 0 },
    address: { enabled: true, name: '详细地址', keywords: ['地址', '住址', '收货地址', '联系地址', 'address'], exclude_keywords: ['IP', 'ip', '网址', 'url', '邮箱'], mode: 'address', keep_head: 6, keep_tail: 0 },
    amount: { enabled: true, name: '薪资/成本/底价', keywords: ['薪资', '工资', '薪酬', '成本', '底价', '进价', '毛利'], exclude_keywords: ['占比', '率', '人数', '说明'], mode: 'amount', keep_head: 0, keep_tail: 0 },
    credit_code: { enabled: true, name: '统一信用代码', keywords: ['统一社会信用代码', '信用代码', '税号', '纳税人识别号'], exclude_keywords: [], mode: 'keep_ends', keep_head: 4, keep_tail: 4 },
  };
  const MASK_MODE_OPTS = [
    ['phone', '手机号(前3后4)'], ['idcard', '身份证(前6后4)'], ['name', '姓名(只留首字)'],
    ['email', '邮箱(留域名)'], ['address', '地址(留省市区)'], ['amount', '敏感金额(全遮)'],
    ['keep_tail', '仅留尾N位'], ['keep_ends', '保留首尾N/M位'], ['full', '全部打码 ***'], ['hide', '整列置空'],
  ];

  function normRuleObj(r) {
    const o = (r && typeof r === 'object') ? r : {};
    let kws = o.keywords;
    if (typeof kws === 'string') kws = kws.split(/[,，]/);
    if (!Array.isArray(kws)) kws = [];
    kws = kws.map((x) => String(x || '').trim()).filter(Boolean);
    let excl = o.exclude_keywords;
    if (typeof excl === 'string') excl = excl.split(/[,，]/);
    if (!Array.isArray(excl)) excl = [];
    excl = excl.map((x) => String(x || '').trim()).filter(Boolean);
    const kh = Number(o.keep_head);
    const kt = Number(o.keep_tail);
    return {
      enabled: o.enabled !== false,
      name: String(o.name || (kws[0] || '脱敏规则')),
      keywords: kws,
      exclude_keywords: excl,
      mode: MASK_MODE_OPTS.some(([m]) => m === o.mode) ? o.mode : 'full',
      keep_head: Number.isFinite(kh) ? Math.max(0, Math.min(20, Math.round(kh))) : 3,
      keep_tail: Number.isFinite(kt) ? Math.max(0, Math.min(20, Math.round(kt))) : 4,
    };
  }

  function maskRuleRowHtml(r) {
    const n = normRuleObj(r);
    const opts = MASK_MODE_OPTS.map(([m, lab]) => `<option value="${m}"${n.mode === m ? ' selected' : ''}>${esc(lab)}</option>`).join('');
    return `<tr>
      <td><input type="checkbox" class="mr-enabled" ${n.enabled ? 'checked' : ''} /></td>
      <td><input type="text" class="input mr-name" style="min-width:90px;height:28px;font-size:12px;" value="${esc(n.name)}" /></td>
      <td><input type="text" class="input mr-keywords" style="min-width:150px;height:28px;font-size:12px;" value="${esc(n.keywords.join(','))}" placeholder="手机号,phone" /></td>
      <td><input type="text" class="input mr-exclude" style="min-width:120px;height:28px;font-size:12px;" value="${esc(n.exclude_keywords.join(','))}" placeholder="销量,品类" /></td>
      <td><select class="select mr-mode" style="height:28px;font-size:12px;">${opts}</select></td>
      <td><input type="number" class="input mr-kh" style="width:48px;height:28px;padding:0 4px;" min="0" max="20" value="${n.keep_head}" title="保留前N位" /></td>
      <td><input type="number" class="input mr-kt" style="width:48px;height:28px;padding:0 4px;" min="0" max="20" value="${n.keep_tail}" title="保留后N位" /></td>
      <td><button type="button" class="btn btn-sm mr-del" title="删除该规则">删</button></td>
    </tr>`;
  }

  function renderMaskRulesEditor(list) {
    const tb = $('mask-rules-body');
    if (!tb) return;
    const arr = Array.isArray(list) && list.length ? list : [];
    tb.innerHTML = arr.length
      ? arr.map(maskRuleRowHtml).join('')
      : `<tr><td colspan="8" class="muted" style="text-align:center;padding:14px;">暂无规则（导出文件将不做字段脱敏，可点「+ 添加规则」或「恢复推荐规则」）</td></tr>`;
  }

  function readMaskRulesFromEditor() {
    const tb = $('mask-rules-body');
    if (!tb) return DEFAULT_MASK_RULES_JS.map(normRuleObj);
    return Array.from(tb.querySelectorAll('tr')).map((tr) => {
      const en = tr.querySelector('.mr-enabled');
      if (!en) return null;
      return normRuleObj({
        enabled: en.checked,
        name: (tr.querySelector('.mr-name') || {}).value || '',
        keywords: (tr.querySelector('.mr-keywords') || {}).value || '',
        exclude_keywords: (tr.querySelector('.mr-exclude') || {}).value || '',
        mode: (tr.querySelector('.mr-mode') || {}).value || 'full',
        keep_head: Number((tr.querySelector('.mr-kh') || {}).value || 0),
        keep_tail: Number((tr.querySelector('.mr-kt') || {}).value || 0),
      });
    }).filter(Boolean);
  }

  function markMaskSettingsDirty() {
    try { state.settingsDirty = computeSettingsDirty(); } catch (_e) { state.settingsDirty = true; }
    const hint = $('settings-save-hint');
    if (hint) {
      hint.textContent = state.settingsDirty ? '有未保存的配置修改（含脱敏规则）' : '配置已是最新，无未保存修改';
      hint.style.color = state.settingsDirty ? 'var(--amber-700)' : 'var(--slate-500)';
    }
  }

  async function runMaskRulesPreview() {
    const seq = ++state.maskPreviewSeq;
    const out = $('mask-preview-out');
    const samples = {
      '手机号': '13812345678', '手机销量': '2500', '身份证': '110101199003077777',
      '银行卡号': '6222021234567890123', '姓名': '张伟明', '邮箱': 'zhangsan@corp.com',
      '联系地址': '上海市浦东新区张江路88号', '薪资成本': '128500.50',
      '备注': '联系13812345678或zhangsan@corp.com，卡号6222021234567890123',
    };
    const customCol = $('mask-test-col')?.value?.trim() || '';
    const customVal = $('mask-test-val')?.value ?? '';
    if (customCol) samples[customCol] = String(customVal);
    const includeInline = Boolean($('mask-test-inline')?.checked);
    if (out) { out.style.display = 'block'; out.innerHTML = '<div class="muted text-xs" style="padding:10px;">正在按当前编辑的规则试算…</div>'; }
    try {
      const res = await apiFetch('/api/admin/mask/preview', {
        method: 'POST',
        body: { rules: readMaskRulesFromEditor(), samples, include_inline: includeInline },
      });
      if (seq !== state.maskPreviewSeq) return;
      const rMap = res.results || {};
      const mMap = res.matched_rules || {};
      const eMap = res.excluded_reasons || {};
      const rowsHtml = Object.keys(samples).map((k) => {
        const orig = String(samples[k]);
        const masked = String(rMap[k] ?? orig);
        const note = mMap[k] || eMap[k] || '原样输出';
        const changed = masked !== orig;
        const badgeCls = changed ? 'badge-amber' : (eMap[k] ? 'badge-green' : 'badge-slate');
        return `<tr>
          <td class="fw-600">${esc(k)}</td>
          <td class="mono text-xs">${esc(orig)}</td>
          <td class="mono text-xs" style="${changed ? 'color:var(--navy-900);font-weight:700;' : ''}">${esc(masked)}</td>
          <td><span class="badge ${badgeCls}">${esc(note)}</span></td>
        </tr>`;
      }).join('');
      if (out) {
        out.innerHTML = `<table class="table" style="font-size:12px;width:100%;margin:0;">
          <thead><tr><th>字段名</th><th>原始样本</th><th>脱敏结果</th><th>命中 / 放行说明</th></tr></thead>
          <tbody>${rowsHtml}</tbody>
        </table>`;
      }
    } catch (err) {
      if (seq !== state.maskPreviewSeq) return;
      if (out) out.innerHTML = `<div style="padding:10px;color:var(--red-700);" class="text-xs">预览失败：${esc(err.message)}</div>`;
    }
  }

  const SETTINGS_SCHEMA = [
    { id: 'cfg-sync-fr-admin', key: 'sync_fr_admin', kind: 'bool', def: false },
    { id: 'cfg-admin-users', key: 'admin_users', kind: 'list', def: [] },
    { id: 'cfg-auditor-users', key: 'auditor_users', kind: 'list', def: [] },
    { id: 'cfg-fr-admin-probe-paths', key: 'fr_admin_probe_paths', kind: 'list', def: [] },
    { id: 'cfg-oauth-redirect-origins', key: 'oauth_allowed_redirect_origins', kind: 'list', def: [] },
    { id: 'cfg-public-base-url', key: 'public_base_url', kind: 'text', def: '' },
    { id: 'cfg-token-ttl-hours', key: 'token_ttl_hours', kind: 'int', min: 1, max: 8760, def: 168 },
    { id: 'cfg-max-concurrent', key: 'max_concurrent_queries', kind: 'int', min: 1, max: 500, def: 24 },
    { id: 'cfg-per-user-concurrent', key: 'per_user_concurrent_queries', kind: 'int', min: 1, max: 100, def: 4 },
    { id: 'cfg-query-timeout', key: 'query_total_timeout_seconds', kind: 'int', min: 5, max: 120, def: 42 },
    { id: 'cfg-cache-ttl', key: 'cache_ttl_seconds', kind: 'int', min: 0, max: 86400, def: 300 },
    { id: 'cfg-upstream-rate', key: 'upstream_live_rate_per_min', kind: 'int', min: 0, max: 100000, def: 120 },
    { id: 'cfg-cb-cooldown', key: 'upstream_cb_cooldown_seconds', kind: 'int', min: 5, max: 3600, def: 300 },
    { id: 'cfg-stale-cache', key: 'stale_cache_serve_seconds', kind: 'int', min: 0, max: 86400, def: 600 },
    { id: 'cfg-shared-cache', key: 'shared_cache_enabled', kind: 'bool', def: true },
    { id: 'cfg-rate-min', key: 'rate_limit_per_min', kind: 'int', min: 0, def: 60 },
    { id: 'cfg-rate-day', key: 'rate_limit_per_day', kind: 'int', min: 0, def: 2000 },
    { id: 'cfg-anti-scrape', key: 'anti_scrape_distinct_per_min', kind: 'int', min: 0, def: 30 },
    { id: 'cfg-max-rows', key: 'max_rows_limit', kind: 'int', min: 1, max: 10000, def: 200 },
    { id: 'cfg-excel-export-type', key: 'excel_export_type', kind: 'text', def: '' },
    { id: 'cfg-export-timeout', key: 'export_timeout_seconds', kind: 'int', min: 30, max: 600, def: 240 },
    { id: 'cfg-max-concurrent-exports', key: 'max_concurrent_exports', kind: 'int', min: 1, max: 200, def: 12 },
    { id: 'cfg-max-ai-parse-mb', key: 'max_ai_parse_mb', kind: 'int', min: 1, max: 500, def: 50 },
    { id: 'cfg-export-prefetch', key: 'export_prefetch_enabled', kind: 'bool', def: true },
    { id: 'cfg-param-probe-fc', key: 'param_probe_fail_closed_enabled', kind: 'bool', def: true },
    { id: 'cfg-update-allow-http', key: 'update_allow_http', kind: 'bool', def: false },
    { id: 'cfg-fr-session-ttl', key: 'fr_session_reuse_ttl_seconds', kind: 'int', min: 60, max: 3600, def: 600 },
    { id: 'cfg-view-ticket-ttl', key: 'view_ticket_ttl_minutes', kind: 'int', min: 30, max: 1440, def: 120 },
    { id: 'cfg-field-mask', key: 'field_mask_enabled', kind: 'bool', def: true },
    { id: 'cfg-wm-enabled', key: 'visible_watermark_enabled', kind: 'bool', def: true },
    { id: 'cfg-wm-template', key: 'visible_watermark_template', kind: 'text', def: '{user_name} ({user_id}) · {time} · {client_ip}' },
    { id: 'cfg-wm-opacity', key: 'visible_watermark_opacity', kind: 'float', min: 0, max: 1, def: 0.08 },
    { id: 'cfg-proxy-query-audit', key: 'proxy_query_audit_enabled', kind: 'bool', def: true },
    { id: 'cfg-client-behavior-audit', key: 'client_behavior_audit_enabled', kind: 'bool', def: true },
    { id: 'cfg-audit-retention-days', key: 'audit_retention_days', kind: 'int', min: 0, max: 3650, def: 90 },
    { id: 'cfg-fail-closed', key: 'fail_closed_enabled', kind: 'bool', def: true },
    { id: 'cfg-alert-work-start', kind: 'int', min: 0, max: 23, def: 9, isWorkStart: true },
    { id: 'cfg-alert-work-end', kind: 'int', min: 1, max: 24, def: 19, isWorkEnd: true },
    { id: 'cfg-alert-freq', key: 'alert_high_freq_per_5min', kind: 'int', min: 1, def: 30 },
    { id: 'cfg-alert-export-rows', key: 'alert_daily_export_rows', kind: 'int', min: 1, def: 200000 },
    { id: 'cfg-alert-login-fail', key: 'alert_login_fail_threshold', kind: 'int', min: 1, def: 5 },
  ];

  function fieldValueFromCfg(f, cfg) {
    if (f.isWorkStart) return Array.isArray(cfg.alert_work_hours) ? Number(cfg.alert_work_hours[0] ?? 9) : 9;
    if (f.isWorkEnd) return Array.isArray(cfg.alert_work_hours) ? Number(cfg.alert_work_hours[1] ?? 19) : 19;
    return cfg[f.key] ?? f.def;
  }

  function fieldValueToInput(f, v) {
    if (f.kind === 'bool') return Boolean(v);
    if (f.kind === 'list') return Array.isArray(v) ? v.join(', ') : String(v || '');
    return String(v ?? f.def ?? '');
  }

  function readFieldValue(f) {
    const el = $(f.id);
    if (!el) return undefined;
    if (f.kind === 'bool') return el.checked;
    const raw = el.value.trim();
    const lbl = (el.closest('.field')?.querySelector('label') || el.labels?.[0])?.textContent?.trim() || f.id;
    const fail = (msg) => { const e = new Error(`「${lbl}」${msg}`); e.fieldId = f.id; return e; };
    if (f.kind === 'text') {
      if (el.required && !raw) throw fail('不能为空');
      return raw;
    }
    if (f.kind === 'list') return raw.split(/[,，]/).map((s) => s.trim()).filter(Boolean);
    if (raw === '') throw fail('不能为空');
    const n = Number(raw);
    if (!Number.isFinite(n) || (f.kind === 'int' && !Number.isInteger(n))) throw fail(f.kind === 'int' ? '必须是整数' : '必须是数字');
    const minAttr = el.getAttribute('min');
    const maxAttr = el.getAttribute('max');
    const minV = f.min != null ? f.min : (minAttr !== null && minAttr !== '' ? Number(minAttr) : null);
    const maxV = f.max != null ? f.max : (maxAttr !== null && maxAttr !== '' ? Number(maxAttr) : null);
    if (minV != null && n < minV) throw fail(`不能小于 ${minV}（当前 ${n}）`);
    if (maxV != null && n > maxV) throw fail(`不能大于 ${maxV}（当前 ${n}）`);
    const stepAttr = el.getAttribute('step');
    if (stepAttr && stepAttr !== 'any') {
      const step = Number(stepAttr);
      const base = minV != null ? minV : 0;
      const rem = Math.abs((n - base) % step);
      if (Number.isFinite(step) && step > 0 && rem > 1e-9 && Math.abs(rem - step) > 1e-9) {
        throw fail(`必须按 ${step} 的步长填写（当前 ${n}）`);
      }
    }
    return n;
  }

  function applySettingsSnapshot(cfg) {
    const sv = Number(cfg?.settings_version);
    if (Number.isFinite(sv)) state.settingsVersion = sv;
    state.settingsOriginal = {};
    SETTINGS_SCHEMA.forEach((f) => {
      const val = fieldValueFromCfg(f, cfg);
      const el = $(f.id);
      if (!el) return;
      el.value = fieldValueToInput(f, val);
      if (el.type === 'checkbox') el.checked = Boolean(val);
      if (f.key) state.settingsOriginal[f.key] = val;
    });
    state.settingsOriginal.alert_work_hours = [Number($('cfg-alert-work-start').value), Number($('cfg-alert-work-end').value)];
    const mrNorm = (Array.isArray(cfg.mask_field_rules) ? cfg.mask_field_rules : DEFAULT_MASK_RULES_JS).map(normRuleObj);
    renderMaskRulesEditor(mrNorm);
    state.settingsOriginal.mask_field_rules = mrNorm;
    $('cfg-sim-audit-down').checked = cfg.audit_queue_healthy === false;
    state.settingsDirty = false;
  }

  function collectSettingsOriginalFromCfg(cfg) {
    const orig = {};
    SETTINGS_SCHEMA.forEach((f) => {
      if (f.key) orig[f.key] = fieldValueFromCfg(f, cfg);
    });
    orig.alert_work_hours = [
      Number(fieldValueFromCfg({ isWorkStart: true }, cfg)),
      Number(fieldValueFromCfg({ isWorkEnd: true }, cfg)),
    ];
    orig.mask_field_rules = (Array.isArray(cfg.mask_field_rules) ? cfg.mask_field_rules : DEFAULT_MASK_RULES_JS).map(normRuleObj);
    return orig;
  }

  function computeSettingsDirty() {
    if (!state.settingsOriginal) return false;
    for (const f of SETTINGS_SCHEMA) {
      if (!f.key && !f.isWorkStart && !f.isWorkEnd) continue;
      const el = $(f.id);
      if (!el) continue;
      try {
        const v = f.kind === 'bool' ? Boolean(el.checked) : readFieldValue(f);
        const orig = f.isWorkStart
          ? state.settingsOriginal.alert_work_hours?.[0]
          : (f.isWorkEnd ? state.settingsOriginal.alert_work_hours?.[1] : state.settingsOriginal[f.key]);
        if (JSON.stringify(v) !== JSON.stringify(orig)) return true;
      } catch {
        return true;
      }
    }
    return JSON.stringify(readMaskRulesFromEditor()) !== JSON.stringify(state.settingsOriginal.mask_field_rules);
  }

  async function loadSettingsForm() {
    const seq = ++state.settingsSeq;
    try {
      const cfg = await apiFetch('/api/settings');
      if (seq !== state.settingsSeq) return;
      const sv = Number(cfg.settings_version);
      if (Number.isFinite(sv)) state.settingsVersion = sv;
      state.publicBaseUrl = cfg.public_base_url || '';
      if (state.settingsDirty) {
        state.settingsOriginal = collectSettingsOriginalFromCfg(cfg);
        $('settings-save-hint').textContent = '有未保存的修改，未覆盖当前表单输入';
        $('settings-save-hint').style.color = 'var(--amber-700)';
        return;
      }
      applySettingsSnapshot(cfg);
      renderMcpSnippet();
      $('settings-save-hint').textContent = `已加载最新网关配置 · ${new Date().toLocaleTimeString()}`;
      $('settings-save-hint').style.color = 'var(--slate-500)';
    } catch (err) {
      if (seq !== state.settingsSeq) return;
      toast(`加载网关配置失败：${err.message}`, 'error');
    }
  }

  async function saveAllSettings(e) {
    if (e) e.preventDefault();
    const hint = $('settings-save-hint');
    try {
      const form = $('settings-form');
      if (form) {
        const badVisible = Array.from(form.querySelectorAll('input, select')).find((el) => el.offsetParent !== null && !el.checkValidity());
        if (badVisible) {
          const lbl = (badVisible.closest('.field')?.querySelector('label') || badVisible.labels?.[0])?.textContent?.trim() || badVisible.id;
          const err = new Error(`「${lbl}」${badVisible.validationMessage || '输入无效'}`);
          err.fieldId = badVisible.id;
          throw err;
        }
      }
      const next = {};
      SETTINGS_SCHEMA.forEach((f) => {
        if (!f.key) return;
        next[f.key] = readFieldValue(f);
      });
      const wfStart = SETTINGS_SCHEMA.find((f) => f.isWorkStart);
      const wfEnd = SETTINGS_SCHEMA.find((f) => f.isWorkEnd);
      const lo = readFieldValue(wfStart);
      const hi = readFieldValue(wfEnd);
      if (!(hi > lo)) {
        const err = new Error(`工作时间「止」(${hi}) 必须大于「起」(${lo})，请检查后再保存`);
        err.fieldId = 'cfg-alert-work-end';
        throw err;
      }
      next.alert_work_hours = [lo, hi];
      const maskBody = $('mask-rules-body');
      if (maskBody) {
        const ruleRows = Array.from(maskBody.querySelectorAll('tr')).filter((tr) => tr.querySelector('.mr-keywords'));
        for (let i = 0; i < ruleRows.length; i++) {
          const kwInput = ruleRows[i].querySelector('.mr-keywords');
          const kws = String(kwInput.value || '').split(/[,，]/).map((s) => s.trim()).filter(Boolean);
          if (!kws.length) {
            const rName = ruleRows[i].querySelector('.mr-name')?.value?.trim();
            const err = new Error(`脱敏规则第 ${i + 1} 行${rName ? `「${rName}」` : ''}至少需要填写一个关键词，请填写后再保存`);
            err.focusEl = kwInput;
            throw err;
          }
        }
      }
      next.mask_field_rules = readMaskRulesFromEditor();
      const patch = {};
      Object.keys(next).forEach((k) => {
        const before = state.settingsOriginal ? state.settingsOriginal[k] : undefined;
        if (JSON.stringify(before) !== JSON.stringify(next[k])) patch[k] = next[k];
      });
      if (!Object.keys(patch).length) {
        state.settingsDirty = false;
        if (hint) { hint.style.color = 'var(--slate-500)'; hint.textContent = '没有需要保存的修改'; }
        toast('没有需要保存的修改', 'info');
        return;
      }
      const btn = $('btn-save-settings');
      btn.disabled = true;
      const inputsAtSubmit = {};
      SETTINGS_SCHEMA.forEach((f) => {
        const el = $(f.id);
        if (el) inputsAtSubmit[f.id] = el.type === 'checkbox' ? Boolean(el.checked) : String(el.value);
      });
      const maskAtSubmit = JSON.stringify(readMaskRulesFromEditor());
      try {
        const updated = await apiFetch('/api/settings', {
          method: 'POST',
          headers: { 'X-Settings-Version': String(state.settingsVersion || 0) },
          body: patch,
        });
        if (!state.user) return;
        state.publicBaseUrl = updated.public_base_url || '';
        const afterInputs = {};
        SETTINGS_SCHEMA.forEach((f) => {
          const el = $(f.id);
          if (el) afterInputs[f.id] = el.type === 'checkbox' ? Boolean(el.checked) : String(el.value);
        });
        const preservedIds = Object.keys(inputsAtSubmit).filter((id) => afterInputs[id] !== inputsAtSubmit[id]);
        const maskRulesAfter = readMaskRulesFromEditor();
        const maskChangedDuringSave = JSON.stringify(maskRulesAfter) !== maskAtSubmit;
        applySettingsSnapshot(updated);
        preservedIds.forEach((id) => {
          const el = $(id);
          if (!el) return;
          if (el.type === 'checkbox') el.checked = Boolean(afterInputs[id]); else el.value = afterInputs[id];
        });
        if (maskChangedDuringSave) renderMaskRulesEditor(maskRulesAfter);
        state.settingsDirty = preservedIds.length > 0 || maskChangedDuringSave || computeSettingsDirty();
        renderMcpSnippet();
        await loadWatermarkConfig();
        hint.style.color = state.settingsDirty ? 'var(--amber-700)' : 'var(--slate-500)';
        hint.textContent = state.settingsDirty
          ? `已保存本次提交的 ${Object.keys(patch).length} 项配置，保存期间的新修改尚未保存`
          : `已保存 ${Object.keys(patch).length} 项配置`;
        if (updated._warning) {
          toast(String(updated._warning), 'warn');
        } else {
          toast('配置已保存', 'success');
        }
      } catch (err) {
        if (err && err.status === 409) {
          const prevOrig = state.settingsOriginal;
          try {
            const latest = await apiFetch('/api/settings');
            if (latest && typeof latest === 'object') {
              if (prevOrig) {
                SETTINGS_SCHEMA.forEach((f) => {
                  const el = $(f.id);
                  if (!el) return;
                  const before = f.isWorkStart
                    ? prevOrig.alert_work_hours?.[0]
                    : (f.isWorkEnd ? prevOrig.alert_work_hours?.[1] : prevOrig[f.key]);
                  let cur;
                  try { cur = readFieldValue(f); } catch (_e) { return; }
                  if (JSON.stringify(cur) === JSON.stringify(before)) {
                    const v = fieldValueFromCfg(f, latest);
                    if (el.type === 'checkbox') el.checked = Boolean(v); else el.value = fieldValueToInput(f, v);
                  }
                });
                if (JSON.stringify(readMaskRulesFromEditor()) === JSON.stringify(prevOrig.mask_field_rules)) {
                  const mr = (Array.isArray(latest.mask_field_rules) ? latest.mask_field_rules : DEFAULT_MASK_RULES_JS).map(normRuleObj);
                  renderMaskRulesEditor(mr);
                }
              }
              const lv = Number(latest.settings_version);
              if (Number.isFinite(lv)) state.settingsVersion = lv;
              state.settingsOriginal = collectSettingsOriginalFromCfg(latest);
            }
          } catch (_e) {}
          state.settingsDirty = true;
          hint.style.color = 'var(--amber-700)';
          hint.textContent = '配置已被他人更新，你的修改仍在表单中；再次点击保存将按你的修改提交';
          toast('配置刚被其他管理员修改（409）。你的修改已保留在页面上，已同步最新基准，请确认后再次点击保存。', 'warn');
        } else {
          hint.style.color = 'var(--red-700)';
          hint.textContent = `保存失败：${err.message}`;
          toast(`保存配置失败：${err.message}`, 'error');
        }
      } finally {
        btn.disabled = false;
      }
    } catch (err) {
      if (err && (err.fieldId || err.focusEl)) {
        const targetEl = err.focusEl || $(err.fieldId);
        const pane = targetEl?.closest('.settings-pane');
        if (pane?.dataset.spane) switchSettingsTab(pane.dataset.spane);
        setTimeout(() => {
          targetEl?.focus();
          targetEl?.scrollIntoView({ behavior: 'smooth', block: 'center' });
        }, 0);
      }
      hint.style.color = 'var(--red-700)';
      hint.textContent = err.message;
      toast(err.message, 'error');
    }
  }

  async function onToggleAuditFault(e) {
    const cb = e.target;
    const turningDown = cb.checked;
    if (turningDown) {
      const ok = confirm('开启模拟审计故障？\n\n开启后查询和导出将暂停，可随时关闭恢复。');
      if (!ok) { cb.checked = false; return; }
    }
    cb.disabled = true;
    try {
      const res = await apiFetch('/api/settings', { method: 'POST', body: { audit_queue_healthy: !turningDown } });
      if (res && Number.isFinite(Number(res.settings_version))) {
        state.settingsVersion = Number(res.settings_version);
      }
      if (state.settingsOriginal) state.settingsOriginal.audit_queue_healthy = !turningDown;
      toast(turningDown ? '模拟故障已开启' : '审计保护已恢复', turningDown ? 'warn' : 'success');
    } catch (err) {
      cb.checked = !turningDown;
      toast(`审计演练开关切换失败：${err.message}`, 'error');
    } finally {
      cb.disabled = false;
    }
  }

  function stopAuditPolling() {
    if (state.auditTimer) {
      clearTimeout(state.auditTimer);
      state.auditTimer = null;
    }
  }

  function scheduleAuditPolling() {
    stopAuditPolling();
    state.auditTimer = setTimeout(async () => {
      state.auditTimer = null;
      const active = $('audit-auto-refresh').checked
        && !document.hidden
        && !$('view-audit').classList.contains('hidden')
        && Boolean(state.user);
      if (!active) return;
      await refreshActiveAuditPane();
      if ($('audit-auto-refresh').checked && !document.hidden && !$('view-audit').classList.contains('hidden')) {
        scheduleAuditPolling();
      }
    }, 5000);
  }

  function openExportDownload(entryId, format, params, btn) {
    const safeFmt = ['excel', 'csv', 'json'].includes(format) ? format : 'excel';
    const url = buildExportUrl(entryId, safeFmt, params);
    downloadWithAuth(url, `${state.selectedReport?.name || entryId}.${safeFmt === 'excel' ? 'xlsx' : safeFmt}`, btn)
      .catch((err) => toast(`导出失败：${err.message}`, 'error'));
  }

  async function submitLoginRequest(path, body, btn, resetLabel) {
    showLoginError('');
    btn.disabled = true;
    btn.textContent = '登录中…';
    try {
      const res = await apiFetch(path, { method: 'POST', body, skipAuthRedirect: true });
      state.token = res.token;
      sessionStorage.setItem(TOKEN_KEY, res.token);
      await enterApp({ ...res.user, server_id: res.server_id, server_name: res.server_name });
    } catch (err) {
      showLoginError(err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = resetLabel;
    }
  }

  $('tab-login-pwd').addEventListener('click', () => setLoginMode('password'));
  $('tab-login-token').addEventListener('click', () => setLoginMode('token'));
  $('login-server').addEventListener('change', syncLoginServerMode);

  $('form-login-password').addEventListener('submit', (e) => {
    e.preventDefault();
    const srv = getSelectedLoginServer();
    if (srv && srv.auth_mode === 'token_only') {
      syncLoginServerMode();
      showLoginError('该实例仅支持 Token 登录，请使用 Token 直登表单。');
      return;
    }
    const username = $('login-username').value.trim();
    const password = $('login-password').value;
    const server_id = $('login-server').value || undefined;
    $('login-password').value = '';
    submitLoginRequest('/api/token/issue', { username, password, server_id }, $('btn-login-password'), '登录');
  });

  $('form-login-token').addEventListener('submit', (e) => {
    e.preventDefault();
    const frToken = $('login-fr-token').value.trim();
    if (!frToken) { showLoginError('请粘贴 FineReport Access Token 后再登录'); return; }
    const server_id = $('login-server').value || undefined;
    $('login-fr-token').value = '';
    submitLoginRequest('/api/token/exchange', { fr_auth_token: frToken, server_id }, $('btn-login-token'), 'Token 验证并登录');
  });

  document.querySelectorAll('#main-nav .nav-tab').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });
  $('btn-logout').addEventListener('click', doLogout);
  $('cfg-public-base-url').addEventListener('input', renderMcpSnippet);

  let treeSearchTimer = null;
  $('tree-search').addEventListener('input', (e) => {
    const val = e.target.value;
    if (treeSearchTimer) clearTimeout(treeSearchTimer);
    treeSearchTimer = setTimeout(() => {
      treeSearchTimer = null;
      if (state.searchKeyword === val) return;
      state.searchKeyword = val;
      renderReportTree();
    }, 180);
  });
  $('btn-refresh-tree').addEventListener('click', () => loadReports(true));
  document.querySelectorAll('#type-filter-pills .type-pill').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#type-filter-pills .type-pill').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      state.typeFilter = btn.dataset.type;
      renderReportTree();
    });
  });
  document.querySelectorAll('#stage-mode-toggle .seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => applyStageMode(btn.dataset.mode));
  });
  document.querySelectorAll('[data-export]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (!state.selectedReport) return;
      const fmt = btn.dataset.export;
      let params = null;
      if (state.stageMode === 'data') {
        const curSig = JSON.stringify(collectFormParams());
        if (state.lastQueryPayload && state.lastQueryFormSig && curSig !== state.lastQueryFormSig) {
          const ok = confirm('查询条件已修改但尚未查询。\n\n是否按修改后的条件导出？');
          if (!ok) return;
          params = collectFormParams();
        } else if (state.lastQueryPayload?.applied_params) {
          params = state.lastQueryPayload.applied_params;
        } else {
          params = collectFormParams();
        }
      } else {
        toast('画面参数未同步，精确导出请到数据页', 'info');
      }
      openExportDownload(state.selectedReport.entry_id, fmt, params, btn);
    });
  });
  $('btn-open-new-win').addEventListener('click', () => {
    if (!state.selectedReport) return;
    window.open(buildViewUrl(state.selectedReport.entry_id), '_blank');
  });

  $('dynamic-params-form').addEventListener('submit', runStructuredQuery);
  $('btn-apply-frame').addEventListener('click', () => {
    if (!state.selectedReport) return;
    const url = buildViewUrl(state.selectedReport.entry_id, collectFormParams());
    applyStageMode('frame');
    showIframeOverlay();
    $('report-iframe').src = url;
    toast('参数已应用到画面', 'success');
  });
  $('btn-iframe-retry').addEventListener('click', () => {
    if (!state.selectedReport) return;
    showIframeOverlay();
    const iframe = $('report-iframe');
    iframe.src = iframe.getAttribute('src') || buildViewUrl(state.selectedReport.entry_id);
  });
  $('btn-iframe-cancel').addEventListener('click', hideIframeOverlay);

  document.querySelectorAll('#data-sub-tabs .sub-tab').forEach((btn) => {
    btn.addEventListener('click', () => switchDataSubTab(btn.dataset.subtab));
  });
  $('btn-copy-query-payload').addEventListener('click', () => {
    const res = state.lastQueryPayload;
    if (!res) return;
    let txt = '';
    if (state.activeSubTab === 'json') {
      txt = JSON.stringify(res, null, 2);
      copyText(txt, '统一 JSON 已复制');
    } else if (state.activeSubTab === 'markdown') {
      txt = res.markdown || '';
      copyText(txt, 'AI Markdown 已复制');
    } else {
      const ds = (res.datasets || []).find((d) => d && Array.isArray(d.rows) && d.rows.length) || (res.datasets || [])[0];
      if (!ds) { toast('当前没有可复制的表格行', 'info'); return; }
      const cols = Array.isArray(ds.columns) && ds.columns.length ? ds.columns : Object.keys(ds.rows[0] || {});
      const cellT = (v) => String(v ?? '').replace(/[\t\r\n]+/g, ' ');
      txt = [cols.map(cellT).join('\t')].concat((ds.rows || []).map((r) => cols.map((c) => cellT(r[c])).join('\t'))).join('\n');
      copyText(txt, '表格已按制表符复制，可直接粘贴到 Excel');
    }
    reportClientEvent('copy', { char_count: txt.length }, { source: 'copy_button' });
  });

  $('btn-refresh-my-logs').addEventListener('click', loadMyLogs);
  $('btn-my-log-filter')?.addEventListener('click', loadMyLogs);
  $('my-log-status')?.addEventListener('change', loadMyLogs);
  $('my-log-keyword')?.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.isComposing && e.keyCode !== 229) loadMyLogs(); });
  $('btn-refresh-audit').addEventListener('click', refreshActiveAuditPane);
  $('btn-audit-filter').addEventListener('click', loadAuditLogs);
  $('btn-audit-reset')?.addEventListener('click', () => resetAuditFilters(true));
  $('btn-audit-adv-toggle')?.addEventListener('click', () => {
    const panel = $('audit-adv-panel');
    const btn = $('btn-audit-adv-toggle');
    if (!panel || !btn) return;
    const isHidden = panel.classList.toggle('hidden');
    btn.setAttribute('aria-expanded', String(!isHidden));
  });
  document.querySelectorAll('#audit-cat-tabs .audit-cat-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.auditCategory = btn.dataset.auditCat || 'all';
      document.querySelectorAll('#audit-cat-tabs .audit-cat-tab').forEach((b) => {
        const act = b === btn;
        b.classList.toggle('active', act);
        b.setAttribute('aria-selected', String(act));
      });
      loadAuditLogs();
    });
  });
  $('btn-audit-problem')?.addEventListener('click', () => {
    resetAuditFilters(false);
    if ($('audit-status')) $('audit-status').value = 'problem';
    loadAuditLogs();
  });
  document.querySelectorAll('button[data-quick-time]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const key = btn.dataset.quickTime || 'all';
      auditQuickTime = key === 'all' ? '' : key;
      setActiveTimePill(key);
      if (key === 'all') {
        if ($('audit-time-from')) $('audit-time-from').value = '';
        if ($('audit-time-to')) $('audit-time-to').value = '';
      } else {
        applyQuickTimeToInputs(key);
      }
      auditPage = 1;
      loadAuditLogs();
    });
  });
  ['audit-channel', 'audit-risk', 'audit-action', 'audit-status', 'audit-slow', 'audit-mcp-only', 'audit-hide-noise'].forEach((id) => {
    $(id)?.addEventListener('change', loadAuditLogs);
  });
  ['audit-time-from', 'audit-time-to'].forEach((id) => {
    $(id)?.addEventListener('change', () => {
      auditQuickTime = '';
      setActiveTimePill('');
      loadAuditLogs();
    });
  });
  ['audit-keyword', 'audit-user', 'audit-report'].forEach((id) => {
    $(id)?.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.isComposing && e.keyCode !== 229) loadAuditLogs(); });
  });
  $('audit-page-size')?.addEventListener('change', (e) => {
    auditPageSize = Number(e.target.value) || 50;
    auditPage = 1;
    loadAuditLogs();
  });
  $('btn-audit-prev')?.addEventListener('click', () => {
    if (auditPage > 1) {
      auditPage -= 1;
      loadAuditLogs();
    }
  });
  $('btn-audit-next')?.addEventListener('click', () => {
    const total = Math.max(0, Number(state.auditTotal || 0));
    const pages = Math.max(1, Math.ceil(total / auditPageSize));
    if (total > 0 && auditPage < pages) {
      auditPage += 1;
      loadAuditLogs();
    }
  });
  document.querySelectorAll('#audit-sub-tabs .sub-tab').forEach((btn) => {
    btn.addEventListener('click', () => switchAuditTab(btn.dataset.auditSubtab));
  });
  $('monitor-window').addEventListener('change', loadMcpMonitor);
  $('monitor-include-test')?.addEventListener('change', loadMcpMonitor);
  $('btn-export-audit').addEventListener('click', (e) => {
    const qs = buildAuditQueryParams();
    qs.set('limit', '5000');
    downloadWithAuth(`/api/audit/export?${qs.toString()}`, 'audit_logs.csv', e.currentTarget)
      .catch((err) => toast(`导出审计表失败：${err.message}`, 'error'));
  });
  $('audit-auto-refresh').addEventListener('change', (e) => {
    stopAuditPolling();
    if (e.target.checked && !$('view-audit').classList.contains('hidden')) {
      refreshActiveAuditPane();
      scheduleAuditPolling();
    }
  });

  document.querySelectorAll('.settings-nav-item[data-settings-tab]').forEach((btn) => {
    btn.addEventListener('click', () => switchSettingsTab(btn.dataset.settingsTab));
  });
  $('btn-add-server').addEventListener('click', () => openServerModal(null));
  $('btn-test-srv-modal').addEventListener('click', testServerInModal);
  $('server-form').addEventListener('submit', saveServerForm);
  $('settings-form').addEventListener('submit', saveAllSettings);
  $('cfg-sim-audit-down').addEventListener('change', onToggleAuditFault);
  $('btn-add-mask-rule')?.addEventListener('click', () => {
    const cur = readMaskRulesFromEditor();
    cur.push(normRuleObj({ enabled: true, name: '新规则', keywords: [''], exclude_keywords: [], mode: 'full', keep_head: 0, keep_tail: 0 }));
    renderMaskRulesEditor(cur);
    markMaskSettingsDirty();
  });
  document.querySelectorAll('button[data-mask-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const preset = MASK_PRESETS_JS[btn.dataset.maskPreset];
      if (!preset) return;
      const cur = readMaskRulesFromEditor();
      if (cur.some((x) => x.name === preset.name)) {
        toast(`规则「${preset.name}」已存在`, 'info');
        return;
      }
      cur.push(normRuleObj(preset));
      renderMaskRulesEditor(cur);
      markMaskSettingsDirty();
      toast(`已添加预设规则：${preset.name}`, 'success');
    });
  });
  $('btn-reset-mask-rules')?.addEventListener('click', () => {
    renderMaskRulesEditor(DEFAULT_MASK_RULES_JS);
    markMaskSettingsDirty();
  });
  $('btn-preview-mask-rules')?.addEventListener('click', runMaskRulesPreview);
  $('mask-rules-body')?.addEventListener('click', (e) => {
    const btn = e.target && e.target.closest ? e.target.closest('.mr-del') : null;
    if (!btn) return;
    const tr = btn.closest('tr');
    if (tr) tr.remove();
    markMaskSettingsDirty();
  });
  $('mask-rules-body')?.addEventListener('input', markMaskSettingsDirty);
  $('mask-rules-body')?.addEventListener('change', markMaskSettingsDirty);
  const refreshSettingsDirtyFromForm = () => {
    try { state.settingsDirty = computeSettingsDirty(); } catch (_e) { state.settingsDirty = true; }
    const hint = $('settings-save-hint');
    if (hint) {
      hint.textContent = state.settingsDirty ? '有未保存的配置修改' : '配置已是最新，无未保存修改';
      hint.style.color = state.settingsDirty ? 'var(--amber-700)' : 'var(--slate-500)';
    }
  };
  $('view-settings').addEventListener('input', (e) => {
    if (!e.target.id || !e.target.id.startsWith('cfg-') || e.target.id === 'cfg-sim-audit-down') return;
    refreshSettingsDirtyFromForm();
  });
  $('view-settings').addEventListener('change', (e) => {
    if (e.target.id && e.target.id !== 'cfg-sim-audit-down') {
      refreshSettingsDirtyFromForm();
    }
  });

  document.querySelectorAll('[data-copy-target]').forEach((btn) => {
    btn.addEventListener('click', () => copyText($(btn.dataset.copyTarget).textContent || ''));
  });

  document.querySelectorAll('[data-close-modal]').forEach((btn) => {
    btn.addEventListener('click', () => $(btn.dataset.closeModal).classList.add('hidden'));
  });
  document.querySelectorAll('.modal-backdrop').forEach((bd) => {
    bd.addEventListener('click', (e) => { if (e.target === bd) bd.classList.add('hidden'); });
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      document.querySelectorAll('.modal-backdrop:not(.hidden)').forEach((bd) => bd.classList.add('hidden'));
    }
  });
  window.addEventListener('beforeunload', (e) => {
    if (state.settingsDirty) { e.preventDefault(); e.returnValue = ''; }
  });

  attachBehaviorListeners(window, document, 'portal');
  $('report-iframe').addEventListener('load', () => {
    hideIframeOverlay();
    try {
      const iframe = $('report-iframe');
      const doc = iframe.contentDocument;
      if (doc && doc.body && doc.body.children.length === 0 && String(doc.body.textContent || '').includes('请先登录网关')) {
        toast('报表画面未加载登录态，请点右上角新窗口打开', 'warn');
      } else if (iframe.contentWindow && doc) {
        attachBehaviorListeners(iframe.contentWindow, doc, 'iframe');
      }
    } catch {}
  });
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      flushReportDwell(true);
      stopAuditPolling();
    } else {
      if (state.dwellReport) state.reportEnteredAt = Date.now();
      if ($('audit-auto-refresh').checked && !$('view-audit').classList.contains('hidden')) {
        refreshActiveAuditPane();
        scheduleAuditPolling();
      }
      if ($('view-updates') && !$('view-updates').classList.contains('hidden')) {
        loadUpdatesStatus(false);
      }
    }
  });
  window.addEventListener('pagehide', () => flushReportDwell(true));


  function beuiCubicBezier(x1, y1, x2, y2) {
    const cx = 3 * x1, bx = 3 * (x2 - x1) - cx, ax = 1 - cx - bx;
    const cy = 3 * y1, by = 3 * (y2 - y1) - cy, ay = 1 - cy - by;
    const sampleX = (t) => ((ax * t + bx) * t + cx) * t;
    const sampleY = (t) => ((ay * t + by) * t + cy) * t;
    return (x) => {
      if (x <= 0) return 0;
      if (x >= 1) return 1;
      let t = x;
      for (let i = 0; i < 8; i++) {
        const dx = sampleX(t) - x;
        if (Math.abs(dx) < 1e-6) return sampleY(t);
        const slope = (3 * ax * t + 2 * bx) * t + cx;
        if (Math.abs(slope) < 1e-6) break;
        t -= dx / slope;
      }
      let lo = 0, hi = 1;
      for (let i = 0; i < 20; i++) {
        t = (lo + hi) / 2;
        if (sampleX(t) < x) lo = t; else hi = t;
      }
      return sampleY(t);
    };
  }
  const BEUI_EASE_OUT = beuiCubicBezier(0.16, 1, 0.3, 1);

  function setBeuiNumber(id, value) {
    const el = $(id);
    if (!el) return;
    const target = Number(value) || 0;
    const prev = typeof el._beuiVal === 'number' ? el._beuiVal : 0;
    el._beuiVal = target;
    if (el._beuiRaf) cancelAnimationFrame(el._beuiRaf);
    const fmt = (n) => Math.round(n).toLocaleString();
    if (beuiReducedMotion() || prev === target) {
      el.textContent = fmt(target);
      return;
    }
    const duration = 550;
    const t0 = performance.now();
    const tick = (now) => {
      const p = Math.min(1, (now - t0) / duration);
      const v = prev + (target - prev) * BEUI_EASE_OUT(p);
      el.textContent = fmt(v);
      if (p < 1) el._beuiRaf = requestAnimationFrame(tick);
      else el._beuiRaf = null;
    };
    el._beuiRaf = requestAnimationFrame(tick);
  }

  const beuiSliders = [];
  function createBeuiSlider(containerId, itemSel, cls, kind) {
    const box = $(containerId);
    if (!box) return null;
    if (getComputedStyle(box).position === 'static') box.style.position = 'relative';
    const el = document.createElement('span');
    el.className = `beui-indicator ${cls}`;
    el.setAttribute('aria-hidden', 'true');
    if (kind === 'underline') el.style.height = '2px';
    box.insertBefore(el, box.firstChild);
    const cfg = { k: 245, c: 36, m: 1.2 };
    const cur = { x: 0, y: 0, w: 0, h: kind === 'underline' ? 2 : 0 };
    const tgt = { x: 0, y: 0, w: 0, h: cur.h };
    const vel = { x: 0, y: 0, w: 0, h: 0 };
    let raf = null;
    let lastTs = 0;
    let wasVisible = false;

    const apply = () => {
      el.style.width = cur.w.toFixed(1) + 'px';
      if (kind !== 'underline') el.style.height = cur.h.toFixed(1) + 'px';
      el.style.transform = `translate3d(${cur.x.toFixed(1)}px, ${cur.y.toFixed(1)}px, 0)`;
    };
    const stepDim = (key, dt) => {
      const f = -cfg.k * (cur[key] - tgt[key]) - cfg.c * vel[key];
      vel[key] += (f / cfg.m) * dt;
      cur[key] += vel[key] * dt;
    };
    const frame = (ts) => {
      raf = null;
      const dtTotal = Math.min(0.032, Math.max(0.001, (ts - lastTs) / 1000));
      lastTs = ts;
      const sub = 2;
      const dt = dtTotal / sub;
      for (let i = 0; i < sub; i++) {
        stepDim('x', dt); stepDim('y', dt); stepDim('w', dt);
        if (kind !== 'underline') stepDim('h', dt);
      }
      const keys = kind === 'underline' ? ['x', 'y', 'w'] : ['x', 'y', 'w', 'h'];
      const done = keys.every((k) => Math.abs(cur[k] - tgt[k]) < 0.15 && Math.abs(vel[k]) < 1.5);
      if (done) {
        keys.forEach((k) => { cur[k] = tgt[k]; vel[k] = 0; });
        apply();
        return;
      }
      apply();
      raf = requestAnimationFrame(frame);
    };
    const update = (forceInstant = false) => {
      const active = box.querySelector(`${itemSel}.active`);
      const visible = Boolean(box.offsetParent) && Boolean(active);
      if (!visible) { wasVisible = false; return; }
      tgt.x = active.offsetLeft;
      tgt.y = kind === 'underline' ? (active.offsetTop + active.offsetHeight - 2) : active.offsetTop;
      tgt.w = active.offsetWidth;
      if (kind !== 'underline') tgt.h = active.offsetHeight;
      const instant = forceInstant || !wasVisible || beuiReducedMotion();
      wasVisible = true;
      if (instant) {
        if (raf) { cancelAnimationFrame(raf); raf = null; }
        ['x', 'y', 'w'].forEach((k) => { cur[k] = tgt[k]; vel[k] = 0; });
        if (kind !== 'underline') cur.h = tgt.h;
        apply();
      } else if (!raf) {
        lastTs = performance.now();
        raf = requestAnimationFrame(frame);
      }
    };
    const obj = { update };
    beuiSliders.push(obj);
    return obj;
  }

  function initBeuiMotion() {
    createBeuiSlider('main-nav', '.nav-tab', 'beui-ind-nav', 'pill');
    createBeuiSlider('login-mode-tabs', '.login-tab', 'beui-ind-seg', 'pill');
    createBeuiSlider('audit-sub-tabs', '.sub-tab', 'beui-ind-sub', 'underline');
    createBeuiSlider('settings-nav-bar', '.settings-nav-item', 'beui-ind-side', 'pill');
    let scheduled = false;
    const scheduleAll = (instant = false) => {
      if (scheduled) return;
      scheduled = true;
      requestAnimationFrame(() => {
        scheduled = false;
        beuiSliders.forEach((s) => s.update(instant));
      });
    };
    const mo = new MutationObserver((muts) => {
      let relevant = false;
      for (const m of muts) {
        if (m.target && m.target.classList && m.target.classList.contains('beui-indicator')) continue;
        relevant = true;
        break;
      }
      if (relevant) scheduleAll(false);
    });
    mo.observe(document.body, { attributes: true, attributeFilter: ['class'], subtree: true });
    window.addEventListener('resize', () => beuiSliders.forEach((s) => s.update(true)));
    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(() => beuiSliders.forEach((s) => s.update(true)));
    }
    beuiSliders.forEach((s) => s.update(true));
  }

  initBeuiMotion();
  loadHealth();
  loadPublicServers();
  checkExistingSession();
})();
