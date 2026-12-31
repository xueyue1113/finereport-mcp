# 更新日志（CHANGELOG）

本项目遵循语义化版本号（Semantic Versioning）。

## [1.0.0] - 首次开源发布

### 核心能力
- **零配置 RBAC 与官方入口同源**：复用 FineReport 11.5 原生账号与 JWT 会话，通过 `/v10/entry/access/{entry_id}` 保留 `showType`（填报 / 分页 / 视图）权限与预览保真度。
- **7 个 MCP Tools + Resource + Prompt**：提供 `whoami`、`list_my_reports`、`ask_report`、`inspect_report_params`、`query_report`、`analyze_report`、`export_report`，以及资源 `fr://reports/{entry_id}` 与提示词模板 `analyze_finereport`。
- **OAuth 2.1 PKCE 与多客户端接入**：支持 Streamable HTTP（WorkBuddy / Cursor）、`stdio`（Claude Desktop）与 REST OpenAPI（Dify / 企业应用）。
- **大表解析与服务端分析**：引入 `python-calamine` 解析 10k–100k+ 行 `.cpt` 导出结果，剔除合计行计算全量画像，并通过 `analyze_report` 在服务端执行筛选、分组与聚合。
- **零拷贝流式导出**：原生支持 `excel`（`.xlsx`）、`csv`（UTF-8 BOM）、`json`、`markdown` 导出。

### 稳定性与多 Worker
- 支持 `--workers N` 多进程部署：基于 SQLite WAL、Fernet 加密 `shared_query_cache`、SWR 与 singleflight 合并回源请求。
- 内置抗 `11300015` IP 封禁防护：上游实时限流、跨进程熔断冷却、8 秒跨表确认门与空参数全表超时冷却。

### 安全与审计
- Fernet（`enc:...`）静态加密与 SHA-256 令牌哈希，零明文存储。
- 敏感字段先脱敏后统计画像，并在 `analyze_report` 中拦截敏感列侧信道探测。
- 双层全链路审计（`WEB_VIEW`、`WEB_QUERY`、`WEB_EXPORT`、`WEB_WRITE`、`WEB_ACTION`、`MCP`、`REST`）、浏览器可见水印与 Fail-Closed `503` 熔断。

### 运维与交付
- 零构建、零 CDN 的原生 Web 门户与管理配置中心（`static/index.html`）。
- 在线 / 离线热更新器（`updater.py`）：zip-slip / 符号链接拦截、SHA-256 校验、`compile()` 预检与 45 秒健康检查自动回滚。
- 提供 `Dockerfile`、`docker-compose.yml`、`deploy_linux.sh`（Docker / systemd 双模式）、Windows 启动脚本及完整开源文档。
