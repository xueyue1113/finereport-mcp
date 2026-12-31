# 架构设计说明（ARCHITECTURE）

本文档说明 `finereport-mcp` v1.0 的核心模块划分、关键技术决策与生产级护栏，供二次开发与开源贡献者参考。

---

## 1. 模块地图

| 模块 | 职责 |
| --- | --- |
| `finereport_mcp/cli.py` | 命令行入口，提供 `serve`、`stdio`、`login`、`probe-admin` 子命令 |
| `finereport_mcp/config.py` | 极简引导配置（`.env` 读取与环境变量解析），运行时策略统一存于 SQLite |
| `finereport_mcp/main.py` | FastAPI HTTP/REST 网关、Web 门户静态资源托管、管理后台 API 与健康检查 |
| `finereport_mcp/mcp_server.py` | MCP Streamable HTTP / `stdio` 服务端，注册 7 个 Tools、Resource 与 Prompt |
| `finereport_mcp/oauth.py` | OAuth 2.1（Authorization Code + PKCE）服务端，供桌面 MCP 客户端原生授权 |
| `finereport_mcp/pipeline.py` | 查询编排主链路：缓存/SWR/singleflight、限流/熔断、脱敏、参数规范化与结果装配 |
| `finereport_mcp/fr_client.py` | FineReport 11.5 上游异步客户端，处理登录会话、目录同步、入口访问与流式导出 |
| `finereport_mcp/parser.py` | 高性能 `.cpt`/`.frm`/`.fvs` 及导出文件解析器（`python-calamine` 优先，兼容 `openpyxl`/`xlrd`） |
| `finereport_mcp/analytics.py` | 服务端全量聚合分析引擎（`analyze_report`），支持过滤、分组、聚合、排序与 Top-N |
| `finereport_mcp/sanitizer.py` | 敏感字段识别、动态脱敏规则、脱敏后统计画像与防侧信道校验 |
| `finereport_mcp/database.py` | SQLite WAL 数据访问层、多服务器配置、加密共享缓存与全渠道审计日志 |
| `finereport_mcp/crypto.py` | Fernet 对称加解密（`enc:...`）与 SHA-256 哈希工具 |
| `finereport_mcp/updater.py` | 在线/离线热更新器：包校验、预检、备份、重启与 45s 健康检查自动回滚 |
| `static/index.html`、`static/css/`、`static/js/` | 零构建、零 CDN 的原生 Web 门户（HTML 与外部 CSS/JS 拆分维护，支持多主题与自定义 Logo）、水印层与管理配置中心 |

---

## 2. 官方决策入口 `/v10/entry/access/{entry_id}` vs `/view/report?viewlet=...`

`finereport-mcp` 优先使用决策系统官方入口 `/v10/entry/access/{entry_id}` 而非直接拼接 `/view/report?viewlet=...`，原因如下：

1. **权限一致性**：官方入口完整触发 FineReport 决策系统的目录/角色/用户鉴权，防止绕过目录权限访问模板路径。
2. **展示模式保真**：通过 `showType` 参数与决策系统原生语义对齐：
   - `showType=0`：填报模式（`write`）
   - `showType=1`：分页预览（`page`）
   - `showType=2`：数据分析 / 视图模式（`view`）
3. **会话与审计协同**：网关侧对预览与工具栏事件（导出、打印、填报提交）进行统一留痕，并避免暴露原始 `.cpt` 物理路径。

---

## 3. 10k–100k+ 行 CPT 解析与分析管线

针对大表场景，传统 `openpyxl` 内存与 CPU 开销较高，容易引发 OOM 或请求超时。本项目采用分层管线：

1. **`python-calamine` 优先**：读取 `.xlsx` 导出流时优先使用 Rust 编写的 `python-calamine` 引擎提取单元格矩阵；遇到需要样式/兼容旧格式（`.xls`）或特殊结构时回退至 `openpyxl` / `xlrd`。
2. **全量确定性画像**：在返回给 AI 的紧凑样例行之外，基于全量数据（**剔除 `total_row_indices` 合计行**）计算 `column_profiles`（类型、空值率、求和/均值/最值）与 `dimension_overviews`（低基数维度分布）。
3. **服务端 `analyze_report` 与防侧信道**：大模型需要分组汇总或条件筛选时，调用 `analyze_report` 在网关内存中基于全量缓存计算，仅返回聚合结果；同时 `sanitizer.py` 会拦截针对敏感列的过滤、分组、排序与指标聚合，防止通过差异查询或计数推断敏感值。
4. **零拷贝流式导出**：`export_report` / `GET /api/v1/export/{entry_id}` 对原生 Excel 采用流式透传，避免把数十 MB 的响应体二次解析或全量驻留内存。

---

## 4. 多 Worker（`--workers N`）一致性设计

当生产环境通过 `FR_MCP_WORKERS` 或 `--workers N` 启用多进程时，所有 Worker 共享同一 SQLite（WAL 模式）实例以保持状态一致：

- **SQLite WAL**：开启 Write-Ahead Logging 提升读写并发，降低锁争用。
- **Fernet 加密共享缓存（`shared_query_cache`）**：缓存载荷在落盘前使用 Fernet 加密，避免明文业务数据残留在共享缓存表中；多 Worker 均可复用热点查询结果。
- **SWR（Stale-While-Revalidate）**：缓存临近过期时先快速返回旧快照，后台异步刷新，削平上游高峰。
- **Singleflight 请求合并**：对同一报表 + 参数组合的并发回源请求进行去重合并，只向 FineReport 发起一次实际计算。
- **分布式限流与并发预算**：基于共享数据库记录实时调用频次、日配额与防抓取维度统计，防止多 Worker 叠加放大并发。

---

## 5. 抗 `11300015` IP 封禁防护

FineReport 在高频并发或短时间大量探测未缓存模板时，可能返回 `11300015` 并触发 IP 封禁。网关在 `pipeline.py` 与 `fr_client.py` 中内置四层防护：

1. **上游实时限流**：按用户与全局维度控制单位时间请求速率与最大并发数。
2. **跨进程熔断冷却**：一旦在上游捕获疑似封禁/过载信号，立即写入共享熔断冷却窗口，阻断所有 Worker 继续打向上游。
3. **8 秒跨表确认门（8s cross-table gate）**：短时间内连续切换请求不同重报表时，要求确认间隔，避免 AI 代理在循环中瞬间扫描全目录。
4. **空参数全表超时冷却**：对空参数全表查询发生超时的报表自动记录短期冷却，避免客户端重试风暴拖垮帆软节点。

> **警告**：开发与 CI 测试严禁对真实 FineReport 生产节点执行压测或并发扫描；离线验证请使用 `tests/test_core_unit.py`。

---

## 6. 隔离式热更新器（`updater.py`）

管理后台支持在线拉取与离线上传升级包，核心安全与可靠性步骤如下：

1. **归档安全校验**：严格拦截绝对路径（`/` 开头）、盘符（`:`）、目录穿越（`..`）以及任何符号链接（zip-slip 防护），并限制最大包体积。
2. **SHA-256 完整性校验**：在线更新必须匹配清单中的 64 位十六进制 `sha256` 哈希。
3. **语法预检**：在替换前对包内 Python 源码执行 `compile()` 预检，拒绝语法损坏的发布包。
4. **备份与独立进程重启**：备份当前代码快照后替换文件，使用 `start_new_session=True` 拉起新进程，脱离当前请求生命周期。
5. **45 秒健康检查自动回滚**：持续轮询 `http://127.0.0.1:{port}/api/health`；若 45 秒内未通过健康检查，自动恢复备份并重新拉起旧版本。
