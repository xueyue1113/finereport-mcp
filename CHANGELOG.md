# 更新日志（CHANGELOG）

本项目遵循语义化版本号（Semantic Versioning）。

## [1.0.1] - 2026-12-31

### 安全与脱敏
- 统一导出缓存键与实际转换的脱敏规则快照；非 UTF-8/GBK CSV 严格解码与字符集回退、去除 NUL/解码失败透传与 `errors="replace"` 二次损坏；旧版 OLE2 `.xls` 与伪 XLSX 开启脱敏/水印时 Fail-Closed。
- 修复 XLSX 表头启发式被数据行文本误选导致漏脱敏的问题；非规则自由文本内联手机号/证件号脱敏。
- `encrypt_secret` 不再将 `enc:` 开头的明文误判为密文；密钥文件采用原子硬链接发布并自动恢复过期 0 字节残留。
- 移除管理员后按 `user_id`/`user_name` 大小写不敏感吊销令牌；OAuth 刷新令牌 `client_id` 不匹配不再重置已吊销令牌的 `revoked_ts`；动态客户端注册增加非对象 400、IP 限流与活跃令牌保护；OAuth 元数据 scheme/host 严格校验。

### 多 Worker 一致性与并发
- 启用服务器末台保护（禁用/删除）改为 `BEGIN IMMEDIATE` 跨进程原子校验；缓存读取持锁并核对 epoch 文件签名防旧快照回填。
- `/api/settings` 原子返回同一事务提交的设置快照与版本号；拒绝 `Infinity`/布尔版本号、非列表管理员名单、非法工作时段与非法水印占位符；未知/空补丁不空增版本号。
- 新增跨 worker 会话续期租约防互相顶号；在途导出复用会话延迟关闭并刷新活跃 TTL；租约获取取消时兜底释放孤儿租约；审计分页 `items` 与 `total` 使用同一读快照。
- `query_report_live` 增加 XLSX 解压后 XML 体积预算防压缩炸弹 OOM；原生 Excel 流式导出增加 512MB 缓冲硬上限防全量读内存 OOM。

### 协议、解析、升级器与前端
- 修复重排工作表后百分比格式串表、16 位以上整数范围筛选精度丢失与文本误过数值筛选、求和溢出非有限值序列化异常。
- MCP 鉴权中间件支持分块响应的上游重认证 401 改写并透传原请求 `id`；升级器修复 `parse_version` 预发布排序、console script `finereport-mcp` 进程识别、`PORT` 环境变量端口解析与 systemd 停止/启动；`FR_MCP_WORKERS` 非数字不再拖垮所有 CLI 子命令。
- Web 门户修复快捷时间翻页跳回第 1 页、慢响应误丢弃、隐藏标签页非法输入阻塞保存无提示、模拟审计故障自触发 409、空关键词规则静默丢失、预览乱序覆盖、脏标记卡死、输入法回车误搜索、422 错误显示 `[object Object]` 及刷新目录重载 iframe 丢失参数等 10 项交互问题。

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
