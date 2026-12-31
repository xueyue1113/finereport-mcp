<p align="center">
  <img src="static/logo-hero.webp" width="160" alt="finereport-mcp" />
</p>

# finereport-mcp

**Enterprise FineReport 11.5 MCP & AI Gateway (Built on FineReport Open Platform Plugin)** — Zero-config RBAC, high-fidelity `.cpt`/`.frm`/`.fvs` parsing, server-side analytics, zero-copy streaming Excel export, encrypted multi-worker cache, and bank-grade audit security.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)
[![FineReport](https://img.shields.io/badge/FineReport-11.5%20Open%20Platform-0EA5E9.svg)](#前置条件帆软开放平台插件)
[![MCP](https://img.shields.io/badge/MCP-2.x%20(HTTP%20%2B%20stdio)-10B981.svg)](#mcp-与-rest-接入)
[![OAuth](https://img.shields.io/badge/OAuth-2.1%20PKCE-6366F1.svg)](#workbuddy--cursorstreamable-http--oauth-21-pkce)
[![Tests](https://img.shields.io/badge/offline%20tests-47%20passed-22C55E.svg)](CONTRIBUTING.md)

`finereport-mcp` 是**基于帆软 FineReport 11.5 官方「开放平台插件（Open Platform）」构建**的企业级 **Model Context Protocol (MCP)** 服务与 AI 安全网关。它依托帆软开放平台与决策系统官方接口，将现有 FineReport 报表无侵入式开放给 AI Agent 与企业应用：无需重写报表 SQL、无需重建权限体系、无需向大模型暴露数据库账密。

---

## 前置条件：帆软开放平台插件

> **重要说明**：本项目构建在 **帆软 FineReport 11.5 官方「开放平台插件」** 基础之上，部署前请先确认目标帆软实例满足以下环境要求：

- **FineReport 版本**：FineReport `11.5` 决策系统（需支持 `/webroot/decision/v10/...` 接口）。
- **必装插件**：已在帆软决策系统安装并启用官方 **「开放平台插件（Open Platform）」**（用于目录树 `/v10/view/entry/tree`、用户态认证与官方报表入口访问，实现零配置对齐决策系统权限；**不需要**安装后台单点登录插件）。
- **可选应用凭据**：如需启用开放平台签名鉴权，可在网关管理后台「帆软服务器配置」中填写开放平台的 `open_client_id` 与 `open_secret`（系统以 Fernet 加密存储）。

---

## 方案对比

| 维度 | Text-to-SQL | 直接调用开放平台 `/ds/data` | `finereport-mcp`（基于开放平台插件） |
| --- | --- | --- | --- |
| **权限复用** | 需从零重建行/列/目录权限 | 需逐数据集映射鉴权 | **零配置复用 FineReport 原生 RBAC** |
| **复杂报表保真度** | 丢失公式、合计行与多级表头 | 仅原始数据集，无合并表头与 KPI | **多级表头 CPT、表单 KV、FVS 指标与官方预览同源** |
| **幻觉与重算风险** | 高（易误 join、重复累加合计行） | 中（模型自行聚合大表易截断） | **低（剔除合计行 + 服务端 `analyze_report` 确定性聚合）** |
| **万级~十万级大表** | 易打爆数据库或上下文窗口 | 易超时或响应体过大 | **`python-calamine` 流式解析 + 零拷贝 Excel 导出** |
| **安全与防封** | 无统一脱敏/水印/审计 | 缺乏网关级熔断与留痕 | **脱敏防侧信道、抗 `11300015` 熔断、双层审计 + 水印** |
| **运维成本** | 高 | 高 | **低（零构建管理后台 + 在线/离线热更新）** |

---

## 架构总览

```mermaid
flowchart LR
    Agent["AI Agent / MCP Client (WorkBuddy / Cursor / Claude)"]
    Browser["Web Portal / Admin UI (Zero-Build, Zero-CDN)"]
    REST["Dify / OpenAPI REST Client"]

    subgraph Gateway["finereport-mcp Gateway (--workers N)"]
        OAuth["OAuth 2.1 PKCE / Token Auth"]
        MCP["MCP Server (7 Tools / Resource / Prompt)"]
        Guard["Rate Limit / 11300015 Circuit Breaker / 8s Gate"]
        Pipe["Pipeline (SWR / Singleflight / Masking)"]
        Parser["CPT Parser (python-calamine) & Analytics"]
        Audit["Dual-Layer Audit & Fail-Closed 503"]
        DB["SQLite WAL + Fernet/SHA-256 Store"]
    end

    FR["FineReport 11.5 (/v10/entry/access/{id})"]

    Agent -->|"Streamable HTTP / stdio"| OAuth
    Browser -->|"HTTPS / Cookie + Watermark"| OAuth
    REST -->|"Bearer frmcp_..."| OAuth
    OAuth --> MCP
    MCP --> Guard
    Guard --> Pipe
    Pipe --> Parser
    Pipe <--> DB
    Guard -->|"JWT Session"| FR
    Pipe --> Audit
    Audit --> DB
```

---

## 核心特性

- **零配置 FineReport RBAC**：复用原生账号密码签发网关令牌（`/api/token/issue`）或兑换 FineReport JWT（`/api/token/exchange`）；AI 与 Web 端仅能看到当前用户在决策系统中具备权限的报表。
- **官方入口同源预览**：默认通过 `/v10/entry/access/{entry_id}` 接入决策系统报表，保留 `showType`（0=填报、1=分页、2=预览）与原生工具栏行为。
- **10k–100k+ 行 CPT 解析与服务端分析**：采用 `python-calamine`（Rust 内核）高速解析大型 `.xlsx` 导出结果，自动提取多级表头、剔除合计行防重复统计，并提供服务端 `analyze_report` 完成全量筛选、分组、排序与指标聚合，避免把十万行原始数据塞进大模型上下文。
- **零拷贝流式 Excel 导出**：通过 `/api/v1/export/{entry_id}` 或 `export_report` 直接流式回传原生 `.xlsx`（以及 `csv` / `json` / `markdown`），显著降低内存峰值。
- **抗 `11300015` IP 封禁保护**：内置上游实时限流、跨进程熔断冷却、8 秒跨表确认门（8s cross-table gate）以及空参数全表超时冷却，防止 AI 并发探测触发帆软网关封禁。
- **多 Worker 加密共享缓存**：在 `--workers N` 模式下，基于 SQLite WAL、Fernet 加密的 `shared_query_cache`、SWR（Stale-While-Revalidate）与 singleflight 合并回源请求，兼顾吞吐量与一致性。
- **Fernet + SHA-256 零明文存储**：网关令牌仅存 SHA-256 哈希，FineReport JWT 与开放平台密钥使用 Fernet（`enc:...`）落盘加密，敏感字段先脱敏再计算统计画像，且对 `analyze_report` 实施敏感列侧信道拦截。
- **双层审计、防篡改水印与 Fail-Closed 503**：覆盖 `WEB_VIEW`、`WEB_QUERY`、`WEB_EXPORT`、`WEB_WRITE`、`WEB_ACTION`、`MCP`、`REST` 全链路；内置浏览器端可见水印配置；审计队列异常时自动触发 Fail-Closed `503` 熔断。
- **零构建零 CDN Web 门户**：纯原生 HTML（`static/index.html`）+ 外部 CSS（`static/css/`）+ 外部 JS（`static/js/`），无 Node.js 构建链、无外网 CDN 依赖，支持多套界面风格与本机 Logo 替换，适合政企内网离线部署。
- **在线 / 离线热更新与 45s 自动回滚**：内置 `updater.py` 支持校验 SHA-256、防 zip-slip / 符号链接、`compile()` 预检、独立进程启动，并在 45 秒内未通过 `/api/health` 时自动回滚。

---

## MCP 能力清单

### 7 个 MCP Tools

| Tool | 说明 | 典型场景 |
| --- | --- | --- |
| `whoami` | 返回当前登录身份、角色、权限与服务器上下文 | 确认 AI 会话绑定账号与可见范围 |
| `list_my_reports` | 列出当前用户有权限访问的 FineReport 报表目录（支持关键词检索） | 发现目标报表与 `entry_id` |
| `ask_report` | 面向自然语言问答的一站式快捷查询入口，自动定位并摘要报表数据 | 业务人员快速提问 |
| `inspect_report_params` | 探测指定报表的查询参数结构、默认值、候选值与必填项 | 构造精确查询参数前校验 |
| `query_report` | 执行参数化查询，返回结构化表头、样例行、合计行标记与全量字段画像 | 读取明细或获取脱敏后统计摘要 |
| `analyze_report` | 在服务端对全量缓存结果执行过滤、分组、聚合、排序与 Top-N 计算（含敏感列防侧信道） | 10k–100k+ 行大表精准统计 |
| `export_report` | 生成并导出报表文件（`csv` / `json` / `markdown` / `excel`） | 下载原生 `.xlsx` 或归档交付 |

### Resource & Prompt

- **Resource**：`fr://reports/{entry_id}` — 以 URI 形式直接挂载指定报表的结构化快照与元信息。
- **Prompt**：`analyze_finereport` — 内置报表分析提示词模板，引导模型先查参数、剔除合计行、优先调用服务端聚合再输出结论。

---

## 快速开始

### 1. Docker Compose（推荐）

```bash
cp .env.example .env
# 按需修改 DEFAULT_FR_BASE_URL 与 BOOTSTRAP_ADMIN_USERS
docker compose up -d --build
```

验证健康状态：

```bash
curl http://127.0.0.1:8000/api/health
```

### 2. Linux 一键部署脚本

```bash
sudo bash deploy_linux.sh --mode docker --workers 2 \
  --fr-url http://your-finereport-host:8075/webroot/decision \
  --admin-users admin
```

也可指定 `--mode systemd` 使用原生 Python + systemd 部署。

### 3. 本地 Python 安装（`pip install -e .`）

```bash
pip install -e .
finereport-mcp serve --host 127.0.0.1 --port 8000
```

使用交互式 CLI 登录并缓存本机凭据（用于 `stdio` 或排查）：

```bash
finereport-mcp login
```

### 4. Windows 一键脚本

- 启动网关：双击 `start_windows.bat`
- 运行测试：双击 `run_tests.bat`

---

## MCP 与 REST 接入

先通过 Web 门户登录获取令牌，或调用接口签发：

```bash
curl -X POST http://127.0.0.1:8000/api/token/issue \
  -H "Content-Type: application/json" \
  -d '{"username":"your_user","password":"your_password"}'
```

### WorkBuddy / Cursor（Streamable HTTP + OAuth 2.1 PKCE）

支持原生 OAuth 2.1（Authorization Code + PKCE）授权登录，或直接携带静态 Bearer 令牌：

```json
{
  "mcpServers": {
    "finereport": {
      "url": "http://127.0.0.1:8000/mcp",
      "headers": {
        "Authorization": "Bearer frmcp_YOUR_TOKEN"
      }
    }
  }
}
```

### Claude Desktop（`stdio`）

```json
{
  "mcpServers": {
    "finereport": {
      "command": "finereport-mcp",
      "args": ["stdio"],
      "env": {
        "FR_BASE_URL": "http://your-finereport-host:8075/webroot/decision",
        "FR_USERNAME": "your_user",
        "FR_PASSWORD": "your_password"
      }
    }
  }
}
```

*(也可使用 `FR_AUTH_TOKEN` 替代账号密码。)*

### Dify / OpenAPI REST 接口

| 方法与路径 | 用途 |
| --- | --- |
| `GET /api/v1/reports` | 获取当前用户可见报表列表 |
| `GET /api/v1/reports/{entry_id}/params` | 查询报表参数定义 |
| `POST /api/v1/query` | 执行结构化查询（请求体 `{"entry_id": "...", "params": {}}`） |
| `POST /api/v1/reports/{entry_id}/analyze` | 服务端全量聚合分析 |
| `GET /api/v1/export/{entry_id}?format=excel` | 流式导出（`csv` / `json` / `markdown` / `excel`） |

所有 REST 接口均通过 `Authorization: Bearer frmcp_YOUR_TOKEN` 鉴权。

---

## 文档导航

- [架构设计说明](docs/ARCHITECTURE.md) — 模块职责、官方入口机制、大表解析、多 Worker 一致性、抗 `11300015` 防护与热更新
- [部署与运维指南](docs/DEPLOYMENT.md) — Docker / systemd / Nginx / 内网离线部署、热更新清单 schema、备份回滚与环境变量
- [安全模型与漏洞报告](SECURITY.md) — 加密、RBAC、Fail-Closed 503、防侧信道、安全边界与漏洞反馈流程
- [贡献指南](CONTRIBUTING.md) — 开发环境、47 组离线单测、卫生检查与工程规范
- [更新日志](CHANGELOG.md) — `v1.0.0` 版本变更说明

---

## 开源协议与署名

- License: [Apache-2.0](LICENSE)
- 作者：薛岳
