# 部署与运维指南（DEPLOYMENT）

本文档介绍 `finereport-mcp` 在容器、Linux systemd、Nginx 反向代理与内网离线环境下的标准部署与运维方式。

---

## 0. 前置条件（帆软侧环境）

- 本网关**基于帆软 FineReport 11.5 官方「开放平台插件（Open Platform）」构建**，请先在目标帆软决策系统中安装并启用开放平台插件（无需后台单点登录插件）。
- 网关节点需能通过内网访问 FineReport 决策系统地址（如 `http://your-finereport-host:8075/webroot/decision`）。
- 如帆软侧启用了开放平台应用凭据，可在部署后登录管理后台，在「服务器配置」中填写 `open_client_id` 与 `open_secret`。

---

## 1. 环境变量参考

运行时安全策略、脱敏规则与多服务器列表均保存在 SQLite 中，并通过管理后台热更新。以下环境变量仅用于引导启动：

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `HOST` | `0.0.0.0` | 网关监听地址 |
| `PORT` | `8000` | 网关监听端口 |
| `DB_PATH` | `data/finereport_mcp.db` | SQLite 数据库文件路径 |
| `TOKEN_ENCRYPTION_KEY` | *(空)* | 可选 Fernet 密钥；留空则在首次启动时自动生成并持久化到 `data/.secret.key` |
| `DEFAULT_FR_BASE_URL` | `http://127.0.0.1:8075/webroot/decision` | 首次启动时写入默认 `fr_servers` 记录的 FineReport 决策地址 |
| `BOOTSTRAP_ADMIN_USERS` | `admin` | 首次启动时播种的初始管理员用户名（逗号分隔） |
| `FR_MCP_WORKERS` | `1` | Uvicorn Worker 进程数；低内存环境建议 `1`，多核生产环境建议 `2`–`4` |
| `FR_MCP_SQLITE_POOL` | `1` | 是否启用 SQLite 线程局部连接池（`1`=开启，`0`=关闭） |
| `FR_MCP_CACHE_MAX_MB` | `1536.0` | 单 Worker 内存查询缓存预算上限（MB） |
| `FR_MCP_CACHE_MAX_ROWS` | `300000` | 单 Worker 内存查询缓存总行数上限（`0`=不限制行数） |
| `FR_MCP_STRICT_TEST_FILTER` | `0` | 可选遗留严格数字后缀监控过滤开关（`0`=关闭，`1`=开启） |

---

## 2. Docker Compose 部署

### 单 Worker（轻量 / 测试）

```bash
cp .env.example .env
# 编辑 .env，设置 DEFAULT_FR_BASE_URL 与 BOOTSTRAP_ADMIN_USERS
docker compose up -d --build
```

### 多 Worker（生产推荐）

在 `.env` 中设置 `FR_MCP_WORKERS=2`，或临时传入：

```bash
FR_MCP_WORKERS=2 docker compose up -d --build
```

持久化目录挂载说明（见 `docker-compose.yml`）：

- `./data:/app/data` — SQLite 数据库与 `.secret.key` 密钥
- `./logs:/app/logs` — 运行与热更新日志
- `./backups:/app/backups` — 升级前自动备份快照

---

## 3. Linux 一键部署脚本（`deploy_linux.sh`）

脚本支持 `--mode docker`、`--mode systemd` 与 `--mode auto`（默认优先 Docker Compose）：

```bash
# Docker Compose 模式（双 Worker）
sudo bash deploy_linux.sh --mode docker --workers 2 \
  --fr-url http://your-finereport-host:8075/webroot/decision \
  --port 8000 \
  --admin-users admin

# 原生 Python + systemd 模式（双 Worker）
sudo bash deploy_linux.sh --mode systemd --workers 2 \
  --fr-url http://your-finereport-host:8075/webroot/decision \
  --port 8000 \
  --admin-users admin
```

查看 systemd 服务状态与日志：

```bash
sudo systemctl status finereport-mcp
sudo journalctl -u finereport-mcp -f
```

---

## 4. Nginx 反向代理参考配置

MCP Streamable HTTP 与流式 Excel 导出依赖长连接与无缓冲转发，建议在 Nginx 中配置 `proxy_buffering off` 与 `proxy_read_timeout 600s`：

```nginx
server {
    listen 443 ssl http2;
    server_name mcp.example.com;

    # ssl_certificate     /etc/nginx/ssl/fullchain.pem;
    # ssl_certificate_key /etc/nginx/ssl/privkey.pem;

    client_max_body_size 100m;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Connection "";

        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 600s;
        proxy_send_timeout 600s;
    }
}
```

配置公网 HTTPS 域名后，请在管理后台将 `public_base_url` 设置为 `https://mcp.example.com`，以确保导出链接与 OAuth 回调地址正确。

---

## 5. 内网离线部署

1. 在可联网环境构建镜像或发布包：
   - 镜像导出：`docker save finereport-mcp:latest | gzip > finereport-mcp-image.tar.gz`
   - 源码发布包：`python scripts/build_release.py --version 1.0.0`（生成 `.tar.gz` 与 `manifest.json`）
2. 将安装包拷贝至内网服务器后加载并启动：
   - Docker：`docker load -i finereport-mcp-image.tar.gz && docker compose up -d`
   - 管理后台 Web 界面（`static/index.html`）为纯原生零 CDN 实现，完全无需外网即可正常访问。

---

## 6. 在线 / 离线热更新与 `manifest.json` Schema

管理员可在管理后台 **系统更新** 页面配置清单地址执行在线更新（`/api/admin/updates/apply-online`），或直接上传 `.tar.gz` 升级包执行离线更新（`/api/admin/updates/apply-upload`）。

GitHub Release / 内部制品库托管的 `manifest.json` 格式如下：

```json
{
  "version": "1.0.1",
  "download_url": "https://example.com/releases/finereport-mcp-1.0.1.tar.gz",
  "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "notes": [
    "修复特定多级表头合并单元格解析边界",
    "优化大表导出流式内存占用"
  ]
}
```

字段约束：

- `version`：语义化版本号字符串。
- `download_url`：发布包下载地址（HTTPS 优先）。
- `sha256`：发布包的 64 位小写十六进制 SHA-256 校验值，必须与实际下载文件一致。
- `notes`：更新日志条目数组。

更新流程自动执行 zip-slip / 符号链接检查、SHA-256 校验、`compile()` 预检、备份与重启；若 45 秒内 `/api/health` 未恢复健康，将自动回滚至升级前版本。

---

## 7. 备份与手动回滚

### 日常备份

定期备份 `./data`（尤其是 `finereport_mcp.db` 与 `.secret.key`）以及 `.env`：

```bash
BACKUP_TS=$(date +%Y%m%d_%H%M%S)
mkdir -p backups
cp -a data "backups/data_${BACKUP_TS}"
cp -a .env "backups/env_${BACKUP_TS}"
```

> **重要**：丢失 `data/.secret.key`（且未设置固定 `TOKEN_ENCRYPTION_KEY`）将导致数据库中已加密的 JWT 与开放平台密钥无法解密，必须与数据库一同备份。

### 手动回滚

1. 停止服务（`docker compose down` 或 `sudo systemctl stop finereport-mcp`）。
2. 从 `backups/` 还原对应时间点的代码快照或 `data/` 目录。
3. 重新启动服务并检查 `http://127.0.0.1:8000/api/health`。
