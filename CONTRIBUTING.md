# 贡献指南（CONTRIBUTING）

感谢您关注并参与 `finereport-mcp`！提交 Pull Request 或 Issue 前，请先阅读以下开发环境配置与工程规范。

---

## 1. 开发环境搭建

```bash
python -m venv .venv
# Linux / macOS
source .venv/bin/activate
# Windows PowerShell
.\.venv\Scripts\Activate.ps1

pip install -e .
```

Python 版本要求：`>= 3.10`。

---

## 2. 运行离线测试与卫生检查

提交代码前，请务必通过以下两项本地校验：

```bash
# 1. 开源卫生检查（零 # 注释、零敏感词、零 CDN、MCP 工具契约与体积预算）
python scripts/check_oss_hygiene.py

# 2. 47 组离线单元测试
python tests/test_core_unit.py
```

Windows 用户也可直接双击 `run_tests.bat`。

> **严禁压测真实上游**：开发与 CI 测试**绝对不要**对真实的 FineReport 生产环境执行并发压测、全目录扫描或高频重试，以免触发 `11300015` IP 封禁影响业务。

---

## 3. 核心工程规范

1. **Python 源码零 `#` 注释**：`finereport_mcp/`、`tests/test_core_unit.py` 与 `scripts/*.py` 内严禁使用 `#` 注释；接口契约请写在 docstring 中，架构决策与设计护栏请补充到 `docs/ARCHITECTURE.md`。该规则由 `scripts/check_oss_hygiene.py` 强制校验。
2. **纯原生、零构建、零 CDN 前端**：`static/index.html`（页面结构）、`static/css/`（基础样式与主题）与 `static/js/`（业务脚本与主题切换）均不引入 Node.js 打包工具链，也不引用任何外部 HTTP(S) CDN 脚本或样式表；修改管理后台表单时请保持 `SETTINGS_SCHEMA` 对应的 `cfg-*` 元素 ID 稳定。
3. **MCP 工具契约与体积预算**：对外保持 7 个 MCP Tools 契约（`whoami`、`list_my_reports`、`ask_report`、`inspect_report_params`、`query_report`、`analyze_report`、`export_report`），并确保 `instructions < 1000` 字符、`tools/list < 8800` 字符（CI 在 Python 3.10 上校验）。
4. **100% 脱敏**：所有文档、测试用例与示例配置仅允许使用 `127.0.0.1`、`example.com` 或 `your-finereport-host`，严禁提交内部 IP、真实员工姓名/账号、内部报表名或 SSH/跳板机信息。
5. **纯 Unix `LF` 换行**：新建或修改的 `.md`、`.py`、`.sh`、`.yml` 文件统一使用 `LF`（`\n`）换行符。

---

## 4. Pull Request 流程

1. 从默认分支切出特性或修复分支（如 `feat/xxx` 或 `fix/xxx`）。
2. 保持改动聚焦、最小化，并为新增行为补充离线单元测试。
3. 本地运行 `python scripts/check_oss_hygiene.py` 与 `python tests/test_core_unit.py`，确保全部通过。
4. 在 PR 描述中简要说明问题背景、改动方案与验证结果。
