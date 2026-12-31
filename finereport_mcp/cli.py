import argparse
import asyncio
import getpass
import json
import os
import secrets
import stat
import sys
from datetime import datetime
from pathlib import Path


import httpx
import uvicorn


from .config import config
from .crypto import token_prefix as _token_prefix
from .database import set_audit_context
from .fr_client import FRAuthError, detect_fr_admin, login_finereport, verify_fr_token
from .mcp_server import mcp_server, set_stdio_context
from .pipeline import db


CRED_PATH = Path(os.path.expanduser(os.getenv("FR_MCP_CRED_PATH", "~/.finereport-mcp/credentials.json")))


def _cmd_serve(args: argparse.Namespace) -> None:
    workers = max(1, int(getattr(args, "workers", 1) or 1))

    os.environ["FR_MCP_WORKERS"] = str(workers)
    uvicorn.run(
        "finereport_mcp.main:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        workers=workers,
        limit_concurrency=1000,
        timeout_keep_alive=30,
        timeout_graceful_shutdown=20,
    )


def _is_expired(expires_at: str) -> bool:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S") > str(expires_at or "")


async def _stdio_roles(
    fr_base_url: str,
    fr_auth_token: str,
    candidate_names: list,
    settings: dict,
) -> tuple:
    """镜像 main._resolve_roles 的三级角色，但不依赖 FastAPI。"""
    admins = {str(u).strip().lower() for u in (settings.get("admin_users") or []) if str(u).strip()}
    auditors = {str(u).strip().lower() for u in (settings.get("auditor_users") or []) if str(u).strip()}
    cands = {str(c).strip().lower() for c in (candidate_names or []) if str(c or "").strip()}
    in_admin, in_auditor = bool(cands & admins), bool(cands & auditors)

    is_fr = False
    if settings.get("sync_fr_admin", False):
        try:
            is_fr = await detect_fr_admin(
                fr_base_url, fr_auth_token, settings.get("fr_admin_probe_paths") or []
            )
        except Exception:
            is_fr = False

    if in_admin or is_fr:
        sources = (["fr_admin"] if is_fr else []) + (["config"] if in_admin else [])
        return "admin", ["admin"], True, "+".join(sources)
    if in_auditor:
        return "auditor", ["auditor"], False, "auditor_config"
    return "user", ["user"], False, ""


async def _bootstrap_stdio_session() -> None:
    """stdio 直接连帆软，不经过网关 HTTP，所以凭证语义必须分清：

    FR_MCP_TOKEN   网关 token（推荐，由 finereport-mcp login 签发，带审计归因与 admin 标志）
    FR_AUTH_TOKEN  帆软 fine_auth_token（JWT），本命令会用它换发一个网关 token
    FR_USERNAME    帆软账号，与 FR_PASSWORD 配对使用，同样换发网关 token
    FR_BASE_URL    FineReport 决策系统地址（不是网关地址）
    """
    fr_base_url = os.getenv("FR_BASE_URL", "").strip().rstrip("/")
    if not fr_base_url:
        default_srv = db.get_default_server()
        fr_base_url = (default_srv["base_url"] if default_srv else config.DEFAULT_FR_BASE_URL).rstrip("/")

    settings = db.get_settings()
    ttl_hours = int(settings.get("token_ttl_hours", 168))

    gw_token = os.getenv("FR_MCP_TOKEN", "").strip()
    fr_auth_token = os.getenv("FR_AUTH_TOKEN", "").strip()
    fr_username = os.getenv("FR_USERNAME", "").strip()
    fr_password = os.getenv("FR_PASSWORD", "")

    if gw_token:
        info = db.get_token(gw_token)
        if not info or info["revoked"]:
            raise FRAuthError("FR_MCP_TOKEN 无效或已吊销，请重新执行 finereport-mcp login")
        if _is_expired(info.get("expires_at", "")):
            raise FRAuthError("FR_MCP_TOKEN 已过期，请重新执行 finereport-mcp login")
        token_info, gateway_token = info, gw_token
    else:
        if fr_auth_token:
            res = await verify_fr_token(fr_base_url, fr_auth_token)
        elif fr_username and fr_password:
            res = await login_finereport(fr_base_url, fr_username, fr_password)
        else:
            raise FRAuthError(
                "stdio 模式缺少凭证。请设置以下任一组合："
                "FR_MCP_TOKEN / FR_AUTH_TOKEN / (FR_USERNAME + FR_PASSWORD)，"
                "或改用 HTTP 传输（url + Authorization Bearer，推荐）"
            )

        server = db.get_default_server()
        if not server or server["base_url"].rstrip("/") != fr_base_url:
            server = db.upsert_server({
                "id": "stdio",
                "name": "STDIO FineReport",
                "base_url": fr_base_url,
                "auth_mode": "auto",
                "enabled": True,
                "is_default": server is None,
                "remark": "Auto-created by finereport-mcp stdio",
            }) or server

        fr_tok = res["fr_auth_token"]
        role, roles, is_admin, admin_source = await _stdio_roles(
            fr_base_url,
            fr_tok,
            [fr_username, res.get("user_id"), res.get("user_name")],
            settings,
        )
        user = {
            "user_id": res["user_id"],
            "user_name": res["user_name"],
            "dept_id": res.get("dept_id", "") or "",
            "roles": roles,
            "is_admin": is_admin,
            "admin_source": admin_source,
        }

        raw = f"frmcp_{secrets.token_urlsafe(32)}"
        saved = db.save_token(
            raw, user, server_id=server["id"], ttl_hours=ttl_hours, fr_auth_token=fr_tok
        )
        token_info = {
            **user,
            "server_id": server["id"],
            "token_prefix": saved.get("token_prefix") or _token_prefix(raw),
            "expires_at": saved.get("expires_at"),
            "revoked": False,
            "fr_auth_token": fr_tok,
        }
        gateway_token = raw

    set_stdio_context(token_info, gateway_token=gateway_token)

    set_audit_context(prefix=token_info.get("token_prefix") or "")


def _cmd_stdio(_args: argparse.Namespace) -> None:
    try:
        asyncio.run(_bootstrap_stdio_session())
    except Exception as exc:
        print(f"finereport-mcp stdio 启动失败: {exc}", file=sys.stderr)
        sys.exit(1)
    mcp_server.run(transport="stdio")


def _write_credentials(payload: dict) -> None:
    CRED_PATH.parent.mkdir(parents=True, exist_ok=True)
    CRED_PATH.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(CRED_PATH, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def _cmd_login(args: argparse.Namespace) -> None:
    gateway = (args.gateway or os.getenv("FR_MCP_GATEWAY") or "").strip().rstrip("/")
    if not gateway:
        print(
            "缺少网关地址。用 --gateway http://<服务器IP>:8000 指定，"
            "或设置环境变量 FR_MCP_GATEWAY。",
            file=sys.stderr,
        )
        sys.exit(2)

    username = (args.username or "").strip() or input("帆软用户名: ").strip()
    password = args.password if args.password is not None else getpass.getpass("帆软密码: ")
    if not username or not password:
        print("用户名或密码为空，已取消。", file=sys.stderr)
        sys.exit(2)

    payload = {"username": username, "password": password}
    if args.server_id:
        payload["server_id"] = args.server_id

    url = f"{gateway}/api/token/issue"
    try:
        resp = httpx.post(
            url,
            json=payload,
            timeout=args.timeout,
            verify=not args.insecure,
            headers={"user-agent": "finereport-mcp-cli"},
        )
    except httpx.HTTPError as exc:
        print(f"无法连接网关 {url}：{exc}", file=sys.stderr)
        sys.exit(1)

    if resp.status_code != 200:
        try:
            detail = resp.json().get("detail") or resp.text
        except Exception:
            detail = resp.text
        print(f"登录失败 HTTP {resp.status_code}：{detail}", file=sys.stderr)
        sys.exit(1)

    data = resp.json()
    token = data.get("token", "")
    if not token:
        print("网关未返回 token，响应体异常。", file=sys.stderr)
        sys.exit(1)

    cfg = {
        "mcpServers": {
            "finereport-mcp": {
                "url": f"{gateway}/mcp",
                "headers": {"Authorization": f"Bearer {token}"},
            }
        }
    }

    if args.json_only:
        print(json.dumps(cfg, ensure_ascii=False, indent=2))
        return

    if not args.no_save:
        _write_credentials({
            "gateway": gateway,
            "token": token,
            "token_prefix": data.get("token_prefix") or _token_prefix(token),
            "user": data.get("user") or {},
            "server_id": data.get("server_id"),
            "server_name": data.get("server_name"),
            "expires_at": data.get("expires_at"),
            "saved_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        })
        print(f"凭证已保存：{CRED_PATH}（0600，存的是网关 token，不含帆软密码）")

    print(f"\n登录成功：{data.get('user', {}).get('user_name') or username}"
          f" @ {data.get('server_name') or data.get('server_id') or '默认服务'}"
          f" · 有效期至 {data.get('expires_at', '未知')}")
    print("\n把下面这段并入你的 MCP 客户端配置（Claude Desktop / Cursor 等的 mcpServers 节点）：\n")
    print(json.dumps(cfg, ensure_ascii=False, indent=2))
    print("\n注意：token 会过期，过期后 MCP 调用返回 401，重新执行 finereport-mcp login 即可。")


async def _probe_admin_paths(base: str, fr_token: str, paths: list) -> dict:
    headers = {
        "Authorization": f"Bearer {fr_token}",
        "Cookie": f"fine_auth_token={fr_token}",
        "Accept": "application/json",
    }
    out = {}
    async with httpx.AsyncClient(timeout=8.0, trust_env=False) as client:
        for p in paths:
            p = str(p).strip()
            if not p:
                continue
            url = p if p.startswith("http") else f"{base.rstrip('/')}{p if p.startswith('/') else '/' + p}"
            try:
                r = await client.get(url, headers=headers)
                ct = (r.headers.get("content-type") or "").split(";")[0]
                has_data, has_err = False, False
                snippet = ""
                if "json" in ct.lower():
                    try:
                        body = r.json()
                        if isinstance(body, dict):
                            has_data = bool(body.get("data"))
                            has_err = "errorCode" in body
                        snippet = json.dumps(body, ensure_ascii=False)[:110]
                    except Exception:
                        snippet = "(json 解析失败)"
                else:
                    snippet = r.text[:80].replace("\n", " ")
                out[p] = {
                    "status": r.status_code, "type": ct,
                    "has_data": has_data, "has_errorCode": has_err,
                    "old_rule_pass": (r.status_code == 200 and has_data and not has_err),
                    "snippet": snippet,
                }
            except Exception as exc:
                out[p] = {"status": -1, "type": "", "has_data": False, "has_errorCode": False,
                          "old_rule_pass": False, "snippet": f"异常: {exc}"}
    return out


def _cmd_probe_admin(args: argparse.Namespace) -> None:
    """差分探测：用同一个 token 打候选接口，看哪些真的"超管 200、普通用户非 200"。"""
    base = args.base_url.strip().rstrip("/")
    if not base:
        default_srv = db.get_default_server()
        base = (default_srv["base_url"] if default_srv else config.DEFAULT_FR_BASE_URL).rstrip("/")
    username = (args.username or "").strip() or input("帆软用户名: ").strip()
    password = args.password if args.password is not None else getpass.getpass("帆软密码: ")
    if not username or not password:
        print("用户名或密码为空。", file=sys.stderr)
        sys.exit(2)

    paths = [p.strip() for p in (args.paths or "").split(",") if p.strip()]
    if not paths:
        paths = ["/v10/config/login", "/v10/template/auth/config"]

    async def _run():
        res = await login_finereport(base, username, password)
        tok = res["fr_auth_token"]
        probes = await _probe_admin_paths(base, tok, paths)
        flagged = await detect_fr_admin(base, tok, paths)
        return res, probes, flagged

    try:
        res, probes, flagged = asyncio.run(_run())
    except Exception as exc:
        print(f"探测失败：{exc}", file=sys.stderr)
        sys.exit(1)

    print(f"\n账号 {res.get('user_name')} ({res.get('user_id')}) 探测结果：")
    print(f"  detect_fr_admin(以上路径) 判定为超管 = {flagged}")
    for p, info in probes.items():
        mark = "OLD_RULE_ADMIN" if info["old_rule_pass"] else "denied/other"
        print(f"  {p}\n     HTTP {info['status']}  {info['type']}  data={info['has_data']} errorCode={info['has_errorCode']}  [{mark}]\n     {info['snippet']}")
    print(
        "\n判读方法：分别用一个超管账号和一个普通账号（或非目标次管账号）各跑一次本命令。\n"
        "只有「超管行 old_rule_pass=True 且 普通用户行 old_rule_pass=False」的路径，\n"
        "才填进管理设置的 fr_admin_probe_paths，并开启 sync_fr_admin。"
    )


def _default_workers() -> int:
    try:
        return max(1, int(os.environ.get("FR_MCP_WORKERS", "1") or "1"))
    except (TypeError, ValueError):
        return 1


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="finereport-mcp",
        description="FineReport 11.5 Multi-Server Secure MCP Gateway",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Start HTTP/Web/Streamable-MCP gateway server")
    p_serve.add_argument("--host", default=config.HOST, help="Bind host (default from env/0.0.0.0)")
    p_serve.add_argument("--port", type=int, default=config.PORT, help="Bind port (default from env/8000)")
    p_serve.add_argument("--reload", action="store_true", help="Enable uvicorn auto-reload")
    p_serve.add_argument("--workers", type=int, default=_default_workers(),
                         help="Uvicorn worker 进程数（默认 1，多核生产可设 2；自动分摊限流/并发阈值并启用跨进程缓存失效）")
    p_serve.set_defaults(func=_cmd_serve)

    p_stdio = sub.add_parser(
        "stdio",
        help="Run MCP server over stdio transport (local dev; needs FR credentials)",
    )
    p_stdio.set_defaults(func=_cmd_stdio)

    p_login = sub.add_parser(
        "login",
        help="用帆软账号密码换取网关 token，并打印可直接粘贴的 MCP 客户端配置",
    )
    p_login.add_argument("--gateway", default="", help="网关地址，如 http://127.0.0.1:8000")
    p_login.add_argument("--username", default="", help="帆软用户名（省略则交互输入）")
    p_login.add_argument("--password", default=None, help="帆软密码（省略则 getpass 隐藏输入；不建议写命令行）")
    p_login.add_argument("--server-id", default="", help="指定 FineReport 服务实例，省略则用网关默认实例")
    p_login.add_argument("--timeout", type=float, default=20.0, help="HTTP 超时秒数")
    p_login.add_argument("--insecure", action="store_true", help="跳过 TLS 证书校验（自签 https 时用）")
    p_login.add_argument("--no-save", action="store_true", help="不写入凭证文件，只打印配置")
    p_login.add_argument("--json-only", action="store_true", help="只输出 JSON 配置，便于脚本消费")
    p_login.set_defaults(func=_cmd_login)

    p_probe = sub.add_parser(
        "probe-admin",
        help="诊断：用帆软账号实测哪些接口返回 200+data，用于验证超管自动同步的探测路径",
    )
    p_probe.add_argument("--base-url", default="", help="FineReport 决策系统地址（默认取库中默认实例）")
    p_probe.add_argument("--username", default="", help="帆软用户名")
    p_probe.add_argument("--password", default=None, help="帆软密码（省略则隐藏输入）")
    p_probe.add_argument("--paths", default="", help="逗号分隔的候选接口路径；默认探测旧逻辑用的两个")
    p_probe.set_defaults(func=_cmd_probe_admin)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
