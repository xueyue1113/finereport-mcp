import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import List


def _load_env_file(env_path: str = ".env") -> None:
    """Minimal zero-dependency .env loader that never overrides existing env vars."""
    path = Path(env_path)
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key and key not in os.environ:
            os.environ[key] = val


def _parse_csv_list(raw: str) -> List[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


@dataclass
class BootstrapConfig:
    """Minimal bootstrap configuration; runtime settings live in SQLite."""

    HOST: str = "0.0.0.0"
    PORT: int = 8000
    DB_PATH: str = "data/finereport_mcp.db"
    TOKEN_ENCRYPTION_KEY: str = ""
    DEFAULT_FR_BASE_URL: str = "http://127.0.0.1:8075/webroot/decision"
    BOOTSTRAP_ADMIN_USERS: List[str] = field(default_factory=lambda: ["admin"])

    @classmethod
    def from_env(cls, env_path: str = ".env") -> "BootstrapConfig":
        _load_env_file(env_path)
        port_raw = os.getenv("PORT", "8000").strip()
        try:
            port = int(port_raw)
        except ValueError:
            port = 8000
        default_url = os.getenv(
            "DEFAULT_FR_BASE_URL",
            "http://127.0.0.1:8075/webroot/decision",
        ).strip().rstrip("/")
        admins_raw = os.getenv("BOOTSTRAP_ADMIN_USERS", "admin")
        admins = _parse_csv_list(admins_raw) or ["admin"]
        return cls(
            HOST=os.getenv("HOST", "0.0.0.0").strip() or "0.0.0.0",
            PORT=port,
            DB_PATH=os.getenv("DB_PATH", "data/finereport_mcp.db").strip() or "data/finereport_mcp.db",
            TOKEN_ENCRYPTION_KEY=os.getenv("TOKEN_ENCRYPTION_KEY", "").strip(),
            DEFAULT_FR_BASE_URL=default_url,
            BOOTSTRAP_ADMIN_USERS=admins,
        )


config = BootstrapConfig.from_env()
