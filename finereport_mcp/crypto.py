import base64
import hashlib
import hmac
import json
import os
import time
import zlib
from typing import Any, Dict, Optional


from cryptography.fernet import Fernet, InvalidToken


_ENC_PREFIX = "enc:"
VIEW_TICKET_TTL_SECONDS = 7200


def hash_token(raw_token: str) -> str:
    """Return SHA-256 hex digest of a raw bearer token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def token_prefix(raw_token: str) -> str:
    """Return a safe display prefix for a bearer token."""
    if not raw_token:
        return ""
    if len(raw_token) <= 12:
        keep = max(1, len(raw_token) // 2)
        return f"{raw_token[:keep]}..."
    return f"{raw_token[:12]}..."


class TokenCipher:
    """Symmetric Fernet cipher for secrets and FineReport session tokens at rest."""

    def __init__(self, key: Optional[str] = None, db_path: str = "data/finereport_mcp.db"):
        raw_key = (key or "").strip()
        if not raw_key:
            raw_key = os.getenv("TOKEN_ENCRYPTION_KEY", "").strip()
        if raw_key:
            key_bytes = raw_key.encode("utf-8")
        else:
            key_bytes = self._load_or_create_key_file(db_path)
        self._fernet = Fernet(key_bytes)
        self._ticket_key = hashlib.sha256(b"finereport-mcp-download-ticket:" + key_bytes).digest()

    @staticmethod
    def _load_or_create_key_file(db_path: str) -> bytes:
        import tempfile

        base_dir = os.path.dirname(db_path) or "."
        os.makedirs(base_dir, exist_ok=True)
        key_path = os.path.join(base_dir, ".secret.key")

        def _read_existing() -> Optional[bytes]:
            try:
                with open(key_path, "rb") as f:
                    data = f.read().strip()
            except OSError:
                return None
            if data:
                try:
                    if os.name == "posix":
                        os.chmod(key_path, 0o600)
                except OSError:
                    pass
                return data
            return None

        def _clean_stale_empty() -> bool:
            """Remove a leftover 0-byte key file only after a grace window so writers in flight aren't clobbered."""
            try:
                st = os.stat(key_path)
            except OSError:
                return False
            if st.st_size > 0 or (time.time() - st.st_mtime) <= 10.0:
                return False
            try:
                os.unlink(key_path)
                return True
            except OSError:
                return False

        if os.path.isfile(key_path):
            data = _read_existing()
            if data:
                return data
            for _ in range(10):
                time.sleep(0.05)
                data = _read_existing()
                if data:
                    return data
                if _clean_stale_empty():
                    break

        generated = Fernet.generate_key()
        deadline = time.monotonic() + 10.0
        while True:
            fd, tmp_path = tempfile.mkstemp(prefix=".secret.key.", suffix=".tmp", dir=base_dir)
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(generated)
                    f.flush()
                    os.fsync(f.fileno())
                published = False
                try:
                    os.link(tmp_path, key_path)
                    published = True
                except FileExistsError:
                    pass
                except (AttributeError, NotImplementedError, OSError):
                    try:
                        fd2 = os.open(key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    except OSError:
                        fd2 = None
                    if fd2 is not None:
                        try:
                            with os.fdopen(fd2, "wb") as f2:
                                f2.write(generated)
                                f2.flush()
                                os.fsync(f2.fileno())
                        except BaseException:
                            try:
                                os.unlink(key_path)
                            except OSError:
                                pass
                            raise
                        published = True
                if published:
                    return generated
            finally:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

            for _ in range(40):
                data = _read_existing()
                if data:
                    return data
                _clean_stale_empty()
                time.sleep(0.02)
            if time.monotonic() >= deadline:
                raise RuntimeError("Encryption key file exists but could not be read")

    def encrypt_bytes(self, data: bytes) -> bytes:
        return self._fernet.encrypt(data)

    def decrypt_bytes(self, token: bytes) -> bytes:
        return self._fernet.decrypt(token)

    def encrypt_secret(self, plaintext: str) -> str:
        """Encrypt plaintext string, returning 'enc:<token>' (or '' if empty)."""
        if not plaintext:
            return ""
        encrypted = self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")
        return f"{_ENC_PREFIX}{encrypted}"

    def decrypt_secret(self, ciphertext: str) -> str:
        """Decrypt an 'enc:<token>' string cleanly (or return '' if empty)."""
        if not ciphertext:
            return ""
        if not ciphertext.startswith(_ENC_PREFIX):
            raise ValueError("Invalid encrypted secret format (missing 'enc:' prefix)")
        token = ciphertext[len(_ENC_PREFIX):].encode("ascii")
        try:
            return self._fernet.decrypt(token).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError("Failed to decrypt secret: invalid encryption key or corrupted data") from exc

    def sign_ticket(self, payload: Dict[str, Any], ttl_seconds: int = 900) -> str:
        """为短期下载凭证签发 HMAC 签名票据，自带过期时间 exp。"""
        data = dict(payload or {})
        data["exp"] = int(time.time()) + int(ttl_seconds)
        raw = json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
        b64 = base64.urlsafe_b64encode(zlib.compress(raw, 6)).rstrip(b"=").decode("ascii")
        sig = hmac.new(self._ticket_key, b64.encode("ascii"), hashlib.sha256).hexdigest()[:32]
        return f"{b64}.{sig}"

    def verify_ticket(self, ticket: str) -> Optional[Dict[str, Any]]:
        """校验下载票据签名与有效期，通过返回 payload 字典，否则返回 None。"""
        try:
            s = str(ticket or "")
            if "." not in s:
                return None
            b64, sig = s.rsplit(".", 1)
            expect = hmac.new(self._ticket_key, b64.encode("ascii"), hashlib.sha256).hexdigest()[:32]
            if not hmac.compare_digest(sig, expect):
                return None
            pad = "=" * (-len(b64) % 4)
            raw = zlib.decompress(base64.urlsafe_b64decode(b64 + pad))
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                return None
            if int(data.get("exp") or 0) < int(time.time()):
                return None
            return data
        except Exception:
            return None
