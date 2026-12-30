"""管理员口令管理（按「口令持有者」隔离，不绑定主机或系统账号）。

口径：
- 电脑与系统账号均可能非本人所有，因此不做 SID/DPAPI/机器指纹绑定。
- 服务端只保存 salt + SHA256(口令) 与独立 session_key，不保存明文口令。
- 只有持有管理员口令的人能登录图形工作台；口令轮换后旧口令与旧会话立即失效。
- 口令不得转发给他人；不承诺防御管理员级或宿主机控制者。
"""
import hashlib
import hmac
import json
import secrets

from .config import ADMIN_AUTH_PATH, DATA_DIR


def _write_auth(secret):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    salt = secrets.token_hex(16)
    pw_hash = hashlib.sha256((salt + ":" + secret).encode("utf-8")).hexdigest()
    data = {"salt": salt, "pw_hash": pw_hash,
            "session_key": secrets.token_urlsafe(32)}
    ADMIN_AUTH_PATH.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    try:
        import os
        os.chmod(ADMIN_AUTH_PATH, 0o600)
    except Exception:
        pass
    for legacy in ("admin_secret.txt", "admin_key.blob", "admin_owner.blob"):
        p = DATA_DIR / legacy
        if p.exists():
            p.unlink()


def _load_auth():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not ADMIN_AUTH_PATH.exists():
        return None
    try:
        return json.loads(ADMIN_AUTH_PATH.read_text(encoding="utf-8"))
    except BaseException:
        return None


def load_or_rotate_admin_secret(rotate=False):
    """首次运行或轮换时生成新口令并仅返回一次；平时不返回明文。"""
    auth = _load_auth()
    if auth and not rotate:
        return None
    secret = secrets.token_urlsafe(18)
    _write_auth(secret)
    return secret


def verify_admin_password(password):
    auth = _load_auth()
    if not auth or not isinstance(password, str) or not password:
        return False
    calc = hashlib.sha256((auth["salt"] + ":" + password).encode("utf-8")).hexdigest()
    return hmac.compare_digest(calc, auth["pw_hash"])


def session_key():
    auth = _load_auth()
    return auth["session_key"] if auth else ""


if __name__ == "__main__":
    import sys
    if "--rotate" in sys.argv:
        print(load_or_rotate_admin_secret(rotate=True))
    else:
        print("auth_initialized=%s" % bool(_load_auth()))
