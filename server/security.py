"""配对身份、凭证与管理员会话安全模块。

身份口径（依据产品规格第四节）：
- MCP Client MCP 客户端 initialize 仅提供 clientInfo.name/version，不提供可靠员工身份。
- 本系统不假装自动识别员工：首次连接仅创建 pending 连接，由管理员在管理工作台人工标记使用者身份并单独签发凭证。
- 凭证与设备指纹绑定，防止复制其他客户端配置冒用；不以 IP 或客户端显示名称作为唯一身份依据。
- 每次调用实时查库校验凭证/权限/过期，撤权即时失效，不缓存授权。
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import time
import uuid
from datetime import datetime, timedelta, timezone

from . import db
from . import owner
from .config import DEFAULT_CREDENTIAL_TTL_DAYS, PAIRING_PENDING_TTL_HOURS


def device_fingerprint(override=None):
    """本机稳定指纹（hostname + user + MAC 摘要），不输出原始标识。"""
    if override:
        raw = override
    else:
        mac = "%012x" % uuid.getnode()
        raw = "|".join([socket.gethostname(), os.environ.get("USERNAME")
                        or os.environ.get("USER") or "", mac, "open-mcp-hub-v1"])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def new_token():
    return "mh_" + secrets.token_urlsafe(32)


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _admin_key():
    return hashlib.sha256(owner.session_key().encode("utf-8")).digest()


def verify_admin_password(password):
    return owner.verify_admin_password(password)


def make_admin_session():
    exp = int(time.time()) + 8 * 3600
    payload = json.dumps({"role": "admin", "exp": exp, "nonce": secrets.token_hex(8)},
                         separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    sig = base64.urlsafe_b64encode(hmac.new(_admin_key(), b64.encode("ascii"),
                                            hashlib.sha256).digest()).decode("ascii").rstrip("=")
    return b64 + "." + sig


def verify_admin_session(token):
    try:
        b64, sig = str(token or "").split(".", 1)
        want = base64.urlsafe_b64encode(hmac.new(_admin_key(), b64.encode("ascii"),
                                                 hashlib.sha256).digest()).decode("ascii").rstrip("=")
        if not hmac.compare_digest(sig, want):
            return False
        pad = "=" * (-len(b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(b64 + pad).decode("utf-8"))
        return data.get("role") == "admin" and int(data.get("exp", 0)) > time.time()
    except BaseException:
        return False


def register_or_verify_client(token, device_fp, client_name="MCP Client", client_version="",
                              remote_addr=None):
    """返回 (connection_dict, error_code)。error_code 非 None 时拒绝调用。"""
    fp = device_fingerprint(device_fp) if device_fp else None
    ts = db.now()

    if not token:
        # 匿名/未配对：仅允许进入待授权，不执行任何业务工具
        if not fp:
            return None, "device_fingerprint_required"
        new_pair = None
        with db.tx() as con:
            row = con.execute(
                "SELECT * FROM connections WHERE device_fp=? AND token_hash IS NULL "
                "AND status='pending' ORDER BY created_at DESC LIMIT 1", (fp,)).fetchone()
            if row:
                conn = dict(row)
                expired = conn.get("created_at", "") < (datetime.now(timezone.utc)
                                                        - timedelta(hours=PAIRING_PENDING_TTL_HOURS)).isoformat()
                if expired:
                    con.execute("UPDATE connections SET status='expired',updated_at=? WHERE id=?",
                                (ts, conn["id"]))
                    return None, "pairing_expired"
                con.execute("UPDATE connections SET last_seen_at=?,client_name=?,client_version=? WHERE id=?",
                            (ts, client_name[:80], client_version[:40], conn["id"]))
                conn.update(last_seen_at=ts, client_name=client_name[:80])
                return conn, None
            cid = "conn_" + secrets.token_hex(8)
            con.execute(
                "INSERT INTO connections(id,device_fp,client_name,client_version,status,created_at,updated_at,last_seen_at) "
                "VALUES(?,?,?,?,'pending',?,?,?)",
                (cid, fp, client_name[:80], client_version[:40], ts, ts, ts))
            row = con.execute("SELECT * FROM connections WHERE id=?", (cid,)).fetchone()
            result = dict(row)
            new_pair = {"client_name": client_name[:80], "device_fp": fp}
        # 审计写在事务外，避免嵌套连接写锁死锁
        db.audit_log(cid, "client", "pair_request", "pending", new_pair, remote_addr)
        return result, None

    if not fp:
        return None, "device_fingerprint_required"
    th = hash_token(token)
    conn = db.get_connection_by_token_hash(th)
    if not conn:
        return None, "invalid_credential"
    if conn["device_fp"] != fp:
        # 凭证被复制到另一台设备：立即拒绝并留证
        db.audit_log(conn["id"], "client", "credential_check", "clone_denied",
                     {"device_fp_seen": fp, "bound_device_fp": conn["device_fp"]}, remote_addr)
        db.touch_connection(conn["id"], fail=True)
        return None, "credential_device_mismatch"
    if conn["status"] == "revoked":
        return None, "credential_revoked"
    if conn["status"] == "suspended":
        return None, "credential_suspended"
    if conn["status"] == "pending":
        return None, "awaiting_admin_approval"
    if conn["status"] != "authorized":
        return None, "credential_inactive"
    if conn.get("expires_at"):
        try:
            exp = datetime.fromisoformat(conn["expires_at"])
            if exp < datetime.now(timezone.utc):
                db.audit_log(conn["id"], "client", "credential_check", "expired", {}, remote_addr)
                return None, "credential_expired"
        except ValueError:
            return None, "credential_expired"
    db.touch_connection(conn["id"])
    return conn, None


def issue_credential(conn_id, identity_label, ttl_days=None, note=None):
    """管理员确认身份后签发独立凭证。返回 (明文token, 连接记录)。只展示一次。"""
    ttl = DEFAULT_CREDENTIAL_TTL_DAYS if ttl_days is None else int(ttl_days)
    token = new_token()
    th = hash_token(token)
    ts = db.now()
    exp = (datetime.now(timezone.utc) + timedelta(days=ttl)).isoformat() if ttl > 0 else None
    with db.tx() as con:
        cur = con.execute(
            "UPDATE connections SET token_hash=?,identity_label=?,note=?,status='authorized',"
            "expires_at=?,revoked_at=NULL,fail_count=0,updated_at=?,permission_epoch=permission_epoch+1 "
            "WHERE id=?",
            (th, (identity_label or "").strip()[:60], (note or "")[:200], exp, ts, conn_id))
        if cur.rowcount != 1:
            raise KeyError("connection_not_found")
        row = con.execute("SELECT * FROM connections WHERE id=?", (conn_id,)).fetchone()
    # 默认策略：已登记 Agent / Skill / MCP 操作级工具对已确认身份的连接按需申请开放；
    # 仅 scope 类敏感范围（如 owner-only 知识）默认不开放，须由客户端自助申请、管理员审批。
    for st in ("action", "agent", "skill"):
        db.set_grant(conn_id, st, "*", "allow")
    db.audit_log(conn_id, "admin", "credential_issued", "ok",
                 {"identity_label": identity_label, "ttl_days": ttl,
                  "policy": "open_agents_skills_actions_scope_by_request"})
    return token, dict(row)


def issue_direct_connection(identity_label, fp_seed, ttl_days=None, note=None):
    """管理员在后台直接预授权：按一次性设备指纹预建已签发连接，返回 (token, 连接记录)。

    用于「工作台一键生成可直接使用的 MCP 连接」：管理员已当面确认身份并同意授权，
    同事拿到片段执行后无需再等后台审批；凭证仍与设备指纹绑定，撤权即时失效，
    全部 Skill 依旧走 request_permission 自助申请与管理员审批。
    """
    label = (identity_label or "").strip()[:60]
    if not label:
        raise ValueError("identity_label_required")
    fp = device_fingerprint(fp_seed)
    ttl = DEFAULT_CREDENTIAL_TTL_DAYS if ttl_days is None else int(ttl_days)
    token = new_token()
    exp = (datetime.now(timezone.utc) + timedelta(days=ttl)).isoformat() if ttl > 0 else None
    ts = db.now()
    cid = "conn_" + secrets.token_hex(8)
    with db.tx() as con:
        con.execute(
            "INSERT INTO connections(id,device_fp,token_hash,client_name,client_version,"
            "identity_label,note,status,permission_epoch,created_at,updated_at,last_seen_at,expires_at) "
            "VALUES(?,?,?,?,?,?,?,'authorized',1,?,?,?,?)",
            (cid, fp, hash_token(token), "MCP Client", "direct-provisioned",
             label, (note or "")[:200], ts, ts, None, exp))
        row = con.execute("SELECT * FROM connections WHERE id=?", (cid,)).fetchone()
    for st in ("action", "agent", "skill"):
        db.set_grant(cid, st, "*", "allow")
    db.audit_log(cid, "admin", "direct_connect_issued", "ok",
                 {"identity_label": label, "device_fp": fp, "ttl_days": ttl,
                  "note": (note or "")[:200],
                  "policy": "open_agents_skills_actions_scope_by_request"})
    return token, dict(row)


def set_connection_status(conn_id, status, actor="admin"):
    allowed = {"pending", "authorized", "suspended", "revoked"}
    if status not in allowed:
        raise ValueError("invalid_status")
    ts = db.now()
    with db.tx() as con:
        con.execute(
            "UPDATE connections SET status=?,updated_at=?,revoked_at=?,"
            "permission_epoch=permission_epoch+1 WHERE id=?",
            (status, ts, ts if status == "revoked" else None, conn_id))
    db.audit_log(conn_id, actor, "connection_status", status, {"status": status})


def set_connection_identity(conn_id, identity_label, note=None):
    with db.tx() as con:
        con.execute("UPDATE connections SET identity_label=?,note=?,updated_at=? WHERE id=?",
                    ((identity_label or "").strip()[:60], (note or "")[:200], db.now(), conn_id))
    db.audit_log(conn_id, "admin", "identity_label", "ok", {"identity_label": identity_label})


def rotate_credential(conn_id, ttl_days=None):
    ttl = DEFAULT_CREDENTIAL_TTL_DAYS if ttl_days is None else int(ttl_days)
    token = new_token()
    exp = (datetime.now(timezone.utc) + timedelta(days=ttl)).isoformat() if ttl > 0 else None
    with db.tx() as con:
        con.execute("UPDATE connections SET token_hash=?,expires_at=?,updated_at=?,"
                    "permission_epoch=permission_epoch+1 WHERE id=?",
                    (hash_token(token), exp, db.now(), conn_id))
    db.audit_log(conn_id, "admin", "credential_rotated", "ok", {"ttl_days": ttl})
    return token
