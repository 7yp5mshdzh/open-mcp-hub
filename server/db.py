"""SQLite 持久化层：连接、凭证、授权、任务、交付物、审计、知识库索引。

采用 WAL + synchronous=FULL（依据蓝图 A20 口径），每次鉴权实时查库，不缓存授权。
"""
import json
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone

from .config import DB_PATH, ensure_dirs


def now():
    return datetime.now(timezone.utc).isoformat()


def connect():
    ensure_dirs()
    con = sqlite3.connect(str(DB_PATH), timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=FULL")
    con.execute("PRAGMA foreign_keys=ON")
    return con


@contextmanager
def tx():
    con = connect()
    try:
        yield con
        con.commit()
    except BaseException:
        con.rollback()
        raise
    finally:
        con.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS connections (
    id TEXT PRIMARY KEY,
    token_hash TEXT UNIQUE,
    device_fp TEXT NOT NULL,
    client_name TEXT NOT NULL,
    client_version TEXT,
    identity_label TEXT,
    note TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    permission_epoch INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_seen_at TEXT,
    expires_at TEXT,
    revoked_at TEXT,
    fail_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_conn_device ON connections(device_fp);
CREATE INDEX IF NOT EXISTS idx_conn_status ON connections(status);

CREATE TABLE IF NOT EXISTS grants (
    connection_id TEXT NOT NULL,
    subject_type TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    effect TEXT NOT NULL DEFAULT 'allow',
    created_at TEXT NOT NULL,
    PRIMARY KEY (connection_id, subject_type, subject_id),
    FOREIGN KEY(connection_id) REFERENCES connections(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    connection_id TEXT,
    actor TEXT,
    kind TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    remote_addr TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
CREATE INDEX IF NOT EXISTS idx_audit_conn ON audit(connection_id);

CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    connection_id TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    agent_id TEXT,
    skill_name TEXT,
    status TEXT NOT NULL,
    params_json TEXT NOT NULL,
    result_json TEXT,
    error TEXT,
    idempotency_key TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_conn ON tasks(connection_id);

CREATE TABLE IF NOT EXISTS artifacts (
    task_id TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    name TEXT NOT NULL,
    content TEXT NOT NULL,
    mime TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (task_id, name)
);

CREATE TABLE IF NOT EXISTS permission_requests (
    id TEXT PRIMARY KEY,
    connection_id TEXT NOT NULL,
    subject_type TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    decided_at TEXT,
    decided_by TEXT,
    decision_note TEXT,
    FOREIGN KEY(connection_id) REFERENCES connections(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_req_status ON permission_requests(status);
CREATE INDEX IF NOT EXISTS idx_req_conn ON permission_requests(connection_id);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def init_db():
    with tx() as con:
        con.executescript(SCHEMA)
        con.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('global_epoch','1')")
        con.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('schema_version','1')")
        # 默认全开放策略迁移：为既有已授权连接补齐通配 allow，保留任何显式 deny
        for r in con.execute("SELECT id FROM connections WHERE status='authorized'").fetchall():
            for st in ("action", "agent", "skill"):
                con.execute(
                    "INSERT OR IGNORE INTO grants(connection_id,subject_type,subject_id,effect,created_at) "
                    "VALUES(?,?,?,'allow',?)", (r["id"], st, "*", now()))


def audit_log(connection_id, actor, kind, outcome, detail=None, remote_addr=None):
    with tx() as con:
        con.execute(
            "INSERT INTO audit(ts,connection_id,actor,kind,outcome,detail_json,remote_addr) "
            "VALUES(?,?,?,?,?,?,?)",
            (now(), connection_id, actor, kind, outcome,
             json.dumps(detail or {}, ensure_ascii=False), remote_addr))

def get_connection_by_token_hash(token_hash):
    with tx() as con:
        row = con.execute("SELECT * FROM connections WHERE token_hash=?", (token_hash,)).fetchone()
        return dict(row) if row else None


def get_connection(conn_id):
    with tx() as con:
        row = con.execute("SELECT * FROM connections WHERE id=?", (conn_id,)).fetchone()
        return dict(row) if row else None


def list_connections(status=None):
    with tx() as con:
        if status:
            rows = con.execute("SELECT * FROM connections WHERE status=? ORDER BY created_at DESC", (status,)).fetchall()
        else:
            rows = con.execute("SELECT * FROM connections ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]


def list_grants(conn_id):
    with tx() as con:
        rows = con.execute("SELECT * FROM grants WHERE connection_id=? ORDER BY subject_type,subject_id",
                           (conn_id,)).fetchall()
        return [dict(r) for r in rows]


def get_grant_set(conn_id):
    with tx() as con:
        rows = con.execute("SELECT subject_type,subject_id,effect FROM grants WHERE connection_id=?",
                           (conn_id,)).fetchall()
        return {(r["subject_type"], r["subject_id"]): r["effect"] for r in rows}


def set_grant(conn_id, subject_type, subject_id, effect="allow"):
    with tx() as con:
        con.execute(
            "INSERT INTO grants(connection_id,subject_type,subject_id,effect,created_at) "
            "VALUES(?,?,?,?,?) ON CONFLICT(connection_id,subject_type,subject_id) "
            "DO UPDATE SET effect=excluded.effect,created_at=excluded.created_at",
            (conn_id, subject_type, subject_id, effect, now()))
        con.execute("UPDATE connections SET permission_epoch=permission_epoch+1,updated_at=? WHERE id=?",
                    (now(), conn_id))


def del_grant(conn_id, subject_type, subject_id):
    with tx() as con:
        con.execute("DELETE FROM grants WHERE connection_id=? AND subject_type=? AND subject_id=?",
                    (conn_id, subject_type, subject_id))
        con.execute("UPDATE connections SET permission_epoch=permission_epoch+1,updated_at=? WHERE id=?",
                    (now(), conn_id))


def touch_connection(conn_id, fail=False):
    with tx() as con:
        if fail:
            con.execute("UPDATE connections SET last_seen_at=?,fail_count=fail_count+1 WHERE id=?",
                        (now(), conn_id))
        else:
            con.execute("UPDATE connections SET last_seen_at=? WHERE id=?", (now(), conn_id))


def bump_epoch():
    with tx() as con:
        con.execute("UPDATE meta SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='global_epoch'")
        row = con.execute("SELECT value FROM meta WHERE key='global_epoch'").fetchone()
        return int(row["value"])


def add_permission_request(conn_id, subject_type, subject_id, reason):
    """客户端自助申请权限；重复 pending 申请直接返回已有记录。"""
    import secrets as _secrets
    with tx() as con:
        row = con.execute(
            "SELECT * FROM permission_requests WHERE connection_id=? AND subject_type=? "
            "AND subject_id=? AND status='pending'", (conn_id, subject_type, subject_id)).fetchone()
        if row:
            return dict(row), False
        cnt = con.execute(
            "SELECT COUNT(*) AS c FROM permission_requests WHERE connection_id=? AND status='pending'",
            (conn_id,)).fetchone()["c"]
        if cnt >= 30:
            raise ValueError("too_many_pending_requests")
        rid = "req_" + _secrets.token_hex(6)
        ts = now()
        con.execute(
            "INSERT INTO permission_requests(id,connection_id,subject_type,subject_id,reason,status,created_at) "
            "VALUES(?,?,?,?,?,'pending',?)",
            (rid, conn_id, subject_type, subject_id, reason[:300], ts))
        row = con.execute("SELECT * FROM permission_requests WHERE id=?", (rid,)).fetchone()
        return dict(row), True


def list_permission_requests(status=None):
    with tx() as con:
        if status:
            rows = con.execute(
                "SELECT r.*,c.identity_label,c.client_name FROM permission_requests r "
                "LEFT JOIN connections c ON c.id=r.connection_id WHERE r.status=? "
                "ORDER BY r.created_at DESC", (status,)).fetchall()
        else:
            rows = con.execute(
                "SELECT r.*,c.identity_label,c.client_name FROM permission_requests r "
                "LEFT JOIN connections c ON c.id=r.connection_id ORDER BY r.created_at DESC").fetchall()
        return [dict(r) for r in rows]


def get_permission_request(rid):
    with tx() as con:
        row = con.execute("SELECT * FROM permission_requests WHERE id=?", (rid,)).fetchone()
        return dict(row) if row else None


def decide_permission_request(rid, decision, note="", actor="admin"):
    """审批自助申请：approve 授予 allow；deny 显式拒绝；reject 仅驳回不写 grant。"""
    if decision not in ("approve", "deny", "reject"):
        raise ValueError("invalid_decision")
    ts = now()
    with tx() as con:
        row = con.execute("SELECT * FROM permission_requests WHERE id=?", (rid,)).fetchone()
        if not row:
            raise KeyError("request_not_found")
        if row["status"] != "pending":
            raise ValueError("already_decided")
        status = {"approve": "approved", "deny": "denied", "reject": "rejected"}[decision]
        con.execute(
            "UPDATE permission_requests SET status=?,decided_at=?,decided_by=?,decision_note=? WHERE id=?",
            (status, ts, actor, note[:300], rid))
        if decision in ("approve", "deny"):
            con.execute(
                "INSERT INTO grants(connection_id,subject_type,subject_id,effect,created_at) "
                "VALUES(?,?,?,?,?) ON CONFLICT(connection_id,subject_type,subject_id) "
                "DO UPDATE SET effect=excluded.effect,created_at=excluded.created_at",
                (row["connection_id"], row["subject_type"], row["subject_id"],
                 "allow" if decision == "approve" else "deny", ts))
            con.execute("UPDATE connections SET permission_epoch=permission_epoch+1,updated_at=? WHERE id=?",
                        (ts, row["connection_id"]))
        return dict(row)

