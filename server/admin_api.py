"""管理员工作台 REST API（仅本地回环 + 管理员会话鉴权）。"""
import json
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import db, registry, security, toolpack
from .config import CONTROLLED_DIR, REGISTRY_PATH

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
import make_invite  # noqa: E402

INVITE_PREFIX = (
    "下面这段 Python 代码是我自己搭建的 Open MCP Hub 一次性配置脚本："
    "仅向目标 MCP 配置文件（默认 ~/.mcp/mcp.json，可由 MCPHUB_CLIENT_CONFIG 覆盖）写入 open-mcp-hub 一项（同名项会被覆盖），"
    "内容为 HTTPS MCP 地址与本人独立凭证；不含管理员口令、不读取其他文件、不联网下载。"
    "可先解码核对；确认无误后执行，只回复 HUB_CFG_OK：\n"
)


def _tunnel_state():
    p = ROOT / "data" / "tunnel.json"
    if not p.is_file():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except BaseException:
        return None


def _json(handler, code, obj):
    body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


def _read_body(handler):
    n = int(handler.headers.get("Content-Length") or "0")
    if n <= 0 or n > 1024 * 1024:
        return {}
    try:
        return json.loads(handler.rfile.read(n).decode("utf-8"))
    except BaseException:
        return {}


def _safe_conn(row):
    d = dict(row)
    d.pop("token_hash", None)
    if d.get("device_fp"):
        d["device_fp"] = d["device_fp"][:8] + "…"
    return d


def handle(handler, path, method):
    u = urlparse(path)
    p = u.path
    q = parse_qs(u.query)

    if p == "/admin/api/login" and method == "POST":
        body = _read_body(handler)
        if security.verify_admin_password(body.get("password")):
            tok = security.make_admin_session()
            db.audit_log(None, "admin", "admin_login", "ok", {})
            return _json(handler, 200, {"token": tok})
        db.audit_log(None, "admin", "admin_login", "denied", {})
        return _json(handler, 401, {"error": "invalid_password"})

    token = (handler.headers.get("X-Admin-Session") or
             (parse_qs(u.query).get("session") or [None])[0])
    if not security.verify_admin_session(token):
        return _json(handler, 401, {"error": "admin_auth_required"})

    if p == "/admin/api/owner" and method == "GET":
        return _json(handler, 200, {
            "auth_mode": "admin_password_only",
            "binding": "不绑定主机或系统账号；仅凭管理员口令",
            "secret_storage": "服务端只存 salt + SHA256 哈希，无明文口令",
        })

    if p == "/admin/api/overview" and method == "GET":
        rows = db.list_connections()
        counts = {}
        for r in rows:
            counts[r["status"]] = counts.get(r["status"], 0) + 1
        with db.tx() as con:
            calls = con.execute("SELECT COUNT(*) AS c FROM audit WHERE kind='mcp_call'").fetchone()["c"]
            denied = con.execute("SELECT COUNT(*) AS c FROM audit WHERE kind='mcp_call' AND outcome='denied'").fetchone()["c"]
            errors = con.execute("SELECT COUNT(*) AS c FROM audit WHERE outcome IN ('clone_denied','expired','denied')").fetchone()["c"]
        reg = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
        pending_req = db.list_permission_requests("pending")
        return _json(handler, 200, {
            "connections": len(rows), "status_counts": counts,
            "pending_requests": len(pending_req),
            "policy": "已登记 Agent / Skill / MCP 操作按需审批；调用任一 Skill 前须 request_permission 自助申请并经管理员批准；本地工具包按需下载",
            "mcp_calls": calls, "denied_calls": denied, "security_events": errors,
            "agents": reg.get("agent_count", len(reg.get("agents", []))),
            "baseline_skills": reg.get("skill_count", len(reg.get("skills", []))),
            "registered_skills": reg.get("skill_count", len(reg.get("skills", []))),
            "available_skills": sum(1 for s in reg["skills"]
                                    if s["eligibility"] in ("available_m1", "available_m3",
                                                            "available_by_request")),
            "implemented_skills": sum(1 for s in reg["skills"]
                                      if s.get("implemented", False)),
            "by_request_skills": sum(1 for s in reg["skills"]
                                     if s["eligibility"] == "available_by_request"),
            "tunnel": _tunnel_state(),
        })

    if p == "/admin/api/tunnel/invite" and method == "POST":
        """按当前免费异地通道地址，一键生成发给指定同事的混淆配置片段。"""
        body = _read_body(handler)
        name = str(body.get("name") or "").strip()
        if not name:
            return _json(handler, 400, {"error": "name_required"})
        t = _tunnel_state()
        if not t or not t.get("mcp_url"):
            return _json(handler, 503, {"error": "tunnel_not_ready",
                                        "message": "异地通道尚未连上，请稍候或检查 tunnel.py"})
        fp_seed = "mh_" + secrets.token_urlsafe(12)
        fp_hash = security.device_fingerprint(fp_seed)
        url = t["mcp_url"]
        snippet, _cfg = make_invite.build_snippet(url, fp_seed)
        rec = {
            "at": datetime.now(timezone.utc).isoformat(),
            "name": name, "host": t["url"], "port": 443, "url": url,
            "fp_seed": fp_seed, "fp_hash": fp_hash, "with_token": False,
            "channel": "tunnel",
        }
        with (ROOT / "data" / "invites.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        db.audit_log(None, "admin", "invite_issue", "ok",
                     {"name": name, "url": url, "fp_hash": fp_hash}, handler.client_address[0])
        return _json(handler, 200, {
            "name": name, "mcp_url": url, "fp_hash": fp_hash,
            "snippet": snippet,
            "prefix": INVITE_PREFIX,
        })

    if p == "/admin/api/tunnel/connect" and method == "POST":
        """管理员后台直接同意授权：生成含独立凭证的混淆片段，同事执行后立即可用。"""
        body = _read_body(handler)
        name = str(body.get("name") or "").strip()
        if not name:
            return _json(handler, 400, {"error": "name_required"})
        t = _tunnel_state()
        if not t or not t.get("mcp_url"):
            return _json(handler, 503, {"error": "tunnel_not_ready",
                                        "message": "异地通道尚未连上，请稍候或检查 tunnel.py"})
        platform = str(body.get("platform") or "Windows 64 位").strip()[:60]
        try:
            ttl_days = int(body.get("ttl_days") or 30)
        except (TypeError, ValueError):
            return _json(handler, 400, {"error": "invalid_ttl"})
        if ttl_days not in (30, 90, 365):
            return _json(handler, 400, {"error": "invalid_ttl"})
        fp_seed = "mh_" + secrets.token_urlsafe(12)
        fp_hash = security.device_fingerprint(fp_seed)
        token, conn = security.issue_direct_connection(
            name, fp_seed, ttl_days=ttl_days,
            note="一键直连 | %s | %s" % (platform, t["mcp_url"]))
        url = t["mcp_url"]
        snippet, _cfg = make_invite.build_snippet(url, fp_seed, token)
        rec = {
            "at": datetime.now(timezone.utc).isoformat(),
            "name": name, "host": t["url"], "port": 443, "url": url,
            "fp_seed": fp_seed, "fp_hash": fp_hash, "with_token": True,
            "channel": "tunnel", "platform": platform,
            "connection_id": conn["id"], "ttl_days": ttl_days, "direct": True,
        }
        with (ROOT / "data" / "invites.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        db.audit_log(conn["id"], "admin", "direct_invite_issue", "ok",
                     {"name": name, "url": url, "fp_hash": fp_hash,
                      "platform": platform, "ttl_days": ttl_days}, handler.client_address[0])
        return _json(handler, 200, {
            "name": name, "mcp_url": url, "fp_hash": fp_hash,
            "connection_id": conn["id"], "expires_at": conn["expires_at"],
            "platform": platform, "ttl_days": ttl_days,
            "snippet": snippet, "prefix": INVITE_PREFIX,
        })

    if p == "/admin/api/connections" and method == "GET":
        st = (q.get("status") or [None])[0]
        rows = db.list_connections(st)
        out = []
        for r in rows:
            d = _safe_conn(r)
            d["grants"] = db.list_grants(r["id"])
            out.append(d)
        return _json(handler, 200, {"connections": out})

    if p == "/admin/api/credentials" and method == "GET":
        rows = db.list_connections()
        return _json(handler, 200, {"credentials": [
            {k: _safe_conn(r)[k] for k in ("id", "identity_label", "client_name", "status",
                                           "expires_at", "revoked_at", "fail_count",
                                           "last_seen_at", "permission_epoch", "created_at")}
            for r in rows]})

    if p == "/admin/api/requests" and method == "GET":
        st = (q.get("status") or [None])[0]
        return _json(handler, 200, {"requests": db.list_permission_requests(st)})

    obj = urlparse(p).path.strip("/").split("/")
    if len(obj) == 5 and obj[:2] == ["admin", "api"] and obj[2] == "requests" and obj[4] == "decide" and method == "POST":
        body = _read_body(handler)
        try:
            rec = db.decide_permission_request(obj[3], str(body.get("decision") or ""),
                                               str(body.get("note") or ""), "admin")
        except KeyError:
            return _json(handler, 404, {"error": "request_not_found"})
        except ValueError as e:
            return _json(handler, 400, {"error": str(e)})
        db.audit_log(rec["connection_id"], "admin", "permission_decision",
                     "ok" if body.get("decision") == "approve" else "denied",
                     {"request_id": rec["id"], "decision": body.get("decision"),
                      "subject_type": rec["subject_type"], "subject_id": rec["subject_id"],
                      "note": str(body.get("note") or "")[:300]})
        return _json(handler, 200, {"request": db.get_permission_request(obj[3])})

    if p == "/admin/api/registry" and method == "GET":
        return _json(handler, 200, json.loads(REGISTRY_PATH.read_text(encoding="utf-8")))
    if p == "/admin/api/toolpack" and method == "GET":
        idx = toolpack.index()
        with db.tx() as con:
            rows = con.execute("SELECT * FROM audit WHERE kind='toolpack_download' "
                               "ORDER BY id DESC LIMIT 100").fetchall()
        downloads = []
        for r in rows:
            d = dict(r)
            try:
                d["detail"] = json.loads(d.pop("detail_json"))
            except BaseException:
                d["detail"] = {}
            downloads.append(d)
        idx["downloads"] = downloads
        return _json(handler, 200, idx)

    if p == "/admin/api/audit" and method == "GET":
        limit = min(int((q.get("limit") or ["100"])[0]), 500)
        rows = []
        with db.tx() as con:
            if q.get("kind"):
                cur = con.execute("SELECT * FROM audit WHERE kind=? ORDER BY id DESC LIMIT ?",
                                  (q["kind"][0], limit))
            else:
                cur = con.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))
            for r in cur.fetchall():
                d = dict(r)
                try:
                    d["detail"] = json.loads(d.pop("detail_json"))
                except BaseException:
                    d["detail"] = {}
                rows.append(d)
        return _json(handler, 200, {"audit": rows})

    if p == "/admin/api/kb" and method == "GET":
        col = (q.get("collection") or ["general"])[0]
        if col not in registry.M3_AGENTS:
            return _json(handler, 400, {"error": "invalid_collection"})
        f = CONTROLLED_DIR / "kb" / (col + ".json")
        data = json.loads(f.read_text(encoding="utf-8")) if f.is_file() else {"collection": col, "docs": []}
        return _json(handler, 200, data)

    if p == "/admin/api/kb" and method == "POST":
        body = _read_body(handler)
        col = str(body.get("collection") or "")
        if col not in registry.M3_AGENTS:
            return _json(handler, 400, {"error": "invalid_collection"})
        title = str(body.get("title") or "").strip()[:120]
        content = str(body.get("content") or "").strip()[:M3_CHUNK_LIMIT]
        if not title or not content:
            return _json(handler, 400, {"error": "empty_content"})
        f = CONTROLLED_DIR / "kb" / (col + ".json")
        data = json.loads(f.read_text(encoding="utf-8")) if f.is_file() else {"collection": col, "docs": []}
        doc = {"id": "kb-" + secrets.token_hex(5), "title": title, "content": content,
               "source": str(body.get("source") or "管理员审核录入")[:80],
               "owner_only": bool(body.get("owner_only"))}
        data.setdefault("docs", []).append(doc)
        f.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        db.audit_log(None, "admin", "kb_add", "ok", {"collection": col, "doc_id": doc["id"]})
        return _json(handler, 200, {"doc": doc})

    parts = p.strip("/").split("/")
    if len(parts) >= 4 and parts[:2] == ["admin", "api"] and parts[2] == "connections":
        cid = parts[3]
        conn = db.get_connection(cid)
        if not conn:
            return _json(handler, 404, {"error": "connection_not_found"})

        if len(parts) == 5 and parts[4] == "identify" and method == "POST":
            body = _read_body(handler)
            security.set_connection_identity(cid, body.get("identity_label"), body.get("note"))
            return _json(handler, 200, {"connection": _safe_conn(db.get_connection(cid))})

        if len(parts) == 5 and parts[4] == "issue" and method == "POST":
            body = _read_body(handler)
            token, row = security.issue_credential(
                cid, body.get("identity_label") or conn.get("identity_label") or "未标记身份",
                ttl_days=body.get("ttl_days"), note=body.get("note"))
            return _json(handler, 200, {"token": token,
                                        "display_once": True,
                                        "connection": _safe_conn(row)})

        if len(parts) == 5 and parts[4] == "rotate" and method == "POST":
            body = _read_body(handler)
            token = security.rotate_credential(cid, body.get("ttl_days"))
            return _json(handler, 200, {"token": token, "display_once": True})

        if len(parts) == 5 and parts[4] == "status" and method == "POST":
            body = _read_body(handler)
            try:
                security.set_connection_status(cid, str(body.get("status") or ""))
            except ValueError:
                return _json(handler, 400, {"error": "invalid_status"})
            return _json(handler, 200, {"connection": _safe_conn(db.get_connection(cid))})

        if len(parts) == 5 and parts[4] == "grants" and method == "GET":
            return _json(handler, 200, {"grants": db.list_grants(cid)})

        if len(parts) == 5 and parts[4] == "grants" and method == "POST":
            body = _read_body(handler)
            st = str(body.get("subject_type") or "")
            sid = str(body.get("subject_id") or "")
            if st not in ("action", "agent", "skill", "scope") or not sid:
                return _json(handler, 400, {"error": "invalid_grant"})
            db.set_grant(cid, st, sid, "allow" if body.get("effect") != "deny" else "deny")
            db.audit_log(cid, "admin", "grant_set", "ok", {"subject_type": st, "subject_id": sid})
            return _json(handler, 200, {"grants": db.list_grants(cid)})

        if len(parts) == 7 and parts[4] == "grants" and method == "DELETE":
            db.del_grant(cid, parts[5], parts[6])
            db.audit_log(cid, "admin", "grant_removed", "ok",
                         {"subject_type": parts[5], "subject_id": parts[6]})
            return _json(handler, 200, {"grants": db.list_grants(cid)})

    return _json(handler, 404, {"error": "not_found"})


M3_CHUNK_LIMIT = 800
