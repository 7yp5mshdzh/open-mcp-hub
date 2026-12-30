"""MCP 网关：实时权限校验、9 个用户侧工具、M1/M3 执行、任务与交付物、审计。

统一错误口径：不存在/未授权/disabled 均返回 workflow_unavailable，不泄露内部路径、提示词与密钥。
"""
import html
import io
import json
import re
import secrets
import zipfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import db, registry, toolpack
from .config import (CONTROLLED_DIR, M3_MAX_CHUNKS, M3_MAX_CHUNK_CHARS,
                     M3_MAX_RESPONSE_CHARS, M3_RATE_PER_MIN, REGISTRY_PATH)

UNAVAILABLE = "workflow_unavailable"

_M3_COLLECTION = registry.M3_COLLECTIONS
_M3_AGENT = registry.M3_AGENTS


def _reg():
    return json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))


def _sample():
    return json.loads((CONTROLLED_DIR / "data" / "sample.json").read_text(encoding="utf-8"))


def _kb(collection):
    p = CONTROLLED_DIR / "kb" / (collection + ".json")
    if not p.is_file():
        return {"collection": collection, "docs": []}
    return json.loads(p.read_text(encoding="utf-8"))


def has_grant(grants, subject_type, subject_id):
    """显式 deny 优先于一切 allow（含通配符），其余按具体项 / 通配符 allow 判定。"""
    if grants.get((subject_type, subject_id)) == "deny":
        return False
    if grants.get((subject_type, "*")) == "deny":
        return False
    if grants.get((subject_type, subject_id)) == "allow":
        return True
    if grants.get((subject_type, "*")) == "allow":
        return True
    return False


def _effective_list(reg, grants, kind):
    """返回当前凭证实际可用的 ID 列表（展开通配符并扣除显式 deny）。"""
    if kind == "agent":
        all_ids = [a["id"] for a in reg["agents"]]
    elif kind == "skill":
        all_ids = [s["workflow_id"] for s in reg["skills"]]
    else:
        all_ids = sorted(registry.USER_TOOLS)
    return [x for x in all_ids if has_grant(grants, kind, x)]


def deny(action, conn, remote_addr, detail=None):
    db.audit_log(conn["id"] if conn else None,
                 (conn or {}).get("identity_label") or "client",
                 "mcp_call", "denied",
                 {"action": action, **(detail or {})}, remote_addr)
    return {"isError": True, "content": [{"type": "text", "text": UNAVAILABLE}]}


def deny_with_code(action, conn, remote_addr, code, detail=None):
    """返回可操作的拒绝码与申请提示（不泄露路径/凭据/提示词）。"""
    db.audit_log(conn["id"] if conn else None,
                 (conn or {}).get("identity_label") or "client",
                 "mcp_call", "denied",
                 {"action": action, "code": code, **(detail or {})}, remote_addr)
    return {"isError": True, "content": [
        {"type": "text", "text": code},
        {"type": "text", "text": json.dumps(detail or {}, ensure_ascii=False)},
    ]}


def ok(data):
    return {"isError": False, "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}]}


def _task_row(tid, conn_id):
    with db.tx() as con:
        row = con.execute("SELECT * FROM tasks WHERE id=? AND connection_id=?", (tid, conn_id)).fetchone()
        return dict(row) if row else None


def _new_task(conn_id, wf, agent_id, skill_name, params, result, art_name=None, art_content=None,
              art_mime="text/plain", idem=None):
    ts = db.now()
    tid = "task_" + secrets.token_hex(8)
    with db.tx() as con:
        if idem:
            old = con.execute(
                "SELECT * FROM tasks WHERE connection_id=? AND idempotency_key=?",
                (conn_id, idem)).fetchone()
            if old:
                return dict(old)
        con.execute(
            "INSERT INTO tasks(id,connection_id,workflow_id,agent_id,skill_name,status,params_json,"
            "result_json,idempotency_key,created_at,updated_at) VALUES(?,?,?,?,?,'succeeded',?,?,?,?,?)",
            (tid, conn_id, wf, agent_id, skill_name,
             json.dumps(params, ensure_ascii=False), json.dumps(result, ensure_ascii=False),
             idem, ts, ts))
        if art_name:
            con.execute(
                "INSERT INTO artifacts(task_id,connection_id,name,content,mime,created_at) "
                "VALUES(?,?,?,?,?,?)",
                (tid, conn_id, art_name, art_content, art_mime, ts))
    return {"id": tid, "status": "succeeded", "workflow_id": wf,
            "result": result, "artifact": art_name}


def _m3_kb_ask(conn, grants, agent_id, question):
    if agent_id not in _M3_COLLECTION:
        return None, "invalid_agent"
    if not has_grant(grants, "agent", agent_id):
        return None, "agent_not_authorized"
    # 限速（蓝图 §5.2，仅统计成功检索）
    since = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat()
    with db.tx() as con:
        cnt = con.execute(
            "SELECT COUNT(*) AS c FROM audit WHERE connection_id=? AND kind='m3_ask' "
            "AND outcome='ok' AND ts>=?", (conn["id"], since)).fetchone()["c"]
    if cnt >= M3_RATE_PER_MIN:
        return None, "rate_limited"

    collection = _M3_COLLECTION[agent_id]
    docs = _kb(collection).get("docs", [])
    q = str(question or "").strip()[:400]
    if not q:
        return None, "empty_question"
    terms = set()
    # 中文按 2-gram，英文按词，保证无需外部分词库即可做确定性检索
    for part in re.findall(r"[\u4e00-\u9fff]+|[A-Za-z0-9_]+", q):
        if re.match(r"^[\u4e00-\u9fff]+$", part):
            terms.update(part[i:i + 2] for i in range(len(part) - 1))
            if len(part) == 1:
                terms.add(part)
        else:
            terms.add(part.lower())
    scored = []
    for d in docs:
        if d.get("owner_only"):
            if not has_grant(grants, "scope", "owner:" + collection):
                continue  # 非 owner 命中 owner-only 直接拒绝，不做脱敏替代
        text = (d.get("title", "") + " " + d.get("content", "")).lower()
        score = sum(2 if t in d.get("title", "").lower() else 0 for t in terms)
        score += sum(1 for t in terms if t in text)
        if score > 0:
            scored.append((score, d))
    scored.sort(key=lambda x: -x[0])
    chunks = []
    total = 0
    for _, d in scored[:M3_MAX_CHUNKS]:
        content = str(d.get("content", ""))[:M3_MAX_CHUNK_CHARS]
        if total + len(content) > M3_MAX_RESPONSE_CHARS:
            break
        chunks.append({"id": d.get("id"), "title": d.get("title"),
                       "source": d.get("source"), "excerpt": content})
        total += len(content)
    db.audit_log(conn["id"], conn.get("identity_label") or "client", "m3_ask", "ok",
                 {"agent_id": agent_id, "collection": collection, "chunks": len(chunks)})
    return {"collection": collection, "answer_basis": "excerpts_only",
            "note": "客户端模型组织的答案不是服务端事实记录，请据片段与出处人工核验",
            "chunks": chunks}, None


def _m1_handler(wf, params):
    sample = _sample()
    if wf == "demo.record.lookup":
        key = str(params.get("record_id") or params.get("reference") or "").strip().upper()
        rows = sample["records"]
        if key:
            rows = [r for r in rows if key in (str(r["record_id"]).upper(),
                                                str(r.get("reference", "")).upper())]
        return {"rows": rows, "readonly": True}, None, None, None

    if wf == "demo.inventory.summary":
        rows = sample["inventory"]
        total_qty = sum(r["quantity"] for r in rows)
        return {"rows": rows, "total_quantity": total_qty,
                "basis": "sample_inventory"}, None, None, None

    if wf == "demo.report.generate":
        title = str(params.get("title") or "Sample Report")[:120]
        lines = ["# %s" % title, "Generated at (UTC): %s" % db.now(),
                 "| Site | Orders | Units |", "|---|---:|---:|"]
        for r in sample["orders"]:
            lines.append("| %s | %d | %d |" % (r["site"], r["orders"], r["units"]))
        body = "\n".join(lines) + "\n"
        return {"report": body, "generated_only": True,
                "send_executed": False}, "sample_report.md", body, "text/markdown"

    if wf == "common.docx.generate":
        title = str(params.get("title") or "Open MCP Hub 交付文档")[:120]
        body = str(params.get("content") or "由受控端确定性生成。")[:4000]
        paras = "".join("<w:p><w:r><w:t>%s</w:t></w:r></w:p>" % html.escape(line)
                        for line in ([title] + body.splitlines()))
        doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
               '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
               '<w:body>%s</w:body></w:document>' % paras)
        ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
              '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
              '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
              '<Default Extension="xml" ContentType="application/xml"/>'
              '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
              '</Types>')
        rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
                '</Relationships>')
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("[Content_Types].xml", ct)
            z.writestr("_rels/.rels", rels)
            z.writestr("word/document.xml", doc)
        raw = bio.getvalue()
        return {"filename": "hub_delivery.docx", "bytes": len(raw),
                "encoding": "base64", "generated_only": True}, "hub_delivery.docx", \
            base64_b64(raw), "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

    if wf == "common.xlsx.generate":
        title = str(params.get("title") or "Open MCP Hub 交付表格")[:120]
        rows = params.get("rows") or [["项目", "值"], ["说明", title]]
        def esc(v):
            s = str(v)
            return "<c t=\"inlineStr\"><is><t>%s</t></is></c>" % html.escape(s) if not isinstance(v, (int, float)) \
                else "<c><v>%s</v></c>" % v
        sheet_rows = []
        for i, row in enumerate(rows[:200], 1):
            cells = "".join(esc(v) for v in row[:20])
            sheet_rows.append('<row r="%d">%s</row>' % (i, cells))
        sheet = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                 '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                 '<sheetData>%s</sheetData></worksheet>' % "".join(sheet_rows))
        ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
              '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
              '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
              '<Default Extension="xml" ContentType="application/xml"/>'
              '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
              '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
              '</Types>')
        wb = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
              '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
              'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
              '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>')
        rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
                '</Relationships>')
        wbrels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                  '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                  '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
                  '</Relationships>')
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("[Content_Types].xml", ct)
            z.writestr("_rels/.rels", rels)
            z.writestr("xl/workbook.xml", wb)
            z.writestr("xl/_rels/workbook.xml.rels", wbrels)
            z.writestr("xl/worksheets/sheet1.xml", sheet)
        raw = bio.getvalue()
        return {"filename": "hub_delivery.xlsx", "bytes": len(raw),
                "encoding": "base64", "generated_only": True}, "hub_delivery.xlsx", \
            base64_b64(raw), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

    if wf == "common.markdown.convert":
        text = str(params.get("content") or "# 标题\n正文")[:8000]
        plain = re.sub(r"[#*`>\-\[\]()]", "", text)
        return {"text": plain, "generated_only": True}, "converted.txt", plain, "text/plain"
    return None, None, None, None


def base64_b64(raw):
    import base64
    return base64.b64encode(raw).decode("ascii")


def tools_list(conn):
    """按授权动态开放工具：pending 仅 who_am_i/pair_status；authorized 按 action grant 过滤。"""
    reg = _reg()
    out = []
    if not conn or conn["status"] != "authorized":
        return [t for t in reg["mcp_tools"] if t["name"] in ("who_am_i", "pair_status")]
    grants = db.get_grant_set(conn["id"])
    for t in reg["mcp_tools"]:
        name = t["name"]
        if name in ("who_am_i", "pair_status"):
            continue
        if has_grant(grants, "action", name):
            out.append({"name": name, "description": t["description"],
                        "inputSchema": _schema(name)})
    return [{"name": "who_am_i", "description": "返回当前连接身份与授权状态",
             "inputSchema": {"type": "object", "properties": {}}},
            {"name": "pair_status", "description": "查询待授权配对状态",
             "inputSchema": {"type": "object", "properties": {}}}] + out


def _schema(name):
    schemas = {
        "list_agents": {},
        "list_workflows": {"agent_id": {"type": "string"}},
        "run_workflow": {"workflow_id": {"type": "string"},
                         "params": {"type": "object"},
                         "idempotency_key": {"type": "string"}},
        "get_task": {"task_id": {"type": "string"}},
        "cancel_task": {"task_id": {"type": "string"}},
        "list_artifacts": {"task_id": {"type": "string"}},
        "fetch_artifact": {"task_id": {"type": "string"}, "name": {"type": "string"}},
        "kb_ask": {"agent_id": {"type": "string"}, "question": {"type": "string"}},
        "request_permission": {"subject_type": {"type": "string", "enum": ["agent", "skill", "action", "scope"]},
                               "subject_id": {"type": "string"},
                               "reason": {"type": "string"}},
    }
    return {"type": "object", "properties": schemas.get(name, {}),
            "required": ["workflow_id"] if name == "run_workflow" else
                        ["agent_id", "question"] if name == "kb_ask" else
                        ["subject_type", "subject_id"] if name == "request_permission" else []}


def handle_tool(name, arguments, conn, remote_addr=None):
    args = arguments or {}
    if name == "who_am_i":
        grants = db.get_grant_set(conn["id"]) if conn else {}
        if conn and conn["status"] == "authorized":
            reg = _reg()
            eff = {
                "actions": _effective_list(reg, grants, "action"),
                "agents": _effective_list(reg, grants, "agent"),
                "skills": _effective_list(reg, grants, "skill"),
            }
            pending = [r for r in db.list_permission_requests("pending")
                       if r["connection_id"] == conn["id"]]
        else:
            eff = {"actions": [], "agents": [], "skills": []}
            pending = []
        return ok({
            "connection_id": conn["id"] if conn else None,
            "status": conn["status"] if conn else "unpaired",
            "identity_label": conn.get("identity_label") if conn else None,
            "permission_epoch": conn.get("permission_epoch") if conn else 0,
            "permission_policy": "open_agents_skills_actions_scope_by_request",
            "effective_access": eff,
            "pending_requests": [{"id": r["id"], "subject_type": r["subject_type"],
                                  "subject_id": r["subject_id"], "status": r["status"]}
                                 for r in pending],
            "how_to_request": "调用 request_permission 申请额外权限，由管理员在管理工作台审批后生效",
            "identity_note": "身份由管理员在管理工作台人工确认，不依据 IP 或客户端显示名称自动认定",
        })

    if name == "pair_status":
        if not conn or conn["status"] != "pending":
            return deny(name, conn, remote_addr)
        return ok({"connection_id": conn["id"], "status": "pending",
                   "message": "等待管理员在管理工作台确认使用者身份并签发独立凭证；当前不可调用业务工具"})

    if not conn or conn["status"] != "authorized":
        return deny(name, conn, remote_addr, {"reason": "not_authorized"})

    grants = db.get_grant_set(conn["id"])
    if not has_grant(grants, "action", name):
        return deny(name, conn, remote_addr, {"reason": "action_not_granted"})
    if name not in registry.USER_TOOLS:
        return deny(name, conn, remote_addr, {"reason": "unknown_tool"})

    reg = _reg()
    skills = reg["skills"]
    by_wf = {s["workflow_id"]: s for s in skills}

    if name == "list_agents":
        visible = [a for a in reg["agents"] if has_grant(grants, "agent", a["id"])]
        return ok({"agents": visible})

    if name == "list_workflows":
        aid = args.get("agent_id")
        if aid and not has_grant(grants, "agent", aid):
            return deny(name, conn, remote_addr, {"reason": "agent_not_granted"})
        rows = [{"workflow_id": s["workflow_id"], "agent_id": s["agent_id"],
                 "skill_name": s["skill_name"], "mode": s["mode"],
                 "eligibility": s["eligibility"], "reason": s["reason"],
                 "implemented": s.get("implemented", s["eligibility"] in registry.IMPLEMENTED_ELIGIBILITIES),
                 "requires_permission": True,
                 "required_tools": s.get("required_tools", []),
                 "ready": s["eligibility"] in registry.OPEN_ELIGIBILITIES,
                 "permission_granted": grants.get(("skill", s["workflow_id"])) == "allow"}
                for s in skills
                if (not aid or s["agent_id"] == aid)
                and has_grant(grants, "skill", s["workflow_id"])
                and has_grant(grants, "agent", s["agent_id"])]
        return ok({"workflows": rows})

    if name == "run_workflow":
        wf = str(args.get("workflow_id") or "").strip()
        s = by_wf.get(wf)
        if not s or s["eligibility"] not in registry.OPEN_ELIGIBILITIES:
            return deny(name, conn, remote_addr, {"reason": "workflow_unavailable"})
        if not has_grant(grants, "agent", s["agent_id"]) or not has_grant(grants, "skill", wf):
            return deny(name, conn, remote_addr, {"reason": "workflow_not_granted"})
        if grants.get(("skill", wf)) != "allow":
            return deny_with_code(name, conn, remote_addr, "permission_required", {
                "reason": "permission_required", "workflow_id": wf,
                "required_tools": s.get("required_tools", []),
                "how_to_request": "request_permission(subject_type='skill', subject_id='%s', reason='...')" % wf,
                "message": "该能力已开放登记，调用前请自助申请权限，由管理员审批后即时生效",
            })
        params = args.get("params") or {}
        if not isinstance(params, dict):
            return deny(name, conn, remote_addr, {"reason": "bad_params"})
        # 拒绝客户端试图指定路径、凭据、身份或风险等级
        forbidden = {"path", "file", "filename", "skill", "cmd", "command", "username",
                     "api_key", "secret", "token", "risk_level", "collection"}
        if forbidden.intersection(str(k).lower() for k in params):
            return deny(name, conn, remote_addr, {"reason": "forbidden_param"})
        if s["mode"] == "M3":
            res, err = _m3_kb_ask(conn, grants, s["agent_id"], params.get("question"))
            if err:
                return deny(name, conn, remote_addr, {"reason": err})
            task = _new_task(conn["id"], wf, s["agent_id"], s["skill_name"],
                             params, res, idem=args.get("idempotency_key"))
            db.audit_log(conn["id"], conn.get("identity_label") or "client", "mcp_call", "ok",
                         {"action": name, "workflow_id": wf, "task_id": task["id"]}, remote_addr)
            return ok(task)
        res, art_name, art_content, art_mime = _m1_handler(wf, params)
        if res is None:
            return deny_with_code(name, conn, remote_addr, "handler_unavailable", {
                "reason": "handler_unavailable", "workflow_id": wf,
                "required_tools": s.get("required_tools", []),
                "message": "该能力已开放并获授权，但受控端尚无对应确定性实现，不返回伪造结果",
            })
        task = _new_task(conn["id"], wf, s["agent_id"], s["skill_name"], params, res,
                         art_name, art_content, art_mime, idem=args.get("idempotency_key"))
        db.audit_log(conn["id"], conn.get("identity_label") or "client", "mcp_call", "ok",
                     {"action": name, "workflow_id": wf, "task_id": task["id"]}, remote_addr)
        return ok(task)

    if name == "get_task":
        t = _task_row(str(args.get("task_id") or ""), conn["id"])
        if not t:
            return deny(name, conn, remote_addr, {"reason": "not_found"})
        return ok({"id": t["id"], "status": t["status"], "workflow_id": t["workflow_id"],
                   "result": json.loads(t["result_json"] or "{}"), "error": t["error"],
                   "commit_permission": "n/a_sync_deterministic"})

    if name == "cancel_task":
        t = _task_row(str(args.get("task_id") or ""), conn["id"])
        if not t:
            return deny(name, conn, remote_addr, {"reason": "not_found"})
        if t["status"] in ("succeeded", "failed", "cancelled"):
            return ok({"task_id": t["id"], "status": t["status"], "result": "cancel_too_late"})
        with db.tx() as con:
            con.execute("UPDATE tasks SET status='cancelled',updated_at=? WHERE id=?",
                        (db.now(), t["id"]))
        return ok({"task_id": t["id"], "status": "cancelled"})

    if name in ("list_artifacts", "fetch_artifact"):
        t = _task_row(str(args.get("task_id") or ""), conn["id"])
        if not t:
            return deny(name, conn, remote_addr, {"reason": "not_found"})
        with db.tx() as con:
            rows = con.execute("SELECT name,mime,created_at FROM artifacts WHERE task_id=? AND connection_id=?",
                               (t["id"], conn["id"])).fetchall()
        names = [dict(r) for r in rows]
        if name == "list_artifacts":
            return ok({"task_id": t["id"], "artifacts": names})
        target = str(args.get("name") or "")
        if target not in {r["name"] for r in names}:
            return deny(name, conn, remote_addr, {"reason": "artifact_not_found"})
        with db.tx() as con:
            row = con.execute("SELECT * FROM artifacts WHERE task_id=? AND connection_id=? AND name=?",
                              (t["id"], conn["id"], target)).fetchone()
        return ok({"task_id": t["id"], "name": row["name"], "mime": row["mime"],
                   "content": row["content"]})

    if name == "kb_ask":
        res, err = _m3_kb_ask(conn, grants, str(args.get("agent_id") or ""), args.get("question"))
        if err:
            return deny(name, conn, remote_addr, {"reason": err})
        db.audit_log(conn["id"], conn.get("identity_label") or "client", "mcp_call", "ok",
                     {"action": name, "agent_id": args.get("agent_id")}, remote_addr)
        return ok(res)

    if name == "request_permission":
        st = str(args.get("subject_type") or "").strip()
        sid = str(args.get("subject_id") or "").strip()[:120]
        reason = str(args.get("reason") or "").strip()[:300]
        if st not in ("agent", "skill", "action", "scope") or not sid:
            return deny(name, conn, remote_addr, {"reason": "invalid_request"})
        if st == "agent" and sid not in {a["id"] for a in reg["agents"]}:
            return deny(name, conn, remote_addr, {"reason": "unknown_agent"})
        if st == "skill" and sid not in by_wf:
            return deny(name, conn, remote_addr, {"reason": "unknown_skill"})
        if st == "action" and sid not in registry.USER_TOOLS:
            return deny(name, conn, remote_addr, {"reason": "unknown_action"})
        if st == "scope" and not re.match(r"^[A-Za-z0-9_.:-]{1,80}$", sid):
            return deny(name, conn, remote_addr, {"reason": "invalid_scope"})
        try:
            rec, created = db.add_permission_request(conn["id"], st, sid, reason)
        except ValueError:
            return deny(name, conn, remote_addr, {"reason": "too_many_pending_requests"})
        db.audit_log(conn["id"], conn.get("identity_label") or "client", "permission_request",
                     "pending" if created else "duplicate",
                     {"request_id": rec["id"], "subject_type": st, "subject_id": sid,
                      "reason": reason}, remote_addr)
        return ok({"request_id": rec["id"], "status": rec["status"],
                   "subject_type": st, "subject_id": sid,
                   "created": created,
                   "message": "已提交管理员审批；可在 who_am_i 查看待审请求，审批通过后即时生效"})

    if name == "list_tool_packages":
        db.audit_log(conn["id"], conn.get("identity_label") or "client", "toolpack_list", "ok",
                     {}, remote_addr)
        return ok(toolpack.index(remote_addr=remote_addr))

    if name == "fetch_tool_package":
        pkg = str(args.get("package") or "").strip()
        info = toolpack.package_info(pkg, remote_addr=remote_addr)
        if not info:
            return deny_with_code(name, conn, remote_addr, "package_not_found",
                                  {"reason": "package_not_found", "package": pkg})
        db.audit_log(conn["id"], conn.get("identity_label") or "client", "toolpack_download_info", "ok",
                     {"package": pkg}, remote_addr)
        return ok(info)

    return deny(name, conn, remote_addr, {"reason": "unknown_tool"})
