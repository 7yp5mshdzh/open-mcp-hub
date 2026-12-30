"""Zero-dependency end-to-end smoke test for Open MCP Hub.

Starts an isolated instance in a temporary data directory, then exercises
admin login, direct connection issuance, permission-on-request, workflow
execution, knowledge excerpt limits and audit logging.
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def req(url, body=None, headers=None, method=None, timeout=10):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    h = dict(headers or {})
    if data is not None:
        h["Content-Type"] = "application/json"
    r = urllib.request.Request(url, data=data, method=method or ("POST" if data else "GET"), headers=h)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8") or b"{}")


def rpc(base, token, fp, name, args=None, rid=1):
    return req(base + "/mcp",
               {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                "params": {"name": name, "arguments": args or {}}},
               {"Authorization": "Bearer " + token, "X-MCPHub-Device-FP": fp,
                "Accept": "application/json, text/event-stream"})


def content(d):
    assert "result" in d, "RPC error: %s" % d
    return json.loads(d["result"]["content"][0]["text"])


def deny_code(d):
    assert "result" in d, "RPC error: %s" % d
    return d["result"]["content"][0]["text"]


def main():
    port = free_port()
    base = "http://127.0.0.1:%d" % port
    with tempfile.TemporaryDirectory(prefix="open-mcp-hub-smoke-") as td:
        os.environ["MCPHUB_DATA_DIR"] = td
        os.environ["MCPHUB_PORT"] = str(port)
        env = dict(os.environ)
        proc = subprocess.Popen([sys.executable, "-u", "server/main.py"], cwd=str(ROOT),
                                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, encoding="utf-8", errors="replace")
        try:
            password = None
            t0 = time.time()
            while time.time() - t0 < 15:
                line = proc.stdout.readline()
                if not line:
                    break
                m = re.search(r"INITIAL ADMIN PASSWORD.*:\s*(\S+)", line)
                if m:
                    password = m.group(1)
                    break
            assert password, "server did not print initial admin password"
            for _ in range(30):
                try:
                    st, _ = req(base + "/health")
                    if st == 200:
                        break
                except Exception:
                    time.sleep(0.2)

            # 1. Admin login & overview
            st, d = req(base + "/admin/api/login", {"password": password})
            assert st == 200 and d.get("token"), (st, d)
            adm = {"X-Admin-Session": d["token"]}
            st, ov = req(base + "/admin/api/overview", headers=adm)
            assert st == 200 and ov["by_request_skills"] > 0, ov
            print("1. admin login + overview OK (by_request=%s, implemented=%s)"
                  % (ov["by_request_skills"], ov["implemented_skills"]))

            # 2. Direct connection issuance (same path as workbench button)
            import make_invite
            from server import security
            fp_seed = "mh_smoke_test_device"
            token, conn = security.issue_direct_connection("Smoke Client", fp_seed, ttl_days=30)
            fp = fp_seed  # client sends the seed; server stores its fingerprint hash
            snippet, cfg = make_invite.build_snippet("http://127.0.0.1:%d/mcp" % port, fp_seed, token)
            assert "zlib.decompress" in snippet and cfg["url"].endswith("/mcp")
            st, d = rpc(base, token, fp, "who_am_i")
            assert st == 200 and content(d)["status"] == "authorized", d
            print("2. direct connection + invite snippet OK (conn=%s)" % conn["id"])

            # 3. Permission on request
            st, d = rpc(base, token, fp, "run_workflow", {"workflow_id": "demo.record.lookup"})
            assert deny_code(d) == "permission_required", d
            st, d = rpc(base, token, fp, "request_permission",
                        {"subject_type": "skill", "subject_id": "demo.record.lookup",
                         "reason": "smoke test"})
            assert st == 200 and content(d).get("status") == "pending", d
            st, d = req(base + "/admin/api/requests?status=pending", headers=adm)
            rid = d["requests"][0]["id"]
            st, d = req(base + "/admin/api/requests/%s/decide" % rid,
                        {"decision": "approve", "note": "smoke"}, adm)
            assert st == 200, d
            st, d = rpc(base, token, fp, "run_workflow", {"workflow_id": "demo.record.lookup"})
            assert st == 200 and content(d).get("status") == "succeeded", d
            print("3. request_permission -> approve -> run_workflow OK")

            # 4. Honest degradation for unimplemented workflow
            st, d = rpc(base, token, fp, "request_permission",
                        {"subject_type": "skill", "subject_id": "demo.external.sync",
                         "reason": "smoke test"})
            st, d = req(base + "/admin/api/requests?status=pending", headers=adm)
            req(base + "/admin/api/requests/%s/decide" % d["requests"][0]["id"],
                {"decision": "approve"}, adm)
            st, d = rpc(base, token, fp, "run_workflow", {"workflow_id": "demo.external.sync"})
            assert deny_code(d) == "handler_unavailable", d
            print("4. handler_unavailable (no fabricated result) OK")

            # 5. Knowledge excerpt + audit
            st, d = rpc(base, token, fp, "kb_ask", {"agent_id": "C", "question": "MCP"})
            assert st == 200, d
            st, d = req(base + "/admin/api/audit", headers=adm)
            assert st == 200 and len(d.get("audit", d.get("rows", []))) > 0, d
            print("5. kb_ask + audit OK")

            # 6. Revoke invalidates credential immediately
            st, d = req(base + "/admin/api/connections/%s/status" % conn["id"],
                        {"status": "revoked"}, adm)
            assert st == 200, d
            st, d = rpc(base, token, fp, "who_am_i")
            assert d.get("error", {}).get("data", {}).get("reason") == "credential_revoked", d
            print("6. revoke takes effect immediately OK")

            # 7. Admin UI not exposed on intranet-only handler
            from server.main import IntranetMcpHandler
            assert IntranetMcpHandler.ALLOW_ADMIN is False
            print("7. admin isolation flag OK")
            print("\nALL SMOKE TESTS PASSED")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    main()
