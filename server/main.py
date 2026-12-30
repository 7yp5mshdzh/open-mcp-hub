"""Open MCP Hub 本地 HTTP 服务入口。

- 仅绑定 127.0.0.1，不开放公网。
- /mcp：MCP Streamable HTTP 端点（凭 MCPHUB_CLIENT_TOKEN + X-MCPHub-Device-FP）
- /admin/：管理员图形工作台
- /admin/api/*：管理工作台 REST API
"""
import ipaddress
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from server import admin_api, db, owner, registry, security, toolpack
from server.config import (ADMIN_UI_DIR, HOST, MCP_HOST, MCP_PORT, PORT,
                           REGISTRY_PATH, load_or_create_admin_secret)
from server.mcp_protocol import Session, dispatch


class HubHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    ALLOW_ADMIN = True
    ALLOW_MCP = True

    def log_message(self, fmt, *args):
        sys.stderr.write("[hub] " + (fmt % args) + "\n")

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _mcp(self):
        n = int(self.headers.get("Content-Length") or "0")
        if n <= 0 or n > 2 * 1024 * 1024:
            return self._send(400, json.dumps({"error": "bad_request"}))
        try:
            msg = json.loads(self.rfile.read(n).decode("utf-8"))
        except BaseException:
            return self._send(400, json.dumps({"error": "parse_error"}))
        auth = self.headers.get("Authorization") or ""
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else None
        session = Session(
            token=token,
            device_fp=self.headers.get("X-MCPHub-Device-FP"),
            client_name=self.headers.get("X-MCPHub-Client-Name") or "MCP Client-http",
            client_version=self.headers.get("X-MCPHub-Client-Version") or "",
            remote_addr=self.client_address[0],
        )
        # 批量 JSON-RPC 或单条
        items = msg if isinstance(msg, list) else [msg]
        responses = []
        for item in items:
            try:
                r = dispatch(item, session)
            except BaseException as e:
                sys.stderr.write("[hub] dispatch_error: %s\n" % type(e).__name__)
                rid = item.get("id") if isinstance(item, dict) else None
                r = {"jsonrpc": "2.0", "id": rid,
                     "error": {"code": -32603, "message": "Internal error"}}
            if r is not None:
                responses.append(r)
        body = json.dumps(responses[0] if len(responses) == 1 else responses,
                          ensure_ascii=False) if responses else ""
        self._send(200, body, "application/json; charset=utf-8",
                   {"Mcp-Session-Id": "local-%s" % session.conn["id"] if session.conn else "local-unpaired"})

    def _static_admin(self, path):
        rel = path[len("/admin"):].lstrip("/") or "index.html"
        if rel != "index.html":
            return self._send(404, "Not Found", "text/plain; charset=utf-8")
        f = ADMIN_UI_DIR / "index.html"
        if not f.is_file():
            return self._send(404, "Admin UI missing", "text/plain; charset=utf-8")
        return self._send(200, f.read_bytes(), "text/html; charset=utf-8")

    def _tools(self, filename):
        """已授权客户端按需下载本地工具安装包（需凭证 + 设备指纹，仅内网私网）。"""
        auth = self.headers.get("Authorization") or ""
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else None
        session = Session(token=token, device_fp=self.headers.get("X-MCPHub-Device-FP"),
                          client_name=self.headers.get("X-MCPHub-Client-Name") or "MCP Client",
                          remote_addr=self.client_address[0])
        conn, err = session.resolve()
        if err or not conn or conn["status"] != "authorized":
            return self._send(401, json.dumps({"error": "toolpack_auth_required", "reason": err}))
        if not filename:
            return self._send(200, json.dumps(toolpack.index(), ensure_ascii=False))
        f = toolpack.resolve_file(filename)
        if not f:
            return self._send(404, json.dumps({"error": "package_not_found"}))
        sha = toolpack.sha256_file(f)
        db.audit_log(conn["id"], conn.get("identity_label") or "client", "toolpack_download", "ok",
                     {"file": filename, "sha256": sha}, self.client_address[0])
        return self._send(200, f.read_bytes(), "application/zip",
                          {"Content-Disposition": 'attachment; filename="%s"' % filename,
                           "X-Content-SHA256": sha})

    def do_GET(self):
        p = self.path.split("?", 1)[0]
        if p == "/tools" or p.startswith("/tools/"):
            return self._tools(p[len("/tools/"):] if p.startswith("/tools/") else "")
        if p.startswith("/admin"):
            if not self.ALLOW_ADMIN:
                return self._send(403, "Admin workbench is localhost only", "text/plain; charset=utf-8")
            if p.startswith("/admin/api/"):
                return admin_api.handle(self, self.path, "GET")
            if p == "/admin" or p.startswith("/admin/"):
                return self._static_admin(p)
        if p in ("/", "/health"):
            return self._send(200, json.dumps({
                "status": "ok", "admin_bind": HOST,
                "mcp_bind": MCP_HOST, "mcp_port": MCP_PORT,
                "endpoints": ["/mcp", "/tools", "/admin/"] if self.ALLOW_ADMIN else ["/mcp", "/tools"]}))
        return self._send(404, "Not Found", "text/plain; charset=utf-8")

    def do_POST(self):
        p = self.path.split("?", 1)[0]
        if p == "/mcp":
            if not self.ALLOW_MCP:
                return self._send(403, json.dumps({"error": "mcp_disabled"}))
            return self._mcp()
        if p.startswith("/admin/api/"):
            if not self.ALLOW_ADMIN:
                return self._send(403, json.dumps({"error": "admin_local_only"}))
            return admin_api.handle(self, self.path, "POST")
        return self._send(404, "Not Found", "text/plain; charset=utf-8")

    def do_DELETE(self):
        p = self.path.split("?", 1)[0]
        if p.startswith("/admin/api/"):
            if not self.ALLOW_ADMIN:
                return self._send(403, json.dumps({"error": "admin_local_only"}))
            return admin_api.handle(self, self.path, "DELETE")
        return self._send(404, "Not Found", "text/plain; charset=utf-8")


class IntranetMcpHandler(HubHandler):
    """内网 MCP 专用监听：绝不对内网暴露管理工作台，且仅响应私网来源。"""
    ALLOW_ADMIN = False
    ALLOW_MCP = True

    def _private_ok(self):
        try:
            ip = ipaddress.ip_address(self.client_address[0])
            return ip.is_private or ip.is_loopback
        except ValueError:
            return False

    def do_GET(self):
        if not self._private_ok():
            return self._send(403, json.dumps({"error": "intranet_only"}))
        return super().do_GET()

    def do_POST(self):
        if not self._private_ok():
            return self._send(403, json.dumps({"error": "intranet_only"}))
        return super().do_POST()


def main():
    from server.config import ensure_dirs
    ensure_dirs()
    db.init_db()
    first_password = load_or_create_admin_secret()
    if not REGISTRY_PATH.is_file():
        registry.save_registry(REGISTRY_PATH, registry.build_registry(
            os.environ.get("MCPHUB_SKILLS_ROOT")))
    srv = ThreadingHTTPServer((HOST, PORT), HubHandler)
    print("=" * 64)
    print("Open MCP Hub started")
    print("Workbench:  http://%s:%d/admin/  (localhost only)" % (HOST, PORT))
    print("Local MCP:  http://%s:%d/mcp" % (HOST, PORT))
    if first_password:
        print("INITIAL ADMIN PASSWORD (shown once, save it now): %s" % first_password)
    print("Rotate password: python -m server.owner --rotate")
    servers = [srv]
    if MCP_HOST not in ("127.0.0.1", "localhost"):
        intranet = ThreadingHTTPServer((MCP_HOST, MCP_PORT), IntranetMcpHandler)
        threading.Thread(target=intranet.serve_forever, daemon=True).start()
        servers.append(intranet)
        print("Intranet MCP: http://%s:%d/mcp  (/mcp only, no admin UI)" % (MCP_HOST, MCP_PORT))
    print("=" * 64)
    sys.stdout.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        for s in servers:
            s.server_close()


if __name__ == "__main__":
    main()
