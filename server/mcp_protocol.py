"""MCP JSON-RPC 2.0 协议分发（stdio 与 Streamable HTTP 共用）。

协议版本：2025-03-26 / 2024-11-05 兼容；仅暴露 tools 能力。
每次 initialize 完成连接识别与凭证校验，后续请求沿用同一连接上下文。
"""
import json

from . import gateway, security

PROTOCOL_VERSION = "2025-03-26"
SERVER_INFO = {"name": "open-mcp-hub", "version": "1.0.0"}


class Session:
    def __init__(self, token=None, device_fp=None, client_name="MCP Client",
                 client_version="", remote_addr=None):
        self.token = token
        self.device_fp = device_fp
        self.client_name = client_name
        self.client_version = client_version
        self.remote_addr = remote_addr
        self.conn = None
        self.auth_error = None

    def resolve(self):
        self.conn, self.auth_error = security.register_or_verify_client(
            self.token, self.device_fp, self.client_name, self.client_version,
            self.remote_addr)
        return self.conn, self.auth_error


def dispatch(msg, session):
    """处理单条 JSON-RPC 消息，返回可序列化响应 dict 或 None（通知）。"""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return {"jsonrpc": "2.0", "id": None,
                "error": {"code": -32600, "message": "Invalid Request"}}
    method = msg.get("method")
    rid = msg.get("id")
    params = msg.get("params") or {}

    if method == "notifications/initialized" or method == "notifications/cancelled":
        return None

    if method == "initialize":
        ci = params.get("clientInfo") or {}
        session.client_name = str(ci.get("name") or session.client_name)[:80]
        session.client_version = str(ci.get("version") or session.client_version)[:40]
        conn, err = session.resolve()
        client_ver = str(params.get("protocolVersion") or PROTOCOL_VERSION)
        result = {
            "protocolVersion": client_ver if client_ver in ("2025-03-26", "2024-11-05", "2025-06-18")
                               else PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": SERVER_INFO,
            "instructions": ("Open MCP Hub：身份由管理员人工确认，未授权连接仅可查询配对状态；"
                             "核心提示词、脚本、知识库原件与密钥留在受控端。"),
        }
        if err:
            result["authHint"] = err
        return {"jsonrpc": "2.0", "id": rid, "result": result}

    if method == "ping":
        return {"jsonrpc": "2.0", "id": rid, "result": {}}

    # 业务方法先做实时鉴权，不使用缓存授权
    conn, err = session.resolve()
    if err:
        if rid is None:
            return None
        return {"jsonrpc": "2.0", "id": rid,
                "error": {"code": -32001, "message": "unauthorized", "data": {"reason": err}}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": gateway.tools_list(conn)}}

    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") or {}
        res = gateway.handle_tool(name, args, conn, session.remote_addr)
        return {"jsonrpc": "2.0", "id": rid, "result": res}

    if rid is None:
        return None
    return {"jsonrpc": "2.0", "id": rid,
            "error": {"code": -32601, "message": "Method not found"}}
