"""Generic stdio MCP entry point.

Example mcp.json (omit MCPHUB_CLIENT_TOKEN on first connection to enter pairing):
{
  "mcpServers": {
    "open-mcp-hub": {
      "type": "stdio",
      "command": "python",
      "args": ["<HUB_DIR>/server/mcp_stdio.py"],
      "env": { "MCPHUB_CLIENT_TOKEN": "<issued by admin>" }
    }
  }
}
"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from server import db, security
from server.mcp_protocol import Session, dispatch


def main():
    db.init_db()
    session = Session(
        token=os.environ.get("MCPHUB_CLIENT_TOKEN") or None,
        device_fp=os.environ.get("MCPHUB_DEVICE_FP") or security.device_fingerprint(),
        client_name="MCP Client-stdio",
        remote_addr="stdio",
    )
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            resp = {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32700, "message": "Parse error"}}
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue
        try:
            resp = dispatch(msg, session)
        except BaseException as e:
            sys.stderr.write("hub_stdio_error: %s\n" % type(e).__name__)
            sys.stderr.flush()
            rid = msg.get("id") if isinstance(msg, dict) else None
            resp = {"jsonrpc": "2.0", "id": rid,
                    "error": {"code": -32603, "message": "Internal error"}}
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
