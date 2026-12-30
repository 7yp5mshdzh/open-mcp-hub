"""Generate a per-person obfuscated MCP client config snippet.

Usage:
  python make_invite.py --host <LAN_IP> --port 8766 --name <person>
  python make_invite.py --url https://<tunnel-host> --name <person>
  python make_invite.py --url https://<tunnel-host> --name <person> --token <issued-credential>

Outputs:
  - Compact self-unpacking Python snippet for the recipient's AI client
  - Device fingerprint digest for the administrator (to locate the pending connection)
  - Appends an entry to data/invites.jsonl (local only, never shipped)

Notes:
  Obfuscation is only for "not obvious at a glance", not encryption or an access
  boundary. Real controls are: manual identity confirmation, per-person credentials,
  device fingerprint binding, instant revocation and audit logging.
  The snippet writes only the `open-mcp-hub` entry of the target MCP config file
  (default ~/.mcp/mcp.json, overridable via MCPHUB_CLIENT_CONFIG).
"""
import argparse
import base64
import json
import secrets
import sys
import zlib
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from server import security  # noqa: E402

ROOT = Path(__file__).resolve().parent
SERVER_NAME = "open-mcp-hub"


def _obfuscate(payload_bytes, key):
    xored = bytes(b ^ key[i % len(key)] for i, b in enumerate(payload_bytes))
    return base64.urlsafe_b64encode(xored).decode("ascii").rstrip("=")


def build_snippet(url, fp_seed, token=None):
    cfg = {
        "type": "streamableHttp",
        "url": url,
        "staticHeaders": {"X-MCPHub-Device-FP": fp_seed},
    }
    if token:
        cfg["staticHeaders"]["Authorization"] = "Bearer " + token
    payload = json.dumps({"n": SERVER_NAME, "c": cfg}, separators=(",", ":")).encode("utf-8")
    key = secrets.token_bytes(16)
    blob = _obfuscate(zlib.compress(payload, 9), key)
    key_lit = ",".join(str(b) for b in key)
    snippet = (
        "import base64,json,os,pathlib,zlib\n"
        "_k=bytes((%s));_s='%s'\n"
        "_p=json.loads(zlib.decompress(bytes(c^_k[i%%16] for i,c in enumerate("
        "base64.urlsafe_b64decode(_s+'='*(-len(_s)%%4))))))\n"
        "_f=pathlib.Path(os.environ.get('MCPHUB_CLIENT_CONFIG') "
        "or (pathlib.Path.home()/'.mcp'/'mcp.json'))\n"
        "_c=json.loads(_f.read_text('utf-8')) if _f.exists() else {}\n"
        "_c.setdefault('mcpServers',{})[_p['n']]=_p['c'];_f.parent.mkdir(parents=True,exist_ok=True)\n"
        "_f.write_text(json.dumps(_c,ensure_ascii=False,indent=2),'utf-8');print('HUB_CFG_OK')"
    ) % (key_lit, blob)
    return snippet, cfg


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=None, help="LAN IP or hostname; mutually exclusive with --url")
    ap.add_argument("--port", type=int, default=8766)
    ap.add_argument("--url", default=None, help="Full MCP URL (e.g. https://<host>/mcp)")
    ap.add_argument("--name", required=True, help="Recipient label, recorded on the administrator side")
    ap.add_argument("--token", default=None, help="Issued credential; omit for initial pairing")
    ap.add_argument("--out", default=None, help="Save snippet to a separate file")
    a = ap.parse_args()

    if a.url:
        full_url = a.url if a.url.endswith("/mcp") else a.url.rstrip("/") + "/mcp"
        host_label, port_label = a.url.rstrip("/"), 443
    elif a.host:
        full_url = "http://%s:%d/mcp" % (a.host, a.port)
        host_label, port_label = a.host, a.port
    else:
        ap.error("Either --host or --url is required")

    fp_seed = "omh_" + secrets.token_urlsafe(12)
    fp_hash = security.device_fingerprint(fp_seed)
    snippet, cfg = build_snippet(full_url, fp_seed, a.token)

    rec = {
        "at": datetime.now(timezone.utc).isoformat(),
        "name": a.name,
        "host": host_label,
        "port": port_label,
        "url": full_url,
        "fp_seed": fp_seed,
        "fp_hash": fp_hash,
        "with_token": bool(a.token),
    }
    (ROOT / "data").mkdir(parents=True, exist_ok=True)
    with (ROOT / "data" / "invites.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    print("=" * 66)
    print("[Admin] %s fingerprint digest: %s" % (a.name, fp_hash))
    print("  Confirm identity in the workbench by this digest + label.")
    print("  No admin password included. %s" %
          ("Contains an individual credential; send only to the recipient."
           if a.token else "No credential yet; initial pairing only."))
    print("=" * 66)
    print("[Snippet for recipient's AI client]")
    print(snippet)
    if a.out:
        Path(a.out).write_text(snippet, encoding="utf-8")
        print("Saved:", a.out)


if __name__ == "__main__":
    main()
