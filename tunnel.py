"""Optional free outbound-only tunnel for remote collaborators (reverse SSH).

Only forwards the intranet MCP port (default 127.0.0.1:8766) to an HTTPS endpoint:
  - The admin workbench (127.0.0.1:8765) is never forwarded.
  - The MCP listener itself blocks /admin and requires fingerprint + credential for /tools and /mcp.
  - Application-level controls remain: device fingerprint, per-person credential,
    admin approval and instant revocation.

Default provider is serveo.net (free, no account required). The process stays
resident and reconnects automatically, writing the current public URL to
data/tunnel.json. Free-tier domains may change on reconnect; issue fresh snippets
when the URL changes, or register a fixed subdomain via MCPHUB_TUNNEL_SUB.

Environment:
  MCPHUB_MCP_HOST      Intranet bind host of the Hub (default 127.0.0.1)
  MCPHUB_MCP_PORT      Intranet MCP port (default 8766)
  MCPHUB_TUNNEL_SUB    Optional fixed subdomain (requires a registered SSH key)
  MCPHUB_TUNNEL_KEY    Path to SSH key (default data/serveo_key)
  MCPHUB_SSH_BIN       Explicit path to an ssh client
  MCPHUB_TUNNEL_HOST   SSH tunnel host (default serveo.net)

Run in an attached console/terminal. On Windows, launching via pythonw (no console)
can make the system OpenSSH client exit immediately with rc=5.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
STATE = DATA / "tunnel.json"
URL_RE = re.compile(r"https://[a-z0-9-]+\.(?:serveousercontent\.com|app\.lhr\.life)")
SUBDOMAIN = os.environ.get("MCPHUB_TUNNEL_SUB") or ""
TUNNEL_HOST = os.environ.get("MCPHUB_TUNNEL_HOST") or "serveo.net"
KEY_PATH = Path(os.environ.get("MCPHUB_TUNNEL_KEY") or str(DATA / "serveo_key"))


def target_from_env():
    host = os.environ.get("MCPHUB_MCP_HOST") or "127.0.0.1"
    port = os.environ.get("MCPHUB_MCP_PORT") or "8766"
    return host, int(port)


def write_state(url, target, pid):
    DATA.mkdir(parents=True, exist_ok=True)
    rec = {
        "provider": TUNNEL_HOST,
        "url": url,
        "mcp_url": url.rstrip("/") + "/mcp",
        "target": "http://%s:%d" % target,
        "pid": pid,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(STATE)
    print("[tunnel] READY %s -> %s" % (rec["mcp_url"], rec["target"]), flush=True)
    return rec


def clear_state():
    if STATE.exists():
        STATE.unlink()


def run_once(ssh_bin, target):
    forward = "%s:%d" % target
    cmd = [
        ssh_bin, "-T",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=3",
        "-o", "ExitOnForwardFailure=yes",
    ]
    if KEY_PATH.is_file():
        if SUBDOMAIN:
            cmd += ["-i", str(KEY_PATH), "-R", "%s:80:%s" % (SUBDOMAIN, forward)]
        else:
            cmd += ["-i", str(KEY_PATH), "-R", "80:" + forward]
    elif SUBDOMAIN:
        cmd += ["-R", "%s:80:%s" % (SUBDOMAIN, forward)]
    else:
        cmd += ["-R", "80:" + forward]
    cmd.append(TUNNEL_HOST)
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, errors="replace", bufsize=1)
    box = {"url": None, "down": 0}
    watch_stop = threading.Event()

    def watchdog():
        """Actively probe /health; a silent remote drop may leave ssh alive."""
        while not watch_stop.wait(45):
            u = box["url"]
            if not u:
                continue
            try:
                with urllib.request.urlopen(u + "/health", timeout=12) as r:
                    if r.status == 200:
                        box["down"] = 0
                        continue
            except (urllib.error.URLError, OSError, ValueError):
                pass
            box["down"] += 1
            if box["down"] >= 2:
                print("[tunnel] health check failed twice; forcing reconnect", flush=True)
                if proc.poll() is None:
                    proc.terminate()
                return

    watcher = threading.Thread(target=watchdog, daemon=True)
    watcher.start()
    try:
        for line in proc.stdout:
            m = URL_RE.search(line)
            if m and not box["url"]:
                box["url"] = m.group(0)
                write_state(box["url"], target, proc.pid)
            elif "connect_to" in line or "closed by remote host" in line:
                print("[tunnel] %s" % line.strip(), flush=True)
        proc.wait()
    finally:
        watch_stop.set()
        if proc.poll() is None:
            proc.terminate()
    return box["url"], proc.returncode


def find_ssh():
    env = os.environ.get("MCPHUB_SSH_BIN")
    if env and Path(env).is_file():
        return env
    return shutil.which("ssh") or shutil.which("ssh.exe")


def main():
    ssh_bin = find_ssh()
    if not ssh_bin:
        print("[tunnel] ssh client not found; cannot open tunnel", file=sys.stderr)
        return 2
    target = target_from_env()
    clear_state()
    print("[tunnel] starting tunnel -> %s:%d (using %s)" % (target[0], target[1], ssh_bin), flush=True)
    backoff = 2
    while True:
        try:
            url, rc = run_once(ssh_bin, target)
            if not url:
                print("[tunnel] no URL obtained, rc=%s, retrying in %ds" % (rc, backoff), flush=True)
            else:
                backoff = 2
            clear_state()
        except KeyboardInterrupt:
            clear_state()
            return 0
        except Exception as e:
            print("[tunnel] error %s, retrying in %ds" % (e, backoff), flush=True)
        time.sleep(backoff)
        # A recently closed tunnel may briefly hold the subdomain on the provider side.
        backoff = min(backoff * 2, 60)


if __name__ == "__main__":
    sys.exit(main())
