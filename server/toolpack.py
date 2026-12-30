"""本地高频工具安装包目录与下载链接生成。

- 安装包实体放在 <HUB_ROOT>/toolpack/（不公开、不进公网）。
- 下载端点 /tools/<file> 仅在内网监听开放，且需已授权 MCP 凭证 + 设备指纹。
- 包内不含任何个人凭证、token 或授权态；首次使用由使用者自行授权。
"""
import hashlib
import json
from pathlib import Path

from .config import HUB_ROOT, MCP_HOST, MCP_PORT, PORT

TOOLPACK_DIR = HUB_ROOT / "toolpack"
MANIFEST_PATH = TOOLPACK_DIR / "manifest.json"


def base_url():
    if MCP_HOST not in ("127.0.0.1", "localhost"):
        return "http://%s:%d/tools" % (MCP_HOST, MCP_PORT)
    return "http://127.0.0.1:%d/tools" % PORT


def manifest():
    if not MANIFEST_PATH.exists():
        return {"version": "0", "generated_at": "", "packages": []}
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def _public_package(p, remote_addr=None):
    out = dict(p)
    out["download_url"] = base_url() + "/" + p["file"]
    out["sha256"] = sha256_file(TOOLPACK_DIR / p["file"]) if (TOOLPACK_DIR / p["file"]).exists() else p.get("sha256")
    return out


def index(remote_addr=None):
    m = manifest()
    return {
        "base_url": base_url(),
        "auth": "Authorization: Bearer <mcp_hub_token> 且 X-MCPHub-Device-FP 与凭证绑定设备一致",
        "version": m.get("version"),
        "generated_at": m.get("generated_at"),
        "packages": [_public_package(p, remote_addr) for p in m.get("packages", [])],
    }


def package_info(pkg, remote_addr=None):
    for p in manifest().get("packages", []):
        if p["id"] == pkg or p["file"] == pkg:
            info = _public_package(p, remote_addr)
            info["message"] = ("本地缺失该工具时，用已授权凭证下载 zip 并解压运行其中的 install.py；"
                               "首次使用需由使用者本人授权，Hub 不分发个人凭证")
            return info
    return None


def resolve_file(name):
    """仅允许下载 manifest 中登记的 zip 文件，杜绝路径穿越。"""
    safe = str(name).strip()
    if "/" in safe or "\\" in safe or ".." in safe or not safe.endswith(".zip"):
        return None
    for p in manifest().get("packages", []):
        if p["file"] == safe:
            f = TOOLPACK_DIR / safe
            return f if f.is_file() else None
    return None


def sha256_file(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()
