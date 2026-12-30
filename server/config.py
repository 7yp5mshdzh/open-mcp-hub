"""Open MCP Hub 本地配置。

安全边界：
- 仅绑定 127.0.0.1，不开放公网。
- 不引入付费服务器、不共享个人身份凭证。
- 受控端资产（提示词/脚本/知识库原件/密钥）仅在 controlled/ 内，不通过 MCP 暴露路径。
"""
import os
import secrets
from pathlib import Path

HUB_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("MCPHUB_DATA_DIR", str(HUB_ROOT / "data")))
CONTROLLED_DIR = HUB_ROOT / "controlled"
ADMIN_UI_DIR = HUB_ROOT / "admin_ui"
DB_PATH = DATA_DIR / "hub.sqlite3"
ADMIN_AUTH_PATH = DATA_DIR / "admin_auth.json"
REGISTRY_PATH = DATA_DIR / "registry.json"

HOST = "127.0.0.1"                                  # 管理工作台：永远只绑本机
PORT = int(os.environ.get("MCPHUB_PORT", "8765"))
MCP_HOST = os.environ.get("MCPHUB_MCP_HOST", "127.0.0.1")  # MCP 内网监听地址
MCP_PORT = int(os.environ.get("MCPHUB_MCP_PORT", "8766"))

# M3 知识检索硬限额（蓝图 §5.2）
M3_MAX_CHUNKS = 5
M3_MAX_CHUNK_CHARS = 800
M3_MAX_RESPONSE_CHARS = 4000
M3_RATE_PER_MIN = 20

# 配对凭证有效期（天）；0 表示不过期
DEFAULT_CREDENTIAL_TTL_DAYS = 30
PAIRING_PENDING_TTL_HOURS = 24


def ensure_dirs():
    for d in (DATA_DIR, CONTROLLED_DIR / "prompts", CONTROLLED_DIR / "kb",
              CONTROLLED_DIR / "data", CONTROLLED_DIR / "secrets", ADMIN_UI_DIR):
        d.mkdir(parents=True, exist_ok=True)


def load_or_create_admin_secret(rotate=False):
    """管理员口令由 owner 模块生成：服务端只存 salt+SHA256 与会话密钥，不存明文。"""
    ensure_dirs()
    from . import owner
    return owner.load_or_rotate_admin_secret(rotate=rotate)
