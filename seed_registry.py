"""Read-only inventory of a local skills directory to generate data/registry.json."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from server.config import REGISTRY_PATH, ensure_dirs
from server.registry import build_registry, save_registry

if __name__ == "__main__":
    ensure_dirs()
    skills_root = os.environ.get("MCPHUB_SKILLS_ROOT", "")
    reg = build_registry(skills_root or None)
    save_registry(REGISTRY_PATH, reg)
    print("agents=%d skills=%d" % (reg["agent_count"], reg["skill_count"]))
    print("actual_dir_present=%d" % len(reg["actual_skills_dir_present"]))
    print("registry=%s" % REGISTRY_PATH)
