"""Build local client tool packages from declarative specs in toolpack/packages.json.

For each spec with a non-empty `source_dir`, copies its files (excluding hidden
directories and credential material) into a zip under toolpack/ and generates a
generic `install.py` that unpacks into the user's chosen tool directory.

No credentials, login state, tokens or personal paths are ever copied.
Packages whose `source_dir` is empty are skipped and reported honestly.
"""
import hashlib
import json
import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SPECS_PATH = ROOT / "toolpack" / "packages.json"
OUT = ROOT / "toolpack"
EXCLUDE_DIRS = {"__pycache__", ".git", "node_modules", "credentials", "secrets", "auth"}
EXCLUDE_FILES = {"credentials.enc", ".encryption_key", "admin_auth.json", "hub.sqlite3"}


def sha256_file(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def make_install(pkg_id):
    return '''"""Install {pkg_id} locally (user-level, no admin rights)."""
import os, pathlib, shutil, zipfile
dst = pathlib.Path(os.environ.get("MCPHUB_TOOL_DIR") or (pathlib.Path.home() / ".local" / "mcp-hub-tools")) / "{pkg_id}"
dst.mkdir(parents=True, exist_ok=True)
here = pathlib.Path(__file__).resolve().parent
with zipfile.ZipFile(here / "{pkg_id}.zip") as z:
    z.extractall(dst)
print("Installed to", dst)
print("NEXT: add", dst, "to PATH and perform any account authorization yourself.")
'''.format(pkg_id=pkg_id)


def build_package(spec):
    src_raw = str(spec.get("source_dir") or "").strip()
    if not src_raw:
        return None
    src = Path(os.path.expandvars(os.path.expanduser(src_raw)))
    if not src.is_absolute():
        src = ROOT / src
    if not src.is_dir():
        print("[skip] %s: source_dir not found (%s)" % (spec["id"], src))
        return None
    zip_path = OUT / spec["file"]
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in sorted(src.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(src)
            if any(part in EXCLUDE_DIRS or part.startswith(".") for part in rel.parts):
                continue
            if p.name in EXCLUDE_FILES:
                continue
            z.write(p, str(rel))
        z.writestr("install.py", make_install(spec["id"]))
        z.writestr("README.txt", "%s\n\n%s\n" % (spec["name"], spec.get("install_hint", "")))
    out = dict(spec)
    out["sha256"] = sha256_file(zip_path)
    out["size_bytes"] = zip_path.stat().st_size
    return out


def main():
    specs = json.loads(SPECS_PATH.read_text(encoding="utf-8"))
    built = []
    for spec in specs.get("packages", []):
        rec = build_package(spec)
        if rec:
            built.append(rec)
            print("[built] %s -> %s" % (rec["id"], rec["file"]))
        else:
            print("[skip]  %s (no local source configured)" % spec["id"])
    manifest = {
        "version": specs.get("version", "1.0"),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "packages": built,
    }
    (OUT / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print("manifest written with %d package(s)" % len(built))


if __name__ == "__main__":
    main()
