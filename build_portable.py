#!/usr/bin/env python3
"""Build single-file portable distributions: dist/gbscanner.py and dist/gbscanner.pyz."""

from __future__ import annotations

import os
import re
import shutil
import stat
import zipapp

ROOT = os.path.dirname(os.path.abspath(__file__))
PKG_DIR = os.path.join(ROOT, "gbscanner")
DIST_DIR = os.path.join(ROOT, "dist")

MODULE_ORDER = [
    "__init__.py",
    "models.py",
    "oui.py",
    "targets.py",
    "interfaces.py",
    "usb.py",
    "modbus.py",
    "mqtt.py",
    "rest_api.py",
    "websocket.py",
    "bacnet.py",
    "ethernet_ip.py",
    "trend.py",
    "probes.py",
    "scanner.py",
    "web_ui.py",
    "web_server.py",
    "tui.py",
    "cli.py",
]

RELATIVE_IMPORT_RE = re.compile(r"^\s*from\s+\.\w*\s+import\s+.*$", re.M)
MULTILINE_REL_IMPORT_RE = re.compile(r"^\s*from\s+\.\w*\s+import\s*\(.*?\)\s*$", re.M | re.S)


def strip_module_boilerplate(source: str) -> str:
    """Remove `from __future__` and relative intra-package imports for single-file bundling."""
    lines = []
    for line in source.splitlines():
        if line.strip() == "from __future__ import annotations":
            continue
        lines.append(line)
    cleaned = "\n".join(lines)
    cleaned = MULTILINE_REL_IMPORT_RE.sub("", cleaned)
    cleaned = RELATIVE_IMPORT_RE.sub("", cleaned)
    return cleaned.strip() + "\n"


def build_single_file() -> str:
    os.makedirs(DIST_DIR, exist_ok=True)
    out_path = os.path.join(DIST_DIR, "gbscanner.py")

    parts = [
        "#!/usr/bin/env python3",
        '"""GBScanner — Single-File Portable Cross-Platform Network, Interface & USB Scanner (Zero Dependencies)."""',
        "",
        "from __future__ import annotations",
        "",
    ]

    for mod in MODULE_ORDER:
        mod_path = os.path.join(PKG_DIR, mod)
        with open(mod_path, "r", encoding="utf-8") as f:
            src = f.read()
        parts.append(f"# === {mod} ===")
        parts.append(strip_module_boilerplate(src))

    parts.append('if __name__ == "__main__":')
    parts.append("    raise SystemExit(main(sys.argv[1:]))")
    parts.append("")

    content = "\n".join(parts)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(content)
    os.chmod(out_path, os.stat(out_path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return out_path


def build_zipapp() -> str:
    os.makedirs(DIST_DIR, exist_ok=True)
    stage_dir = os.path.join(DIST_DIR, "_stage_zipapp")
    if os.path.exists(stage_dir):
        shutil.rmtree(stage_dir)
    shutil.copytree(PKG_DIR, os.path.join(stage_dir, "gbscanner"))

    out_path = os.path.join(DIST_DIR, "gbscanner.pyz")
    zipapp.create_archive(
        stage_dir,
        target=out_path,
        interpreter="/usr/bin/env python3",
        main="gbscanner.cli:main",
        compressed=True,
    )
    shutil.rmtree(stage_dir)
    return out_path


if __name__ == "__main__":
    single = build_single_file()
    pyz = build_zipapp()
    print(f"Built single-file portable script: {single} ({os.path.getsize(single)} bytes)")
    print(f"Built portable zipapp archive    : {pyz} ({os.path.getsize(pyz)} bytes)")
