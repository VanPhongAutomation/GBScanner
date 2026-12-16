#!/usr/bin/env python3
"""Build root-level portable & standalone executables for GBScanner.

Outputs directly in the project root (no dist/ folder):
  - GBScanner_terminal.py    : Single-file portable TUI/CLI (Windows/Linux/macOS, Python 3.8+)
  - GBScanner_web.pyw        : Single-file portable Web UI (double-click on Windows opens browser silently)
  - GBScanner_web.command    : macOS double-click launcher for GBScanner_web.pyw
  - GBScanner_web.sh         : Linux launcher for GBScanner_web.pyw
  - GBScanner_terminal.exe   : Standalone Windows terminal executable (with --exe, no Python required)
  - GBScanner_web.exe        : Standalone Windows Web UI executable (with --exe, double-click opens browser)
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import stat
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
PKG_DIR = os.path.join(ROOT, "gbscanner")
LEGACY_DIST_DIR = os.path.join(ROOT, "dist")
BUILD_WORK_DIR = os.path.join(ROOT, "build")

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


def _assemble_core_parts(docstring: str) -> list[str]:
    parts = [
        "#!/usr/bin/env python3",
        f'"""{docstring}"""',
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
    return parts


def build_terminal_py() -> str:
    out_path = os.path.join(ROOT, "GBScanner_terminal.py")
    parts = _assemble_core_parts(
        "GBScanner_terminal — Single-File Portable Cross-Platform Terminal Suite (Zero Dependencies)."
    )
    parts.append('if __name__ == "__main__":')
    parts.append("    raise SystemExit(main(sys.argv[1:]))")
    parts.append("")

    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(parts))
    os.chmod(out_path, os.stat(out_path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return out_path


def build_web_pyw() -> str:
    out_path = os.path.join(ROOT, "GBScanner_web.pyw")
    parts = _assemble_core_parts(
        "GBScanner_web — Single-File Portable Web UI Launcher (Double-click to open in Browser, Zero Dependencies)."
    )
    parts.extend(
        [
            "def _web_launcher_main(argv: Optional[List[str]] = None) -> int:",
            "    raw = list(sys.argv[1:] if argv is None else argv)",
            "    if raw:",
            "        return main(raw)",
            "    quiet = sys.stdout is None or (hasattr(sys, 'executable') and sys.executable.lower().endswith('pythonw.exe'))",
            "    return launch_web_app(bind_ip='127.0.0.1', port=8888, lang='en', open_browser=True, quiet=quiet)",
            "",
            'if __name__ == "__main__":',
            "    raise SystemExit(_web_launcher_main())",
            "",
        ]
    )

    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(parts))
    os.chmod(out_path, os.stat(out_path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return out_path


def build_unix_web_launchers() -> tuple[str, str]:
    cmd_path = os.path.join(ROOT, "GBScanner_web.command")
    sh_path = os.path.join(ROOT, "GBScanner_web.sh")
    script_body = (
        "#!/usr/bin/env bash\n"
        'DIR="$(cd "$(dirname "$0")" && pwd)"\n'
        'exec python3 "$DIR/GBScanner_web.pyw" "$@"\n'
    )
    for path in (cmd_path, sh_path):
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(script_body)
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return cmd_path, sh_path


def build_standalone_exes() -> list[str]:
    """Build standalone Windows executables (no Python required) directly in ROOT."""
    term_py = os.path.join(ROOT, "GBScanner_terminal.py")
    web_pyw = os.path.join(ROOT, "GBScanner_web.pyw")
    built: list[str] = []

    specs = [
        ("GBScanner_web", web_pyw, True),       # --noconsole (opens browser silently)
        ("GBScanner_terminal", term_py, False), # --console (interactive TUI/CLI)
    ]

    for name, entry_script, noconsole in specs:
        cmd = [
            sys.executable,
            "-m",
            "PyInstaller",
            "--onefile",
            "--clean",
            "--noconfirm",
            "--name",
            name,
            "--distpath",
            ROOT,
            "--workpath",
            BUILD_WORK_DIR,
            "--specpath",
            BUILD_WORK_DIR,
        ]
        if noconsole:
            cmd.append("--noconsole")
        else:
            cmd.append("--console")
        cmd.append(entry_script)

        print(f"Building standalone executable: {name} ...")
        subprocess.run(cmd, check=True, cwd=ROOT)
        exe_name = f"{name}.exe" if os.name == "nt" else name
        out_file = os.path.join(ROOT, exe_name)
        if os.path.isfile(out_file):
            built.append(out_file)

    return built


def cleanup_temp_dirs() -> None:
    for d in (LEGACY_DIST_DIR, BUILD_WORK_DIR):
        if os.path.isdir(d):
            shutil.rmtree(d, ignore_errors=True)
    for fname in os.listdir(ROOT):
        if fname.endswith(".spec"):
            try:
                os.remove(os.path.join(ROOT, fname))
            except OSError:
                pass


def main() -> int:
    parser = argparse.ArgumentParser(description="Build root-level GBScanner_terminal & GBScanner_web distributions.")
    parser.add_argument("--exe", action="store_true", help="Also build standalone native executables via PyInstaller")
    args = parser.parse_args()

    term_py = build_terminal_py()
    web_pyw = build_web_pyw()
    cmd_mac, sh_lin = build_unix_web_launchers()

    print(f"Built portable terminal : {term_py} ({os.path.getsize(term_py)} bytes)")
    print(f"Built portable web (.pyw): {web_pyw} ({os.path.getsize(web_pyw)} bytes)")
    print(f"Built macOS/Linux launch : {os.path.basename(cmd_mac)}, {os.path.basename(sh_lin)}")

    if args.exe:
        exes = build_standalone_exes()
        for exe in exes:
            print(f"Built standalone binary  : {exe} ({os.path.getsize(exe) / (1024 * 1024):.2f} MB)")

    cleanup_temp_dirs()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
