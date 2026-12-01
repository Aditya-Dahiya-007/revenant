"""Build the portable USB kit:  dist/Revenant_USB/

    build/venv/bin/python tools/build_usb.py

Copy the resulting Revenant_USB folder (its contents) to the root of a USB drive formatted
as exFAT, so it works on both macOS and Windows.

Kit layout
    Revenant.command        double-click on macOS
    Revenant.bat            double-click on Windows (right-click > Run as administrator
                            to include other user accounts)
    Revenant.sh             Linux (uses the system python3)
    README_USB.txt          instructions for the examiner
    KIT_SHA256.txt          hash of every kit file, to verify the tool before use
    bin/mac/revenant/       stand-alone macOS app (PyInstaller, universal2: Intel + Apple Silicon)
    bin/windows/python/     official Windows embeddable Python 3.12 (no install needed)
    app/revenant/           the Revenant source, used by the Windows and Linux launchers
    cases/                  evidence and reports are written here

Needs (downloaded once into build/):
    build/venv                                   python.org Python 3.12 venv with pyinstaller + brotli
    build/downloads/python-3.12.10-embed-amd64.zip
    build/downloads/brotli-*-cp312-cp312-win_amd64.whl   (optional)
"""

import argparse
import glob
import hashlib
import os
import shutil
import subprocess
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, "build")
sys.path.insert(0, ROOT)
from revenant import __version__  # noqa: E402

MAC_LAUNCHER = """#!/bin/bash
# Revenant USB launcher for macOS. Double-click it on the computer being examined.
# It runs inside Terminal, so it uses Terminal's Full Disk Access to read the browser
# folders, and writes every result to this USB drive. Nothing is installed on the computer.
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR" || exit 1
clear 2>/dev/null || true
echo "Revenant - browser history recovery"
echo "A control panel opens in your web browser. Results are saved to the USB drive at:"
echo "  $DIR/cases"
echo
# Files copied from a USB can carry a Gatekeeper "quarantine" flag that blocks the tool.
# Clear it for this kit only (harmless if there is nothing to clear).
xattr -dr com.apple.quarantine "$DIR" 2>/dev/null || true
if [ -x "$DIR/bin/mac/revenant/revenant" ]; then
  "$DIR/bin/mac/revenant/revenant" launch --usb --out "$DIR/cases" "$@"
else
  PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$DIR/app" python3 -B -m revenant launch --usb --out "$DIR/cases" "$@"
fi
code=$?
echo
if [ $code -ne 0 ]; then
  echo "Finished with errors (exit $code). See the messages above."
fi
echo "If every profile said ACCESS DENIED, this Mac's Terminal does not have Full Disk Access:"
echo "  System Settings > Privacy & Security > Full Disk Access > turn on Terminal, then rerun."
echo
read -n 1 -s -r -p "Press any key to close this window"
echo
"""

LINUX_LAUNCHER = """#!/bin/sh
# Revenant USB launcher for Linux (needs python3). Everything is written to the USB drive.
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR" || exit 1
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$DIR/app" python3 -B -m revenant launch --usb --out "$DIR/cases" "$@"
"""

WIN_LAUNCHER = r"""@echo off
rem Revenant USB launcher for Windows. Everything is written to the USB drive.
title Revenant - browser history recovery
cd /d "%~dp0"
set PYTHONDONTWRITEBYTECODE=1
set PYTHONUTF8=1
"%~dp0bin\windows\python\python.exe" -B -X utf8 -m revenant launch --usb --out "%~dp0cases" %*
echo.
pause
"""

README = """REVENANT {version} - USB RECOVERY KIT
=====================================

Recovers deleted browser history (Chrome, Brave, Edge, Chromium) from the computer this drive
is plugged into. When you start it, a simple control panel opens in a web browser. From there
you scan the computer for browser profiles, pick one, choose what to recover, watch the
progress, then search the results and open a full report. Everything is saved to the "cases"
folder on THIS DRIVE. Nothing is installed on the computer.

START IT
  macOS    - double-click "Revenant.command".
             If macOS says it cannot be opened, right-click it and choose Open.
             For other user accounts: open Terminal, type  sudo  and a space, drag
             Revenant.command into the window, and press Return.
  Windows  - double-click "Revenant.bat" (current user), or right-click >
             "Run as administrator" for every user account. If SmartScreen appears,
             choose "More info" > "Run anyway".
  Linux    - run:  sh Revenant.sh    (needs python3).

A small black window opens and stays open - leave it open while you work. The control panel
opens in your web browser automatically; if it does not, copy the http://127.0.0.1:... address
printed in the window into a browser. Close the window (or press Ctrl+C) to quit.

USING THE CONTROL PANEL
  1. Click "Scan this computer" to list the browser profiles found.
  2. Select a profile. The one marked "last used" is usually the active one.
  3. Choose what to recover. History, tabs and deleted URLs are always included. Tick
     "Disk cache" to also recover cached pages - this is much slower (many files), so leave
     it off for a quick scan.
  4. Click "Recover". A progress bar shows the file count and elapsed time.
  5. Search and browse the recovered URLs, filter by Deleted or Live, and click
     "Open full report" for the complete forensic report.

NOTES
  - Full Disk Access (macOS): if the scan says a location "could not be read", the Terminal
    needs Full Disk Access (System Settings > Privacy & Security > Full Disk Access > turn on
    Terminal), then start again. Administrator rights (sudo / Run as administrator) are needed
    to read other user accounts.
  - The control panel runs only on this computer (127.0.0.1); nothing is uploaded.
  - Opening the panel uses this computer's own web browser, which adds to that browser's
    history. On a real evidence machine, note this in your records, or review the saved report
    later on your own workstation instead.
  - Each recovery is saved in cases/<browser>_<user>_<profile>_<date>/ with read-only evidence
    copies, SHA-256 hashes (case.json), a chain-of-custody log, and report/report.html.

VERIFY THE KIT
  KIT_SHA256.txt lists the SHA-256 of every file in this kit. Compare it with the copy you keep
  on your workstation to confirm the tool has not been altered.
"""


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def write(path, text, crlf=False, executable=False):
    data = text.replace("\n", "\r\n") if crlf else text
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(data)
    if executable:
        os.chmod(path, 0o755)


def build_mac(kit, skip):
    if skip:
        print("Skipping macOS app (--skip-mac); Revenant.command will fall back to python3.")
        return
    venv_py = os.path.join(BUILD, "venv", "bin", "python")
    work = os.path.join(BUILD, "pyinstaller")
    entry = os.path.join(work, "revenant_entry.py")
    os.makedirs(work, exist_ok=True)
    write(entry, "from revenant.__main__ import main\n\nif __name__ == '__main__':\n    main()\n")
    cmd = [venv_py, "-m", "PyInstaller", "--noconfirm", "--clean", "--onedir", "--console",
           "--name", "revenant", "--target-arch", "universal2", "--paths", ROOT,
           "--collect-submodules", "revenant", "--hidden-import", "brotli",
           "--collect-submodules", "pypdf",
           "--distpath", os.path.join(work, "dist"), "--workpath", os.path.join(work, "work"),
           "--specpath", work, "--log-level", "WARN", entry]
    print("Building the macOS app with PyInstaller (universal2) ...")
    subprocess.run(cmd, check=True)
    shutil.copytree(os.path.join(work, "dist", "revenant"), os.path.join(kit, "bin", "mac", "revenant"),
                    symlinks=True)


def build_windows(kit):
    zips = sorted(glob.glob(os.path.join(BUILD, "downloads", "python-3.12.*-embed-amd64.zip")))
    if not zips:
        print("WARNING: Windows embeddable Python not found in build/downloads; skipping Windows.")
        return
    target = os.path.join(kit, "bin", "windows", "python")
    os.makedirs(target)
    with zipfile.ZipFile(zips[-1]) as z:
        z.extractall(target)
    for whl in glob.glob(os.path.join(BUILD, "downloads", "brotli-*-win_amd64.whl")):
        with zipfile.ZipFile(whl) as z:
            for name in z.namelist():
                if "/" not in name and (name.endswith(".py") or name.endswith(".pyd")):
                    z.extract(name, target)
    # pypdf (pure-python, any platform) -> into kit\app so the embedded python can import it
    pdf_whls = glob.glob(os.path.join(BUILD, "downloads", "pypdf-*-py3-none-any.whl"))
    if pdf_whls:
        app_dir = os.path.join(os.path.dirname(os.path.dirname(target)), "..", "app")
        app_dir = os.path.abspath(app_dir)
        with zipfile.ZipFile(pdf_whls[-1]) as z:
            for name in z.namelist():
                if name.startswith("pypdf/") and not name.endswith("/"):
                    z.extract(name, app_dir)
        print(f"Windows: bundled {os.path.basename(pdf_whls[-1])} into app/")
    else:
        print("WARNING: pypdf wheel not found in build/downloads; PDF case-file reading disabled on Windows.")
    pth = glob.glob(os.path.join(target, "python3*._pth"))[0]
    with open(pth, encoding="utf-8") as f:
        lines = f.read().splitlines()
    lines.insert(2, r"..\..\..\app")   # kit\bin\windows\python -> kit\app
    write(pth, "\n".join(lines) + "\n", crlf=True)
    print(f"Windows: embedded {os.path.basename(zips[-1])}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "dist", "Revenant_USB"))
    ap.add_argument("--skip-mac", action="store_true")
    a = ap.parse_args()
    kit = os.path.abspath(a.out)
    if os.path.exists(kit):
        shutil.rmtree(kit)
    os.makedirs(os.path.join(kit, "cases"))

    shutil.copytree(os.path.join(ROOT, "revenant"), os.path.join(kit, "app", "revenant"),
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    shutil.copytree(os.path.join(ROOT, "tools", "autorun"), os.path.join(kit, "autorun"),
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for name in ("install_autorun.command", "uninstall_autorun.command", "on_mount.sh"):
        os.chmod(os.path.join(kit, "autorun", name), 0o755)
    build_mac(kit, a.skip_mac)
    build_windows(kit)

    write(os.path.join(kit, "Revenant.command"), MAC_LAUNCHER, executable=True)
    write(os.path.join(kit, "Revenant.sh"), LINUX_LAUNCHER, executable=True)
    write(os.path.join(kit, "Revenant.bat"), WIN_LAUNCHER, crlf=True)
    write(os.path.join(kit, "README_USB.txt"), README.format(version=__version__), crlf=True)
    write(os.path.join(kit, "cases", "README.txt"), "Collected cases are saved here.\n", crlf=True)
    write(os.path.join(kit, ".revenant_usb"),
          f"Revenant {__version__} USB kit. This marker lets the optional auto-collect trigger "
          "recognise this drive. Do not delete.\n")

    lines = []
    for dirpath, _dirs, files in os.walk(kit):
        for f in sorted(files):
            p = os.path.join(dirpath, f)
            rel = os.path.relpath(p, kit).replace(os.sep, "/")
            if rel.startswith("cases/") or rel == "KIT_SHA256.txt" or os.path.islink(p):
                continue
            lines.append(f"{sha256(p)}  {rel}")
    write(os.path.join(kit, "KIT_SHA256.txt"),
          f"Revenant {__version__} USB kit - SHA-256 of every file\n" + "\n".join(sorted(lines, key=lambda l: l[66:])) + "\n",
          crlf=True)
    size = sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(kit) for f in fs
               if not os.path.islink(os.path.join(d, f)))
    print(f"\nUSB kit ready: {kit}  ({size / 1e6:.1f} MB, {len(lines)} files)")
    print("Copy the contents of this folder to the root of an exFAT-formatted USB drive.")


if __name__ == "__main__":
    main()
