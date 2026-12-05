#!/usr/bin/env python3
"""
verify_updater.py — runtime proof that a patched build never runs the updater.

Test copies only: the first bytes of the update-manifest fetch (and of
go-selfupdate's metadata fetch) are replaced with `ud2`, so any call crashes the
app at once. Two isolated copies are launched:

  * control — stock 0.80 + trap: MUST crash at startup (the stock updater runs)
  * patched — updater disabled + trap: MUST still be running after startup

    python3 tests/verify_updater.py --workdir DIR [--source stock.app]

Both copies use a private port and home folder; nothing is installed or updated.
"""
import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import time

sys.dont_write_bytecode = True
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from slcert import gopatch  # noqa: E402

DEFAULT_SOURCE = pathlib.Path(os.environ.get("SL_STOCK_GO_APP", str(
    pathlib.Path.home() / "Backups/Sideloadly-Cert/2026-11-30_pre-0.80-port/Sideloadly-0.80-stock-autoupdated.app")))
TRAPS = ("sideloadly/updating/channel.FetchManifest", "go-selfupdate/selfupdate.(*Updater).fetchInfo")
UD2 = b"\x0f\x0b"


def build(source: pathlib.Path, target: pathlib.Path, disable: bool, port: str) -> None:
    if target.exists():
        shutil.rmtree(target)
    subprocess.run(["/usr/bin/ditto", str(source), str(target)], check=True)
    exe = target / "Contents/MacOS/Sideloadly"
    macho = gopatch.MachO(exe.read_bytes())
    funcs = gopatch.GoFuncs(macho)
    if disable:
        gopatch.disable_auto_update(macho, funcs)
    for name in TRAPS:
        macho.write(funcs.get(name)[0], UD2)
    macho.data = bytearray(bytes(macho.data).replace(b"28811", port.encode()))
    exe.write_bytes(bytes(macho.data))
    subprocess.run(["/usr/bin/codesign", "--force", "--deep", "--sign", "-", str(target)], check=True, capture_output=True)


def launch(app: pathlib.Path, home: pathlib.Path, log: pathlib.Path, seconds: int):
    support = home / "Library/Application Support/sideloadly"
    support.mkdir(parents=True, exist_ok=True)
    (support / "option-no-daemon-autorun").write_text("1")
    env = dict(os.environ, HOME=str(home), CFFIXED_USER_HOME=str(home))
    with open(log, "wb") as out:
        proc = subprocess.Popen([str(app / "Contents/MacOS/Sideloadly")], env=env, cwd=home,
                                stdout=out, stderr=subprocess.STDOUT)
    deadline = time.time() + seconds
    ui_seen_at = None
    while time.time() < deadline and proc.poll() is None:
        text = log.read_bytes().decode("utf-8", "replace")
        if ui_seen_at is None and "Splash message: Loading UI" in text:
            ui_seen_at = time.time()
        if ui_seen_at and time.time() - ui_seen_at > 15:
            break  # well past the startup update check
        time.sleep(2)
    code = proc.poll()
    if code is None:
        proc.terminate()
        proc.wait(timeout=20)
    return code, log.read_bytes().decode("utf-8", "replace")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--source", default=str(DEFAULT_SOURCE))
    args = ap.parse_args()
    work = pathlib.Path(args.workdir).resolve()
    work.mkdir(parents=True, exist_ok=True)
    results = {}
    for label, disable, port in (("control", False, "28921"), ("patched", True, "28931")):
        app = work / f"Sideloadly-{label}.app"
        build(pathlib.Path(args.source), app, disable, port)
        code, text = launch(app, work / f"home-{label}", work / f"{label}.log", 360)
        checking = "Checking for updates" in text
        trapped = "SIGILL" in text and "FetchManifest" in text or "SIGILL" in text and "fetchInfo" in text
        results[label] = (code, checking, trapped)
        print(f"{label:8} exit={code} reached_update_step={checking} updater_code_ran={trapped} "
              f"ui_loaded={'Loading UI' in text}")
    ok = results["control"][2] and not results["patched"][2] and results["patched"][0] is None
    print("PASS: the stock app runs its updater; the patched app never does" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
