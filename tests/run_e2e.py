#!/usr/bin/env python3
"""
run_e2e.py — build an isolated TEST copy of Sideloadly-Cert (private port, fake
home, dry-run install that can never reach a device) and drive one GUI scenario.

    python3 tests/run_e2e.py panel|toggle|install|nomods|export|mac|mac-export --workdir DIR
        [--source /path/to/stock/Sideloadly.app] [--ipa test.ipa] [--rebuild]

The first launch of a new build takes ~2 minutes (Rosetta translation).
A running Sideloadly is not disturbed: the test copy uses port 28911.

Each run is checked: install/nomods/export must yield a verified, signed IPA;
mac must be refused; panel must show the Certificate Signing menu. With no iPhone attached, install/nomods treat the selected
Mac as the device (the test copy skips the install and cannot install to it).
"""
import argparse
import os
import pathlib
import plistlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
REAL_CERT_DIR = pathlib.Path.home() / "Desktop" / "apple dev certificate"
sys.dont_write_bytecode = True
DEFAULT_SOURCE = pathlib.Path(os.environ.get("SL_STOCK_GO_APP", str(
    pathlib.Path.home() / "Backups/Sideloadly-Cert/2026-11-30_pre-0.80-port/Sideloadly-0.80-stock-autoupdated.app")))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", choices=["panel", "toggle", "install", "nomods", "export", "mac", "mac-export"])
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--source", default=str(DEFAULT_SOURCE))
    ap.add_argument("--ipa", help="test .ipa (default: a fresh dummy app)")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    work = pathlib.Path(args.workdir).resolve()
    app = work / "Sideloadly-E2E.app"
    if args.rebuild or not app.exists():
        subprocess.run([sys.executable, str(ROOT / "bin/sideloadly-cert-patcher"), "--source", args.source,
                        "--output", str(app), "--test-port", "28911",
                        "--extra-source", str(ROOT / "tests/e2e_driver.mm"),
                        "--define", "SLCERT_TEST_DRY_INSTALL"], check=True)
    require_safe_test_copy(app)
    before = installed_apps()
    home = work / "home"
    support = home / "Library/Application Support/sideloadly"
    support.mkdir(parents=True, exist_ok=True)
    (support / "option-no-daemon-autorun").write_text("1")  # never register a LaunchAgent
    (home / "Desktop").mkdir(exist_ok=True)
    link = home / "Desktop" / REAL_CERT_DIR.name
    if REAL_CERT_DIR.is_dir() and not link.exists():
        link.symlink_to(REAL_CERT_DIR)
    out = work / f"out-{args.scenario}"
    if out.exists():
        for f in out.iterdir():
            f.unlink()
    out.mkdir(exist_ok=True)
    ipa = pathlib.Path(args.ipa) if args.ipa else make_dummy_ipa(work)
    env = dict(os.environ, HOME=str(home), CFFIXED_USER_HOME=str(home), SLCERT_E2E_SCENARIO=args.scenario,
               SLCERT_E2E_LOG=str(out / "e2e.log"), SLCERT_TEST_OUT=str(out), SLCERT_TEST_IPA=str(ipa))
    if args.scenario in ("install", "nomods"):
        env["SLCERT_TEST_MAC_AS_DEVICE"] = "1"
    with open(out / "app.stdout", "wb") as stdout:
        try:
            rc = subprocess.run([str(app / "Contents/MacOS/Sideloadly")], env=env, cwd=work,
                                stdout=stdout, stderr=subprocess.STDOUT, timeout=1500).returncode
        except subprocess.TimeoutExpired:
            rc = "timeout"
    print((out / "e2e.log").read_text() if (out / "e2e.log").exists() else "(no e2e log)")
    print(f"app exit: {rc}")
    changed = installed_apps() - before
    if changed:
        print(f"SAFETY FAILURE: the test changed /Applications: {sorted(p for p, _ in changed)}")
        return 1
    print("safety: /Applications and ~/Applications unchanged")
    if args.scenario == "toggle":
        return 0
    if args.scenario == "panel":
        problems = check_menu((out / "e2e.log").read_text())
        print("FAIL (panel): " + "; ".join(problems) if problems else "PASS (panel)")
        return 1 if problems else 0
    problems = check_run(args.scenario, out, ipa, work)
    print(f"FAIL ({args.scenario}): " + "; ".join(problems) if problems else f"PASS ({args.scenario})")
    return 1 if problems else 0


def check_menu(log: str) -> list:
    line = next((ln for ln in log.splitlines() if ln.startswith("menu 'Certificate Signing':")), "")
    wanted = ("Upload / Configure .p12", "Inspect Active Certificate", "Sign with Certificate", "Match Profile Bundle ID")
    return [f"menu item missing: {w}" for w in wanted if w not in line]


def check_run(scenario: str, out: pathlib.Path, source_ipa: pathlib.Path, work: pathlib.Path) -> list:
    """Compare one sideload run with the expected outcome; returns the problems."""
    marker = out / "run-finished.txt"
    if not marker.exists():
        return ["the sideload run never finished"]
    status, _, message = marker.read_text().partition("\n")
    if scenario == "mac":  # installing to this Mac must fail, not "succeed" unsigned
        log = (out / "app.stdout").read_bytes().decode("utf-8", "replace")
        if status == "rc=0" or "not this Mac" not in message or "Installing app to /Applications" in log:
            return [f"the Mac target was not refused ({status})"]
        return []
    if status != "rc=0":
        return [f"run failed: {status} {message}"]
    if scenario in ("install", "nomods"):
        # The window must show signing and install progress (lines Sideloadly itself printed).
        log = (out / "app.stdout").read_text(errors="replace")
        for line in ("[Cert] Packing: 100%", "Install - Packing: 100%"):
            if not re.search("^" + re.escape(line), log, re.M):
                return [f"no progress line {line!r} in the window's log"]
        produced = [out / "dry-install.ipa"]
    else:  # Export IPA: whatever name the save dialog used
        produced = sorted(out.glob("*.ipa"))
    if len(produced) != 1 or not produced[0].exists():
        return [f"expected one signed IPA, found {[p.name for p in produced]}"]
    with_options = scenario != "nomods" and source_ipa.name == "SLCertProbe.ipa"
    return check_signed_ipa(produced[0], work, with_options)


def check_signed_ipa(ipa: pathlib.Path, work: pathlib.Path, with_options: bool) -> list:
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        subprocess.run(["/usr/bin/ditto", "-x", "-k", str(ipa), tmp], check=True)
        apps = list(pathlib.Path(tmp, "Payload").glob("*.app"))
        if len(apps) != 1:
            return [f"{ipa.name}: expected one app in Payload"]
        app, problems = apps[0], []
        verify = ["/usr/bin/codesign", "--verify", "--deep", "--strict", str(app)]
        if subprocess.run(verify, capture_output=True).returncode:
            problems.append(f"{ipa.name}: the signature does not verify")
        if not (app / "embedded.mobileprovision").exists():
            problems.append(f"{ipa.name}: no embedded provisioning profile")
        info = plistlib.loads((app / "Info.plist").read_bytes())
        if with_options and (info.get("CFBundleDisplayName") != "CertRenamed" or info.get("UIFileSharingEnabled") is not True):
            problems.append(f"{ipa.name}: the Advanced Options were not applied")
        print(f"checked {ipa.name}: signature, profile" + (", Advanced Options" if with_options else ""))
        return problems


def installed_apps() -> set:
    found = set()
    for folder in (pathlib.Path("/Applications"), pathlib.Path.home() / "Applications"):
        if folder.is_dir():
            found |= {(str(p), p.stat().st_mtime_ns) for p in folder.iterdir()}
    return found


def require_safe_test_copy(app: pathlib.Path) -> None:
    sys.path.insert(0, str(ROOT / "src"))
    from slcert import gopatch

    macho = gopatch.MachO((app / "Contents/MacOS/Sideloadly").read_bytes())
    if not gopatch.is_stubbed(macho, gopatch.GoFuncs(macho), gopatch.MAC_INSTALLER):
        raise SystemExit("refusing to run: this test copy can install to this Mac (rebuild it)")


def make_dummy_ipa(work: pathlib.Path) -> pathlib.Path:
    target = work / "SLCertProbe.ipa"
    if target.exists():
        return target
    sys.path.insert(0, str(ROOT / "tests"))
    sys.dont_write_bytecode = True
    from test_cert_signing import create_minimal_ios_ipa  # noqa: E402

    create_minimal_ios_ipa(target, "com.example.slcertprobe", name=target.stem)  # the driver renames it
    return target


if __name__ == "__main__":
    raise SystemExit(main())
