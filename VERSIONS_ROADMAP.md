# VERSIONS_ROADMAP.md — Sideloadly-Cert platform plan

> Written 2026-11-05 by ZCode, at Timur's request.
> **Any agent working on this repo MUST read this before touching builds or releases.**

## Target: three public versions (eventually)

| # | Version | Status | Notes |
|---|---------|--------|-------|
| 1 | **macOS (Intel binary, runs on Silicon via Rosetta 2)** | ✅ **SHIPPED — v1.1.2** | Built on **Sideloadly 0.80** with the native `libslcert.dylib` engine and the self-updater stubbed out. Works on Intel Macs AND Apple Silicon (M1–M5) through Rosetta 2. |
| 2 | **macOS Apple Silicon (native arm64)** | ⛔ **BLOCKED — waiting on upstream** | Sideloadly itself has NO arm64/universal build (verified: installed v0.72 is x86_64-only; sideloadly.io changelog has zero arm64 mentions — all "Apple Silicon" entries are about sideloading ONTO M-series Macs). We cannot create a Silicon-native version of a closed-source Intel app. |
| 3 | **Windows 10/11** | ⛔ **BLOCKED — needs new engineering** | Official Sideloadly for Windows exists, but our cert-signing feature is a macOS dylib injection (proxy dylib + Python hook + Qt5 symbol binding). A Windows port needs a different injection mechanism designed from scratch. Later project. |

## The "Support Ending for Intel-based Apps" dialog is NOT an error

On Apple Silicon Macs (Timur's is an **M5**), macOS shows this warning dialog when an
Intel app launches. It means Rosetta 2 will be removed in some FUTURE macOS release.
The app **runs perfectly fine today** — v1.0.2 was built, launched, and tested on the M5.
No reinstall is ever needed because of this dialog.

## v1.1.2 — progress reporting (2026-12-04)

The GUI progress bar used to stay at **0 %** for a whole certificate run while the console
already showed `Done.` (v1.1.1 shipped the engine from 2026-11-30, which had no progress
reporting). Fixed in `src/slcert/native`:

- `SLRunSigner` reports `Unpacking: N%` / `Packing: N%` while zsign runs (text + percent
  events flowing through the host's progress callback).
- The final install stages are renamed with an `Install - ` prefix, because Sideloadly
  skips a stage name it has already shown at 100 % (the unsigned export pass used the
  same names, so the install bar stood still).
- A real iPhone install (USB) was used to verify: bar reaches 100 %, window returns to
  idle with the IPA hash and the Start button re-enabled.

## v1.1.1 — faster certificate signing (2026-12-04)

zsign now runs at compression level **1** instead of 6. Measured on the 374 MB Instagram IPA:
221 s → 92 s signing, output 381 MB → 399 MB. Level 0 is faster still but produces a 753 MB IPA,
which shifts the cost into the device transfer.

## 0.80 changed everything (2026-11-30)

On 2026-11-30 the stock updater saw release distro 3 and replaced the whole
`Contents/` folder of the running v1.0.2 app with stock 0.80 (`channel.InstallFull`
→ `Contents.new` → `Contents`). 0.80 is a Go rewrite: **no Python, no
`sideloadly.dylib`**, so the 0.72 proxy + hook cannot attach. The 0.80 port is:

- `src/slcert/gopatch.py` — finds functions **by Go name** (`__gopclntab`) and
  stubs the 7 updater functions (`updating.CheckForUpdates` & co. return
  "up to date"), then adds an `LC_LOAD_DYLIB` for `libslcert.dylib`.
- `src/slcert/native/` — certificate store + zsign (`slcert_cert.mm`), engine hooks
  (`slcert_engine.mm`: swaps verified cgo pointer slots + engine callback globals),
  Qt panel and menu (`slcert_ui.mm`).
- Certificate run = engine **Export** (applies Advanced Options, unsigned) → zsign →
  engine **Normal Install** of the signed IPA. Export IPA mode signs the export in
  place. Signing-mode global: 0 Normal Install, 1 Export, 2 Ad-hoc, 3 Apple ID.
- **Mac targets** (found 2026-12-01): for the "Apple Silicon" target in Normal Install
  mode, Sideloadly puts its own `sideloadly-m1-*` folder into request field 7. The
  engine exports there, and Go installs the result to `/Applications` once the engine
  reports success. The first 0.80 build installed the **unsigned** app this way. Such
  runs are now refused before the engine starts. Export IPA doesn't set that field
  and keeps working with a Mac selected (`tests/run_e2e.py mac` and `mac-export`).
- Config stays `~/.sideloadly-cert/config.json` (0.72 format).

## Hard rules for agents (violating these broke the app once before)

0. **Auto-update stays disabled in every build we install or publish.** The patcher
   verifies it; `tests/test_cert_signing.py::test_06` covers it. Never ship without it.
   **A certificate run fails closed:** a success without a signed output is a failure.
1. **NEVER modify `/Applications/Sideloadly.app`** — it is a pristine source the patcher
   copies FROM. Patches always go into a separate output bundle (`Sideloadly-Cert.app`).
   Launching the stock app lets it update itself, so keep pristine copies, e.g.
   `~/Backups/Sideloadly-Cert/2026-11-30_pre-0.80-port/`.
   A new Sideloadly release: patch a fresh official copy; if gopatch or the dylib
   refuses (names, prologues or engine slots changed), re-capture the engine protocol
   before touching the request-field map in `slcert_engine.mm`.
2. **The injected proxy dylib MUST match the host executable's architecture** (currently
   `x86_64`). Do not "fix" this to arm64 on Silicon Macs — the dylib loads into the
   Sideloadly process, which is Intel. Verify after every build:
   `lipo -archs <app>/Contents/MacOS/Sideloadly` vs `lipo -archs <app>/Contents/Frameworks/sideloadly.dylib`
3. **Verify Qt symbol exports before shipping a rebuilt dylib** — see
   `src/sideloadly_dylib_proxy.mm` header comment. Qt 5.15 inline functions
   (`resize(int,int)`, `width()`, `height()`, `isVisible()`) are NOT exported and crash
   at call time under `-undefined dynamic_lookup`.
4. When an official arm64/universal Sideloadly appears: add an `--arch` option to
   `bin/sideloadly-cert-patcher` (it currently hardcodes `-arch x86_64` in
   `build_proxy_dylib()`), rebuild the proxy for the host's arch, re-verify symbols
   against the NEW app's Qt frameworks (they may differ), and ship version 2 of this
   table as the "macOS Silicon" download.
5. **NEVER resize, unlock (`setMinimumSize`/`setMaximumSize`) or `setFixedSize` the main
   window from the proxy.** Stock Sideloadly's QMainWindow layout uses
   `QLayout::SetFixedSize`: the host re-fits the window itself, synchronously inside its
   "Advanced Options" toggle (600x316 collapsed, 600x<content> expanded, not user-resizable).
   The certificate box only mirrors the Tweak-Injection Show/Hide event so the host's fit
   includes it (see "Window sizing" in `src/sideloadly_dylib_proxy.mm`). v1.0.0/v1.0.1 broke
   this and showed an empty strip on the right plus crushed rows. The certificate box lays
   out its children with explicit geometry (QLabel/QLineEdit sit in 12pt-taller layout cells
   on macOS) and must stay compact: the expanded window has to fit a 982pt-high screen.
6. **Verify GUI changes with REAL mouse clicks.** Accessibility presses (`AXPress`) do not
   trigger the host's Advanced Options handler. Only one Sideloadly can run at a time
   (TCP `127.0.0.1:28811`), and a freshly built bundle needs ~2 min on first launch while
   Rosetta translates it.
7. **NEVER ship a cert build with Sideloadly's self-updater enabled.** Stock Sideloadly
   downloads a newer "distro" and replaces the bundle. Two failure modes, both observed:
   a quarantined download runs from a read-only App Translocation path and dies with
   `ditto: ... Contents.new: Read-only file system` ("Updating failed!"), and an app in
   `/Applications` updates successfully — silently replacing the patched build with stock
   Sideloadly and deleting the certificate engine. In the 0.80 build the seven Go updater functions
   (`UPDATER_FUNCTIONS` in `src/slcert/gopatch.py`, starting with
   `sideloadly/updating.CheckForUpdates`) are overwritten
   with zero-return stubs (`xor eax,eax; xor ebx,ebx; xor ecx,ecx; xor edi,edi; xor esi,esi; ret`)
   and the main binary carries `LC_LOAD_DYLIB @executable_path/../Frameworks/libslcert.dylib`.
   Verify a rebuild by launching it for 3+ minutes and confirming it opens **no** connection
   to `sideloadly.io` and shows no "Installing new version..." dialog.

## Current build & release flow (v1.1.2, Sideloady 0.80 base)

Two artifacts are published per release:

| Artifact | Contents |
|---|---|
| `Sideloadly-Cert-macOS.zip` | Patched `Sideloadly-Cert.app` (stock 0.80 + `libslcert.dylib` + `slcert.json`, updater stubs) |
| `Sideloadly-Cert-Installer.pkg` | Same app into `/Applications`, plus `zsign` (arm64) and its OpenSSL dylibs in `/usr/local/libexec/zsign` with a `/usr/local/bin/zsign` wrapper |

```bash
# 0. Tests (need a pristine Sideloadly 0.80 app, see README)
python3 tests/test_cert_signing.py                                      # unit + patcher + signing
python3 tests/verify_updater.py --workdir /tmp/slcert-updater           # the updater never runs
python3 tests/run_e2e.py install --workdir /tmp/slcert-e2e --rebuild    # GUI run, installs nothing
for s in panel nomods export mac mac-export toggle; do python3 tests/run_e2e.py $s --workdir /tmp/slcert-e2e; done

# 1. Rebuild the app from a pristine copy — NEVER package an old build/ folder
#    (v1.1.1 shipped a stale dylib because the release was zipped from an old build).
python3 bin/sideloadly-cert-patcher \
    --source "<pristine Sideloadly 0.80>.app" \
    --output build/Sideloadly-Cert.app
# Engine sanity gate (must print Packing/Unpacking/Install -):
strings -a build/Sideloadly-Cert.app/Contents/Frameworks/libslcert.dylib | grep -E 'Packing:|Unpacking:|Install - '
codesign --verify --deep --strict build/Sideloadly-Cert.app

# 2. Publish only after the build is confirmed on a real device.
# Zip (no AppleDouble junk)
xattr -cr build/Sideloadly-Cert.app
COPYFILE_DISABLE=1 ditto -c -k --keepParent build/Sideloadly-Cert.app Sideloadly-Cert-macOS.zip

# 3. Pkg (app + bundled zsign)
pkgbuild --root pkgroot --scripts scripts --identifier de.sideloadlycert.installer \
         --version X.Y.Z --install-location / --ownership recommended Sideloadly-Cert-Installer.pkg

# 4. Release + website
gh release create vX.Y.Z Sideloadly-Cert-Installer.pkg Sideloadly-Cert-macOS.zip --notes-file notes.md
```

`libslcert.dylib` (x86_64) is the native certificate engine. The patcher builds it from
`src/slcert/native` and puts it inside the app. `Resources/slcert.json`
holds absolute slot addresses (`anchor`, `engine`, `topofstack`, `slots`, `callbacks`) that are
valid **only** for the exact `Sideloadly` executable it was generated against — regenerating it
is required for any new base version, otherwise the dylib logs
`code addresses out of range` / `engine slot %s does not match this build` and stays disabled.

Website: `sideloadlycert.de` (pi-voice, self-hosted at `/download/`). Use **versioned filenames**
(`Sideloadly-Cert-Installer-v1.1.2.pkg`) — Cloudflare caches `/download/` for 4 h, so reusing a
filename serves the previous build to new visitors. Old links use the unversioned
`download/Sideloadly-Cert-macOS.zip`: copy each new zip over it as well.
