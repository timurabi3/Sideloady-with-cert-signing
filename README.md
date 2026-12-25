<div align="center">

# Sideloadly with Certificate Signing (`.p12` + `.mobileprovision`)

**Sign and install iOS apps in Sideloadly using your own Apple Developer Certificate — no Apple ID login, no 7-day expiry, no Anisette server required.**

[![Download Sideloadly-Cert.app](https://img.shields.io/badge/Download-Sideloadly--Cert.app%20(macOS)-007AFF?style=for-the-badge&logo=apple&logoColor=white)](https://github.com/timurabi3/Sideloady-with-cert-signing/releases/latest/download/Sideloadly-Cert-macOS.zip)
[![Release](https://img.shields.io/github/v/release/timurabi3/Sideloady-with-cert-signing?style=for-the-badge&color=2ecc71)](https://github.com/timurabi3/Sideloady-with-cert-signing/releases/latest)
[![Platform](https://img.shields.io/badge/macOS-Intel%20%26%20Apple%20Silicon-1d1d1f?style=for-the-badge&logo=apple)](https://github.com/timurabi3/Sideloady-with-cert-signing/releases/latest)

<br>

<img src="assets/screenshots/sideloadly-cert-overview.png" width="540" alt="Sideloadly with Apple Developer Certificate Signing">

</div>

---

## Why This Exists

Standard Sideloadly requires logging in with an Apple ID and talking to Apple's developer portal via Anisette every time you sign an IPA. If you already have an **Apple Developer Certificate** (`.p12` + `.mobileprovision`) — whether from your own paid developer account or a certificate provider — there was no way to just drop your `.p12` and `.mobileprovision` into Sideloadly and sign offline.

This mod adds a native **Apple Developer Certificate (`.p12` + `.mobileprovision`)** panel directly inside Sideloadly's **Advanced Options**:

<div align="center">
<img src="assets/screenshots/sideloadly-cert-panel.png" width="600" alt="Certificate Drag and Drop Panel under Advanced Options">
</div>

- **Drag & Drop or Upload**: Drop your `.p12` and `.mobileprovision` files right into the panel (or click **Upload `.p12...`** / **Upload `.mobileprovision...`**).
- **Auto Password Detection**: Type your `.p12` password and click **Apply / Verify**, or keep a `PASSWORD.txt` in the same folder as your `.p12` and it unlocks automatically.
- **Zero Apple ID Login**: With **Sign with Apple Developer Certificate** ticked, Sideloadly applies your Advanced Options, the app signs the result locally with your certificate ([zsign](https://github.com/zhlynn/zsign)) and Sideloadly installs it (USB or Wi-Fi) — no Apple ID password, no Anisette. Choose **Export IPA** in Settings to get the signed IPA instead.
- **No auto-update**: this build never updates itself, so a new Sideloadly release can't wipe the certificate features.
- **Full Entitlements & 1-Year Validity**: Preserves your provisioning profile's full validity period and entitlements without free-account 7-day bundle ID mangling.

---

## Download & Install (`.app`)

### One-line install (macOS)

Downloads the latest `Sideloadly-Cert.app` into `/Applications`, clears Gatekeeper quarantine, and opens it:

```bash
curl -fsSL https://raw.githubusercontent.com/timurabi3/Sideloady-with-cert-signing/main/install.sh | bash
```

> **v1.1.2 is built on Sideloadly 0.80 and ships with Sideloadly's self-updater disabled**, so the app can no longer replace itself with a stock Sideloadly build. It also signs large IPAs roughly twice as fast (zsign compression level 1 instead of 6), and the progress bar now reports real signing and install progress instead of staying at 0 %. The older v1.0.x downloads were based on 0.72 and broke on first launch when the updater kicked in.

### Option 1 — Installer package (recommended)

1. [**Download `Sideloadly-Cert-Installer.pkg`**](https://github.com/timurabi3/Sideloady-with-cert-signing/releases/latest/download/Sideloadly-Cert-Installer.pkg) and run it.
   The package isn't notarized by Apple, so macOS blocks it the first time: open **System Settings → Privacy & Security**, click **Open Anyway** and enter your password.
   It installs `Sideloadly-Cert.app` into `/Applications` and bundles `zsign` (Apple Silicon) at `/usr/local`, so certificate signing works without Homebrew.
2. Open `/Applications/Sideloadly-Cert.app`.

### Option 2 — Download the `.app` (ZIP)

1. [**Download `Sideloadly-Cert-macOS.zip` from Releases**](https://github.com/timurabi3/Sideloady-with-cert-signing/releases/latest/download/Sideloadly-Cert-macOS.zip).
2. Unzip it and drag **`Sideloadly-Cert.app`** into `/Applications`.
3. Certificate signing needs `zsign` (`brew install zsign`). Intel Macs always need this — the installer's bundled zsign is arm64 only.
4. If macOS blocks the first launch, click **Open Anyway** under **System Settings → Privacy & Security**, or run this once in Terminal:
   ```bash
   xattr -cr /Applications/Sideloadly-Cert.app
   open /Applications/Sideloadly-Cert.app
   ```

### Option 3 — Patch Your Existing `Sideloadly.app`

If you have an official `Sideloadly.app` (0.80, or 0.72 and older) and want to build the patched `.app` yourself (needs Xcode command line tools; quit the target app first):

```bash
git clone https://github.com/timurabi3/Sideloady-with-cert-signing.git
cd Sideloady-with-cert-signing

./bin/sideloadly-cert-patcher \
  --source /Applications/Sideloadly.app \
  --output /Applications/Sideloadly-Cert.app
```

---

## How to Sign an IPA with Your Certificate

1. Open **`Sideloadly-Cert.app`** and click **Advanced Options**.
2. In **Sign with Apple Developer Certificate (`.p12` + `.mobileprovision`)** (tick the box):
   - **Drag and drop** your `.p12` and `.mobileprovision` files into the box (together, one by one, or as a folder), **or**
   - Click **Upload `.p12...`** and **Upload `.mobileprovision...`**.
3. Enter your `.p12` password in **.p12 Password** and click **Apply / Verify** (if you have a `PASSWORD.txt` next to your `.p12`, it is picked up automatically).
4. Once the status bar turns green (`✓ Active: ... | Expires: ...`), pick your iPhone, drop your `.ipa` into Sideloadly and click **Start**. Untick the box to sign with an Apple ID again.

**Installing to the Mac itself isn't supported while the box is ticked.** If **Apple Silicon** is the selected device, Start stops with *"Select your iPhone or iPad (not this Mac)"* and nothing is installed. **Export IPA** works with any selected device. While the box is ticked, a run that can't be signed always fails; Sideloadly never installs an unsigned copy instead.

---

## Command-Line Signer (Optional)

You can also sign IPAs directly from the terminal with `zsign` (default). The old `--engine sideloadly` needs a Sideloadly 0.72 app:

```bash
# Inspect a certificate folder (.p12 + .mobileprovision + optional PASSWORD.txt)
./bin/sideloadly-cert-sign inspect --cert-dir "/path/to/cert-folder"

# Sign an IPA offline
./bin/sideloadly-cert-sign sign \
  --ipa MyApp.ipa \
  --output MyApp-Signed.ipa \
  --cert-dir "/path/to/cert-folder"
```

---

## Project Layout

- `src/slcert/` — Sideloadly **0.80+** support: `gopatch.py` (updater removal, library injection) and `native/` (certificate store, engine hooks, panel).
- `src/sideloadly_dylib_proxy.mm` — Sideloadly 0.72: Objective-C++ & Qt5 dylib proxy (`Frameworks/sideloadly.dylib`) that injects the **Apple Developer Certificate** panel into Sideloadly's **Advanced Options** UI.
- `src/sideloadly_cert_hook.py` — In-process Python hook for `sideloadly.wrap.accounts` and `sideloadly.wrap.run` driving `GuiImpactor` offline with local `.p12` + `.mobileprovision` credentials.
- `bin/sideloadly-cert-patcher` — Builds and ad-hoc signs `Sideloadly-Cert.app` from an official `Sideloadly.app`, with auto-update removed.
- `bin/sideloadly-cert-sign` — Standalone CLI for certificate inspection and IPA signing.

## Tests

The tests need a pristine Sideloadly 0.80 app (`--source`, or `SL_STOCK_GO_APP`) and a certificate folder at `~/Desktop/apple dev certificate`.

```bash
python3 tests/test_cert_signing.py                               # certificate store, CLI and patcher
python3 tests/verify_updater.py --workdir /tmp/slcert-updater    # the patched app never runs the updater
python3 tests/run_e2e.py install --workdir /tmp/slcert-e2e       # GUI run; also: panel, nomods, export, mac, mac-export, toggle
```

`run_e2e.py` drives a separate test copy on its own port with its own home folder. That copy never installs to a device or to this Mac, and the run fails if anything in `/Applications` changes.
