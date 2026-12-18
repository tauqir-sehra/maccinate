# maccinate

**maccinate** is a free, open-source native macOS app that helps everyday Mac users understand and fix privacy and security exposures on their Mac — with plain-English explanations, safe 1-click fixes, full Undo support, and zero telemetry or third-party dependencies.

## Download & Install
1. Download the latest **`maccinate-<version>.dmg`** from the [Releases page](https://github.com/tauqir-sehra/maccinate/releases).
2. Double-click the `.dmg` file and drag **`maccinate.app`** into your **Applications** folder.
3. Open **maccinate** from Applications.
   - *First-time open note (if using an ad-hoc signed release):* If macOS displays a warning that the developer cannot be verified, open **System Settings → Privacy & Security**, scroll down, and click **Open Anyway**.

## Highlights
- **Clear Risk & Privacy Ranking:** Every check is ranked by severity (`Critical` → `Low` → `Advisory`) and tagged **Privacy** or **Security**, with three selectable profiles (*Balanced Hardening*, *Everyday Privacy*, *High-Risk / Paranoid*).
- **Fixes What macOS Allows + Guides What macOS Protects:** Automatically fixes writable settings (with 1-click **Undo** and Touch ID / Admin confirmation when needed), and opens the exact System Settings pane with step-by-step instructions and live **Check Again** for macOS-protected settings.
- **Calm, Low-Stress Workflow:**
  - **Snooze (Quiet):** Not ready to deal with an item right now? Snooze it for 7 days, 30 days, or until you choose to wake it. Snoozed items stay visible in a quiet muted section instead of disappearing.
  - **Mark as Done:** Check off manual actions you've already handled in System Settings (even when macOS doesn't let apps verify them automatically).
- **Covers Modern macOS Privacy Gaps:** Checks Spotlight *"Help Apple Improve Search"*, Siri & Dictation data sharing, Apple Intelligence & **Apple Intelligence Report**, **Lockdown Mode**, **world-writable system folders**, app permissions (Camera, Microphone, Screen Recording, Accessibility, Contacts, Photos, Folders, Location), and modern **EndpointSecurity** posture (without breaking legacy `audit_control`).
- **100% Local & Private:** Zero network calls, zero analytics, zero external dependencies.

## Supported macOS Versions
maccinate supports **macOS 14 Sonoma, macOS 15 Sequoia, macOS 26 Tahoe, and macOS 27+** (4 major macOS releases) on both Apple Silicon and Intel Macs, automatically adapting OS-specific checks (such as Apple Intelligence on macOS 15.1+ Apple Silicon and Local Network permissions on macOS 15+).

## Complete List of Checks
See **[CHECKS_MANIFEST.md](CHECKS_MANIFEST.md)** for the full catalog of all 46 local checks and 10 cloud/account recommendations, including exact preference keys, commands, macOS version support, and a guide for adding new checks.

## Optional: Full Disk Access
maccinate checks most of your Mac's security and privacy settings right out of the box with **no extra permissions**.

If you want maccinate to also list which apps have **Camera, Microphone, Screen Recording, Accessibility, Contacts, Photos, Full Disk Access, and personal folder** permissions—plus inspect **Safari's privacy settings**—you can optionally enable Full Disk Access for `maccinate.app` in *System Settings → Privacy & Security → Full Disk Access*. You can also skip Full Disk Access entirely and follow the built-in **Learn more** manual guide in System Settings, then click **Mark as Done** in maccinate.

## Building from Source

Requires macOS 14+ and Apple Command Line Tools (`xcode-select --install`).

```bash
# Run unit tests
swift test

# Build & sign build/maccinate.app (native architecture)
./scripts/build_app.sh

# Build a Universal Binary (Apple Silicon + Intel) and package a .dmg
UNIVERSAL=1 ./scripts/build_app.sh
./scripts/create_dmg.sh

# Launch maccinate
open build/maccinate.app
```

### Automated Releases & Optional Apple Notarization
Pushing a version tag (e.g., `git tag v0.1.0 && git push origin v0.1.0`) triggers `.github/workflows/release.yml` to build a Universal Binary `.dmg` and publish a GitHub Release automatically.

To enable full Apple Developer ID signing and notarization in GitHub Actions (removing first-open Gatekeeper prompts), add these repository secrets:
- `APPLE_CERT_P12_BASE64` — Base64-encoded `.p12` containing your `Developer ID Application` certificate
- `APPLE_CERT_PASSWORD` — Password for the `.p12` file
- `APPLE_SIGNING_IDENTITY` — Exact signing identity string (e.g., `Developer ID Application: Your Name (TEAMID)`)
- `APPLE_ID` — Apple ID email for `notarytool`
- `APPLE_TEAM_ID` — 10-character Apple Developer Team ID
- `APPLE_APP_SPECIFIC_PASSWORD` — App-specific password for notarization

### Companion CLI
maccinate also bundles a read-only CLI (`maccinate-cli`) sharing the same `MaccinateCore` engine:
```bash
./build/maccinate.app/Contents/MacOS/maccinate-cli --scan
./build/maccinate.app/Contents/MacOS/maccinate-cli --scan --profile high-risk --markdown
./build/maccinate.app/Contents/MacOS/maccinate-cli --scan --json
```
