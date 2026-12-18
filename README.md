# Maccinate

**Maccinate** is a free, open-source native macOS app that helps everyday Mac users understand and fix privacy and security exposures on their Mac — with plain-English explanations, safe 1-click fixes, full Undo support, and zero telemetry or third-party dependencies.

## Highlights
- **Clear Risk & Privacy Ranking:** Every check is ranked by severity (`Critical` → `Low` → `Advisory`) and tagged **Privacy** or **Security**, with three selectable profiles (*Balanced Hardening*, *Everyday Privacy*, *High-Risk / Paranoid*).
- **Fixes What macOS Allows + Guides What macOS Protects:** Automatically fixes writable settings (with 1-click **Undo** and Touch ID / Admin confirmation when needed), and opens the exact System Settings pane with step-by-step instructions and live **Check Again** for macOS-protected settings.
- **Calm, Low-Stress Workflow:**
  - **Snooze (Quiet):** Not ready to deal with an item right now? Snooze it for 7 days, 30 days, or until you choose to wake it. Snoozed items stay visible in a quiet muted section instead of disappearing.
  - **Mark as Done:** Check off manual actions you've already handled in System Settings (even when macOS doesn't let apps verify them automatically).
- **Covers Modern macOS Privacy Gaps:** Checks Spotlight *"Help Apple Improve Search"*, Siri & Dictation data sharing, Apple Intelligence & **Apple Intelligence Report**, **Lockdown Mode**, **world-writable system folders**, app permissions (Camera, Microphone, Screen Recording, Accessibility, Contacts, Photos, Folders, Location), and modern **EndpointSecurity** posture (without breaking legacy `audit_control`).
- **100% Local & Private:** Zero network calls, zero analytics, zero external dependencies.

## Supported macOS Versions
Maccinate supports **macOS 14 Sonoma, macOS 15 Sequoia, macOS 26 Tahoe, and macOS 27+** (4 major macOS releases) on both Apple Silicon and Intel Macs, automatically adapting OS-specific checks (such as Apple Intelligence on macOS 15.1+ Apple Silicon and Local Network permissions on macOS 15+).

## Complete List of Checks
See **[CHECKS_MANIFEST.md](CHECKS_MANIFEST.md)** for the full catalog of all 46 local checks and 10 cloud/account recommendations, including exact preference keys, commands, macOS version support, and a guide for adding new checks.

## Optional: Full Disk Access
Maccinate checks most of your Mac's security and privacy settings right out of the box with **no extra permissions**.

If you want Maccinate to also list which apps have **Camera, Microphone, Screen Recording, Accessibility, Contacts, Photos, Full Disk Access, and personal folder** permissions—plus inspect **Safari's privacy settings**—you can optionally enable Full Disk Access for `Maccinate.app` in *System Settings → Privacy & Security → Full Disk Access*. You can also skip Full Disk Access entirely and follow the built-in **Learn more** manual guide in System Settings, then click **Mark as Done** in Maccinate.

## Building from Source

Requires macOS 14+ and Apple Command Line Tools (`xcode-select --install`).

```bash
# Run unit tests
swift test

# Build & sign build/Maccinate.app (native architecture)
./scripts/build_app.sh

# Or build a Universal Binary (Apple Silicon + Intel) for distribution
UNIVERSAL=1 ./scripts/build_app.sh

# Launch Maccinate
open build/Maccinate.app
```

### Optional Persistent Local Code Signing
Ad-hoc signing (`SIGN_IDENTITY=-`, the default) works right away. If you frequently rebuild from source and want macOS to remember your optional Full Disk Access grant across rebuilds, sign with a local Keychain certificate or Developer ID:

```bash
SIGN_IDENTITY="Your Certificate Name" ./scripts/build_app.sh
```

### Companion CLI
Maccinate also bundles a read-only CLI (`maccinate-cli`) sharing the same `MaccinateCore` engine:
```bash
./build/Maccinate.app/Contents/MacOS/maccinate-cli --scan
./build/Maccinate.app/Contents/MacOS/maccinate-cli --scan --profile high-risk --markdown
./build/Maccinate.app/Contents/MacOS/maccinate-cli --scan --json
```
