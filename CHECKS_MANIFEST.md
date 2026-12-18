# maccinate Checks Manifest

> **Single-source catalog of every automated check and manual recommendation in maccinate.**
> Intended for contributors and LLMs maintaining maccinate as Apple introduces new macOS privacy/security features.
> A unit test (`manifestCoversEveryRegisteredCheckID` in `Tests/MaccinateCoreTests/MaccinateCoreTests.swift`) verifies that every registered check ID in `CheckRegistry.runAllChecks()` appears in this document.

---

## Local Checks (46 Checks across 9 Domains)

### 1. Platform & Boot (`Sources/MaccinateCore/Checks/PlatformChecks.swift`)

| ID | Title | Severity (High-Risk) | Axis | Fix Mode | Safe Batch | macOS Support | Data Source / Command |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| `platform.sip` | System Integrity Protection (SIP) | Critical | Security | Guided Settings | No | 14+ | `/usr/bin/csrutil status` |
| `platform.authenticated_root` | Sealed System Volume (Authenticated Root) | Critical | Security | Guided Settings | No | 14+ | `/usr/bin/csrutil authenticated-root status` |
| `platform.filevault` | FileVault Full-Disk Encryption | Critical | Both | Guided Settings | No | 14+ | `/usr/bin/fdesetup status` |
| `platform.gatekeeper` | Gatekeeper App Verification | Critical | Security | Auto-Fix (Admin) | Yes | 14+ | `/usr/sbin/spctl --status` |
| `platform.software_updates` | Automatic Security & XProtect Updates | High | Security | Auto-Fix (Admin) | Yes | 14+ | `/Library/Preferences/com.apple.SoftwareUpdate` (`AutomaticCheckEnabled`, `AutomaticDownload`, `CriticalUpdateInstall`, `ConfigDataInstall`) |
| `platform.lockdown_mode` | Lockdown Mode | Advisory (High) | Security | Guided Settings | No | 14+ | `.GlobalPreferences` → `LDMGlobalEnabled` |

### 2. AI, Siri & Search (`Sources/MaccinateCore/Checks/AISiriSearchChecks.swift`)

| ID | Title | Severity (High-Risk) | Axis | Fix Mode | Safe Batch | macOS Support | Data Source / Command |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| `ai.spotlight_improve_search` | Spotlight: "Help Apple Improve Search" | Medium (High) | Privacy | Auto-Fix | Yes | 14+ | `com.apple.assistant.support` → `"Search Queries Data Sharing Status"` (`2` = opt-out) |
| `ai.siri_data_sharing` | Siri & Dictation Data Sharing ("Improve Siri") | Medium (High) | Privacy | Auto-Fix | Yes | 14+ | `com.apple.assistant.support` → `"Siri Data Sharing Opt-In Status"` (`2` = opt-out) |
| `ai.siri_enabled` | Ask Siri Active | Medium (High) | Privacy | Auto-Fix | No | 14+ | `com.apple.assistant.support` → `"Assistant Enabled"` & `com.apple.Siri` |
| `ai.spotlight_suggestions` | Spotlight & Look Up Internet Suggestions | Medium | Privacy | Auto-Fix | Yes | 14+ | `com.apple.lookup.shared` → `LookupSuggestionsDisabled` |
| `ai.apple_intelligence` | Apple Intelligence (On-Device & Private Cloud Compute) | Medium (High) | Privacy | Guided Settings | No | 15.1+ (Apple Silicon) | `com.apple.CloudSubscriptionFeatures.optIn` (N/A on macOS 13–14 or Intel) |
| `ai.apple_intelligence_report` | Apple Intelligence Report (Activity Logging) | Medium | Privacy | Guided Settings | No | 15.1+ (Apple Silicon) | Privacy & Security → Apple Intelligence Report (N/A on macOS 13–14 or Intel) |
| `ai.third_party_extensions` | Apple Intelligence Third-Party Extensions (e.g. ChatGPT) | Medium | Privacy | Guided Settings | No | 15.1+ (Apple Silicon) | `com.apple.Siri` + Siri → Extensions UI (N/A on macOS 13–14 or Intel) |

### 3. Telemetry & Ads (`Sources/MaccinateCore/Checks/TelemetryChecks.swift`)

| ID | Title | Severity (High-Risk) | Axis | Fix Mode | Safe Batch | macOS Support | Data Source / Command |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| `telemetry.diagnostics` | Share Mac Analytics & App Developer Telemetry | Medium | Privacy | Auto-Fix (Admin) | Yes | 14+ | `/Library/Application Support/CrashReporter/DiagnosticMessagesHistory.plist` (`AutoSubmit`, `ThirdPartyDataSubmit`) + legacy `com.apple.SubmitDiagInfo` |
| `telemetry.personalized_ads` | Apple Personalized Advertising | Low | Privacy | Auto-Fix | Yes | 14+ | `com.apple.AdLib` → `allowApplePersonalizedAdvertising` |
| `telemetry.crash_reporter` | Crash Reporter Auto-Prompt | Low | Privacy | Auto-Fix | Yes | 14+ | `com.apple.CrashReporter` → `DialogType` (`none`) |

### 4. App Permissions / TCC (`Sources/MaccinateCore/Checks/TCCChecks.swift`)

| ID | Title | Severity (High-Risk) | Axis | Fix Mode | Safe Batch | macOS Support | Data Source / Command |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| `tcc.full_disk_access` | Full Disk Access App Audit | High | Both | Guided Settings | No | 14+ (FDA for auto-list) | WAL-safe snapshot of System & User `TCC.db` (`kTCCServiceSystemPolicyAllFiles`) |
| `tcc.screen_accessibility` | Screen Recording, Accessibility & Input Monitoring | High | Both | Guided Settings | No | 14+ (FDA for auto-list) | WAL-safe snapshot of System & User `TCC.db` (`kTCCServiceScreenCapture`, `kTCCServiceAudioCapture`, `kTCCServiceAccessibility`, `kTCCServiceListenEvent`) |
| `tcc.sensors_files` | Camera, Microphone, Contacts, Photos & Folder Access | Medium | Privacy | Guided Settings | No | 14+ (FDA for auto-list) | WAL-safe snapshot of User & System `TCC.db` (Camera, Mic, Contacts, Photos, Calendar, Reminders, Bluetooth, Desktop/Documents/Downloads/Volumes) |
| `tcc.location_services` | Location Services & Significant Locations | Medium (High) | Privacy | Guided Settings | No | 14+ | `/var/db/locationd/Library/Preferences/ByHost/com.apple.locationd.*.plist` (`LocationServicesEnabled`) |
| `tcc.local_network` | Local Network Access Permissions | Medium | Privacy | Guided Settings | No | 15+ (Advisory on 13–14) | Privacy & Security → Local Network |

### 5. Network & Sharing (`Sources/MaccinateCore/Checks/NetworkChecks.swift`)

| ID | Title | Severity (High-Risk) | Axis | Fix Mode | Safe Batch | macOS Support | Data Source / Command |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| `network.firewall` | Application Firewall | Critical | Security | Auto-Fix (Admin) | Yes | 14+ | `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` |
| `network.stealth_mode` | Firewall Stealth Mode | Medium | Both | Auto-Fix (Admin) | Yes | 14+ | `socketfilterfw --getstealthmode` |
| `network.firewall_auto_signed` | Firewall: Auto-Allow Downloaded Signed Apps | Medium | Security | Auto-Fix (Admin) | Yes | 14+ | `socketfilterfw --getallowsigned` |
| `network.ssh` | Remote Login (SSH Server) | High | Security | Auto-Fix (Admin) | No | 14+ | `launchctl print system/com.openssh.sshd` & `print-disabled` |
| `network.remote_apple_events` | Remote Apple Events | High | Security | Auto-Fix (Admin) | Yes | 14+ | `launchctl print system/com.apple.AEServer` |
| `network.file_sharing` | File Sharing (SMB Server) | High | Both | Auto-Fix (Admin) | No | 14+ | `launchctl print system/com.apple.smbd` |
| `network.screen_sharing_ard` | Screen Sharing, Remote Management & Content Caching | High | Security | Guided Settings | No | 14+ | `launchctl print` for `screensharing`, `RemoteDesktop.agent`, `AssetCache` |
| `network.printer_sharing` | Printer Sharing (CUPS) | Medium | Security | Auto-Fix (Admin) | Yes | 14+ | `/usr/sbin/cupsctl` (`_share_printers=1`) |
| `network.airplay_receiver` | AirPlay Receiver | Medium | Both | Auto-Fix | Yes | 14+ | `com.apple.controlcenter` → `AirplayRecieverEnabled` |
| `network.airdrop` | AirDrop Discovery Mode | Low/Med (Med) | Both | Auto-Fix | If Everyone | 14+ | `com.apple.sharingd` → `DiscoverableMode` |
| `network.bonjour` | Bonjour Multicast Advertisements | Low (Med) | Privacy | Auto-Fix (Admin) | No | 14+ | `/Library/Preferences/com.apple.mDNSResponder.plist` → `NoMulticastAdvertisements` |
| `network.dns_encryption` | Encrypted DNS (DoH / DoT) & Wi-Fi Privacy | Medium | Privacy | Guided Settings | No | 14+ | `/usr/sbin/scutil --dns` |

### 6. Auditing & Persistence (`Sources/MaccinateCore/Checks/AuditPersistChecks.swift`)

| ID | Title | Severity (High-Risk) | Axis | Fix Mode | Safe Batch | macOS Support | Data Source / Command |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| `audit.endpoint_security` | Security Auditing: EndpointSecurity API (vs. legacy audit_control) | Advisory | Security | Informational | No | 14+ (adapts 13 vs 14+) | `systemextensionsctl list`, `/usr/bin/eslogger`, `launchctl print system/com.apple.auditd` |
| `audit.persistence` | Background Persistence (LaunchAgents, LaunchDaemons & Cron) | High | Security | Guided Settings | No | 14+ | `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`, `crontab -l` |

### 7. Filesystem & Privileges (`Sources/MaccinateCore/Checks/FilesystemChecks.swift`)

| ID | Title | Severity (High-Risk) | Axis | Fix Mode | Safe Batch | macOS Support | Data Source / Command |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| `fs.world_writable_folders` | World-Writable System & Application Folders | Critical | Security | Auto-Fix (Admin) | No | 14+ | Bounded POSIX walk of `/Applications`, `/Library/LaunchDaemons`, `/Library/LaunchAgents`, `/usr/local`, `/opt`, `/etc` (flags `o+w` without sticky bit `0o1000`) |
| `fs.home_permissions` | Home Folder Permissions (~) | Low (Med) | Privacy | Auto-Fix | No | 14+ | POSIX mode on `~` (hardened = `0700`) |

### 8. Physical & Lock Screen (`Sources/MaccinateCore/Checks/PhysicalChecks.swift`)

| ID | Title | Severity (High-Risk) | Axis | Fix Mode | Safe Batch | macOS Support | Data Source / Command |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| `physical.auto_login` | Automatic Login | High | Security | Auto-Fix (Admin) | Yes | 14+ | `/Library/Preferences/com.apple.loginwindow` → `autoLoginUser` |
| `physical.guest_account` | Guest User Account | Low | Security | Auto-Fix (Admin) | Yes | 14+ | `/Library/Preferences/com.apple.loginwindow` → `GuestEnabled` |
| `physical.password_hints` | Login Screen Password Hints | Low | Security | Auto-Fix (Admin) | Yes | 14+ | `/Library/Preferences/com.apple.loginwindow` → `RetriesUntilHint` |
| `physical.wake_on_lan` | Wake for Network Access (Wake-on-LAN) | Medium | Security | Auto-Fix (Admin) | Yes | 14+ | `/usr/bin/pmset -g custom` (`womp`) |
| `physical.lock_screen` | Lock Screen Auto-Lock & Immediate Password | Medium | Security | Guided Settings | No | 14+ | `com.apple.screensaver` + `pmset -g custom` (`displaysleep`) |
| `physical.usb_accessories` | USB & Thunderbolt "Allow Accessories to Connect" | High | Security | Guided Settings | No | 14+ (Apple Silicon) | Privacy & Security → Allow accessories to connect (Advisory on Intel) |

### 9. Browser & Continuity (`Sources/MaccinateCore/Checks/AppContinuityChecks.swift`)

| ID | Title | Severity (High-Risk) | Axis | Fix Mode | Safe Batch | macOS Support | Data Source / Command |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| `apps.safari_privacy` | Safari Privacy (Auto-Open Safe Files & Search Suggestions) | Medium | Both | Auto-Fix / Guided | Yes (with FDA) | 14+ | `~/Library/Containers/com.apple.Safari/Data/Library/Preferences/com.apple.Safari.plist` |
| `apps.handoff` | Handoff & Universal Clipboard (Continuity) | Low (Med) | Privacy | Auto-Fix | No | 14+ | `defaults -currentHost read com.apple.coreservices.useractivityd` |
| `apps.captive_portal` | Captive Portal Auto-Popup (Captive Network Assistant) | Low | Security | Auto-Fix (Admin) | No | 14+ | `/Library/Preferences/SystemConfiguration/com.apple.captive.control` → `Active` |

---

## Tier C: Unverifiable Cloud, Account & Operational Recommendations (`Sources/MaccinateCore/Checks/Recommendations.swift`)

| ID | Title | Severity | Axis |
| :--- | :--- | :--- | :--- |
| `rec.icloud_adp` | Enable iCloud Advanced Data Protection (End-to-End Encryption) | High | Privacy |
| `rec.delete_siri_history` | Delete Cloud Siri & Dictation History | Medium | Privacy |
| `rec.filevault_offline_key` | Store FileVault Recovery Key Offline (Not in iCloud) | Medium | Both |
| `rec.private_relay_hide_email` | Use iCloud Private Relay & Hide My Email | Medium | Privacy |
| `rec.apple_account_2fa_keys` | Audit Apple Account Trusted Devices & Hardware Security Keys | High | Security |
| `rec.mail_privacy` | Enable Mail Privacy Protection in Apple Mail | Medium | Privacy |
| `rec.standard_daily_account` | Consider a Standard (Non-Admin) Daily User Account | Medium | Security |
| `rec.encrypted_backups` | Verify All Backups (Time Machine / External Drives) Are Encrypted | High | Both |
| `rec.outbound_edr_tools` | Consider Outbound Firewall & EndpointSecurity Monitors | Low | Both |
| `rec.third_party_browsers` | Harden Non-Safari Browsers (Chrome, Firefox, Brave, Arc) | Medium | Privacy |

---

## How to Add a New Check (Developer & LLM Checklist)

1. **Choose the right module** under `Sources/MaccinateCore/Checks/` (or add a new file if introducing a new domain).
2. **Pick a stable dot-namespaced ID** (e.g., `ai.new_feature_name`) and write a concise `///` doc comment explaining the threat, exact plist/CLI/SQLite source, and macOS version introduced.
3. **Gate OS-specific features** using `MacOSEnvironment` (`Sources/MaccinateCore/SystemInfo.swift`) so older macOS versions (14+) or Intel Macs report N/A cleanly instead of false alarms.
4. **Always provide `undoCommands`** for every `.autoUser` / `.autoAdmin` check, and set `safeForBatchFix: true` **only** if turning it off will not surprise or disrupt a typical user.
5. **Register the check** in BOTH `runAllChecks()` and `runSingleCheck(id:)` inside `Sources/MaccinateCore/CheckRegistry.swift`.
6. **Document it in this `CHECKS_MANIFEST.md`** and add unit test coverage in `Tests/MaccinateCoreTests/MaccinateCoreTests.swift` (`swift test` enforces that every registered ID appears in `CHECKS_MANIFEST.md`).
