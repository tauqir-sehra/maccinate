import Foundation

public enum RecommendationsCatalog {
    public static let all: [RecommendationItem] = [
        RecommendationItem(
            id: "rec.icloud_adp",
            title: "Enable iCloud Advanced Data Protection (End-to-End Encryption)",
            severity: .high,
            axis: .privacy,
            whyItMatters: "By default, Apple holds encryption keys for iCloud Backups, iCloud Drive, Photos, and Notes. Enabling Advanced Data Protection makes almost all iCloud categories end-to-end encrypted so neither Apple nor a cloud breach can read your data.",
            howToDoIt: [
                "Open System Settings → Apple Account (your name at top-left) → iCloud.",
                "Scroll down and click Advanced Data Protection.",
                "Set up an Account Recovery Contact or offline Recovery Key first, then turn it On."
            ],
            settingsURL: SystemSettingsURL.appleAccount,
            settingsLabel: "Open Apple Account Settings"
        ),
        RecommendationItem(
            id: "rec.delete_siri_history",
            title: "Delete Cloud Siri & Dictation History",
            severity: .medium,
            axis: .privacy,
            whyItMatters: "Disabling Siri or Siri Data Sharing locally stops *future* sharing, but does not automatically erase voice/text interaction logs already stored on Apple's servers.",
            howToDoIt: [
                "Open System Settings → Apple Intelligence & Siri.",
                "Click Siri History → Delete Siri & Dictation History."
            ],
            settingsURL: SystemSettingsURL.siri,
            settingsLabel: "Open Apple Intelligence & Siri"
        ),
        RecommendationItem(
            id: "rec.filevault_offline_key",
            title: "Store FileVault Recovery Key Offline (Not in iCloud)",
            severity: .medium,
            axis: .both,
            whyItMatters: "If your FileVault recovery key is escrowed in iCloud without Advanced Data Protection, compromise of your Apple Account or a legal subpoena could unlock your disk encryption.",
            howToDoIt: [
                "When enabling FileVault (or rotating keys via fdesetup changerecovery -personal), choose a Personal Recovery Key.",
                "Save it in an offline password manager or printed safe copy instead of iCloud escrow."
            ],
            settingsURL: SystemSettingsURL.privacySecurity,
            settingsLabel: "Open Privacy & Security"
        ),
        RecommendationItem(
            id: "rec.private_relay_hide_email",
            title: "Use iCloud Private Relay & Hide My Email",
            severity: .medium,
            axis: .privacy,
            whyItMatters: "iCloud Private Relay hides your IP address and Safari browsing activity from both your ISP and visited websites via a dual-hop relay; Hide My Email prevents cross-site tracking via email addresses.",
            howToDoIt: [
                "Open System Settings → Apple Account → iCloud.",
                "Enable Private Relay (requires iCloud+) and use Hide My Email for new sign-ups."
            ],
            settingsURL: SystemSettingsURL.appleAccount,
            settingsLabel: "Open Apple Account Settings"
        ),
        RecommendationItem(
            id: "rec.apple_account_2fa_keys",
            title: "Audit Apple Account Trusted Devices & Hardware Security Keys",
            severity: .high,
            axis: .security,
            whyItMatters: "Your Apple Account controls Find My, iCloud data, Passwords/Keychain, and Messages sync. Removing old devices and adding FIDO2 Hardware Security Keys defeats phishing attacks.",
            howToDoIt: [
                "Open System Settings → Apple Account → Sign-In & Security.",
                "Confirm Two-Factor Authentication is On and optionally enroll two FIDO2 Hardware Security Keys.",
                "Review the Devices list and remove any device you no longer own."
            ],
            settingsURL: SystemSettingsURL.appleAccount,
            settingsLabel: "Open Apple Account Settings"
        ),
        RecommendationItem(
            id: "rec.mail_privacy",
            title: "Enable Mail Privacy Protection in Apple Mail",
            severity: .medium,
            axis: .privacy,
            whyItMatters: "Marketing and tracking emails embed invisible 1×1 tracking pixels that reveal when you open an email, your IP address, and your approximate location.",
            howToDoIt: [
                "Open the Apple Mail app → Settings (Cmd+,) → Privacy.",
                "Check 'Protect Mail Activity' (or 'Hide IP address' and 'Block all remote content')."
            ]
        ),
        RecommendationItem(
            id: "rec.standard_daily_account",
            title: "Consider a Standard (Non-Admin) Daily User Account",
            severity: .medium,
            axis: .security,
            whyItMatters: "Running daily browsing as a Standard user adds an extra authorization boundary against privilege escalation and accidental system changes.",
            howToDoIt: [
                "Create a dedicated Admin account in System Settings → Users & Groups, then downgrade your everyday account to Standard (only if you are comfortable authenticating with the admin credentials when installing apps)."
            ]
        ),
        RecommendationItem(
            id: "rec.encrypted_backups",
            title: "Verify All Backups (Time Machine / External Drives) Are Encrypted",
            severity: .high,
            axis: .both,
            whyItMatters: "FileVault only encrypts your internal Mac drive. An unencrypted Time Machine or external SSD contains a full readable copy of your files if lost or stolen.",
            howToDoIt: [
                "Open System Settings → General → Time Machine.",
                "Verify every backup destination is listed as Encrypted (APFS Encrypted)."
            ],
            settingsURL: SystemSettingsURL.general,
            settingsLabel: "Open General Settings"
        ),
        RecommendationItem(
            id: "rec.outbound_edr_tools",
            title: "Consider Outbound Firewall & EndpointSecurity Monitors",
            severity: .low,
            axis: .both,
            whyItMatters: "macOS's built-in Application Firewall only blocks *inbound* connections—it does not stop apps from phoning home outbound. Open-source EndpointSecurity tools fill that gap.",
            howToDoIt: [
                "For outbound connection visibility: consider Objective-See's free, open-source LuLu firewall.",
                "For camera/mic alerts and persistence monitoring: consider Objective-See's OverSight and BlockBlock."
            ]
        ),
        RecommendationItem(
            id: "rec.third_party_browsers",
            title: "Harden Non-Safari Browsers (Chrome, Firefox, Brave, Arc)",
            severity: .medium,
            axis: .privacy,
            whyItMatters: "If you browse outside Safari, macOS privacy toggles don't control Chrome or Firefox telemetry, ad-topic APIs, sync data, or over-privileged browser extensions.",
            howToDoIt: [
                "Audit installed browser extensions and remove any you don't actively need.",
                "Disable search autocomplete telemetry, ad measurement APIs, and enable DNS-over-HTTPS inside your browser's Privacy & Security settings."
            ]
        )
    ]
}
