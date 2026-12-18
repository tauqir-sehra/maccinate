import Foundation

/// Audits network firewall posture, inbound sharing daemons, proximity protocols, and DNS privacy.
///
/// Covers:
/// - `network.firewall`: Application Firewall global state (`socketfilterfw --getglobalstate`)
/// - `network.stealth_mode`: Ignore ICMP pings & unsolicited probes (`socketfilterfw --getstealthmode`)
/// - `network.firewall_auto_signed`: Block silent auto-allow for downloaded signed apps (`socketfilterfw --getallowsigned`)
/// - `network.ssh`: Remote Login / `sshd` (`launchctl` + `systemsetup`)
/// - `network.remote_apple_events`: Remote AppleScript control (`AEServer`)
/// - `network.file_sharing`: Inbound SMB server (`smbd`)
/// - `network.screen_sharing_ard`: Screen Sharing, Remote Management (ARD), and Content Caching
/// - `network.printer_sharing`: Network-exposed CUPS printer sharing (`cupsctl`)
/// - `network.airplay_receiver`: Inbound AirPlay Receiver (`AirplayRecieverEnabled` — note Apple's real spelling)
/// - `network.airdrop`: AirDrop discovery scope (`com.apple.sharingd → DiscoverableMode`)
/// - `network.bonjour`: mDNS multicast advertisement suppression (`NoMulticastAdvertisements`)
/// - `network.dns_encryption`: Plaintext DNS vs. encrypted DoH/DoT resolver inspection (`scutil --dns`)
public enum NetworkChecks {
    public static func runAll(runner: CommandExecuting) -> [CheckFinding] {
        [
            checkFirewallEnabled(runner: runner),
            checkFirewallStealth(runner: runner),
            checkFirewallAutoAllowSigned(runner: runner),
            checkRemoteLoginSSH(runner: runner),
            checkRemoteAppleEvents(runner: runner),
            checkFileSharingSMB(runner: runner),
            checkScreenSharingAndARD(runner: runner),
            checkPrinterSharing(runner: runner),
            checkAirPlayReceiver(runner: runner),
            checkAirDropMode(runner: runner),
            checkBonjourMulticast(runner: runner),
            checkDNSEncryption(runner: runner)
        ]
    }

    /// Checks `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate`.
    /// Note: macOS 13–14 print `State = 1/2`; macOS 15–27 print `Firewall is enabled. (State = 1)`. Both are handled.
    public static func checkFirewallEnabled(runner: CommandExecuting) -> CheckFinding {
        let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        let out = runner.run(fw, ["--getglobalstate"])
        let text = out.combined.lowercased()
        let enabled = text.contains("enabled") || text.contains("state = 1") || text.contains("state = 2")

        return CheckFinding(
            id: "network.firewall",
            title: "Application Firewall",
            category: .network,
            severity: .critical,
            axis: .security,
            status: enabled ? .hardened : .exposed,
            fixMode: .autoAdmin,
            safeForBatchFix: true,
            currentValue: out.combined.isEmpty ? "Unknown" : out.combined,
            recommendedValue: "Enabled",
            threatExplanation: "Without the firewall enabled, any listening service or local server on your Mac accepts unsolicited inbound connections on coffee-shop, airport, or office networks.",
            usabilityTradeoff: "Almost zero friction—outbound internet traffic works normally, and macOS prompts if an app legitimately needs inbound connections.",
            details: [out.combined].filter { !$0.isEmpty },
            settingsURL: SystemSettingsURL.network,
            settingsButtonLabel: "Open Network Settings",
            fixCommands: [
                FixCommandSpec(executable: fw, arguments: ["--setglobalstate", "on"], requiresAdmin: true)
            ],
            undoCommands: [
                FixCommandSpec(executable: fw, arguments: ["--setglobalstate", "off"], requiresAdmin: true)
            ],
            undoDescription: "Turn off Application Firewall"
        )
    }

    /// Checks `socketfilterfw --getstealthmode`. When on, macOS drops ICMP ping and unexpected probe responses.
    public static func checkFirewallStealth(runner: CommandExecuting) -> CheckFinding {
        let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        let out = runner.run(fw, ["--getstealthmode"])
        let text = out.combined.lowercased()
        let enabled = text.contains("enabled") || text.contains("mode is on")

        return CheckFinding(
            id: "network.stealth_mode",
            title: "Firewall Stealth Mode",
            category: .network,
            severity: .medium,
            axis: .both,
            status: enabled ? .hardened : .exposed,
            fixMode: .autoAdmin,
            safeForBatchFix: true,
            currentValue: out.combined.isEmpty ? "Unknown" : out.combined,
            recommendedValue: "Stealth mode enabled",
            threatExplanation: "When Stealth Mode is off, your Mac replies to network pings and port-scan probes, making it easy for attackers on public Wi-Fi to discover and fingerprint your machine.",
            usabilityTradeoff: "Other devices won't be able to ping your Mac; normal web browsing, video calls, and AirDrop are unaffected.",
            details: [out.combined].filter { !$0.isEmpty },
            settingsURL: SystemSettingsURL.network,
            settingsButtonLabel: "Open Network Settings",
            fixCommands: [
                FixCommandSpec(executable: fw, arguments: ["--setstealthmode", "on"], requiresAdmin: true)
            ],
            undoCommands: [
                FixCommandSpec(executable: fw, arguments: ["--setstealthmode", "off"], requiresAdmin: true)
            ],
            undoDescription: "Turn off Firewall Stealth Mode"
        )
    }

    /// Checks `socketfilterfw --getallowsigned` for automatic inbound firewall allowance of downloaded third-party apps.
    public static func checkFirewallAutoAllowSigned(runner: CommandExecuting) -> CheckFinding {
        let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        let out = runner.run(fw, ["--getallowsigned"])
        let text = out.combined.lowercased()
        let downloadedAllowed = text.contains("automatically allow downloaded signed software enabled")

        return CheckFinding(
            id: "network.firewall_auto_signed",
            title: "Firewall: Auto-Allow Downloaded Signed Apps",
            category: .network,
            severity: .medium,
            axis: .security,
            status: downloadedAllowed ? .exposed : .hardened,
            fixMode: .autoAdmin,
            safeForBatchFix: true,
            currentValue: downloadedAllowed ? "Automatically allows downloaded signed apps" : "Prompts before allowing downloaded apps",
            recommendedValue: "Disabled (prompt explicitly for inbound listeners)",
            threatExplanation: "Automatically allowing any signed third-party app to open inbound ports lets adware, bundled web servers, or compromised tools accept LAN connections without notifying you.",
            usabilityTradeoff: "You may occasionally see a one-time 'Allow incoming network connections?' prompt when running a new peer-to-peer or local-server app.",
            details: [out.combined].filter { !$0.isEmpty },
            fixCommands: [
                FixCommandSpec(executable: fw, arguments: ["--setallowsignedapp", "off"], requiresAdmin: true)
            ],
            undoCommands: [
                FixCommandSpec(executable: fw, arguments: ["--setallowsignedapp", "on"], requiresAdmin: true)
            ],
            undoDescription: "Re-enable auto-allow for downloaded signed apps"
        )
    }

    /// Checks launchd service state for `com.openssh.sshd` (unprivileged alternative to `sudo systemsetup -getremotelogin`).
    public static func checkRemoteLoginSSH(runner: CommandExecuting) -> CheckFinding {
        let launchOut = runner.run("/bin/launchctl", ["print-disabled", "system"])
        let sshDisabledInLaunchd = launchOut.stdout.contains("\"com.openssh.sshd\" => disabled")
            || launchOut.stdout.contains("\"com.openssh.sshd\" => true")
        let sshRunning = runner.run("/bin/launchctl", ["print", "system/com.openssh.sshd"]).succeeded

        let exposed = sshRunning || (!sshDisabledInLaunchd && launchOut.succeeded && launchOut.stdout.contains("com.openssh.sshd"))

        return CheckFinding(
            id: "network.ssh",
            title: "Remote Login (SSH Server)",
            category: .network,
            severity: .high,
            axis: .security,
            status: exposed ? .exposed : .hardened,
            fixMode: .autoAdmin,
            safeForBatchFix: false,
            currentValue: exposed ? "Enabled (sshd active)" : "Disabled",
            recommendedValue: "Disabled unless you explicitly log in to this Mac remotely",
            threatExplanation: "An open SSH server exposes your Mac to remote login brute-force attempts and credential-stuffing attacks over local or routed networks.",
            usabilityTradeoff: "Turns off inbound remote login to this Mac. Connecting outbound to remote servers continues working normally.",
            settingsURL: SystemSettingsURL.sharing,
            settingsButtonLabel: "Open Sharing Settings",
            fixCommands: [
                FixCommandSpec(executable: "/usr/sbin/systemsetup", arguments: ["-f", "-setremotelogin", "off"], requiresAdmin: true)
            ],
            undoCommands: [
                FixCommandSpec(executable: "/usr/sbin/systemsetup", arguments: ["-setremotelogin", "on"], requiresAdmin: true)
            ],
            undoDescription: "Re-enable Remote Login (SSH)"
        )
    }

    /// Checks whether `com.apple.AEServer` (Remote Apple Events) is loaded in launchd.
    public static func checkRemoteAppleEvents(runner: CommandExecuting) -> CheckFinding {
        let running = runner.run("/bin/launchctl", ["print", "system/com.apple.AEServer"]).succeeded

        return CheckFinding(
            id: "network.remote_apple_events",
            title: "Remote Apple Events",
            category: .network,
            severity: .high,
            axis: .security,
            status: running ? .exposed : .hardened,
            fixMode: .autoAdmin,
            safeForBatchFix: true,
            currentValue: running ? "Enabled (AEServer active)" : "Disabled",
            recommendedValue: "Disabled",
            threatExplanation: "Remote Apple Events lets other computers on the network send AppleScript commands to control apps on your Mac.",
            usabilityTradeoff: "Virtually nobody needs Remote Apple Events on a personal Mac.",
            settingsURL: SystemSettingsURL.sharing,
            settingsButtonLabel: "Open Sharing Settings",
            fixCommands: [
                FixCommandSpec(executable: "/usr/sbin/systemsetup", arguments: ["-setremoteappleevents", "off"], requiresAdmin: true)
            ],
            undoCommands: [
                FixCommandSpec(executable: "/usr/sbin/systemsetup", arguments: ["-setremoteappleevents", "on"], requiresAdmin: true)
            ],
            undoDescription: "Re-enable Remote Apple Events"
        )
    }

    /// Checks whether macOS's inbound SMB server (`com.apple.smbd`) is running.
    public static func checkFileSharingSMB(runner: CommandExecuting) -> CheckFinding {
        let running = runner.run("/bin/launchctl", ["print", "system/com.apple.smbd"]).succeeded

        return CheckFinding(
            id: "network.file_sharing",
            title: "File Sharing (SMB Server)",
            category: .network,
            severity: .high,
            axis: .both,
            status: running ? .exposed : .hardened,
            fixMode: .autoAdmin,
            safeForBatchFix: false,
            currentValue: running ? "Enabled (smbd active)" : "Disabled",
            recommendedValue: "Disabled unless actively sharing folders over LAN",
            threatExplanation: "SMB File Sharing opens port 445 on your local network, exposing shared folders and authentication endpoints to lateral movement and credential attacks.",
            usabilityTradeoff: "Stops *other* computers from connecting to your Mac via SMB. You can still connect *to* a NAS or network drive normally.",
            settingsURL: SystemSettingsURL.sharing,
            settingsButtonLabel: "Open Sharing Settings",
            fixCommands: [
                FixCommandSpec(executable: "/bin/launchctl", arguments: ["disable", "system/com.apple.smbd"], requiresAdmin: true),
                FixCommandSpec(executable: "/bin/launchctl", arguments: ["bootout", "system/com.apple.smbd"], requiresAdmin: true)
            ],
            undoCommands: [
                FixCommandSpec(executable: "/bin/launchctl", arguments: ["enable", "system/com.apple.smbd"], requiresAdmin: true)
            ],
            undoDescription: "Re-enable File Sharing (SMB)"
        )
    }

    /// Checks launchd states for Screen Sharing, Apple Remote Desktop (`RemoteDesktop.agent`), and Content Caching (`AssetCache`).
    public static func checkScreenSharingAndARD(runner: CommandExecuting) -> CheckFinding {
        let screenSharing = runner.run("/bin/launchctl", ["print", "system/com.apple.screensharing"]).succeeded
        let ard = runner.run("/bin/launchctl", ["print", "system/com.apple.RemoteDesktop.agent"]).succeeded
        let caching = runner.run("/bin/launchctl", ["print", "system/com.apple.AssetCache"]).succeeded

        var active: [String] = []
        if screenSharing { active.append("Screen Sharing") }
        if ard { active.append("Remote Management (ARD)") }
        if caching { active.append("Content Caching") }

        return CheckFinding(
            id: "network.screen_sharing_ard",
            title: "Screen Sharing, Remote Management & Content Caching",
            category: .network,
            severity: .high,
            axis: .security,
            status: active.isEmpty ? .hardened : .exposed,
            fixMode: .guidedManual,
            currentValue: active.isEmpty ? "All disabled" : "Active: \(active.joined(separator: ", "))",
            recommendedValue: "All disabled unless explicitly needed",
            threatExplanation: "Screen Sharing and Remote Management expose remote desktop control over the network; Content Caching turns your Mac into a local peer server on untrusted Wi-Fi.",
            usabilityTradeoff: "Only needed if someone remotely controls your Mac or you host a local Apple update cache.",
            details: active.isEmpty ? ["None of Screen Sharing, Remote Management, or Content Caching are active."] : active.map { "Running: \($0)" },
            manualSteps: [
                "Click 'Open Sharing Settings' below.",
                "Toggle Off Screen Sharing, Remote Management, Internet Sharing, and Content Caching.",
                "Return here and click Check Again."
            ],
            settingsURL: SystemSettingsURL.sharing,
            settingsButtonLabel: "Open Sharing Settings"
        )
    }

    /// Inspects `cupsctl` output for `_share_printers=1` (network-exposed CUPS daemon).
    public static func checkPrinterSharing(runner: CommandExecuting) -> CheckFinding {
        let out = runner.run("/usr/sbin/cupsctl", [])
        let shared = out.succeeded && out.stdout.contains("_share_printers=1")

        return CheckFinding(
            id: "network.printer_sharing",
            title: "Printer Sharing (CUPS)",
            category: .network,
            severity: .medium,
            axis: .security,
            status: shared ? .exposed : .hardened,
            fixMode: .autoAdmin,
            safeForBatchFix: true,
            currentValue: shared ? "Enabled (_share_printers=1)" : "Disabled",
            recommendedValue: "Disabled",
            threatExplanation: "Printer Sharing exposes the CUPS printing daemon to the network, which has historically been a recurring target for remote code execution vulnerabilities.",
            usabilityTradeoff: "You can still print normally from this Mac; it simply stops sharing your printer with other people on the Wi-Fi.",
            settingsURL: SystemSettingsURL.sharing,
            settingsButtonLabel: "Open Sharing Settings",
            fixCommands: [
                FixCommandSpec(executable: "/usr/sbin/cupsctl", arguments: ["--no-share-printers"], requiresAdmin: true)
            ],
            undoCommands: [
                FixCommandSpec(executable: "/usr/sbin/cupsctl", arguments: ["--share-printers"], requiresAdmin: true)
            ],
            undoDescription: "Re-enable Printer Sharing"
        )
    }

    /// Reads `com.apple.controlcenter → AirplayRecieverEnabled`.
    /// Note: `Reciever` (with `ei`) is Apple's actual preference key spelling on macOS.
    public static func checkAirPlayReceiver(runner: CommandExecuting) -> CheckFinding {
        let domain = "com.apple.controlcenter"
        let key = "AirplayRecieverEnabled"
        let enabled = SystemInfo.readDefaultsBool(domain: domain, key: key, runner: runner) ?? true

        return CheckFinding(
            id: "network.airplay_receiver",
            title: "AirPlay Receiver",
            category: .network,
            severity: .medium,
            axis: .both,
            status: enabled ? .exposed : .hardened,
            fixMode: .autoUser,
            safeForBatchFix: true,
            currentValue: enabled ? "Enabled (listening for AirPlay casting)" : "Disabled",
            recommendedValue: "Disabled unless you cast from iPhone/iPad to your Mac",
            threatExplanation: "AirPlay Receiver listens on network ports for incoming video/audio streams and advertises your Mac on local networks—a surface that has seen high-severity remote vulnerabilities.",
            usabilityTradeoff: "You can still AirPlay *from* your Mac to an Apple TV; this only turns off using your Mac as a receiving screen.",
            details: ["Checked preference: \(domain) → \(key)"],
            settingsURL: SystemSettingsURL.general,
            settingsButtonLabel: "Open General Settings",
            fixCommands: [
                SystemInfo.defaultsBoolCommand(domain: domain, key: key, value: false)
            ],
            undoCommands: [
                SystemInfo.defaultsBoolCommand(domain: domain, key: key, value: true)
            ],
            undoDescription: "Re-enable AirPlay Receiver"
        )
    }

    /// Reads `com.apple.sharingd → DiscoverableMode` (`Everyone`, `Contacts Only`, or `Off`).
    /// Flags `Everyone` as `.exposed`; keeps `Contacts Only` as `.advisory` (elevated to `.exposed` in High-Risk).
    public static func checkAirDropMode(runner: CommandExecuting) -> CheckFinding {
        let domain = "com.apple.sharingd"
        let key = "DiscoverableMode"
        let mode = SystemInfo.readDefaultsString(domain: domain, key: key, runner: runner) ?? "Contacts Only"
        let lower = mode.lowercased()

        let isEveryone = lower == "everyone"
        let isOff = lower == "off"
        let status: CheckStatus = isEveryone ? .exposed : (isOff ? .hardened : .advisory)

        return CheckFinding(
            id: "network.airdrop",
            title: "AirDrop Discovery Mode",
            category: .network,
            severity: isEveryone ? .medium : .low,
            highRiskSeverity: isOff ? .low : .medium,
            axis: .both,
            status: status,
            fixMode: .autoUser,
            safeForBatchFix: isEveryone,
            currentValue: mode,
            recommendedValue: "Contacts Only (or Off in High-Risk mode)",
            threatExplanation: "Setting AirDrop to 'Everyone' allows strangers nearby over Wi-Fi/Bluetooth to probe your device and push unsolicited files or social-engineering payloads.",
            usabilityTradeoff: "'Contacts Only' keeps AirDrop seamless with people you know; setting 'Off' stops all AirDrop discovery until you turn it back on in Control Center.",
            details: ["Checked preference: \(domain) → \(key) = \(mode)"],
            settingsURL: SystemSettingsURL.general,
            settingsButtonLabel: "Open General Settings",
            fixCommands: [
                SystemInfo.defaultsStringCommand(domain: domain, key: key, value: isEveryone ? "Contacts Only" : "Off"),
                FixCommandSpec(executable: "/usr/bin/killall", arguments: ["sharingd"], requiresAdmin: false)
            ],
            undoCommands: [
                SystemInfo.defaultsStringCommand(domain: domain, key: key, value: mode),
                FixCommandSpec(executable: "/usr/bin/killall", arguments: ["sharingd"], requiresAdmin: false)
            ],
            undoDescription: "Restore AirDrop mode to \(mode)"
        )
    }

    /// Checks `/Library/Preferences/com.apple.mDNSResponder.plist → NoMulticastAdvertisements`.
    public static func checkBonjourMulticast(runner: CommandExecuting) -> CheckFinding {
        let domain = "/Library/Preferences/com.apple.mDNSResponder.plist"
        let key = "NoMulticastAdvertisements"
        let suppressed = SystemInfo.readDefaultsBool(domain: domain, key: key, runner: runner) ?? false

        return CheckFinding(
            id: "network.bonjour",
            title: "Bonjour Multicast Advertisements",
            category: .network,
            severity: .low,
            highRiskSeverity: .medium,
            axis: .privacy,
            status: suppressed ? .hardened : .exposed,
            fixMode: .autoAdmin,
            safeForBatchFix: false,
            currentValue: suppressed ? "Multicast advertisements disabled" : "Broadcasting local Bonjour services (default)",
            recommendedValue: "Disabled on untrusted/public networks",
            threatExplanation: "Bonjour (mDNS) broadcasts your Mac's hostname and advertised local services to everyone on the same Wi-Fi network, aiding passive reconnaissance.",
            usabilityTradeoff: "Disabling Bonjour multicast can break local AirPrint printer discovery or local `.local` device discovery on your home network.",
            details: ["Checked preference: \(domain) → \(key)"],
            fixCommands: [
                SystemInfo.defaultsBoolCommand(domain: domain, key: key, value: true, requiresAdmin: true)
            ],
            undoCommands: [
                SystemInfo.defaultsBoolCommand(domain: domain, key: key, value: false, requiresAdmin: true)
            ],
            undoDescription: "Re-enable Bonjour multicast advertisements"
        )
    }

    /// Parses `scutil --dns` to detect plain ISP resolvers vs. encrypted DNS profiles (DoH/DoT/local proxy).
    public static func checkDNSEncryption(runner: CommandExecuting) -> CheckFinding {
        let out = runner.run("/usr/sbin/scutil", ["--dns"])
        let nameservers = out.stdout
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { $0.hasPrefix("nameserver[") }

        let hasEncryptedHint = out.stdout.lowercased().contains("doh")
            || out.stdout.lowercased().contains("dot")
            || out.stdout.lowercased().contains("dns-over-https")
            || out.stdout.lowercased().contains("127.0.0.1")
            || out.stdout.lowercased().contains("nextdns")

        let uniqueNS = Array(Set(nameservers)).sorted().prefix(6)

        return CheckFinding(
            id: "network.dns_encryption",
            title: "Encrypted DNS (DoH / DoT) & Wi-Fi Privacy",
            category: .network,
            severity: .medium,
            axis: .privacy,
            status: hasEncryptedHint ? .hardened : .manualReview,
            fixMode: .guidedManual,
            currentValue: hasEncryptedHint ? "Encrypted/local DNS resolver detected" : "Standard (likely unencrypted) DNS resolvers in use",
            recommendedValue: "Use DNS-over-HTTPS/TLS profile (e.g. Quad9, Cloudflare, NextDNS) + Private Wi-Fi Address",
            threatExplanation: "Unencrypted port-53 DNS lets your ISP, hotel/airport Wi-Fi operator, or local network eavesdropper see every domain name your Mac visits—even when websites use HTTPS.",
            usabilityTradeoff: "Encrypted DNS is transparent and fast; some captive portals (hotels/airplanes) require temporarily pausing custom DNS to sign in.",
            details: uniqueNS.isEmpty ? ["No active DNS resolvers reported by scutil --dns."] : Array(uniqueNS),
            manualSteps: [
                "Click 'Open Network Settings' below.",
                "Select Wi-Fi → Details… for your network and ensure 'Private Wi-Fi Address' is set to Rotating or Fixed.",
                "For system-wide encrypted DNS, install an encrypted DNS configuration profile from a trusted provider (e.g., Quad9, Cloudflare 1.1.1.1, or NextDNS), then click 'Mark as Done'."
            ],
            settingsURL: SystemSettingsURL.network,
            settingsButtonLabel: "Open Network Settings"
        )
    }
}
