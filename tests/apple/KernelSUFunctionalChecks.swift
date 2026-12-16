// SPDX-License-Identifier: GPL-2.0-or-later
import AndariumCore
import Foundation
import ImageIO
import Testing
import Vision
@testable import Andarium

private nonisolated struct KSUNode {
    let attributes: [String: String]
    var text: String { attributes["text", default: ""] }
    var description: String { attributes["content-desc", default: ""] }
    var clickable: Bool { attributes["clickable"] == "true" }
    var checkable: Bool { attributes["checkable"] == "true" }
    var checked: Bool { attributes["checked"] == "true" }
    var bounds: [Int] {
        attributes["bounds", default: ""].split(whereSeparator: { !$0.isNumber }).compactMap { Int($0) }
    }
}

private nonisolated final class KSUTreeParser: NSObject, XMLParserDelegate {
    var nodes: [KSUNode] = []
    func parser(_ parser: XMLParser, didStartElement elementName: String, namespaceURI: String?,
                qualifiedName qName: String?, attributes attributeDict: [String: String]) {
        if elementName == "node" { nodes.append(KSUNode(attributes: attributeDict)) }
    }
}

@MainActor
final class KernelSUFunctionalChecks {
    private let operations: AdbGuestOperations
    private let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    private let boot: GuestTestBoot
    private let marker: String
    private var output: URL { documents.appendingPathComponent("KSUResults").appendingPathComponent(boot.rawValue) }
    private var sequence = 0
    private var systemUIWaits = 0
    private var accessibilityUnavailable = false
    private var lastTreeUsedOCR = false
    private var lastOCRScreenWidth = 0
    private var lastOCRScreenHeight = 0
    private var recordedOCRFallback = false
    private var evidence: [String: Any] = [
        "status": "running", "manager_package": "me.weishu.kernelsu",
        "selinux": "not-run", "systemless_modules": "not-run", "ios_device_enforcement": "not-tested",
    ]

    init(operations: AdbGuestOperations, boot: GuestTestBoot, marker: String, processID: Int) {
        self.operations = operations
        self.boot = boot
        self.marker = marker
        evidence["boot"] = boot.rawValue
        evidence["guest_marker"] = marker
        evidence["process_id"] = processID
    }

    private func fixture(_ name: String, _ ext: String) throws -> URL {
        try #require(Bundle(for: KernelSUFunctionalChecks.self).url(forResource: name, withExtension: ext),
                     "Missing bundled test fixture: \(name).\(ext)")
    }

    private func save() throws {
        let data = try JSONSerialization.data(withJSONObject: evidence, options: [.prettyPrinted, .sortedKeys])
        try data.write(to: output.appendingPathComponent("result.json"), options: .atomic)
    }

    private func note(_ key: String, _ value: Any) throws {
        evidence[key] = value
        try save()
        print("KERNELSU_FUNCTIONAL: \(key)=\(value)")
    }

    private func stage(_ value: String) throws {
        evidence["last_stage"] = value
        try save()
        print("KERNELSU_FUNCTIONAL_STAGE: \(value)")
    }

    private func shell(_ command: String, name: String, seconds: Int = 60) async throws -> ShellResult {
        try stage("shell:\(name)")
        let started = ContinuousClock.now
        do {
            let result = try await operations.shell(command, limit: .seconds(seconds))
            try result.stdout.write(to: output.appendingPathComponent(name + ".stdout"))
            try result.stderr.write(to: output.appendingPathComponent(name + ".stderr"))
            try #require(result.exitCode == 0, "\(name): \(result.text)")
            evidence["last_completed_shell"] = name
            evidence["last_shell_elapsed"] = String(describing: started.duration(to: .now))
            try save()
            return result
        } catch {
            evidence["last_error_stage"] = "shell:\(name)"
            evidence["last_error"] = String(describing: error)
            evidence["last_shell_elapsed"] = String(describing: started.duration(to: .now))
            try? save()
            try? Data(String(describing: error).utf8).write(to: output.appendingPathComponent(name + ".error"), options: .atomic)
            throw error
        }
    }

    private func push(_ local: URL, to path: String) async throws {
        let identity = try #require(operations.identity)
        try await AdbOperationRunner.run(identity: identity, clock: operations.clock) { session in
            try session.run { connection in
                session.watchdog.arm(idle: .seconds(60), overall: .seconds(300))
                let handle = try FileHandle(forReadingFrom: local)
                defer { try? handle.close() }
                let sync = try AdbSync(connection: connection, replyBudget: AdbSync.sendReplyBudget)
                defer { sync.quit() }
                try sync.send(path, mode: AdbFileMode.regular | 0o755,
                    modified: UInt32(Date().timeIntervalSince1970), next: { try handle.read(upToCount: 64 * 1024) })
            }
        }
    }

    private func screenshot(_ name: String) async {
        if let shot = try? await operations.shell("screencap -p", limit: .seconds(30)), shot.exitCode == 0 {
            try? shot.stdout.write(to: output.appendingPathComponent(name + ".png"))
        }
    }

    private func visualTree(_ name: String) async throws -> [KSUNode] {
        let shot = try await operations.shell("screencap -p", limit: .seconds(30))
        try #require(shot.exitCode == 0 && !shot.stdout.isEmpty, "Could not capture the Android screen")
        try shot.stdout.write(to: output.appendingPathComponent(name + "-ocr.png"), options: .atomic)
        guard let source = CGImageSourceCreateWithData(shot.stdout as CFData, nil),
              let image = CGImageSourceCreateImageAtIndex(source, 0, nil) else {
            throw CocoaError(.fileReadCorruptFile)
        }
        lastOCRScreenWidth = image.width
        lastOCRScreenHeight = image.height

        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        request.usesLanguageCorrection = false
        request.recognitionLanguages = ["en-US"]
        try VNImageRequestHandler(cgImage: image).perform([request])
        let rows = (request.results ?? []).compactMap { observation -> (KSUNode, [String: Any])? in
            guard let candidate = observation.topCandidates(1).first else { return nil }
            let box = observation.boundingBox
            let left = max(0, Int((box.minX * CGFloat(image.width)).rounded(.down)))
            let top = max(0, Int(((1 - box.maxY) * CGFloat(image.height)).rounded(.down)))
            let right = min(image.width, Int((box.maxX * CGFloat(image.width)).rounded(.up)))
            let bottom = min(image.height, Int(((1 - box.minY) * CGFloat(image.height)).rounded(.up)))
            let bounds = "[\(left),\(top)][\(right),\(bottom)]"
            let node = KSUNode(attributes: ["text": candidate.string, "bounds": bounds, "class": "OCRText"])
            return (node, ["text": candidate.string, "bounds": bounds, "confidence": candidate.confidence])
        }
        let orderedRows = rows.sorted {
            let top = $0.0.bounds[1] - $1.0.bounds[1]
            return top == 0 ? $0.0.bounds[0] < $1.0.bounds[0] : top < 0
        }
        let report = try JSONSerialization.data(withJSONObject: [
            "width": image.width, "height": image.height, "recognized_text": orderedRows.map { $0.1 },
        ], options: [.prettyPrinted, .sortedKeys])
        try report.write(to: output.appendingPathComponent(name + "-ocr.json"), options: .atomic)
        return orderedRows.map { $0.0 }
    }

    private func visualFallback(_ name: String) async throws -> [KSUNode] {
        accessibilityUnavailable = true
        lastTreeUsedOCR = true
        if !recordedOCRFallback {
            recordedOCRFallback = true
            try note("manager_ui_reader", "vision_ocr_after_accessibility_tree_unavailable")
        }
        return try await visualTree(name)
    }

    private func tree(_ name: String, recoverSystemUI: Bool = true) async throws -> [KSUNode] {
        sequence += 1
        let dumpName = "\(sequence)-\(name)"
        var nodes: [KSUNode] = []
        if !accessibilityUnavailable {
            let hierarchyPath = "/data/local/tmp/ksu-ci-window-\(sequence).xml"
            let result = try? await operations.shell(
                "uiautomator dump \(hierarchyPath) >/dev/null && cat \(hierarchyPath)",
                limit: .seconds(45))
            if let result {
                try? result.stdout.write(to: output.appendingPathComponent(dumpName + ".stdout"))
                try? result.stderr.write(to: output.appendingPathComponent(dumpName + ".stderr"))
                if result.exitCode == 0 {
                    let parser = XMLParser(data: result.stdout)
                    let delegate = KSUTreeParser()
                    parser.delegate = delegate
                    if parser.parse(), delegate.nodes.contains(where: { !$0.text.isEmpty || !$0.description.isEmpty }) {
                        nodes = delegate.nodes
                    }
                }
            }
            accessibilityUnavailable = nodes.isEmpty
        }
        lastTreeUsedOCR = nodes.isEmpty
        if lastTreeUsedOCR {
            nodes = try await visualFallback(dumpName)
        }
        // First boot under the software renderer can leave a System UI ANR
        // over a healthy Manager. Keep the evidence and use Android's Wait
        // button; never dismiss a Manager/probe crash or change root policy.
        let hasSystemUIAlert = nodes.contains {
            ($0.attributes["resource-id"] == "android:id/alertTitle" && $0.text == "System UI isn't responding")
                || $0.text.contains("System UI isn't responding")
        }
        if recoverSystemUI, hasSystemUIAlert,
           let wait = nodes.first(where: {
               $0.attributes["resource-id"] == "android:id/aerr_wait" || $0.text == "Wait"
           }) {
            try #require(systemUIWaits < 3, "System UI remained unresponsive after three Wait actions")
            systemUIWaits += 1
            let diagnostic = "system-ui-anr-\(systemUIWaits)"
            await screenshot(diagnostic)
            // The kernel configuration may deny shell access to
            // /proc/pressure/memory. This is optional triage while recovering
            // an unrelated System UI ANR, not a functional-test prerequisite.
            // Do not route it through `shell`, whose non-zero exit is fatal.
            if let probe = try? await operations.shell(
                "logcat -b events -d -t 300; cat /proc/meminfo; cat /proc/pressure/memory",
                limit: .seconds(30)) {
                try? probe.stdout.write(to: output.appendingPathComponent(diagnostic + ".stdout"))
                try? probe.stderr.write(to: output.appendingPathComponent(diagnostic + ".stderr"))
                try? note("system_ui_wait_diagnostic_exit_code", probe.exitCode)
            }
            try note("system_ui_wait_actions", systemUIWaits)
            try await tap(wait)
            return try await tree(name, recoverSystemUI: true)
        }
        return nodes
    }

    private func tap(_ node: KSUNode) async throws {
        let bounds = node.bounds
        try #require(bounds.count == 4 && bounds[2] > bounds[0] && bounds[3] > bounds[1])
        _ = try await shell("input tap \((bounds[0] + bounds[2]) / 2) \((bounds[1] + bounds[3]) / 2)", name: "tap")
        try await Task.sleep(for: .seconds(2))
    }

    private func dismissPermission(_ nodes: [KSUNode]) async throws -> Bool {
        if let button = nodes.first(where: {
            $0.attributes["resource-id", default: ""].contains("permission_deny_button")
                || $0.text == "Don't allow"
        }) {
            try await tap(button)
            return true
        }
        return false
    }

    private func superuserSwitch(in nodes: [KSUNode]) -> KSUNode? {
        let labels = nodes.filter { $0.text == "Superuser" || $0.description == "Superuser" }
        if let exact = labels.first(where: { $0.checkable }) { return exact }
        return nodes.first(where: { node in
            guard node.checkable, node.attributes["class", default: ""].contains("Switch"),
                  node.bounds.count == 4 else { return false }
            return labels.contains { label in
                guard label.bounds.count == 4 else { return false }
                return min(node.bounds[3], label.bounds[3]) > max(node.bounds[1], label.bounds[1])
            }
        })
    }

    private func openManager() async throws {
        // Keep process teardown separate from activity launch so a slow ActivityManager
        // operation cannot hide which command stalled. `-W` waits for the first frame,
        // which can exceed the shell deadline while this first boot is under load.
        _ = try await shell("am force-stop me.weishu.kernelsu", name: "manager-force-stop", seconds: 90)
        _ = try await shell("am start -n me.weishu.kernelsu/.ui.MainActivity", name: "manager-start", seconds: 45)
        try stage("manager-ui-ready-check")
        let deadline = ContinuousClock.now + .seconds(180)
        while ContinuousClock.now < deadline {
            var nodes = try await tree("manager-home")
            if try await dismissPermission(nodes) { continue }
            if !lastTreeUsedOCR
                && !nodes.contains(where: { $0.text.hasPrefix("Working") || $0.description.hasPrefix("Working") }) {
                nodes = try await visualFallback("manager-home-controls")
            }
            if nodes.contains(where: { $0.text.hasPrefix("Working") || $0.description.hasPrefix("Working") }) {
                await screenshot("manager-working")
                return
            }
            try await Task.sleep(for: .seconds(3))
        }
        Issue.record("Official Manager did not report Working")
        try #require(false)
    }

    private func openProbeProfile() async throws -> [KSUNode] {
        try await openManager()
        var nodes = try await tree("manager-navigation")
        let navigationDeadline = ContinuousClock.now + .seconds(180)
        var page: KSUNode?
        while ContinuousClock.now < navigationDeadline {
            if !lastTreeUsedOCR && !nodes.contains(where: {
                $0.text == "Superuser" || $0.description == "Superuser"
            }) {
                nodes = try await visualFallback("manager-navigation-controls")
            }
            let superuserPages = nodes.filter { $0.text == "Superuser" || $0.description == "Superuser" }
            if lastTreeUsedOCR {
                page = superuserPages
                    .filter { $0.bounds.count == 4 && $0.bounds[1] > Int(Double(lastOCRScreenHeight) * 0.8) }
                    .max { $0.bounds[1] < $1.bounds[1] }
            } else {
                page = superuserPages.first(where: { $0.clickable }) ?? superuserPages.last
            }
            if page != nil { break }
            try await Task.sleep(for: .seconds(3))
            nodes = try await tree("manager-navigation")
        }
        try await tap(try #require(page, "No Superuser tab in Manager"))
        let deadline = ContinuousClock.now + .seconds(180)
        while ContinuousClock.now < deadline {
            nodes = try await tree("superuser-list")
            // The transient refresh banner changes the vertical offset of the
            // list. OCR bounds captured while it is visible become stale when
            // it disappears, and can tap the next row (for example, Shell).
            // Wait for a fresh, settled screenshot before using row bounds.
            if lastTreeUsedOCR && nodes.contains(where: { $0.text == "Refreshed successfully" }) {
                try await Task.sleep(for: .seconds(2))
                nodes = try await tree("superuser-list-settled")
                if nodes.contains(where: { $0.text == "Refreshed successfully" }) {
                    continue
                }
            }
            if !lastTreeUsedOCR && !nodes.contains(where: {
                $0.text == "KSU CI Probe" || $0.text == "org.example.kernelsu.ciprobe"
            }) {
                nodes = try await visualFallback("superuser-list-controls")
            }
            if let app = nodes.first(where: { $0.text == "KSU CI Probe" || $0.text == "org.example.kernelsu.ciprobe" }) {
                try await tap(app)
                let profileDeadline = ContinuousClock.now + .seconds(30)
                var wrongProfile = false
                while ContinuousClock.now < profileDeadline {
                    let profile = try await tree("probe-profile")
                    let identifiesProbe = profile.contains { $0.text == "KSU CI Probe" }
                        && profile.contains { $0.text == "org.example.kernelsu.ciprobe" }
                        && profile.contains { $0.text == "App Profile" }
                    if identifiesProbe { return profile }
                    if profile.contains(where: { $0.text == "App Profile" }) {
                        // The row changed between the OCR capture and tap. Go
                        // back to the list and take a fresh settled snapshot;
                        // never change the profile of the row we hit by mistake.
                        wrongProfile = true
                        break
                    }
                    if !lastTreeUsedOCR {
                        _ = try await visualFallback("probe-profile-controls")
                    }
                    try await Task.sleep(for: .seconds(2))
                }
                if wrongProfile {
                    _ = try await shell("input keyevent 4", name: "manager-profile-back")
                    continue
                }
                Issue.record("Manager profile did not identify KSU CI Probe and its package")
                try #require(false)
            }
            try await Task.sleep(for: .seconds(3))
        }
        Issue.record("The ordinary test app was not listed in Manager")
        try #require(false)
        return []
    }

    private func setRoot(_ enabled: Bool) async throws {
        var nodes = try await openProbeProfile()
        let accessibleSwitch = superuserSwitch(in: nodes)
        if !lastTreeUsedOCR && accessibleSwitch == nil {
            accessibilityUnavailable = true
            lastTreeUsedOCR = true
            nodes = try await visualTree("probe-profile-visual")
        }
        if lastTreeUsedOCR {
            try #require(nodes.contains(where: { $0.text == "KSU CI Probe" })
                && nodes.contains(where: { $0.text == "org.example.kernelsu.ciprobe" })
                && nodes.contains(where: { $0.text == "App Profile" }),
                "Manager profile is not the KSU CI Probe app")
            let contentLabels = nodes.filter { node in
                node.text == "Superuser" && node.bounds.count == 4
                    && node.bounds[1] < Int(Double(lastOCRScreenHeight) * 0.82)
            }
            let control = try #require(contentLabels.first, "No visible Superuser control on app profile")
            let x = Int(Double(lastOCRScreenWidth) * 0.94)
            let y = (control.bounds[1] + control.bounds[3]) / 2
            _ = try await shell("input tap \(x) \(y)", name: enabled ? "manager-grant-toggle" : "manager-revoke-toggle")
            try await Task.sleep(for: .seconds(2))
            try note(enabled ? "manager_grant_control" : "manager_revoke_control", [
                "screen_text": control.text, "tap_x": x, "tap_y": y,
                "screen_width": lastOCRScreenWidth, "screen_height": lastOCRScreenHeight,
                "reader": "vision_ocr", "profile_label": "KSU CI Probe",
                "package_name": "org.example.kernelsu.ciprobe", "profile_title": "App Profile",
            ])
            await screenshot(enabled ? "manager-granted" : "manager-revoked")
            return
        }
        let control = try #require(accessibleSwitch, "No Superuser switch on app profile")
        try #require(control.checked != enabled, "Profile already had the requested state; no transition tested")
        try await tap(control)
        let controlBounds = control.bounds
        let controlWidth = nodes.compactMap { $0.bounds.count == 4 ? $0.bounds[2] : nil }.max() ?? 0
        let controlHeight = nodes.compactMap { $0.bounds.count == 4 ? $0.bounds[3] : nil }.max() ?? 0
        try note(enabled ? "manager_grant_control" : "manager_revoke_control", [
            "screen_text": "Superuser", "reader": "accessibility",
            "profile_label": "KSU CI Probe", "package_name": "org.example.kernelsu.ciprobe",
            "profile_title": "App Profile", "bounds": control.attributes["bounds", default: ""],
            "tap_x": (controlBounds[0] + controlBounds[2]) / 2,
            "tap_y": (controlBounds[1] + controlBounds[3]) / 2,
            "screen_width": controlWidth, "screen_height": controlHeight,
        ])
        let deadline = ContinuousClock.now + .seconds(60)
        while ContinuousClock.now < deadline {
            let updated = try await tree(enabled ? "grant" : "revoke")
            if lastTreeUsedOCR { return }
            if superuserSwitch(in: updated)?.checked == enabled {
                await screenshot(enabled ? "manager-granted" : "manager-revoked")
                return
            }
            try await Task.sleep(for: .seconds(2))
        }
        Issue.record("Manager did not persist the Superuser switch")
        try #require(false)
    }

    private func appProbe(_ phase: String, expectRoot: Bool) async throws -> [String: Any] {
        let package = "org.example.kernelsu.ciprobe"
        _ = try await shell("am force-stop \(package); am start -W -n \(package)/.MainActivity --es phase \(phase) --es marker \(marker)",
                            name: "probe-\(phase)-start", seconds: 90)
        let deadline = ContinuousClock.now + .seconds(120)
        while ContinuousClock.now < deadline {
            let reply = try await operations.shell("run-as \(package) cat files/\(phase).json", limit: .seconds(15))
            if reply.exitCode == 0, let value = try? JSONSerialization.jsonObject(with: reply.stdout) as? [String: Any] {
                try reply.stdout.write(to: output.appendingPathComponent("probe-\(phase).json"))
                try #require(value["status"] as? String == "completed", "\(value)")
                try #require(value["phase"] as? String == phase)
                try #require(value["guest_marker"] as? String == marker)
                try #require((value["caller_uid"] as? Int ?? 0) >= 10000)
                try #require((value["caller_context"] as? String ?? "").contains("untrusted_app"))
                try #require(value["root"] as? Bool == expectRoot, "\(phase): \(value)")
                let code = try #require(value["exit_code"] as? Int)
                let text = try #require(value["output"] as? String)
                if expectRoot {
                    try #require(code == 0 && text.contains("uid=0(root)") && text.contains("u:r:ksu:s0") && text.contains("Enforcing"))
                } else {
                    try #require(code != 0 && !text.contains("uid=0(root)"))
                }
                return value
            }
            try await Task.sleep(for: .seconds(2))
        }
        Issue.record("The ordinary app did not finish its su probe: \(phase)")
        try #require(false)
        return [:]
    }

    private func installProbeAndGrant() async throws {
        try stage("push-uapi-probe")
        try await push(fixture("ksu-probe", "bin"), to: "/data/local/tmp/ksu-ci-probe")
        let uapi = try await shell("/data/local/tmp/ksu-ci-probe", name: "uapi-probe")
        let info = try #require(try JSONSerialization.jsonObject(with: uapi.stdout) as? [String: Any])
        try #require(info["status"] as? String == "passed")
        try note("uapi", info)
        try stage("install-probe-apk")
        try await operations.installApk(at: fixture("ksu-ci-probe", "apk")) { _ in }
        // The shipping app must install its own Manager. Never repair an installation in the test.
        let manager = try await shell("pm list packages --show-versioncode me.weishu.kernelsu", name: "bundled-manager")
        try #require(manager.text.split(whereSeparator: \.isNewline).contains("package:me.weishu.kernelsu versionCode:32767"))
        try await Task.sleep(for: .seconds(5))
        try await openManager()
        try note("manager_identification", "passed")
        try note("manager_unmodified", true)
        let before = try await appProbe("before", expectRoot: false)
        try note("unprivileged_denial", before)
        try await setRoot(true)
        let allowed = try await appProbe("allowed", expectRoot: true)
        try note("root_grant", allowed)
    }

    func run() async throws {
        try FileManager.default.createDirectory(at: output, withIntermediateDirectories: true)
        try save()
        do {
            let uid = try await shell("id; getprop ro.build.type; getprop ro.debuggable; getenforce", name: "initial-identity")
            try #require(uid.text.contains("uid=2000(shell)") && uid.text.contains("Enforcing"))
            _ = try await shell("cat /proc/meminfo; cat /proc/pressure/memory; wm size; wm density",
                                name: "initial-resources")
            // The initial grant stays in place throughout the stock boot. Only
            // the last launch changes that policy, after testing it again.
            switch boot {
            case .initial:
                try await installProbeAndGrant()
            case .stock:
                let denied = try await appProbe("stock", expectRoot: false)
                try note("stock_denial", denied)
            case .restored:
                let restored = try await appProbe("restored", expectRoot: true)
                try note("restored_grant", restored)
                try await setRoot(false)
                let revoked = try await appProbe("revoked", expectRoot: false)
                try note("root_revocation", revoked)
            }
            let enforcing = try await shell("getenforce; getprop sys.boot_completed", name: "final-state")
            try #require(enforcing.text.split(whereSeparator: \.isNewline).map(String.init) == ["Enforcing", "1"])
            try note("selinux", "Enforcing")
            try note("status", "passed")
            print("KERNELSU_CI_FUNCTIONAL_BOOT_PASSED \(boot.rawValue)")
        } catch {
            evidence["status"] = "failed"
            evidence["error"] = String(describing: error)
            try? save()
            _ = try? await tree("failure", recoverSystemUI: false)
            await screenshot("failure")
            _ = try? await shell("logcat -b all -d -t 3000; dmesg | tail -n 200", name: "failure-log", seconds: 40)
            throw error
        }
    }
}
