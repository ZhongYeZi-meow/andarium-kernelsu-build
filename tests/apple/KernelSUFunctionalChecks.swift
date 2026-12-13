// SPDX-License-Identifier: GPL-2.0-or-later
import AndariumCore
import Foundation
import Testing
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
    private var output: URL { documents.appendingPathComponent("KSUResults") }
    private var sequence = 0
    private var systemUIWaits = 0
    private var evidence: [String: Any] = [
        "status": "running", "manager_package": "me.weishu.kernelsu", "manager_unmodified": true,
        "manager_identification": "not-run", "userspace_installation": "not-run", "uapi": "not-run",
        "unprivileged_denial": "not-run", "root_grant": "not-run", "root_revocation": "not-run",
        "selinux": "not-run", "systemless_modules": "not-run", "ios_device_enforcement": "not-tested",
    ]

    init(operations: AdbGuestOperations) { self.operations = operations }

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

    private func shell(_ command: String, name: String, seconds: Int = 60) async throws -> ShellResult {
        let result = try await operations.shell(command, limit: .seconds(seconds))
        try result.stdout.write(to: output.appendingPathComponent(name + ".stdout"))
        try result.stderr.write(to: output.appendingPathComponent(name + ".stderr"))
        try #require(result.exitCode == 0, "\(name): \(result.text)")
        return result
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

    private func tree(_ name: String, recoverSystemUI: Bool = true) async throws -> [KSUNode] {
        sequence += 1
        let result = try await shell(
            "uiautomator dump /data/local/tmp/ksu-ci-window.xml >/dev/null && cat /data/local/tmp/ksu-ci-window.xml",
            name: "\(sequence)-\(name)", seconds: 45)
        let parser = XMLParser(data: result.stdout)
        let delegate = KSUTreeParser()
        parser.delegate = delegate
        try #require(parser.parse(), "Android UI hierarchy did not parse")
        try #require(!delegate.nodes.isEmpty, "Android UI hierarchy was empty")
        // First boot under the software renderer can leave a System UI ANR
        // over a healthy Manager. Keep the evidence and use Android's Wait
        // button; never dismiss a Manager/probe crash or change root policy.
        if recoverSystemUI,
           delegate.nodes.contains(where: { $0.attributes["resource-id"] == "android:id/alertTitle"
               && $0.text == "System UI isn't responding" }),
           let wait = delegate.nodes.first(where: { $0.attributes["resource-id"] == "android:id/aerr_wait" }) {
            try #require(systemUIWaits < 3, "System UI remained unresponsive after three Wait actions")
            systemUIWaits += 1
            let diagnostic = "system-ui-anr-\(systemUIWaits)"
            await screenshot(diagnostic)
            _ = try? await shell("logcat -b events -d -t 300; cat /proc/meminfo; cat /proc/pressure/memory",
                                 name: diagnostic, seconds: 30)
            try note("system_ui_wait_actions", systemUIWaits)
            try await tap(wait)
            return try await tree(name, recoverSystemUI: true)
        }
        return delegate.nodes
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
        }) {
            try await tap(button)
            return true
        }
        return false
    }

    private func openManager() async throws {
        _ = try await shell("am force-stop me.weishu.kernelsu; am start -W -n me.weishu.kernelsu/.ui.MainActivity",
                            name: "manager-start", seconds: 90)
        let deadline = ContinuousClock.now + .seconds(180)
        while ContinuousClock.now < deadline {
            let nodes = try await tree("manager-home")
            if try await dismissPermission(nodes) { continue }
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
        let page = try #require(nodes.first(where: { ($0.text == "Superuser" || $0.description == "Superuser") && $0.clickable })
            ?? nodes.first(where: { $0.text == "Superuser" || $0.description == "Superuser" }), "No Superuser page in Manager")
        try await tap(page)
        let deadline = ContinuousClock.now + .seconds(180)
        while ContinuousClock.now < deadline {
            nodes = try await tree("superuser-list")
            if let app = nodes.first(where: { $0.text == "KSU CI Probe" || $0.text == "org.example.kernelsu.ciprobe" }) {
                try await tap(app)
                return try await tree("probe-profile")
            }
            try await Task.sleep(for: .seconds(3))
        }
        Issue.record("The ordinary test app was not listed in Manager")
        try #require(false)
        return []
    }

    private func setRoot(_ enabled: Bool) async throws {
        let nodes = try await openProbeProfile()
        let control = try #require(nodes.first(where: { $0.checkable && ($0.text == "Superuser" || $0.description == "Superuser") })
            ?? nodes.first(where: { $0.checkable && $0.attributes["class", default: ""].contains("Switch") }),
            "No Superuser switch on app profile")
        try #require(control.checked != enabled, "Profile already had the requested state; no transition tested")
        try await tap(control)
        let deadline = ContinuousClock.now + .seconds(60)
        while ContinuousClock.now < deadline {
            let updated = try await tree(enabled ? "grant" : "revoke")
            if updated.contains(where: { $0.checkable && $0.checked == enabled
                && ($0.text == "Superuser" || $0.description == "Superuser" || $0.attributes["class", default: ""].contains("Switch")) }) {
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
        _ = try await shell("am force-stop \(package); am start -W -n \(package)/.MainActivity --es phase \(phase)",
                            name: "probe-\(phase)-start", seconds: 90)
        let deadline = ContinuousClock.now + .seconds(120)
        while ContinuousClock.now < deadline {
            let reply = try await operations.shell("run-as \(package) cat files/\(phase).json", limit: .seconds(15))
            if reply.exitCode == 0, let value = try? JSONSerialization.jsonObject(with: reply.stdout) as? [String: Any] {
                try reply.stdout.write(to: output.appendingPathComponent("probe-\(phase).json"))
                try #require(value["status"] as? String == "completed", "\(value)")
                try #require((value["caller_uid"] as? Int ?? 0) >= 10000)
                try #require((value["caller_context"] as? String ?? "").contains("untrusted_app"))
                try #require(value["root"] as? Bool == expectRoot, "\(phase): \(value)")
                if expectRoot {
                    let text = value["output"] as? String ?? ""
                    try #require(text.contains("uid=0(root)") && text.contains("u:r:ksu:s0") && text.contains("Enforcing"))
                }
                return value
            }
            try await Task.sleep(for: .seconds(2))
        }
        Issue.record("The ordinary app did not finish its su probe: \(phase)")
        try #require(false)
        return [:]
    }

    func run() async throws {
        try FileManager.default.createDirectory(at: output, withIntermediateDirectories: true)
        try save()
        do {
            let uid = try await shell("id; getprop ro.build.type; getprop ro.debuggable; getenforce", name: "initial-identity")
            try #require(uid.text.contains("uid=2000(shell)") && uid.text.contains("Enforcing"))
            _ = try await shell("cat /proc/meminfo; cat /proc/pressure/memory; wm size; wm density",
                                name: "initial-resources")
            try await push(fixture("ksu-probe", "bin"), to: "/data/local/tmp/ksu-ci-probe")
            let uapi = try await shell("/data/local/tmp/ksu-ci-probe", name: "uapi-probe")
            let info = try #require(try JSONSerialization.jsonObject(with: uapi.stdout) as? [String: Any])
            try #require(info["status"] as? String == "passed")
            try note("uapi", info)
            try await operations.installApk(at: fixture("ksu-ci-probe", "apk")) { _ in }
            try await operations.installApk(at: fixture("KernelSU_v3.3.2_32767-release", "apk")) { _ in }
            try await Task.sleep(for: .seconds(5))
            try await openManager()
            try note("manager_identification", "passed")
            let before = try await appProbe("before", expectRoot: false)
            try note("unprivileged_denial", before)
            try await setRoot(true)
            let allowed = try await appProbe("allowed", expectRoot: true)
            try note("root_grant", allowed)
            try note("userspace_installation", "passed")
            // Restarting Manager exercises reading the policy back before revoking it.
            try await setRoot(false)
            let revoked = try await appProbe("revoked", expectRoot: false)
            try note("root_revocation", revoked)
            let enforcing = try await shell("getenforce; getprop sys.boot_completed", name: "final-state")
            try #require(enforcing.text.split(whereSeparator: \.isNewline).map(String.init) == ["Enforcing", "1"])
            try note("selinux", "Enforcing")
            try note("status", "passed")
            print("KERNELSU_CI_MANAGER_GRANT_REVOKE_PASSED")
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
