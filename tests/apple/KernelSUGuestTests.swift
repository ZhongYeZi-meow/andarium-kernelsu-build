// SPDX-License-Identifier: GPL-2.0-or-later
import AndariumCore
import Darwin
import Foundation
import Testing
@testable import Andarium

enum GuestTestBoot: String {
    case initial, stock, restored

    var prefix: String { self == .initial ? "" : rawValue + "-" }
}

/// Injected only into the ephemeral CI test target. This uses the real scene,
/// runtime, Android boot and authenticated ADB connection.
@MainActor
struct KernelSUGuestTests {
    @Test(.timeLimit(.minutes(45)))
    func selectedKernelBootsWithSELinuxAndNoLinuxModuleLoader() async throws {
        let environment = ProcessInfo.processInfo.environment
        try #require(environment["ANDARIUM_GUEST_INSTANCE"] == "kernelsu-ci")
        let profile = try #require(environment["ANDARIUM_CI_PROFILE"])
        let boot = try #require(GuestTestBoot(rawValue: environment["ANDARIUM_CI_BOOT"] ?? ""))
        let functional = environment["ANDARIUM_KSU_FUNCTIONAL"] == "1"
        try #require(boot != .restored || functional)
        let enabled = boot != .stock
        let kernel = enabled ? "kernelsu" : "stock"
        let marker = try #require(environment["ANDARIUM_CI_MARKER"])
        try #require(marker.utf8.count == 32 && marker.allSatisfy { "0123456789abcdef".contains($0) })
        let markerPath = "/data/local/tmp/andarium-ci-guest-marker"
        var launchedModel: AppModel?
        let expectedMemory = try #require(["standard": 2048, "constrained": 1536, "roomy": 3072][profile])
        let directory = AppEntry.guestDirectory(instance: "kernelsu-ci")
        try await withAndroidGuest(prepare: { model in
            try #require(model.rootAvailable)
            // Later launches must observe the saved choice before any model changes.
            try #require(model.rootOn == (boot == .restored))
            try #require(model.driver?.processKernelSU == nil)
            launchedModel = model
            if boot == .initial {
                try #require(model.guest?.root.appInstall == nil)
                model.setRoot(true)
                try #require(model.rootWarningShowing && !model.rootOn)
                model.confirmRoot()
                try #require(model.rootOn && model.alert == nil)
            } else {
                // Read the previous process's choice before start. A fresh disk cannot pass.
                try #require(model.guest?.root.appVersionCode == RootRelease.manager.versionCode)
                try #require(model.guest?.root.appInstall?.installed == true)
                try #require(model.guest?.root.appInstall?.opened == true)
            }
        }) { model, operations in
            try #require(model.guest?.memoryMiB == expectedMemory)
            try #require(model.guest?.cores == 2)
            let bootRun = model.bootRun
            let driver = try #require(model.driver as? LiveRuntime)
            let start = try #require(StartRecord.read(at: directory.appendingPathComponent(BugReportAttachments.startRecord)))
            let session = try #require(SessionRecord.read(at: directory.appendingPathComponent(BugReportAttachments.sessionRecord)))
            try #require(start.belongs(to: session))
            try #require(start.processID == Int(getpid()))
            try #require(session.androidKernel?.rawValue == kernel)
            try #require(session.ramdisk == .stock)
            try #require(session.usedKernelSU == enabled)
            try #require(driver.processKernelSU == enabled)
            try #require(model.rootOn == enabled)
            try #require(driver.rootRelease == RootRelease.manager)
            // Android can be ready while BootView is still checking or opening the Manager.
            // A receipt from a previous boot must not finish this boot's wait.
            let deadline = ContinuousClock.now + RootAppStep.limit + .seconds(30)
            while try ManagerBootWait.pending(
                phase: model.phase, installed: model.guest?.root.appInstall?.installed,
                alertTitle: model.alert?.title, alertMessage: model.alert?.message,
                installFailureTitle: RootWords.appFailedTitle, expired: ContinuousClock.now >= deadline,
                dismissRotation: {
                    print("KERNELSU_CI_ROTATION_WARNING \(String(describing: model.alert))")
                    model.alert = nil
                }) {
                try await Task.sleep(for: .milliseconds(500))
            }
            try #require(model.guest?.root.appVersionCode == RootRelease.manager.versionCode)
            let receipt = try #require(model.guest?.root.appInstall)
            try #require(receipt.installed, "Missing successful Manager installation receipt")
            try #require(receipt.opened == true, "Manager was not seen on screen after installation")
            let shell = try #require(driver.guestShell)
            let presence = await KernelSUManager.presence(shell: shell, limit: .seconds(15))
            try #require(presence == .installed(versionCode: RootRelease.manager.versionCode))
            if boot == .initial {
                let saved = try await operations.shell("printf '%s' '\(marker)' > \(markerPath)")
                try #require(saved.exitCode == 0)
            }
            let observed = try await operations.shell("cat \(markerPath)")
            try #require(observed.exitCode == 0 && observed.text == marker)
            var process = kinfo_proc()
            var size = MemoryLayout<kinfo_proc>.stride
            var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
            let count = UInt32(mib.count)
            try #require(sysctl(&mib, count, &process, &size, nil, 0) == 0)
            let debuggerAttached = (process.kp_proc.p_flag & P_TRACED) != 0
            if profile != "standard" {
                try #require(model.jitPolicy.keepsGadgets)
                try #require(driver.statedEngine == .gadgets)
                try #require(start.engine == .gadgets)
                try #require(!debuggerAttached)
            }
            let bootInfo = try await operations.shell("getprop sys.boot_completed; uname -r; getenforce")
            try #require(bootInfo.exitCode == 0)
            let lines = bootInfo.text.split(whereSeparator: \.isNewline).map(String.init)
            try #require(lines.first == "1")
            try #require(lines.contains(where: { $0.hasPrefix("6.18.") }))
            try #require(lines.contains("Enforcing"))
            let config = try await operations.shell("zcat /proc/config.gz")
            try #require(config.exitCode == 0, "Guest config could not be read")
            let settings = Set(config.text.split(whereSeparator: \.isNewline).map(String.init))
            let required = ["CONFIG_SECURITY_SELINUX=y", "# CONFIG_MODULES is not set"]
                + (enabled ? ["CONFIG_KSU=y", "CONFIG_KPROBES=y", "CONFIG_KRETPROBES=y"] : [])
            let hasKernelSU = settings.contains { $0.hasPrefix("CONFIG_KSU=") }
            try #require(hasKernelSU == enabled)
            for entry in required {
                try #require(settings.contains(entry), "Guest config lacks \(entry)")
            }
            for entry in ["CONFIG_MODULES=y", "CONFIG_KSU_DISABLE_MANAGER=y", "CONFIG_KSU_DISABLE_POLICY=y"] {
                try #require(!settings.contains(entry), "Guest config unexpectedly has \(entry)")
            }
            // Only the first launch installs Manager. Its four scheduled snapshots
            // sleep for 120 s in total, with two bounded 5 s reads per snapshot.
            // Freeze the outcome before any functional test can reopen Manager.
            let startup: ManagerStartupReport?
            if boot == .initial {
                startup = try await ManagerBootWait.firstInstall(until: ContinuousClock.now + .seconds(180)) {
                    model.bootRun == bootRun ? model.managerStartup : nil
                }
            } else {
                startup = nil
            }
            let installOK = boot != .initial || startup?.firstResult == .success
            var evidence: [String: Any] = [
                "status": installOK ? "passed" : "failed", "boot": boot.rawValue, "profile": profile,
                "guest_memory_mib": expectedMemory, "vcpus": 2,
                "cpu_engine": start.engine?.rawValue ?? "unknown", "debugger_attached": debuggerAttached,
                "android_boot": lines.first ?? "", "selinux": "Enforcing", "ksu_config": hasKernelSU ? "builtin" : "absent",
                "root_on": model.rootOn, "process_id": start.processID, "guest_marker": observed.text,
                "manager_receipt": receipt.installed, "manager_opened_on_install": receipt.opened == true,
                "android_kernel": session.androidKernel?.rawValue ?? "unknown",
                "ramdisk": session.ramdisk?.rawValue ?? "unknown",
                "manager_version_code": model.guest?.root.appVersionCode ?? 0,
                "linux_modules": "disabled", "kernelsu_manager_authorization": "not-run",
                "ios_device_enforcement": "not-tested", "apple_id_signing": "not-tested",
            ]
            if let startup {
                var observation: [String: Any] = [
                    "first_result": startup.firstResult.rawValue, "log_access": startup.logAccess,
                    "saw_success": startup.sawSuccess, "saw_failure": startup.sawFailure,
                    "bundled_error": startup.bundledError, "fallback_error": startup.fallbackError,
                    "driver_unavailable": startup.driverUnavailable, "directory_error": startup.directoryError,
                ]
                if let cost = startup.firstCostMS { observation["first_cost_ms"] = cost }
                evidence["manager_startup"] = observation
            }
            let data = try JSONSerialization.data(withJSONObject: evidence, options: [.sortedKeys, .prettyPrinted])
            let file = "ci-\(boot.prefix)guest-evidence.json"
            try data.write(to: directory.appendingPathComponent(file), options: .atomic)
            print("KERNELSU_CI_GUEST_EVIDENCE \(String(decoding: data, as: UTF8.self))")
            let firstResult = startup?.firstResult.rawValue ?? "unknown"
            let access = startup?.logAccess ?? "not-sampled"
            try #require(installOK, "First observed Manager userspace install: \(firstResult), logs: \(access)")
            print("KERNELSU_CI_ANDROID_BOOT_CONFIG_SELINUX_PASSED")
            if functional {
                let checks = KernelSUFunctionalChecks(operations: operations, boot: boot, marker: observed.text,
                                                      processID: start.processID)
                try await checks.run()
            }
        }
        // The fixture returns only after Android has powered off and Home is visible.
        if boot == .initial || (boot == .stock && functional) {
            let model = try #require(launchedModel)
            let receipt = try #require(model.guest?.root.appInstall)
            let turnOn = boot == .stock
            model.setRoot(turnOn)
            if turnOn {
                try #require(model.rootWarningShowing && !model.rootOn)
                model.confirmRoot()
            }
            try #require(model.rootOn == turnOn && model.alert?.title == RootWords.reopenTitle)
            try #require(model.guest?.root.appInstall == receipt)
            try #require(model.guest?.root.appVersionCode == RootRelease.manager.versionCode)
        }
    }
}
