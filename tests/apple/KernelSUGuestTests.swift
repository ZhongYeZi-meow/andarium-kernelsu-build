// SPDX-License-Identifier: GPL-2.0-or-later
import AndariumCore
import Darwin
import Foundation
import Testing
@testable import Andarium

/// Injected only into the ephemeral CI test target. This uses the real scene,
/// runtime, Android boot and authenticated ADB connection.
@MainActor
struct KernelSUGuestTests {
    @Test(.timeLimit(.minutes(45)))
    func builtinKernelBootsWithSELinuxAndNoLinuxModuleLoader() async throws {
        let environment = ProcessInfo.processInfo.environment
        try #require(environment["ANDARIUM_GUEST_INSTANCE"] == "kernelsu-ci")
        let profile = try #require(environment["ANDARIUM_CI_PROFILE"])
        try #require(["standard", "constrained"].contains(profile))
        let expectedMemory = profile == "constrained" ? 1536 : 2048
        let directory = AppEntry.guestDirectory(instance: "kernelsu-ci")
        try await withAndroidGuest { model, operations in
            try #require(model.guest?.memoryMiB == expectedMemory)
            try #require(model.guest?.cores == 2)
            let driver = try #require(model.driver as? LiveRuntime)
            let start = try #require(StartRecord.read(at: directory.appendingPathComponent(BugReportAttachments.startRecord)))
            let session = try #require(SessionRecord.read(at: directory.appendingPathComponent(BugReportAttachments.sessionRecord)))
            try #require(start.belongs(to: session))
            var process = kinfo_proc()
            var size = MemoryLayout<kinfo_proc>.stride
            var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
            let count = UInt32(mib.count)
            try #require(sysctl(&mib, count, &process, &size, nil, 0) == 0)
            let debuggerAttached = (process.kp_proc.p_flag & P_TRACED) != 0
            if profile == "constrained" {
                try #require(model.jitPolicy.keepsGadgets)
                try #require(driver.statedEngine == .gadgets)
                try #require(start.engine == .gadgets)
                try #require(!debuggerAttached)
            }
            let boot = try await operations.shell("getprop sys.boot_completed; uname -r; getenforce")
            try #require(boot.exitCode == 0)
            let lines = boot.text.split(whereSeparator: \.isNewline).map(String.init)
            try #require(lines.first == "1")
            try #require(lines.contains(where: { $0.hasPrefix("6.18.") }))
            try #require(lines.contains("Enforcing"))
            let config = try await operations.shell("zcat /proc/config.gz")
            try #require(config.exitCode == 0, "Guest config could not be read")
            let settings = Set(config.text.split(whereSeparator: \.isNewline).map(String.init))
            for entry in ["CONFIG_KSU=y", "CONFIG_KPROBES=y", "CONFIG_KRETPROBES=y",
                          "CONFIG_SECURITY_SELINUX=y", "# CONFIG_MODULES is not set"] {
                try #require(settings.contains(entry), "Guest config lacks \(entry)")
            }
            for entry in ["CONFIG_MODULES=y", "CONFIG_KSU_DISABLE_MANAGER=y", "CONFIG_KSU_DISABLE_POLICY=y"] {
                try #require(!settings.contains(entry), "Guest config unexpectedly has \(entry)")
            }
            let evidence: [String: Any] = [
                "status": "passed", "profile": profile, "guest_memory_mib": expectedMemory, "vcpus": 2,
                "cpu_engine": start.engine?.rawValue ?? "unknown", "debugger_attached": debuggerAttached,
                "android_boot": lines.first ?? "", "selinux": "Enforcing", "ksu_config": "builtin",
                "linux_modules": "disabled", "kernelsu_manager_authorization": "not-run",
                "ios_device_enforcement": "not-tested", "apple_id_signing": "not-tested",
            ]
            let data = try JSONSerialization.data(withJSONObject: evidence, options: [.sortedKeys, .prettyPrinted])
            try data.write(to: directory.appendingPathComponent("ci-guest-evidence.json"), options: .atomic)
            print("KERNELSU_CI_GUEST_EVIDENCE \(String(decoding: data, as: UTF8.self))")
            print("KERNELSU_CI_ANDROID_BOOT_CONFIG_SELINUX_PASSED")
            if environment["ANDARIUM_KSU_FUNCTIONAL"] == "1" {
                try await KernelSUFunctionalChecks(operations: operations).run()
            }
        }
    }
}
