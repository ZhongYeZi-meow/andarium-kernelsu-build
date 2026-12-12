// SPDX-License-Identifier: GPL-2.0-or-later
import AndariumCore
import Foundation
import Testing
@testable import Andarium

/// Injected only into the ephemeral CI test target. This uses the real scene,
/// runtime, Android boot and authenticated ADB connection.
@MainActor
struct KernelSUGuestTests {
    @Test(.timeLimit(.minutes(20)))
    func builtinKernelBootsWithSELinuxAndNoLinuxModuleLoader() async throws {
        try #require(ProcessInfo.processInfo.environment["ANDARIUM_GUEST_INSTANCE"] == "kernelsu-ci")
        try await withAndroidGuest { _, operations in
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
            print("KERNELSU_CI_ANDROID_BOOT_CONFIG_SELINUX_PASSED")
        }
    }
}
