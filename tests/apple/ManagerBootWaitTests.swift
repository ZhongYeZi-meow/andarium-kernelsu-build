// SPDX-License-Identifier: GPL-2.0-or-later
@testable import AndariumCore
import Foundation
import Testing

struct ManagerBootWaitTests {
    private let rotation = String(localized: "Display rotation unavailable")
    private let retry = String(localized: "Close and reopen Andarium to try again.")
    private let failure = "Manager install failed"

    private func pending(
        _ phase: Phase, installed: Bool? = nil, title: String? = nil, message: String? = nil,
        expired: Bool = false, dismiss: () -> Void = { Issue.record("Unexpected alert dismissal") }
    ) throws -> Bool {
        try ManagerBootWait.pending(phase: phase, installed: installed, alertTitle: title, alertMessage: message,
                                    installFailureTitle: failure, expired: expired, dismissRotation: dismiss)
    }

    @MainActor @Test func firstInstallStopsAtFailureEvenWhenRetrySucceeded() async throws {
        var report = ManagerStartupReport()
        report.observe(GuestShellOutput(text: """
            W/KsuCli  : ksu failed: redacted
            E/KsuCli  : su failed: redacted
            W/KsuCli  : install result: false, cost: 113ms
            W/KsuCli  : install result: true, cost: 9729ms
            """, exitCode: 0))
        var reads = 0
        let result = try await ManagerBootWait.firstInstall(until: ContinuousClock.now + .seconds(2)) {
            reads += 1
            return report
        }
        #expect(reads == 1)
        #expect(result.firstResult == .failure)
        #expect(result.sawSuccess && result.sawFailure)
    }

    @MainActor @Test func firstInstallWaitsForAResultFromThisBoot() async throws {
        var report = ManagerStartupReport()
        var reads = 0
        let result = try await ManagerBootWait.firstInstall(until: ContinuousClock.now + .seconds(5)) {
            reads += 1
            if reads == 2 {
                report.observe(GuestShellOutput(text: "W/KsuCli  : install result: true, cost: 12ms", exitCode: 0))
            }
            return report
        }
        #expect(reads == 2)
        #expect(result.firstResult == .success)
    }

    @MainActor @Test func unreadableExpiredOrReplacedBootCannotPass() async throws {
        for exit in [0, 1] {
            var report = ManagerStartupReport()
            let text = exit == 0 ? "" : "W/KsuCli  : install result: true, cost: 1ms"
            report.observe(GuestShellOutput(text: text, exitCode: exit))
            let result = try await ManagerBootWait.firstInstall(until: ContinuousClock.now) { report }
            #expect(result.firstResult == .unknown)
            #expect(result.logAccess == (exit == 0 ? "readable" : "unavailable"))
        }
        let stale = try await ManagerBootWait.firstInstall(until: ContinuousClock.now + .seconds(5)) { nil }
        #expect(stale.firstResult == .unknown)
        #expect(stale.logAccess == "not-sampled")
    }

    @Test func rotationDoesNotInterruptInstallation() throws {
        var dismissed = 0
        let waiting = try pending(.booting(.firstStart), title: rotation, message: retry) { dismissed += 1 }
        #expect(waiting)
        #expect(dismissed == 1)
        #expect(try pending(.booting(.firstStart)))
        #expect(try pending(.running(.normal), installed: true) == false)
    }

    @Test func savedReceiptCannotSkipThisBootOrHideAFailure() throws {
        #expect(try pending(.booting(.normal), installed: true))
        #expect(throws: ManagerBootWait.Failure.installationFailed) {
            try pending(.running(.normal), installed: true, title: failure)
        }
        // A false receipt from an earlier boot must not fail this boot before
        // the current RootAppStep publishes its result.
        #expect(try pending(.booting(.firstStart), installed: false))
        #expect(throws: ManagerBootWait.Failure.installationFailed) {
            try pending(.running(.normal), installed: false, title: rotation, message: retry, dismiss: {})
        }
        #expect(throws: ManagerBootWait.Failure.missingReceipt) {
            try pending(.running(.normal))
        }
    }

    @Test func rotationDoesNotResetTheDeadline() {
        #expect(throws: ManagerBootWait.Failure.timedOut) {
            try pending(.booting(.firstStart), title: rotation, message: retry, expired: true, dismiss: {})
        }
    }

    @Test func unexpectedAlertsAndFailedBootsAreFatal() {
        #expect(throws: ManagerBootWait.Failure.unexpectedAlert(rotation, "different")) {
            try pending(.running(.normal), installed: true, title: rotation, message: "different")
        }
        #expect(throws: ManagerBootWait.Failure.unexpectedAlert("Storage", retry)) {
            try pending(.booting(.normal), title: "Storage", message: retry)
        }
        for phase in [Phase.failed, .home, .running(.recovery)] {
            #expect(throws: ManagerBootWait.Failure.unexpectedPhase(phase)) {
                try pending(phase, installed: true)
            }
        }
    }
}
