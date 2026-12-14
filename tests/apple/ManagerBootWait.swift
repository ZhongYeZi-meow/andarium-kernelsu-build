// SPDX-License-Identifier: GPL-2.0-or-later
import AndariumCore
import Foundation

/// Only for the hosted guest test and its macOS regressions. BootView enters
/// running after the Manager step has published its outcome, even on failure.
enum ManagerBootWait {
    enum Failure: Error, Equatable {
        case installationFailed
        case missingReceipt
        case unexpectedAlert(String, String?)
        case unexpectedPhase(Phase)
        case timedOut
    }

    /// Observe the app's boot-scoped sampler without issuing extra guest commands.
    /// A missing snapshot means this run ended or sampling never started.
    @MainActor
    static func firstInstall(
        until deadline: ContinuousClock.Instant, snapshot: () -> ManagerStartupReport?
    ) async throws -> ManagerStartupReport {
        while true {
            try Task.checkCancellation()
            guard let report = snapshot() else { return ManagerStartupReport() }
            guard report.firstResult == .unknown, ContinuousClock.now < deadline else { return report }
            try await Task.sleep(until: min(deadline, ContinuousClock.now + .milliseconds(500)), clock: .continuous)
        }
    }

    static func pending(
        phase: Phase, installed: Bool?, alertTitle: String?, alertMessage: String?,
        installFailureTitle: String, expired: Bool, dismissRotation: () -> Void
    ) throws -> Bool {
        // `installed` may still describe a previous attempt while this boot is running.
        // The current attempt publishes its failure through the dedicated alert.
        if alertTitle == installFailureTitle { throw Failure.installationFailed }
        if let alertTitle {
            // AppAlert has no category. Match both localized fields from LiveRuntime.
            guard alertTitle == String(localized: "Display rotation unavailable"),
                  alertMessage == String(localized: "Close and reopen Andarium to try again.") else {
                throw Failure.unexpectedAlert(alertTitle, alertMessage)
            }
            dismissRotation()
        }
        switch phase {
        case .booting:
            guard !expired else { throw Failure.timedOut }
            return true
        case .running(.normal):
            guard let installed else { throw Failure.missingReceipt }
            guard installed else { throw Failure.installationFailed }
            return false // The caller still verifies version, opening and the live package.
        default:
            throw Failure.unexpectedPhase(phase)
        }
    }
}
