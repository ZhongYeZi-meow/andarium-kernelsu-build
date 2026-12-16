// SPDX-License-Identifier: GPL-2.0-or-later
// Appended only to AppEntry.swift in a throwaway Simulator checkout.
#if targetEnvironment(simulator)
extension AppEntry {
    @MainActor
    private func compareColdBoot(_ model: AppModel) async {
        let directory = Self.guestDirectory(instance: overrides.instance)
        let file = directory.appendingPathComponent("comparison.json")
        let pid = Int(ProcessInfo.processInfo.processIdentifier)
        var result: [String: Any] = ["run": "__COMPARISON_RUN__", "pid": pid]
        func save(_ stage: String) {
            result["stage"] = stage
            do {
                try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
                let data = try JSONSerialization.data(withJSONObject: result, options: [.sortedKeys])
                try data.write(to: file, options: .atomic)
            } catch {
                print("Comparison record failed: \(error.localizedDescription)")
            }
        }

        let fromUI = overrides.instance == "manager-ui"
        result["input"] = fromUI ? "xcui" : "model"
        guard (fromUI || overrides.instance == "lc-comparison"), model.guest == nil,
              !FileManager.default.fileExists(atPath: file.path) else {
            save("unexpected-existing-guest")
            return
        }
        save("andarium-started")
        guard model.driver != nil, model.rootAvailable, model.alert == nil else {
            save("runtime-unavailable")
            return
        }
        model.create(Self.launchGuest(overrides, on: model))
        guard await Self.idle(model), let guest = model.guest, guest.root.appInstall == nil else {
            save("guest-creation-failed")
            return
        }
        result["vcpus"] = guest.cores
        result["guest_memory_mib"] = guest.memoryMiB
        if fromUI {
            guard !model.rootOn else { save("already-enabled"); return }
            let initial = model.bootRun
            save("waiting-for-ui")
            let limit = ContinuousClock.now + .seconds(300)
            while model.bootRun == initial && ContinuousClock.now < limit && !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(200))
            }
            guard !Task.isCancelled, model.rootOn, model.bootRun == initial + 1 else {
                save("ui-start-missing")
                return
            }
            save("boot-requested")
        } else {
            model.setRoot(true)
            guard model.rootWarningShowing else { save("selection-failed"); return }
            model.confirmRoot()
            guard model.rootOn, model.alert == nil else { save("selection-failed"); return }
            save("boot-requested")
            await model.startAfterSceneReading(.normal)
        }
        let run = model.bootRun
        let deadline = ContinuousClock.now + .seconds(2100)
        var observationDeadline: ContinuousClock.Instant?
        while !Task.isCancelled, ContinuousClock.now < deadline {
            guard model.bootRun == run else { save("boot-changed"); return }
            if case .failed = model.phase { save("boot-failed"); return }
            if model.alert?.title == RootWords.appFailedTitle { save("apk-failed"); return }
            if case .running(.normal) = model.phase, let session = model.driver?.currentSessionRecord(),
               session.bootFinished == true, session.usedKernelSU,
               let start = StartRecord.read(at: directory.appendingPathComponent(BugReportAttachments.startRecord)),
               start.processID == pid, start.belongs(to: session) {
                if observationDeadline == nil {
                    result["cpu_engine"] = start.engine?.rawValue ?? "unknown"
                    result["android_boot"] = true
                    result["kernel"] = session.androidKernel?.rawValue ?? "unknown"
                    save("android-booted")
                    // Verify the running guest independently of the selected bundle.
                    if let shell = model.driver?.guestShell,
                       let info = try? await shell.run(
                           "getprop sys.boot_completed && uname -r && getenforce", limit: .seconds(15)),
                       info.exitCode == 0 {
                        let lines = info.text.split(whereSeparator: \.isNewline).map(String.init)
                        if lines.count == 3 {
                            result["boot_completed"] = lines[0]
                            result["kernel_release"] = lines[1]
                            result["selinux"] = lines[2]
                        }
                    }
                    guard model.bootRun == run, !Task.isCancelled else { save("boot-changed"); return }
                    observationDeadline = ContinuousClock.now + .seconds(180)
                }
                let startup = model.managerStartup ?? ManagerStartupReport()
                let receipt = model.guest?.root.appInstall
                let managerReady = receipt?.installed == true && receipt?.opened == true
                    && model.guest?.root.appVersionCode == RootRelease.manager.versionCode
                if startup.firstResult == .failure
                    || (startup.firstResult == .success && managerReady)
                    || ContinuousClock.now >= (observationDeadline ?? deadline) {
                    result["manager_receipt"] = receipt?.installed == true
                    result["manager_opened"] = receipt?.opened == true
                    result["manager_version_code"] = model.guest?.root.appVersionCode ?? 0
                    var observation: [String: Any] = [
                        "first_result": startup.firstResult.rawValue, "log_access": startup.logAccess,
                        "saw_success": startup.sawSuccess, "saw_failure": startup.sawFailure,
                        "bundled_error": startup.bundledError, "fallback_error": startup.fallbackError,
                        "driver_unavailable": startup.driverUnavailable, "directory_error": startup.directoryError,
                        "data_path": startup.androidDataDirectoryState,
                        "kernelsu_data_path": startup.kernelsuDataDirectoryState,
                    ]
                    if let cost = startup.firstCostMS { observation["first_cost_ms"] = cost }
                    result["manager_startup"] = observation
                    save("observed")
                    return
                }
            }
            try? await Task.sleep(for: .seconds(1))
        }
        save("observation-interrupted")
    }
}
#endif
