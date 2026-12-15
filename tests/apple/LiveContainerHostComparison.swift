// SPDX-License-Identifier: GPL-2.0-or-later
// Only appended to the temporary Simulator checkout of LCTabView.swift.
#if targetEnvironment(simulator)
extension LCTabView {
    @MainActor
    private func compareSimulatorLaunch() async {
        let docs = LCPath.docPath
        let name = "com.imxieyi.andarium.app"
        let archive = docs.appendingPathComponent("Andarium-simulator.ipa")
        func marker(_ suffix: String) -> URL {
            docs.appendingPathComponent("lc-ci-__COMPARISON_RUN__-" + suffix)
        }
        let files = FileManager.default
        do {
            try Data().write(to: marker("ready"), options: .atomic)
            for action in ["import", "launch"] {
                let request = marker(action + ".request")
                let received = marker(action + ".received")
                while !files.fileExists(atPath: request.path) {
                    try await Task.sleep(nanoseconds: 500_000_000)
                }
                if files.fileExists(atPath: received.path) { continue }
                try Task.checkCancellation()
                if action == "import" {
                    guard files.isReadableFile(atPath: archive.path) else { return }
                    dispatchURL(url: archive)
                } else {
                    while !sharedModel.apps.contains(where: { $0.appInfo.relativeBundlePath == name }) {
                        try await Task.sleep(nanoseconds: 500_000_000)
                    }
                    guard let url = URL(string: "livecontainer://livecontainer-launch?bundle-name=" + name) else {
                        return
                    }
                    dispatchURL(url: url)
                }
                try Data().write(to: received, options: .atomic)
            }
        } catch is CancellationError {
            return
        } catch {
            print("LiveContainer comparison request failed: \(error.localizedDescription)")
        }
    }
}
#endif
