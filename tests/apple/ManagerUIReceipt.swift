// SPDX-License-Identifier: GPL-2.0-or-later
// Only appended to the temporary Simulator comparison app.
#if targetEnvironment(simulator)
private struct ManagerUIReceipt: View {
    @State private var outcome: String?

    var body: some View {
        Group {
            if let outcome {
                Text(verbatim: outcome)
                    .accessibilityIdentifier("andarium-ui-result")
                    .padding(4)
                    .background(.regularMaterial)
            } else {
                Color.clear.frame(width: 1, height: 1)
            }
        }
        .allowsHitTesting(false)
        .task {
            let file = AppEntry.guestDirectory(instance: "manager-ui").appendingPathComponent("comparison.json")
            while !Task.isCancelled {
                if let data = try? Data(contentsOf: file),
                   let row = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                   row["input"] as? String == "xcui", row["stage"] as? String == "observed",
                   let startup = row["manager_startup"] as? [String: Any],
                   let value = startup["first_result"] as? String,
                   value == "failure" || (value == "success"
                       && row["manager_receipt"] as? Bool == true
                       && row["manager_opened"] as? Bool == true) {
                    outcome = value
                    return
                }
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }
}
#endif
