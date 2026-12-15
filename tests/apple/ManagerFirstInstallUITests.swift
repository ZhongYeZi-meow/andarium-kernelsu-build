// SPDX-License-Identifier: GPL-2.0-or-later
// Real Andarium target, fresh Simulator, no preview or Android input probe.
#if targetEnvironment(simulator)
import XCTest

@MainActor
final class ManagerFirstInstallUITests: XCTestCase {
    func testFirstBootFromHome() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        app.launchEnvironment["ANDARIUM_UI_FIRST_BOOT"] = "1"
        app.launchEnvironment["ANDARIUM_GUEST_INSTANCE"] = "manager-ui"
        app.launchEnvironment["KERNARIUM_AUDIO_OUTPUT"] = "null"
        app.launchEnvironment["ANDARIUM_HAPTICS"] = "0"
        app.launch()
        func capture(_ name: String) {
            let attachment = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
            attachment.name = name
            attachment.lifetime = .keepAlways
            add(attachment)
        }
        let toggle = app.switches["home-root-switch"].firstMatch
        XCTAssertTrue(toggle.waitForExistence(timeout: 180))
        let inner = toggle.switches.firstMatch
        for _ in 0..<6 where !toggle.isHittable && !(inner.exists && inner.isHittable) {
            let scroller = app.scrollViews.containing(.switch, identifier: "home-root-switch").firstMatch
            if scroller.exists { scroller.swipeUp() } else { app.swipeUp() }
        }
        XCTAssertEqual(toggle.value as? String, "0")
        XCTAssertFalse(app.buttons["home-root-reinstall"].exists)
        capture("01-before-selection")
        (inner.exists ? inner : toggle).tap()
        let alert = app.alerts["Enable KernelSU for Android?"].firstMatch
        XCTAssertTrue(alert.waitForExistence(timeout: 15))
        capture("02-confirmation")
        let action = alert.buttons["home-root-warning-turn-on"].firstMatch
        (action.exists ? action : alert.buttons["Turn On"].firstMatch).tap()
        XCTAssertTrue(alert.waitForNonExistence(timeout: 10))
        XCTAssertEqual(toggle.value as? String, "1")
        let start = app.buttons["home-start"].firstMatch
        XCTAssertTrue(start.waitForExistence(timeout: 10) && start.isEnabled)
        capture("03-before-start")
        start.tap()
        XCTAssertTrue(start.waitForNonExistence(timeout: 45))
        capture("04-boot-started")
        XCTAssertTrue(app.buttons["side-keys"].firstMatch.waitForExistence(timeout: 1800))
        capture("05-android-screen")
        // Keep the host alive until its independent result is on disk.
        let receipt = app.staticTexts["andarium-ui-result"].firstMatch
        XCTAssertTrue(receipt.waitForExistence(timeout: 240))
        capture("06-first-result")
        XCTAssertEqual(receipt.label, "success")
    }
}
#endif
