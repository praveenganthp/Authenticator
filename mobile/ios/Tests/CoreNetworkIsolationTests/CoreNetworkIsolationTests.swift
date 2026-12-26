import XCTest
@testable import CoreNetwork

final class CoreNetworkIsolationTests: XCTestCase {
    func testPushChallengeSummaryOmitsMatchNumber() {
        let summary = PushChallengeSummary(
            challengeId: "c1",
            tenantId: "t1",
            appId: "a1",
            rpDisplayName: "Example RP",
            actionLabel: "Sign in",
            contextIpCoarse: "203.0.113.0",
            contextGeo: "Unknown",
            contextUaSummary: "Safari on macOS",
            matchLength: 2,
            serverIssuedAtEpochSeconds: 100,
            expiresAtEpochSeconds: 160
        )
        let labels = Mirror(reflecting: summary).children.compactMap { $0.label?.lowercased() }
        XCTAssertFalse(labels.contains { $0.contains("matchnumber") })
        XCTAssertTrue(labels.contains("matchlength"))
    }
}
