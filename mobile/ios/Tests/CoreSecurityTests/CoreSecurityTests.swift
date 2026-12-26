import XCTest
@testable import CoreSecurity

final class CoreSecurityTests: XCTestCase {
    func testRedactStripsOtpAuthUriAndSecrets() {
        let raw = "Failed otpauth://totp/Example:u@e.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example"
        let cleaned = RedactingLogger.redact(raw)
        XCTAssertFalse(cleaned.contains("GEZDGNBV"))
        XCTAssertTrue(cleaned.contains("otpauth://[REDACTED]"))
    }

    func testZeroableBytesWipesBuffer() {
        var bytes: [UInt8] = [1, 2, 3, 4, 5]
        ZeroableBytes.wipe(&bytes)
        XCTAssertEqual(bytes, [0, 0, 0, 0, 0])
    }

    func testConstantTimeEquals() {
        XCTAssertTrue(ZeroableBytes.constantTimeEquals([1, 2, 3], [1, 2, 3]))
        XCTAssertFalse(ZeroableBytes.constantTimeEquals([1, 2, 3], [1, 2, 4]))
        XCTAssertFalse(ZeroableBytes.constantTimeEquals([1, 2], [1, 2, 3]))
    }
}
