import XCTest
@testable import CoreOTP

final class CoreOTPTests: XCTestCase {
    func testRfc4226HotpVectors() throws {
        guard case .success(let secret) = Base32Codec.decodeSecret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") else {
            return XCTFail("Base32 decode failed")
        }
        let expected = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"]
        for (counter, exp) in expected.enumerated() {
            let got = try OtpGenerator.generateHotp(secret: secret, counter: UInt64(counter), algorithm: .sha1, digits: 6)
            XCTAssertEqual(got, exp, "HOTP mismatch at counter \(counter)")
        }
    }

    func testRfc6238TotpVectors() throws {
        let secrets: [OtpAlgorithm: [UInt8]] = [
            .sha1: Array("12345678901234567890".utf8),
            .sha256: Array("12345678901234567890123456789012".utf8),
            .sha512: Array("1234567890123456789012345678901234567890123456789012345678901234".utf8),
        ]
        let vectors: [(UInt64, OtpAlgorithm, String)] = [
            (59, .sha1, "94287082"), (59, .sha256, "46119246"), (59, .sha512, "90693936"),
            (1111111109, .sha1, "07081804"), (1111111109, .sha256, "68084774"), (1111111109, .sha512, "25091201"),
            (1111111111, .sha1, "14050471"), (1111111111, .sha256, "67062674"), (1111111111, .sha512, "99943326"),
            (1234567890, .sha1, "89005924"), (1234567890, .sha256, "91819424"), (1234567890, .sha512, "93441116"),
            (2000000000, .sha1, "69279037"), (2000000000, .sha256, "90698825"), (2000000000, .sha512, "38618901"),
            (20000000000, .sha1, "65353130"), (20000000000, .sha256, "77737706"), (20000000000, .sha512, "47863826"),
        ]
        for (ts, alg, exp) in vectors {
            let got = try OtpGenerator.generateTotp(secret: secrets[alg]!, epochSeconds: ts, periodSeconds: 30, algorithm: alg, digits: 8)
            XCTAssertEqual(got, exp, "TOTP mismatch at \(ts) \(alg)")
        }
    }

    func testOtpAuthParserRejectsInvalidUris() {
        let cases: [(String, OtpErrorCode)] = [
            ("steam://totp/u?secret=GEZDGNBVGY3TQOJQ", .unsupportedScheme),
            ("otpauth://totp/Ex:u?issuer=Ex", .missingSecret),
            ("otpauth://totp/Ex:u?secret=INVALID!0189", .invalidBase32),
            ("otpauth://totp/Ex:u?secret=GEZDGNBV", .secretTooShort),
            ("otpauth://totp/Ex:u?secret=GEZDGNBVGY3TQOJQ&algorithm=MD5", .unsupportedAlgorithm),
            ("otpauth://totp/Ex:u?secret=GEZDGNBVGY3TQOJQ&digits=7", .unsupportedDigits),
            ("otpauth://totp/Ex:u?secret=GEZDGNBVGY3TQOJQ&period=5", .invalidPeriod),
            ("otpauth://hotp/Ex:u?secret=GEZDGNBVGY3TQOJQ&counter=-1", .invalidCounter),
        ]
        for (uri, exp) in cases {
            if case .failure(let err) = OtpAuthUriParser.parse(uri) {
                XCTAssertEqual(err, exp)
            } else {
                XCTFail("Expected failure for \(uri)")
            }
        }
    }
}
