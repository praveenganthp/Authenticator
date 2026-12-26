import CoreSecurity
#if canImport(CryptoKit)
import CryptoKit
#endif
import Foundation

public enum OtpDefaults {
    public static let defaultTotpPeriodSeconds = 30
    public static let minTotpPeriodSeconds = 15
    public static let maxTotpPeriodSeconds = 120
    public static let maxUriLengthBytes = 2048
}

/// Standards-compliant HOTP (RFC 4226) and TOTP (RFC 6238) generator.
/// Uses Apple CryptoKit HMAC exclusively (zero custom crypto).
public enum OtpGenerator {
    public static func generateHotp(
        secret: [UInt8],
        counter: UInt64,
        algorithm: OtpAlgorithm = .sha1,
        digits: Int = 6
    ) throws -> String {
        guard !secret.isEmpty else { throw OtpErrorCode.missingSecret }
        guard digits == 6 || digits == 8 else { throw OtpErrorCode.unsupportedDigits }

        var counterBE = counter.bigEndian
        var counterBytes = withUnsafeBytes(of: &counterBE) { Array($0) }
        defer { ZeroableBytes.wipe(&counterBytes) }

        #if canImport(CryptoKit)
        let key = SymmetricKey(data: secret)
        var digest: [UInt8]
        switch algorithm {
        case .sha1:
            digest = Array(HMAC<Insecure.SHA1>.authenticationCode(for: counterBytes, using: key))
        case .sha256:
            digest = Array(HMAC<SHA256>.authenticationCode(for: counterBytes, using: key))
        case .sha512:
            digest = Array(HMAC<SHA512>.authenticationCode(for: counterBytes, using: key))
        }
        defer { ZeroableBytes.wipe(&digest) }

        let offset = Int(digest[digest.count - 1] & 0x0F)
        let binary =
            (UInt32(digest[offset] & 0x7F) << 24) |
            (UInt32(digest[offset + 1]) << 16) |
            (UInt32(digest[offset + 2]) << 8) |
            UInt32(digest[offset + 3])
        let modulus: UInt32 = digits == 6 ? 1_000_000 : 100_000_000
        let code = binary % modulus
        return String(format: "%0\(digits)u", code)
        #else
        throw OtpErrorCode.unsupportedAlgorithm
        #endif
    }

    public static func generateTotp(
        secret: [UInt8],
        epochSeconds: UInt64,
        periodSeconds: Int = OtpDefaults.defaultTotpPeriodSeconds,
        algorithm: OtpAlgorithm = .sha1,
        digits: Int = 6
    ) throws -> String {
        guard (OtpDefaults.minTotpPeriodSeconds...OtpDefaults.maxTotpPeriodSeconds).contains(periodSeconds) else {
            throw OtpErrorCode.invalidPeriod
        }
        let step = epochSeconds / UInt64(periodSeconds)
        return try generateHotp(secret: secret, counter: step, algorithm: algorithm, digits: digits)
    }

    public static func remainingSeconds(
        epochSeconds: Int64,
        periodSeconds: Int = OtpDefaults.defaultTotpPeriodSeconds
    ) -> Int {
        let p = Int64(periodSeconds)
        let elapsed = ((epochSeconds % p) + p) % p
        return Int(p - elapsed)
    }

    public static func formatCodeForDisplay(_ code: String) -> String {
        let chars = Array(code)
        if chars.count == 6 {
            return "\(String(chars[0..<3])) \(String(chars[3..<6]))"
        }
        if chars.count == 8 {
            return "\(String(chars[0..<4])) \(String(chars[4..<8]))"
        }
        return code
    }

    public static func nextHotpCounter(_ current: UInt64) throws -> UInt64 {
        guard current < UInt64.max else { throw OtpErrorCode.invalidCounter }
        return current + 1
    }
}
