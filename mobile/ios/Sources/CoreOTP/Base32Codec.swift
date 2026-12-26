import CoreSecurity
import Foundation

/// Strict RFC 4648 Base32 decoder mirroring Android `Base32Codec.kt`.
public enum Base32Codec {
    public static let minSecretBytes = 10
    public static let maxSecretBytes = 128

    public static func decodeSecret(_ raw: String?) -> Result<[UInt8], OtpErrorCode> {
        guard let raw, !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return .failure(.missingSecret)
        }

        var filtered: [UInt8] = []
        filtered.reserveCapacity(raw.utf8.count)
        var seenPadding = false

        for scalar in raw.unicodeScalars {
            let v = scalar.value
            if v == 0x20 || v == 0x09 || v == 0x0D || v == 0x0A || v == 0x2D {
                continue
            }
            if v == 0x3D { // '='
                seenPadding = true
                continue
            }
            if seenPadding {
                return .failure(.invalidBase32)
            }
            let decoded: UInt8
            if v >= 0x41 && v <= 0x5A {
                decoded = UInt8(v - 0x41)
            } else if v >= 0x61 && v <= 0x7A {
                decoded = UInt8(v - 0x61)
            } else if v >= 0x32 && v <= 0x37 {
                decoded = UInt8((v - 0x32) + 26)
            } else {
                return .failure(.invalidBase32)
            }
            filtered.append(decoded)
        }

        if filtered.isEmpty {
            return .failure(.missingSecret)
        }
        let mod = filtered.count % 8
        if mod == 1 || mod == 3 || mod == 6 {
            ZeroableBytes.wipe(&filtered)
            return .failure(.invalidBase32)
        }

        let estimated = (filtered.count * 5) / 8
        if estimated > maxSecretBytes {
            ZeroableBytes.wipe(&filtered)
            return .failure(.uriTooLong)
        }

        var output: [UInt8] = []
        output.reserveCapacity(estimated)
        var buffer: UInt32 = 0
        var bitsLeft = 0

        for val in filtered {
            buffer = (buffer << 5) | UInt32(val)
            bitsLeft += 5
            if bitsLeft >= 8 {
                bitsLeft -= 8
                output.append(UInt8((buffer >> bitsLeft) & 0xFF))
            }
        }
        ZeroableBytes.wipe(&filtered)

        if bitsLeft > 0 {
            let mask: UInt32 = (1 << bitsLeft) - 1
            if (buffer & mask) != 0 {
                ZeroableBytes.wipe(&output)
                return .failure(.invalidBase32)
            }
        }

        if output.count < minSecretBytes {
            ZeroableBytes.wipe(&output)
            return .failure(.secretTooShort)
        }

        return .success(output)
    }
}
