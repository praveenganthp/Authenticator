import CoreSecurity
import Foundation

public final class ParsedOtpEntry {
    public let type: OtpType
    public let issuer: String
    public let accountLabel: String
    public private(set) var secretBytes: [UInt8]
    public let algorithm: OtpAlgorithm
    public let digits: Int
    public let periodSeconds: Int
    public let hotpCounter: UInt64
    public let warnings: [String]

    public init(
        type: OtpType,
        issuer: String,
        accountLabel: String,
        secretBytes: [UInt8],
        algorithm: OtpAlgorithm,
        digits: Int,
        periodSeconds: Int,
        hotpCounter: UInt64,
        warnings: [String] = []
    ) {
        self.type = type
        self.issuer = issuer
        self.accountLabel = accountLabel
        self.secretBytes = secretBytes
        self.algorithm = algorithm
        self.digits = digits
        self.periodSeconds = periodSeconds
        self.hotpCounter = hotpCounter
        self.warnings = warnings
    }

    public func wipeSecret() {
        ZeroableBytes.wipe(&secretBytes)
    }

    deinit {
        ZeroableBytes.wipe(&secretBytes)
    }
}

/// Strict `otpauth://` URI parser mirroring Android `OtpAuthUriParser.kt`.
public enum OtpAuthUriParser {
    public static func parse(_ rawUri: String?) -> Result<ParsedOtpEntry, OtpErrorCode> {
        guard let rawUri else { return .failure(.unsupportedScheme) }
        let uri = rawUri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard uri.utf8.count <= OtpDefaults.maxUriLengthBytes else { return .failure(.uriTooLong) }
        guard uri.lowercased().hasPrefix("otpauth://") else { return .failure(.unsupportedScheme) }

        let withoutScheme = String(uri.dropFirst("otpauth://".count))
        let parts = withoutScheme.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        let authorityPath = String(parts[0])
        let queryString = parts.count > 1 ? String(parts[1]) : ""

        let pathParts = authorityPath.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        let typeRaw = pathParts[0].lowercased()
        let encodedLabel = pathParts.count > 1 ? String(pathParts[1]) : ""

        let type: OtpType
        switch typeRaw {
        case "totp": type = .totp
        case "hotp": type = .hotp
        default: return .failure(.unsupportedType)
        }

        let decodedLabel = encodedLabel.removingPercentEncoding ?? encodedLabel
        let labelIssuer: String
        let accountLabel: String
        if let colon = decodedLabel.firstIndex(of: ":") {
            labelIssuer = decodedLabel[..<colon].trimmingCharacters(in: .whitespaces)
            accountLabel = decodedLabel[decodedLabel.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        } else {
            labelIssuer = ""
            accountLabel = decodedLabel.trimmingCharacters(in: .whitespaces)
        }

        var params: [String: String] = [:]
        if !queryString.isEmpty {
            for pair in queryString.split(separator: "&") {
                let kv = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                let key = (String(kv[0]).removingPercentEncoding ?? String(kv[0])).lowercased()
                let value = kv.count > 1 ? (String(kv[1]).removingPercentEncoding ?? String(kv[1])) : ""
                if params[key] == nil {
                    params[key] = value
                }
            }
        }

        var secretBytes: [UInt8]
        switch Base32Codec.decodeSecret(params["secret"]) {
        case .success(let bytes): secretBytes = bytes
        case .failure(let err): return .failure(err)
        }

        var warnings: [String] = []
        let paramIssuer = params["issuer"]?.trimmingCharacters(in: .whitespaces) ?? ""
        let issuer: String
        if !paramIssuer.isEmpty && !labelIssuer.isEmpty && paramIssuer.lowercased() != labelIssuer.lowercased() {
            warnings.append("Issuer parameter differs from label prefix; using issuer parameter.")
            issuer = paramIssuer
        } else if !paramIssuer.isEmpty {
            issuer = paramIssuer
        } else if !labelIssuer.isEmpty {
            issuer = labelIssuer
        } else {
            issuer = "Unknown Issuer"
        }

        let algRaw = params["algorithm"]?.trimmingCharacters(in: .whitespaces).uppercased().replacingOccurrences(of: "-", with: "")
        let algorithm: OtpAlgorithm
        switch algRaw {
        case nil, "", "SHA1": algorithm = .sha1
        case "SHA256": algorithm = .sha256
        case "SHA512": algorithm = .sha512
        default:
            ZeroableBytes.wipe(&secretBytes)
            return .failure(.unsupportedAlgorithm)
        }

        let digits: Int
        switch params["digits"]?.trimmingCharacters(in: .whitespaces) {
        case nil, "", "6": digits = 6
        case "8": digits = 8
        default:
            ZeroableBytes.wipe(&secretBytes)
            return .failure(.unsupportedDigits)
        }

        var periodSeconds = OtpDefaults.defaultTotpPeriodSeconds
        if type == .totp {
            if let pRaw = params["period"]?.trimmingCharacters(in: .whitespaces), !pRaw.isEmpty {
                guard let parsed = Int(pRaw),
                      (OtpDefaults.minTotpPeriodSeconds...OtpDefaults.maxTotpPeriodSeconds).contains(parsed) else {
                    ZeroableBytes.wipe(&secretBytes)
                    return .failure(.invalidPeriod)
                }
                if parsed != OtpDefaults.defaultTotpPeriodSeconds {
                    warnings.append("Non-standard interval: \(parsed)s")
                }
                periodSeconds = parsed
            }
        } else if let pRaw = params["period"], !pRaw.trimmingCharacters(in: .whitespaces).isEmpty {
            warnings.append("Period parameter ignored for HOTP account.")
        }

        var hotpCounter: UInt64 = 0
        if type == .hotp {
            if let cRaw = params["counter"]?.trimmingCharacters(in: .whitespaces), !cRaw.isEmpty {
                guard !cRaw.hasPrefix("-"), let parsed = UInt64(cRaw) else {
                    ZeroableBytes.wipe(&secretBytes)
                    return .failure(.invalidCounter)
                }
                hotpCounter = parsed
            }
        }

        return .success(
            ParsedOtpEntry(
                type: type,
                issuer: issuer,
                accountLabel: accountLabel.isEmpty ? issuer : accountLabel,
                secretBytes: secretBytes,
                algorithm: algorithm,
                digits: digits,
                periodSeconds: periodSeconds,
                hotpCounter: hotpCounter,
                warnings: warnings
            )
        )
    }
}
