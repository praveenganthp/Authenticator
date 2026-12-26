import Foundation

public enum OtpType: String, Sendable, CaseIterable {
    case totp = "TOTP"
    case hotp = "HOTP"
}

public enum OtpAlgorithm: String, Sendable, CaseIterable {
    case sha1 = "SHA1"
    case sha256 = "SHA256"
    case sha512 = "SHA512"
}

public enum AccountCategory: String, Sendable, CaseIterable {
    case personal = "Personal"
    case work = "Work"
    case finance = "Finance"
    case developer = "Developer"
    case social = "Social"
    case education = "Education"
    case other = "Other"
}

public struct OtpAccountMetadata: Identifiable, Sendable {
    public let id: String
    public let type: OtpType
    public let issuer: String
    public let displayName: String
    public let accountLabel: String
    public let category: AccountCategory
    public let algorithm: OtpAlgorithm
    public let digits: Int
    public let periodSeconds: Int
    public let hotpCounter: UInt64
    public let sortOrder: Int
    public let createdAtEpochMs: Int64

    public init(
        id: String,
        type: OtpType,
        issuer: String,
        displayName: String,
        accountLabel: String,
        category: AccountCategory = .other,
        algorithm: OtpAlgorithm = .sha1,
        digits: Int = 6,
        periodSeconds: Int = 30,
        hotpCounter: UInt64 = 0,
        sortOrder: Int = 0,
        createdAtEpochMs: Int64
    ) {
        self.id = id
        self.type = type
        self.issuer = issuer
        self.displayName = displayName
        self.accountLabel = accountLabel
        self.category = category
        self.algorithm = algorithm
        self.digits = digits
        self.periodSeconds = periodSeconds
        self.hotpCounter = hotpCounter
        self.sortOrder = sortOrder
        self.createdAtEpochMs = createdAtEpochMs
    }
}

public enum OtpErrorCode: String, Error, Sendable, CaseIterable {
    case uriTooLong = "URI_TOO_LONG"
    case unsupportedScheme = "UNSUPPORTED_SCHEME"
    case unsupportedType = "UNSUPPORTED_TYPE"
    case missingSecret = "MISSING_SECRET"
    case invalidBase32 = "INVALID_BASE32"
    case secretTooShort = "SECRET_TOO_SHORT"
    case unsupportedAlgorithm = "UNSUPPORTED_ALGORITHM"
    case unsupportedDigits = "UNSUPPORTED_DIGITS"
    case invalidPeriod = "INVALID_PERIOD"
    case invalidCounter = "INVALID_COUNTER"
    case duplicateAccount = "DUPLICATE_ACCOUNT"

    public var userMessage: String {
        switch self {
        case .uriTooLong: return "This QR code exceeds the maximum supported length for an authenticator setup code."
        case .unsupportedScheme: return "This QR code isn't a supported authenticator setup code."
        case .unsupportedType: return "Only time-based (TOTP) and counter-based (HOTP) accounts are supported."
        case .missingSecret: return "This setup code is missing a secret key. Try manual entry or regenerate the QR code."
        case .invalidBase32: return "The secret key format is invalid (expected Base32 letters A-Z and digits 2-7)."
        case .secretTooShort: return "This secret key is shorter than the standard 80-bit minimum required by RFC 4226."
        case .unsupportedAlgorithm: return "Unsupported hash algorithm. Supported values: SHA-1, SHA-256, SHA-512."
        case .unsupportedDigits: return "Only 6-digit and 8-digit verification codes are supported."
        case .invalidPeriod: return "Refresh interval must be between 15 and 120 seconds."
        case .invalidCounter: return "HOTP counter must be a non-negative whole number."
        case .duplicateAccount: return "This account appears to already exist in SecureAuth."
        }
    }
}
