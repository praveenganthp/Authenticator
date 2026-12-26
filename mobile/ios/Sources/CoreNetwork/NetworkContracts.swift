import Foundation

/// Push challenge summary DTO fetched over TLS 1.3.
/// Note: `matchNumber` is intentionally ABSENT so the user must read it from the RP login screen.
public struct PushChallengeSummary: Sendable {
    public let challengeId: String
    public let tenantId: String
    public let appId: String
    public let rpDisplayName: String
    public let actionLabel: String
    public let contextIpCoarse: String?
    public let contextGeo: String?
    public let contextUaSummary: String?
    public let matchLength: Int
    public let serverIssuedAtEpochSeconds: Int64
    public let expiresAtEpochSeconds: Int64
}

public enum PushDecision: String, Sendable {
    case approve = "APPROVE"
    case deny = "DENY"
    case reportSuspicious = "REPORT_SUSPICIOUS"
}

/// Signed response envelope matching ADR-004 (ES256 raw IEEE P1363 64-byte signature).
public struct SignedPushResponse: Sendable {
    public let challengeId: String
    public let decision: PushDecision
    public let matchNumber: String?
    public let keyId: String
    public let clientSignedAtEpochSeconds: Int64
    public let es256SignatureBase64Url: String
}

/// Opaque E2EE backup envelope contract (ADR-003, ADR-006).
public struct EncryptedBackupPayload: Sendable {
    public let format: String
    public let version: Int
    public let backupId: String
    public let revision: Int
    public let cipher: String
    public let envelopeJsonBase64: String
}
