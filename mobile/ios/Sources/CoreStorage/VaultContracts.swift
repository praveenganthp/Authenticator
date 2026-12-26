import CoreOTP
import Foundation

public enum HistoryOutcome: String, Sendable {
    case success = "SUCCESS"
    case denied = "DENIED"
    case failed = "FAILED"
    case warning = "WARNING"
}

/// Local authentication history entry. NEVER stores OTP codes or secrets.
public struct LocalHistoryEvent: Identifiable, Sendable {
    public let id: String
    public let eventType: String
    public let outcome: HistoryOutcome
    public let serviceLabel: String?
    public let occurredAtEpochMs: Int64

    public init(id: String, eventType: String, outcome: HistoryOutcome, serviceLabel: String?, occurredAtEpochMs: Int64) {
        self.id = id
        self.eventType = eventType
        self.outcome = outcome
        self.serviceLabel = serviceLabel
        self.occurredAtEpochMs = occurredAtEpochMs
    }
}

public protocol LocalVaultRepository: Sendable {
    func listAccountMetadata() async throws -> [OtpAccountMetadata]
    func listHistoryEvents() async throws -> [LocalHistoryEvent]
    func wipeAllLocalData() async throws
}
