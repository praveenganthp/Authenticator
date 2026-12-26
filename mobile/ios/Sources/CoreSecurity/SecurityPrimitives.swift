import Foundation

/// Honest representation of key storage protection backing (never claims SE/hardware when absent).
public enum KeySecurityLevel: String, Sendable, CaseIterable {
    case hardwareSecureElement = "HARDWARE_SECURE_ELEMENT"
    case hardwareTEE = "HARDWARE_TEE"
    case softwareFallback = "SOFTWARE_FALLBACK"

    public var displayLabel: String {
        switch self {
        case .hardwareSecureElement:
            return "Hardware-backed (Secure Enclave)"
        case .hardwareTEE:
            return "Hardware-backed (TEE)"
        case .softwareFallback:
            return "Software-backed (no Secure Enclave available)"
        }
    }

    public var isHardwareBacked: Bool {
        self != .softwareFallback
    }
}

public enum LogLevel: String, Sendable {
    case debug, info, warn, error
}

public typealias LogSink = @Sendable (LogLevel, String, String) -> Void

/// Zero-secret redacting logger enforcing Non-Negotiable Rule #8.
public final class RedactingLogger: Sendable {
    private let sink: LogSink
    private let debugEnabled: Bool

    public init(sink: @escaping LogSink, debugEnabled: Bool = false) {
        self.sink = sink
        self.debugEnabled = debugEnabled
    }

    public func debug(_ tag: String, _ message: String) {
        guard debugEnabled else { return }
        sink(.debug, tag, Self.redact(message))
    }

    public func info(_ tag: String, _ message: String) {
        sink(.info, tag, Self.redact(message))
    }

    public func warn(_ tag: String, _ message: String) {
        sink(.warn, tag, Self.redact(message))
    }

    public func error(_ tag: String, _ message: String) {
        sink(.error, tag, Self.redact(message))
    }

    public static func redact(_ input: String) -> String {
        var sanitized = input
        let replacements: [(String, String)] = [
            (#"-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----"#, "[REDACTED_PEM]"),
            (#"otpauth(-migration)?://[^\s]+"#, "otpauth://[REDACTED]"),
            (#"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"#, "[REDACTED_JWT]"),
            (#"(?i)Bearer\s+[A-Za-z0-9._~+/-]+=*"#, "Bearer [REDACTED]"),
            (#"(?i)(secret|token|password|passphrase|recovery[_-]?key|private[_-]?key|signature|authorization|nonce)=([^&\s,;]+)"#, "$1=[REDACTED]"),
            (#"(?i)\b(otp|code|totp|hotp|pin)\s*[:=]\s*['"]?\d{4,10}['"]?"#, "$1=[REDACTED]"),
            (#"\b[A-Z2-7]{16,}\b"#, "[REDACTED_BASE32]"),
        ]
        for (pattern, replacement) in replacements {
            if let regex = try? NSRegularExpression(pattern: pattern) {
                let range = NSRange(sanitized.startIndex..., in: sanitized)
                sanitized = regex.stringByReplacingMatches(in: sanitized, range: range, withTemplate: replacement)
            }
        }
        return sanitized
    }
}

public enum ZeroableBytes {
    public static func wipe(_ buffer: inout [UInt8]) {
        for index in buffer.indices {
            buffer[index] = 0
        }
    }

    public static func constantTimeEquals(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in a.indices {
            diff |= a[i] ^ b[i]
        }
        return diff == 0
    }
}
