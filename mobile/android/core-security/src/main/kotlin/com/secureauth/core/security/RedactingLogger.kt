package com.secureauth.core.security

/**
 * Sink abstraction so tests can assert zero secret leakage without relying on Android Logcat.
 */
fun interface LogSink {
    fun emit(level: LogLevel, tag: String, message: String)
}

enum class LogLevel {
    DEBUG, INFO, WARN, ERROR
}

/**
 * Zero-secret redacting logger enforcing Non-Negotiable Rule #8:
 * Never log credentials, OTP codes, recovery keys, URIs containing secrets, or private keys.
 */
class RedactingLogger(
    private val sink: LogSink,
    private val debugEnabled: Boolean = false,
) {
    fun d(tag: String, message: String) {
        if (debugEnabled) sink.emit(LogLevel.DEBUG, tag, redact(message))
    }

    fun i(tag: String, message: String) {
        sink.emit(LogLevel.INFO, tag, redact(message))
    }

    fun w(tag: String, message: String) {
        sink.emit(LogLevel.WARN, tag, redact(message))
    }

    fun e(tag: String, message: String) {
        sink.emit(LogLevel.ERROR, tag, redact(message))
    }

    companion object {
        private const val REDACTED = "[REDACTED]"

        private val SECRET_QUERY_REGEX = Regex(
            pattern = """(secret|token|password|passphrase|recovery[_-]?key|private[_-]?key|signature|authorization|bearer|nonce)=([^&\s,;]+)""",
            option = RegexOption.IGNORE_CASE,
        )
        private val OTPAUTH_URI_REGEX = Regex(
            pattern = """otpauth(-migration)?://[^\s]+""",
            option = RegexOption.IGNORE_CASE,
        )
        private val PEM_BLOCK_REGEX = Regex(
            pattern = """-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----""",
        )
        private val JWT_REGEX = Regex(
            pattern = """eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}""",
        )
        private val BEARER_REGEX = Regex(
            pattern = """Bearer\s+[A-Za-z0-9._~+/-]+=*""",
            option = RegexOption.IGNORE_CASE,
        )
        private val BASE32_SECRET_RUN_REGEX = Regex(
            pattern = """\b[A-Z2-7]{16,}\b""",
        )
        private val OTP_CONTEXT_REGEX = Regex(
            pattern = """\b(otp|code|totp|hotp|pin)\s*[:=]\s*['"]?\d{4,10}['"]?""",
            option = RegexOption.IGNORE_CASE,
        )

        fun redact(input: String): String {
            var sanitized = input
            sanitized = PEM_BLOCK_REGEX.replace(sanitized, "[REDACTED_PEM]")
            sanitized = OTPAUTH_URI_REGEX.replace(sanitized, "otpauth://[REDACTED]")
            sanitized = JWT_REGEX.replace(sanitized, "[REDACTED_JWT]")
            sanitized = BEARER_REGEX.replace(sanitized, "Bearer $REDACTED")
            sanitized = SECRET_QUERY_REGEX.replace(sanitized) { match ->
                "${match.groupValues[1]}=$REDACTED"
            }
            sanitized = OTP_CONTEXT_REGEX.replace(sanitized) { match ->
                "${match.groupValues[1]}=$REDACTED"
            }
            sanitized = BASE32_SECRET_RUN_REGEX.replace(sanitized, "[REDACTED_BASE32]")
            return sanitized
        }
    }
}
