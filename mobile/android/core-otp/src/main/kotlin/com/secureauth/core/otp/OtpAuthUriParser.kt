package com.secureauth.core.otp

import com.secureauth.core.security.ZeroableBytes
import java.net.URLDecoder
import java.nio.charset.StandardCharsets

/**
 * Result of parsing an `otpauth://` or migration entry.
 * Caller MUST invoke [dispose] or use [use] to wipe [secretBytes] immediately after persistence.
 */
class ParsedOtpEntry(
    val type: OtpType,
    val issuer: String,
    val accountLabel: String,
    val secretBytes: ByteArray,
    val algorithm: OtpAlgorithm,
    val digits: Int,
    val periodSeconds: Int,
    val hotpCounter: Long,
    val warnings: List<String> = emptyList(),
) : AutoCloseable {
    override fun close() {
        ZeroableBytes.wipe(secretBytes)
    }
}

sealed class OtpParseResult {
    data class Success(val entry: ParsedOtpEntry) : OtpParseResult()
    data class Failure(val error: OtpErrorCode) : OtpParseResult()
}

/**
 * Strict, generic `otpauth://` URI parser matching docs/INTEROPERABILITY.md §1.
 *
 * Security invariants:
 * - Zero hardcoded service integrations.
 * - Ignores unknown parameters (e.g. `image=`) — NEVER fetches remote URLs (ADR-007).
 * - Never includes raw URIs or secrets in failure results.
 * - Default TOTP period is strictly 30s; custom periods used ONLY when specified.
 */
object OtpAuthUriParser {
    fun parse(rawUri: String?): OtpParseResult {
        if (rawUri == null) return OtpParseResult.Failure(OtpErrorCode.UNSUPPORTED_SCHEME)
        val uri = rawUri.trim()
        if (uri.toByteArray(StandardCharsets.UTF_8).size > OtpDefaults.MAX_URI_LENGTH_BYTES) {
            return OtpParseResult.Failure(OtpErrorCode.URI_TOO_LONG)
        }
        if (!uri.startsWith("otpauth://", ignoreCase = true)) {
            return OtpParseResult.Failure(OtpErrorCode.UNSUPPORTED_SCHEME)
        }

        val withoutScheme = uri.substring("otpauth://".length)
        val querySep = withoutScheme.indexOf('?')
        val authorityAndPath = if (querySep >= 0) withoutScheme.substring(0, querySep) else withoutScheme
        val queryString = if (querySep >= 0) withoutScheme.substring(querySep + 1) else ""

        val slashIdx = authorityAndPath.indexOf('/')
        val typeRaw = (if (slashIdx >= 0) authorityAndPath.substring(0, slashIdx) else authorityAndPath).lowercase()
        val encodedLabel = if (slashIdx >= 0) authorityAndPath.substring(slashIdx + 1) else ""

        val type = when (typeRaw) {
            "totp" -> OtpType.TOTP
            "hotp" -> OtpType.HOTP
            else -> return OtpParseResult.Failure(OtpErrorCode.UNSUPPORTED_TYPE)
        }

        val decodedLabel = decodeComponent(encodedLabel)
        val colonIdx = decodedLabel.indexOf(':')
        val labelIssuer = if (colonIdx >= 0) decodedLabel.substring(0, colonIdx).trim() else ""
        val accountLabel = if (colonIdx >= 0) decodedLabel.substring(colonIdx + 1).trim() else decodedLabel.trim()

        val params = parseQueryParams(queryString)
        val warnings = mutableListOf<String>()

        // Validate secret first (or parameters cleanly without leaking secret)
        val secretResult = Base32Codec.decodeSecret(params["secret"])
        val secretBytes = when (secretResult) {
            is Base32Codec.DecodeResult.Success -> secretResult.bytes
            is Base32Codec.DecodeResult.Failure -> return OtpParseResult.Failure(secretResult.error)
        }

        fun fail(code: OtpErrorCode): OtpParseResult.Failure {
            ZeroableBytes.wipe(secretBytes)
            return OtpParseResult.Failure(code)
        }

        // Issuer resolution (param overrides prefix; warn if conflicting)
        val paramIssuer = params["issuer"]?.trim().orEmpty()
        val issuer = when {
            paramIssuer.isNotEmpty() && labelIssuer.isNotEmpty() && !paramIssuer.equals(labelIssuer, ignoreCase = true) -> {
                warnings.add("Issuer parameter differs from label prefix; using issuer parameter.")
                paramIssuer
            }
            paramIssuer.isNotEmpty() -> paramIssuer
            labelIssuer.isNotEmpty() -> labelIssuer
            else -> "Unknown Issuer"
        }

        // Algorithm
        val algorithm = when (val algRaw = params["algorithm"]?.trim()?.uppercase()?.replace("-", "")) {
            null, "", "SHA1" -> OtpAlgorithm.SHA1
            "SHA256" -> OtpAlgorithm.SHA256
            "SHA512" -> OtpAlgorithm.SHA512
            else -> return fail(OtpErrorCode.UNSUPPORTED_ALGORITHM)
        }

        // Digits
        val digits = when (val dRaw = params["digits"]?.trim()) {
            null, "" -> 6
            "6" -> 6
            "8" -> 8
            else -> return fail(OtpErrorCode.UNSUPPORTED_DIGITS)
        }

        // Period (TOTP default strictly 30s; custom only when explicitly specified)
        val periodSeconds = if (type == OtpType.TOTP) {
            when (val pRaw = params["period"]?.trim()) {
                null, "" -> OtpDefaults.DEFAULT_TOTP_PERIOD_SECONDS
                else -> {
                    val parsed = pRaw.toIntOrNull() ?: return fail(OtpErrorCode.INVALID_PERIOD)
                    if (parsed !in OtpDefaults.MIN_TOTP_PERIOD_SECONDS..OtpDefaults.MAX_TOTP_PERIOD_SECONDS) {
                        return fail(OtpErrorCode.INVALID_PERIOD)
                    }
                    if (parsed != OtpDefaults.DEFAULT_TOTP_PERIOD_SECONDS) {
                        warnings.add("Non-standard interval: ${parsed}s")
                    }
                    parsed
                }
            }
        } else {
            if (!params["period"].isNullOrBlank()) {
                warnings.add("Period parameter ignored for HOTP account.")
            }
            OtpDefaults.DEFAULT_TOTP_PERIOD_SECONDS
        }

        // Counter (HOTP only)
        val hotpCounter = if (type == OtpType.HOTP) {
            when (val cRaw = params["counter"]?.trim()) {
                null, "" -> 0L
                else -> {
                    val parsed = cRaw.toLongOrNull() ?: return fail(OtpErrorCode.INVALID_COUNTER)
                    if (parsed < 0L) return fail(OtpErrorCode.INVALID_COUNTER)
                    parsed
                }
            }
        } else {
            0L
        }

        return OtpParseResult.Success(
            ParsedOtpEntry(
                type = type,
                issuer = issuer,
                accountLabel = accountLabel.ifEmpty { issuer },
                secretBytes = secretBytes,
                algorithm = algorithm,
                digits = digits,
                periodSeconds = periodSeconds,
                hotpCounter = hotpCounter,
                warnings = warnings,
            ),
        )
    }

    private fun parseQueryParams(query: String): Map<String, String> {
        if (query.isEmpty()) return emptyMap()
        val result = LinkedHashMap<String, String>()
        query.split('&').forEach { pair ->
            if (pair.isEmpty()) return@forEach
            val eqIdx = pair.indexOf('=')
            val key = decodeComponent(if (eqIdx >= 0) pair.substring(0, eqIdx) else pair).lowercase()
            val value = if (eqIdx >= 0) decodeComponent(pair.substring(eqIdx + 1)) else ""
            // First value wins on duplicate parameter keys
            if (!result.containsKey(key)) {
                result[key] = value
            }
        }
        return result
    }

    private fun decodeComponent(value: String): String {
        return try {
            // Preserve literal `+` by avoiding URLDecoder's form-space conversion
            URLDecoder.decode(value.replace("+", "%2B"), StandardCharsets.UTF_8.name())
        } catch (_: IllegalArgumentException) {
            value
        }
    }
}
