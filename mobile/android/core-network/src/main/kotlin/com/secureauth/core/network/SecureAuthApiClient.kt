package com.secureauth.core.network

import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.nio.charset.StandardCharsets

/**
 * Result wrapper for HTTPS-only SecureAuth API calls.
 */
sealed class ApiResult<out T> {
    data class Success<T>(val value: T, val etag: String? = null) : ApiResult<T>()
    data class Failure(val statusCode: Int, val message: String) : ApiResult<Nothing>()
}

data class BackupUploadResult(
    val backupId: String,
    val revision: Int,
    val sizeBytes: Int,
    val etag: String?,
)

/**
 * HTTPS-only SecureAuth API client contract (OpenAPI 0.2.0).
 *
 * Security invariants (ADR-005, ADR-006, Rule #2, Rule #9):
 * - Zero dependency on `:core-otp` or `:core-storage` (cannot accept plaintext TOTP secrets!).
 * - Strictly requires `https://` URLs with no embedded credentials; NEVER disables TLS verification.
 * - Uses isolated bearer tokens (`aud: secureauth-backup` vs `aud: secureauth-push`).
 */
class SecureAuthApiClient(
    rawBaseUrl: String,
    private val connectTimeoutMs: Int = 8_000,
    private val readTimeoutMs: Int = 10_000,
) {
    val baseUrl: String = validateHttpsBaseUrl(rawBaseUrl)

    fun putBackupEnvelope(
        backupBearerToken: String,
        envelopeJson: String,
        ifMatchRevision: Int?,
    ): ApiResult<BackupUploadResult> {
        val headers = buildMap {
            put("Authorization", "Bearer $backupBearerToken")
            put("Content-Type", "application/json")
            if (ifMatchRevision != null) {
                put("If-Match", "\"$ifMatchRevision\"")
            }
        }
        return when (val res = execute("PUT", "/api/v1/backup", headers, envelopeJson)) {
            is ApiResult.Failure -> res
            is ApiResult.Success -> {
                val backupId = extractJsonString(res.value, "backupId") ?: ""
                val revision = extractJsonInt(res.value, "revision") ?: 0
                val sizeBytes = extractJsonInt(res.value, "sizeBytes") ?: 0
                ApiResult.Success(BackupUploadResult(backupId, revision, sizeBytes, res.etag), res.etag)
            }
        }
    }

    fun getBackupEnvelope(backupBearerToken: String): ApiResult<String> = execute(
        method = "GET",
        path = "/api/v1/backup",
        headers = mapOf("Authorization" to "Bearer $backupBearerToken"),
        body = null,
    )

    fun deleteBackup(backupBearerToken: String): ApiResult<String> = execute(
        method = "DELETE",
        path = "/api/v1/backup",
        headers = mapOf("Authorization" to "Bearer $backupBearerToken"),
        body = null,
    )

    fun respondToChallenge(
        deviceBearerToken: String,
        response: SignedPushResponse,
    ): ApiResult<String> {
        val matchField = if (response.decision == PushDecision.APPROVE && !response.matchNumber.isNullOrEmpty()) {
            ""","matchNumber":"${escapeJson(response.matchNumber)}""""
        } else {
            ""
        }
        val body = """{"kid":"${escapeJson(response.keyId)}","decision":"${response.decision.name}"$matchField,"clientSignedAtSeconds":${response.clientSignedAtEpochSeconds},"signatureBase64Url":"${escapeJson(response.es256SignatureBase64Url)}"}"""
        return execute(
            method = "POST",
            path = "/api/v1/challenges/${response.challengeId}/respond",
            headers = mapOf(
                "Authorization" to "Bearer $deviceBearerToken",
                "Content-Type" to "application/json",
            ),
            body = body,
        )
    }

    private fun execute(
        method: String,
        path: String,
        headers: Map<String, String>,
        body: String?,
    ): ApiResult<String> {
        val conn = (URL("$baseUrl$path").openConnection() as HttpURLConnection)
        return try {
            conn.requestMethod = method
            conn.connectTimeout = connectTimeoutMs
            conn.readTimeout = readTimeoutMs
            conn.instanceFollowRedirects = false // Prevent HTTPS -> HTTP downgrade or SSRF redirects
            headers.forEach { (k, v) -> conn.setRequestProperty(k, v) }
            if (body != null) {
                conn.doOutput = true
                OutputStreamWriter(conn.outputStream, StandardCharsets.UTF_8).use { it.write(body) }
            }
            val status = conn.responseCode
            val etag = conn.getHeaderField("ETag")
            val stream = if (status in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() } ?: ""
            if (status in 200..299) {
                ApiResult.Success(text, etag)
            } else {
                ApiResult.Failure(status, "Server returned HTTP $status")
            }
        } catch (e: Exception) {
            ApiResult.Failure(0, e.message ?: "Network request unavailable in offline mode")
        } finally {
            conn.disconnect()
        }
    }

    companion object {
        /**
         * Strictly enforces HTTPS with no embedded credentials, query, or fragment.
         */
        fun validateHttpsBaseUrl(raw: String): String {
            val trimmed = raw.trim().trimEnd('/')
            val uri = try {
                URI(trimmed)
            } catch (_: Exception) {
                throw IllegalArgumentException("Invalid server URL")
            }
            require(uri.scheme?.equals("https", ignoreCase = true) == true) {
                "Server URL must use HTTPS (cleartext HTTP is strictly prohibited)"
            }
            require(!uri.host.isNullOrBlank()) { "Server URL must include a valid host" }
            require(uri.userInfo == null) { "Server URL must not embed credentials" }
            require(uri.query == null && uri.fragment == null) {
                "Server URL must not contain query parameters or fragments"
            }
            return trimmed
        }

        private fun escapeJson(value: String): String =
            value.replace("\\", "\\\\").replace("\"", "\\\"")

        private fun extractJsonString(json: String, key: String): String? =
            Regex(""""$key"\s*:\s*"([^"]*)"""").find(json)?.groupValues?.get(1)

        private fun extractJsonInt(json: String, key: String): Int? =
            Regex(""""$key"\s*:\s*(\d+)""").find(json)?.groupValues?.get(1)?.toIntOrNull()
    }
}
