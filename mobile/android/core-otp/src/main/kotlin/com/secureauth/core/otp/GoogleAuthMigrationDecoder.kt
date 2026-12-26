package com.secureauth.core.otp

import com.secureauth.core.security.ZeroableBytes
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * Import-only Google Authenticator `otpauth-migration://offline?data=...` decoder.
 *
 * Security & validation bounds (docs/INTEROPERABILITY.md §2):
 * - URI length <= 4,096 chars
 * - Decoded protobuf bytes <= 8,192 bytes
 * - Max 20 accounts per frame; max 20 frames per batch
 * - Validates varint overflow, truncated fields, wire types, critical enums, batch collisions
 * - Detects duplicate entries (issuer + label + constant-time secret comparison)
 * - Wipes temporary protobuf & secret buffers immediately on error or completion
 * - Zero secret logging
 */
object GoogleAuthMigrationDecoder {
    const val MAX_URI_LENGTH = 4096
    const val MAX_PROTO_BYTES = 8192
    const val MAX_ACCOUNTS_PER_FRAME = 20
    const val MAX_FRAMES_PER_BATCH = 20

    enum class MigrationError(val userMessage: String) {
        UNSUPPORTED_URI("This QR code is not a valid Google Authenticator export code."),
        URI_TOO_LONG("Migration QR code exceeds maximum allowed length."),
        INVALID_BASE64("Migration payload encoding is invalid or corrupted."),
        PAYLOAD_TOO_LARGE("Migration payload exceeds maximum allowed size."),
        MALFORMED_PROTOBUF("Migration payload structure is invalid or truncated."),
        INVALID_BATCH("Migration batch metadata is invalid or inconsistent."),
        DUPLICATE_BATCH_FRAME("This migration QR frame has already been scanned."),
        BATCH_ID_MISMATCH("This QR frame belongs to a different export batch."),
        TOO_MANY_ACCOUNTS("Migration frame exceeds the maximum account limit."),
    }

    class MigrationFrame(
        val version: Int,
        val batchSize: Int,
        val batchIndex: Int,
        val batchId: Int,
        val entries: List<ParsedOtpEntry>,
    ) : AutoCloseable {
        override fun close() {
            entries.forEach { it.close() }
        }
    }

    sealed class DecodeFrameResult {
        data class Success(val frame: MigrationFrame) : DecodeFrameResult()
        data class Failure(val error: MigrationError) : DecodeFrameResult()
    }

    fun decodeFrame(rawUri: String?): DecodeFrameResult {
        if (rawUri == null) return DecodeFrameResult.Failure(MigrationError.UNSUPPORTED_URI)
        val uri = rawUri.trim()
        if (uri.length > MAX_URI_LENGTH) return DecodeFrameResult.Failure(MigrationError.URI_TOO_LONG)
        if (!uri.startsWith("otpauth-migration://offline?", ignoreCase = true)) {
            return DecodeFrameResult.Failure(MigrationError.UNSUPPORTED_URI)
        }

        val query = uri.substring(uri.indexOf('?') + 1)
        val dataParam = query.split('&').firstNotNullOfOrNull { pair ->
            val idx = pair.indexOf('=')
            if (idx > 0 && pair.substring(0, idx).equals("data", ignoreCase = true)) {
                pair.substring(idx + 1)
            } else {
                null
            }
        } ?: return DecodeFrameResult.Failure(MigrationError.UNSUPPORTED_URI)

        val decodedParam = try {
            URLDecoder.decode(dataParam.replace("+", "%2B"), StandardCharsets.UTF_8.name())
        } catch (_: IllegalArgumentException) {
            return DecodeFrameResult.Failure(MigrationError.INVALID_BASE64)
        }

        val protoBytes = try {
            Base64.getDecoder().decode(decodedParam)
        } catch (_: IllegalArgumentException) {
            return DecodeFrameResult.Failure(MigrationError.INVALID_BASE64)
        }

        if (protoBytes.isEmpty()) return DecodeFrameResult.Failure(MigrationError.MALFORMED_PROTOBUF)
        if (protoBytes.size > MAX_PROTO_BYTES) {
            ZeroableBytes.wipe(protoBytes)
            return DecodeFrameResult.Failure(MigrationError.PAYLOAD_TOO_LARGE)
        }

        return try {
            parseMigrationPayload(protoBytes)
        } finally {
            ZeroableBytes.wipe(protoBytes)
        }
    }

    private fun parseMigrationPayload(bytes: ByteArray): DecodeFrameResult {
        val entries = mutableListOf<ParsedOtpEntry>()
        var version = 1
        var batchSize = 1
        var batchIndex = 0
        var batchId = 0

        fun fail(err: MigrationError): DecodeFrameResult.Failure {
            entries.forEach { it.close() }
            return DecodeFrameResult.Failure(err)
        }

        val reader = ProtoReader(bytes)
        while (!reader.isAtEnd()) {
            val tag = reader.readVarint() ?: return fail(MigrationError.MALFORMED_PROTOBUF)
            val fieldNumber = (tag ushr 3).toInt()
            val wireType = (tag and 0x07L).toInt()
            when (fieldNumber) {
                1 -> { // repeated OtpParameters otp_parameters
                    if (wireType != 2) return fail(MigrationError.MALFORMED_PROTOBUF)
                    if (entries.size >= MAX_ACCOUNTS_PER_FRAME) return fail(MigrationError.TOO_MANY_ACCOUNTS)
                    val sub = reader.readLengthDelimited() ?: return fail(MigrationError.MALFORMED_PROTOBUF)
                    val entry = try {
                        parseOtpParameters(sub) ?: return fail(MigrationError.MALFORMED_PROTOBUF)
                    } finally {
                        ZeroableBytes.wipe(sub)
                    }
                    entries.add(entry)
                }
                2 -> { // int32 version
                    if (wireType != 0) return fail(MigrationError.MALFORMED_PROTOBUF)
                    version = (reader.readVarint() ?: return fail(MigrationError.MALFORMED_PROTOBUF)).toInt()
                }
                3 -> { // int32 batch_size
                    if (wireType != 0) return fail(MigrationError.MALFORMED_PROTOBUF)
                    batchSize = (reader.readVarint() ?: return fail(MigrationError.MALFORMED_PROTOBUF)).toInt()
                }
                4 -> { // int32 batch_index
                    if (wireType != 0) return fail(MigrationError.MALFORMED_PROTOBUF)
                    batchIndex = (reader.readVarint() ?: return fail(MigrationError.MALFORMED_PROTOBUF)).toInt()
                }
                5 -> { // int32 batch_id
                    if (wireType != 0) return fail(MigrationError.MALFORMED_PROTOBUF)
                    batchId = (reader.readVarint() ?: return fail(MigrationError.MALFORMED_PROTOBUF)).toInt()
                }
                else -> {
                    if (!reader.skipField(wireType)) return fail(MigrationError.MALFORMED_PROTOBUF)
                }
            }
        }

        if (batchSize !in 1..MAX_FRAMES_PER_BATCH || batchIndex !in 0 until batchSize) {
            return fail(MigrationError.INVALID_BATCH)
        }

        return DecodeFrameResult.Success(
            MigrationFrame(
                version = version,
                batchSize = batchSize,
                batchIndex = batchIndex,
                batchId = batchId,
                entries = entries,
            ),
        )
    }

    private fun parseOtpParameters(bytes: ByteArray): ParsedOtpEntry? {
        var secret: ByteArray? = null
        var name = ""
        var issuer = ""
        var algEnum = 1 // DEFAULT SHA1
        var digitsEnum = 1 // DEFAULT SIX
        var typeEnum = 2 // DEFAULT TOTP
        var counter = 0L

        val reader = ProtoReader(bytes)
        while (!reader.isAtEnd()) {
            val tag = reader.readVarint() ?: return wipeAndNull(secret)
            val fieldNumber = (tag ushr 3).toInt()
            val wireType = (tag and 0x07L).toInt()
            when (fieldNumber) {
                1 -> { // bytes secret
                    if (wireType != 2) return wipeAndNull(secret)
                    val s = reader.readLengthDelimited() ?: return wipeAndNull(secret)
                    ZeroableBytes.wipe(secret)
                    secret = s
                }
                2 -> { // string name
                    if (wireType != 2) return wipeAndNull(secret)
                    val b = reader.readLengthDelimited() ?: return wipeAndNull(secret)
                    name = String(b, StandardCharsets.UTF_8)
                    ZeroableBytes.wipe(b)
                }
                3 -> { // string issuer
                    if (wireType != 2) return wipeAndNull(secret)
                    val b = reader.readLengthDelimited() ?: return wipeAndNull(secret)
                    issuer = String(b, StandardCharsets.UTF_8)
                    ZeroableBytes.wipe(b)
                }
                4 -> { // Algorithm enum
                    if (wireType != 0) return wipeAndNull(secret)
                    algEnum = (reader.readVarint() ?: return wipeAndNull(secret)).toInt()
                }
                5 -> { // DigitCount enum
                    if (wireType != 0) return wipeAndNull(secret)
                    digitsEnum = (reader.readVarint() ?: return wipeAndNull(secret)).toInt()
                }
                6 -> { // OtpType enum
                    if (wireType != 0) return wipeAndNull(secret)
                    typeEnum = (reader.readVarint() ?: return wipeAndNull(secret)).toInt()
                }
                7 -> { // int64 counter
                    if (wireType != 0) return wipeAndNull(secret)
                    counter = reader.readVarint() ?: return wipeAndNull(secret)
                }
                else -> {
                    if (!reader.skipField(wireType)) return wipeAndNull(secret)
                }
            }
        }

        val finalSecret = secret ?: return null
        if (finalSecret.size < Base32Codec.MIN_SECRET_BYTES || finalSecret.size > Base32Codec.MAX_SECRET_BYTES) {
            return wipeAndNull(finalSecret)
        }

        val algorithm = when (algEnum) {
            0, 1 -> OtpAlgorithm.SHA1
            2 -> OtpAlgorithm.SHA256
            3 -> OtpAlgorithm.SHA512
            else -> return wipeAndNull(finalSecret) // Reject MD5 (4) or unknown critical enum
        }
        val digits = when (digitsEnum) {
            0, 1 -> 6
            2 -> 8
            else -> return wipeAndNull(finalSecret)
        }
        val type = when (typeEnum) {
            1 -> OtpType.HOTP
            0, 2 -> OtpType.TOTP
            else -> return wipeAndNull(finalSecret)
        }
        if (counter < 0L) return wipeAndNull(finalSecret)

        val colonIdx = name.indexOf(':')
        val parsedIssuer = if (issuer.isNotBlank()) issuer.trim()
        else if (colonIdx >= 0) name.substring(0, colonIdx).trim()
        else "Imported Account"
        val parsedLabel = if (colonIdx >= 0) name.substring(colonIdx + 1).trim() else name.trim()

        return ParsedOtpEntry(
            type = type,
            issuer = parsedIssuer,
            accountLabel = parsedLabel.ifEmpty { parsedIssuer },
            secretBytes = finalSecret,
            algorithm = algorithm,
            digits = digits,
            periodSeconds = OtpDefaults.DEFAULT_TOTP_PERIOD_SECONDS,
            hotpCounter = if (type == OtpType.HOTP) counter else 0L,
        )
    }

    private fun wipeAndNull(bytes: ByteArray?): ParsedOtpEntry? {
        ZeroableBytes.wipe(bytes)
        return null
    }

    private class ProtoReader(private val data: ByteArray) {
        private var pos = 0

        fun isAtEnd(): Boolean = pos >= data.size

        fun readVarint(): Long? {
            var result = 0L
            var shift = 0
            while (shift < 64) {
                if (pos >= data.size) return null
                val b = data[pos++].toInt() and 0xFF
                result = result or ((b and 0x7F).toLong() shl shift)
                if ((b and 0x80) == 0) return result
                shift += 7
            }
            return null // Overflow (> 64 bits)
        }

        fun readLengthDelimited(): ByteArray? {
            val lenLong = readVarint() ?: return null
            if (lenLong < 0 || lenLong > (data.size - pos).toLong()) return null
            val len = lenLong.toInt()
            val out = data.copyOfRange(pos, pos + len)
            pos += len
            return out
        }

        fun skipField(wireType: Int): Boolean {
            return when (wireType) {
                0 -> readVarint() != null
                1 -> {
                    if (pos + 8 > data.size) false else {
                        pos += 8
                        true
                    }
                }
                2 -> {
                    val lenLong = readVarint() ?: return false
                    if (lenLong < 0 || lenLong > (data.size - pos).toLong()) false else {
                        pos += lenLong.toInt()
                        true
                    }
                }
                5 -> {
                    if (pos + 4 > data.size) false else {
                        pos += 4
                        true
                    }
                }
                else -> false
            }
        }
    }

    /**
     * Collects single- or multi-frame migration exports, deduplicates entries safely,
     * and wipes all temporary secret buffers when closed.
     */
    class BatchAssembler : AutoCloseable {
        private var expectedBatchId: Int? = null
        private var expectedBatchSize: Int? = null
        private val seenIndices = mutableSetOf<Int>()
        private val collected = mutableListOf<ParsedOtpEntry>()
        var duplicateCount: Int = 0
            private set

        fun addFrame(frame: MigrationFrame): MigrationError? {
            val curId = expectedBatchId
            val curSize = expectedBatchSize
            if (curId == null || curSize == null) {
                expectedBatchId = frame.batchId
                expectedBatchSize = frame.batchSize
            } else if (curId != frame.batchId || curSize != frame.batchSize) {
                frame.close()
                return MigrationError.BATCH_ID_MISMATCH
            }

            if (!seenIndices.add(frame.batchIndex)) {
                frame.close()
                return MigrationError.DUPLICATE_BATCH_FRAME
            }

            for (entry in frame.entries) {
                val isDuplicate = collected.any { existing ->
                    existing.type == entry.type &&
                        existing.issuer.equals(entry.issuer, ignoreCase = true) &&
                        existing.accountLabel.equals(entry.accountLabel, ignoreCase = true) &&
                        ZeroableBytes.constantTimeEquals(existing.secretBytes, entry.secretBytes)
                }
                if (isDuplicate) {
                    duplicateCount++
                    entry.close()
                } else {
                    collected.add(entry)
                }
            }
            return null
        }

        fun isComplete(): Boolean {
            val size = expectedBatchSize ?: return false
            return seenIndices.size == size
        }

        fun entries(): List<ParsedOtpEntry> = collected.toList()

        override fun close() {
            collected.forEach { it.close() }
            collected.clear()
            seenIndices.clear()
            expectedBatchId = null
            expectedBatchSize = null
        }
    }
}
