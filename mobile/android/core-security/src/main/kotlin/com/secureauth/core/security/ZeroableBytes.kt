package com.secureauth.core.security

/**
 * Best-effort zeroing helper for mutable secret byte buffers.
 *
 * Security note: On managed runtimes (JVM/ART), garbage collection may retain
 * transient copies if callers convert secrets to immutable Strings. Keep raw
 * secrets exclusively inside ByteArray/CharArray and invoke [wipe] in `finally`.
 */
object ZeroableBytes {
    fun wipe(buffer: ByteArray?) {
        buffer?.fill(0)
    }

    fun wipe(buffer: CharArray?) {
        buffer?.fill('\u0000')
    }

    inline fun <R> useSecret(secret: ByteArray, block: (ByteArray) -> R): R {
        return try {
            block(secret)
        } finally {
            wipe(secret)
        }
    }

    /**
     * Constant-time byte array comparison to avoid timing side channels.
     */
    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].toInt() xor b[i].toInt())
        }
        return diff == 0
    }
}
