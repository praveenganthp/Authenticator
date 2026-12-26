package com.secureauth.app

import android.graphics.Bitmap
import androidx.camera.core.ImageProxy
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader

/**
 * Strictly offline QR decoder backed by pure-Java ZXing Core (ADR-007).
 * Zero cloud APIs, zero Play Services downloads, zero telemetry.
 */
object OfflineQrDecoder {
    private val hints = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.TRY_HARDER to true,
    )

    fun decodeImageProxy(imageProxy: ImageProxy): String? {
        val plane = imageProxy.planes.firstOrNull() ?: return null
        val buffer = plane.buffer
        val data = ByteArray(buffer.remaining())
        buffer.get(data)
        return try {
            val source = PlanarYUVLuminanceSource(
                data,
                plane.rowStride,
                imageProxy.height,
                0,
                0,
                imageProxy.width.coerceAtMost(plane.rowStride),
                imageProxy.height,
                false,
            )
            decodeBinaryBitmap(BinaryBitmap(HybridBinarizer(source)))
        } finally {
            data.fill(0)
        }
    }

    fun decodeBitmap(bitmap: Bitmap): String? {
        val width = bitmap.width
        val height = bitmap.height
        val pixels = IntArray(width * height)
        bitmap.getPixels(pixels, 0, width, 0, 0, width, height)
        return try {
            val source = RGBLuminanceSource(width, height, pixels)
            decodeBinaryBitmap(BinaryBitmap(HybridBinarizer(source)))
        } finally {
            pixels.fill(0)
        }
    }

    private fun decodeBinaryBitmap(binaryBitmap: BinaryBitmap): String? {
        val reader = QRCodeReader()
        return try {
            reader.decode(binaryBitmap, hints).text
        } catch (_: ReaderException) {
            null
        } finally {
            reader.reset()
        }
    }
}
