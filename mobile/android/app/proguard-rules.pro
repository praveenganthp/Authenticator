# SQLCipher JNI & native library keep rules
-keep class net.zetetic.database.sqlcipher.** { *; }
-keep class net.zetetic.database.** { *; }
-keep interface net.zetetic.database.** { *; }
-keepclassmembers class * {
    native <methods>;
}

# BouncyCastle Argon2id keep rules (prevent R8 stripping KDF internals)
-keep class org.bouncycastle.crypto.generators.Argon2BytesGenerator { *; }
-keep class org.bouncycastle.crypto.params.Argon2Parameters** { *; }
-keep class org.bouncycastle.crypto.digests.Blake2bDigest { *; }
-dontwarn org.bouncycastle.**

# ZXing offline QR decoder
-keep class com.google.zxing.qrcode.QRCodeReader { *; }

# Keep stack trace line numbers sanitized for diagnostics
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile
