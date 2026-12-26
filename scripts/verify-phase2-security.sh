#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FAILURES=0

fail() {
  echo "FAIL: $1"
  FAILURES=$((FAILURES + 1))
}

echo "=== SecureAuth Phase 2 Static Security Checks ==="

# 1. Android ADR-005 isolation: :core-network must not reference :core-otp or :core-storage
ANDROID_NET_BUILD="$ROOT_DIR/mobile/android/core-network/build.gradle.kts"
if grep -Eq 'project\(":core-(otp|storage)"\)' "$ANDROID_NET_BUILD"; then
  fail "Android core-network/build.gradle.kts depends on core-otp or core-storage (ADR-005)"
else
  echo "PASS: Android :core-network isolated from :core-otp and :core-storage"
fi

# 2. iOS ADR-005 isolation: CoreNetwork target must not depend on CoreOTP or CoreStorage
IOS_PKG="$ROOT_DIR/mobile/ios/Package.swift"
if python3 - "$IOS_PKG" <<'PY'
import re, sys
content = open(sys.argv[1]).read()
m = re.search(r'name:\s*"CoreNetwork".*?dependencies:\s*\[([^\]]*)\]', content, re.S)
if not m:
    sys.exit(2)
deps = m.group(1)
if "CoreOTP" in deps or "CoreStorage" in deps:
    sys.exit(1)
PY
then
  echo "PASS: iOS CoreNetwork isolated from CoreOTP and CoreStorage"
else
  fail "iOS Package.swift CoreNetwork violates ADR-005 isolation"
fi

# 3. Android manifest hardening flags
MANIFEST="$ROOT_DIR/mobile/android/app/src/main/AndroidManifest.xml"
for flag in \
  'android:allowBackup="false"' \
  'android:fullBackupContent="false"' \
  'android:dataExtractionRules="@xml/data_extraction_rules"' \
  'android:usesCleartextTraffic="false"' \
  'android:networkSecurityConfig="@xml/network_security_config"' \
  'android:filterTouchesWhenObscured="true"'; do
  if ! grep -Fq "$flag" "$MANIFEST"; then
    fail "AndroidManifest.xml missing $flag"
  fi
done
echo "PASS: AndroidManifest.xml checked for backup/cleartext/overlay hardening"

# 4. Android FLAG_SECURE presence
MAIN_ACTIVITY="$ROOT_DIR/mobile/android/app/src/main/kotlin/com/secureauth/app/MainActivity.kt"
if grep -Fq "FLAG_SECURE" "$MAIN_ACTIVITY"; then
  echo "PASS: Android MainActivity enables FLAG_SECURE"
else
  fail "MainActivity.kt missing FLAG_SECURE"
fi

# 5. Android zero INTERNET permission in Phase 2 offline foundation
if grep -Fq "android.permission.INTERNET" "$MANIFEST"; then
  fail "Phase 2 offline foundation should not declare INTERNET permission yet"
else
  echo "PASS: No INTERNET permission declared in Phase 2 Android manifest"
fi

# 6. iOS ATS strictness & zero tracking manifest (parsed safely via plistlib)
IOS_PLIST="$ROOT_DIR/mobile/ios/SecureAuthApp/Info.plist"
IOS_PRIVACY="$ROOT_DIR/mobile/ios/SecureAuthApp/PrivacyInfo.xcprivacy"
if python3 - "$IOS_PLIST" "$IOS_PRIVACY" <<'PY'
import plistlib, sys
with open(sys.argv[1], "rb") as f:
    info = plistlib.load(f)
assert info.get("NSAppTransportSecurity", {}).get("NSAllowsArbitraryLoads") is False
with open(sys.argv[2], "rb") as f:
    priv = plistlib.load(f)
assert priv.get("NSPrivacyTracking") is False
PY
then
  echo "PASS: iOS Info.plist (ATS strict) and PrivacyInfo.xcprivacy (NSPrivacyTracking=false) verified"
else
  fail "iOS Info.plist or PrivacyInfo.xcprivacy failed verification"
fi

# 7. Ensure no prohibited ad/analytics SDKs or hardcoded private keys exist in mobile/
if grep -rnE --exclude="build.gradle.kts" "BEGIN (RSA |EC )?PRIVATE KEY|play-services-ads|firebase-analytics|appsflyer|mixpanel|amplitude" "$ROOT_DIR/mobile/"; then
  fail "Prohibited SDK or private key material found under mobile/"
else
  echo "PASS: Zero prohibited ad/analytics SDKs or private keys under mobile/"
fi
if grep -rnE '^\s*(implementation|api|compileOnly|runtimeOnly).*(play-services-ads|firebase-analytics|appsflyer|mixpanel|amplitude|adjust\.sdk|branch\.sdk|segment\.analytics|facebook\.android)' "$ROOT_DIR/mobile/android/"; then
  fail "Prohibited SDK declared in Gradle dependencies"
else
  echo "PASS: Zero prohibited ad/analytics SDKs declared in Gradle dependencies"
fi

# 8. Validate shared JSON test vectors are syntactically valid
python3 - "$ROOT_DIR/specs/test-vectors" <<'PY'
import glob, json, os, sys
files = sorted(glob.glob(os.path.join(sys.argv[1], "*.json")))
assert len(files) == 3, f"Expected 3 test-vector JSON files, found {len(files)}"
for f in files:
    with open(f) as fh:
        data = json.load(fh)
    print(f"PASS: valid JSON test vector file {os.path.basename(f)}")
PY

if [ "$FAILURES" -ne 0 ]; then
  echo "=== FAILED with $FAILURES error(s) ==="
  exit 1
fi
echo "=== ALL Phase 2 static security checks PASSED ==="
