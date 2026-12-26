# iOS Phase 2 Verification Guide (Local Mac / Self-Hosted Runner)

GitHub-hosted macOS runners (`macos-latest` / `macos-15`) can experience global queue shortages leaving `iOS Foundation CI` stuck in `queued`. Use this guide to run **both required Phase 2 iOS checks** on a trusted Mac without changing application architecture.

## Prerequisites
- macOS 15+ (or 14+) with **Xcode 16+** and Command Line Tools selected (`xcode-select -p`).
- **Homebrew** and **XcodeGen** (`brew install xcodegen`).
- **Python 3** (used by `scripts/verify-phase2-security.sh`).

## Option A — Verify Directly on a Trusted Local Mac

```bash
git clone https://github.com/praveenganthp/Authenticator.git
cd Authenticator
git checkout adf3fef   # Exact Phase 2 baseline commit

# 1. Static Phase 2 security checks
bash scripts/verify-phase2-security.sh

# 2. SwiftPM module build & XCTest suite (Required Check #1)
cd mobile/ios
swift test

# 3. Generate real Xcode project & compile the iOS app target (Required Check #2)
brew install xcodegen   # if not already installed
xcodegen generate --spec project.yml
xcodebuild \
  -project SecureAuth.xcodeproj \
  -scheme SecureAuthApp \
  -destination 'generic/platform=iOS Simulator' \
  -configuration Debug \
  CODE_SIGNING_ALLOWED=NO \
  build
```

> **Note:** Clean up the generated `mobile/ios/SecureAuth.xcodeproj` afterward (do not commit generated build output unless explicitly agreed).

### Evidence to Record
Share the exact terminal output showing:
1. `swift test` summary (`Executed N tests, with 0 failures`).
2. `xcodebuild` ending with `** BUILD SUCCEEDED **`.
3. Xcode & macOS version (`xcodebuild -version && sw_vers`).

---

## Option B — Trusted Self-Hosted macOS Runner (Optional)

> **Security Warning (Public Repository):** Never attach a self-hosted runner to a public repository configured to run arbitrary pull-request workflows from untrusted forks. In GitHub repo **Settings → Actions → General**, keep *"Require approval for all outside collaborators"* enabled and limit runner access strictly to maintainer-approved runs.

1. Go to GitHub: `https://github.com/praveenganthp/Authenticator/settings/actions/runners/new`
2. Select **macOS** (ARM64 or x64) and follow GitHub's official registration commands inside a dedicated non-privileged user account on your Mac.
3. Verify Xcode and XcodeGen are on `PATH` for the runner user.
4. Once online, update `runs-on:` in `.github/workflows/ios-foundation.yml` **only if explicitly approved**, or re-run the workflow targeting your labeled self-hosted runner.

## What Does NOT Count as Passed
- Static `Package.swift` / `Info.plist` / `PrivacyInfo.xcprivacy` checks alone.
- A cancelled or queued GitHub Actions run.
- Building only a SwiftPM library without compiling `SecureAuthApp` via `xcodebuild`.
