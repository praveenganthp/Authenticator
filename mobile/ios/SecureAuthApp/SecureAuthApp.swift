#if canImport(SwiftUI)
import CoreCrypto
import CoreDesignSystem
import CoreOTP
import CoreSecurity
import SwiftUI

public enum SecureAuthRoute: String, CaseIterable, Identifiable {
    case welcome = "Welcome"
    case onboarding = "Onboarding"
    case otpDashboard = "Authenticator"
    case qrScanner = "QR Scanner"
    case manualEntry = "Add Manually"
    case accountDetails = "Account Details"
    case accountManagement = "Manage Accounts"
    case pushApproval = "Push Approval"
    case numberMatching = "Number Matching"
    case registeredDevices = "Registered Devices"
    case backupRecovery = "Backup & Recovery"
    case securitySettings = "Security Settings"
    case privacySettings = "Privacy Settings"
    case authHistory = "Authentication History"
    case aboutDocs = "About & Documentation"

    public var id: String { rawValue }

    public var phaseLabel: String {
        switch self {
        case .welcome, .onboarding, .aboutDocs: return "Phase 2"
        case .otpDashboard: return "Phase 2-3"
        case .qrScanner, .manualEntry: return "Phase 3"
        case .accountDetails, .accountManagement, .securitySettings, .privacySettings: return "Phase 4"
        case .backupRecovery: return "Phase 5"
        case .authHistory: return "Phase 4-7"
        case .pushApproval, .numberMatching, .registeredDevices: return "Phase 7"
        }
    }
}

@main
struct SecureAuthApp: App {
    @Environment(\.scenePhase) private var scenePhase
    private let capabilityProbe = IOSHardwareCapabilityProbe()
    private let logger = RedactingLogger(sink: { _, _, _ in }, debugEnabled: false)

    var body: some Scene {
        WindowGroup {
            ZStack {
                NavigationStack {
                    List {
                        Section {
                            HStack(spacing: 12) {
                                MonogramAvatar(label: "SecureAuth")
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Offline OTP Engine")
                                        .font(.headline)
                                    Text(capabilityProbe.reportedKeySecurityLevel().displayLabel)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .padding(.vertical, 4)
                            Text("Categories ready: \(AccountCategory.allCases.map(\.rawValue).joined(separator: " • "))")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }

                        Section("15 Required Screens") {
                            ForEach(SecureAuthRoute.allCases) { route in
                                NavigationLink {
                                    VStack(alignment: .leading, spacing: 12) {
                                        Text(route.phaseLabel)
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(.secondary)
                                        Text(route.rawValue)
                                            .font(.title2.bold())
                                        Text("Phase 2 native SwiftUI shell. Implementation proceeds sequentially with security tests at each phase.")
                                            .font(.body)
                                            .foregroundStyle(.secondary)
                                        Spacer()
                                    }
                                    .padding()
                                    .navigationTitle(route.rawValue)
                                } label: {
                                    HStack {
                                        Text(route.rawValue)
                                        Spacer()
                                        Text(route.phaseLabel)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                    .frame(minHeight: 44)
                                }
                            }
                        }
                    }
                    .navigationTitle("SecureAuth")
                    .onAppear {
                        logger.info("SecureAuthApp", "Initialized SecureAuth iOS shell (phase=2)")
                    }
                }

                // Redact sensitive content in iOS app switcher snapshot when backgrounded.
                if scenePhase != .active {
                    Rectangle()
                        .fill(.ultraThinMaterial)
                        .ignoresSafeArea()
                        .overlay {
                            Label("SecureAuth Protected", systemImage: "lock.shield")
                                .font(.headline)
                        }
                }
            }
        }
    }
}
#endif
