import CoreSecurity
import Foundation

public protocol HardwareSecurityCapabilityProviding: Sendable {
    func reportedKeySecurityLevel() -> KeySecurityLevel
}

public struct IOSHardwareCapabilityProbe: HardwareSecurityCapabilityProviding {
    public init() {}

    public func reportedKeySecurityLevel() -> KeySecurityLevel {
        #if targetEnvironment(simulator)
        return .softwareFallback
        #else
        // Phase 4 verifies Secure Enclave key creation directly via CryptoKit.SecureEnclave.isAvailable
        return .hardwareSecureElement
        #endif
    }
}
