#if canImport(SwiftUI)
import SwiftUI

public enum SecureAuthPalette {
    public static let brandTeal = Color(red: 15/255, green: 118/255, blue: 110/255)
    public static let otpFont = Font.system(size: 28, weight: .semibold, design: .monospaced).monospacedDigit()
}

/// Privacy-preserving monogram avatar (ADR-007: zero remote favicons).
public struct MonogramAvatar: View {
    public let label: String

    public init(label: String) {
        self.label = label
    }

    private var initials: String {
        let parts = label.trimmingCharacters(in: .whitespacesAndNewlines)
            .split(separator: " ")
            .prefix(2)
            .compactMap { $0.first }
            .map { String($0).uppercased() }
            .joined()
        return parts.isEmpty ? "SA" : parts
    }

    public var body: some View {
        Text(initials)
            .font(.headline.weight(.bold))
            .foregroundStyle(SecureAuthPalette.brandTeal)
            .frame(width: 44, height: 44)
            .background(SecureAuthPalette.brandTeal.opacity(0.14))
            .clipShape(Circle())
    }
}
#endif
