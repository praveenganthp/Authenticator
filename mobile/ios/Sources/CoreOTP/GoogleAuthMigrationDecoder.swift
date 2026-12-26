import CoreSecurity
import Foundation

/// Import-only Google Authenticator `otpauth-migration://offline?data=...` decoder
/// mirroring Android `GoogleAuthMigrationDecoder.kt` limits and buffer wiping.
public enum GoogleAuthMigrationDecoder {
    public static let maxUriLength = 4096
    public static let maxProtoBytes = 8192
    public static let maxAccountsPerFrame = 20
    public static let maxFramesPerBatch = 20

    public enum MigrationError: Error, Sendable {
        case unsupportedUri
        case uriTooLong
        case invalidBase64
        case payloadTooLarge
        case malformedProtobuf
        case invalidBatch
        case duplicateBatchFrame
        case batchIdMismatch
        case tooManyAccounts
    }

    public final class MigrationFrame {
        public let version: Int
        public let batchSize: Int
        public let batchIndex: Int
        public let batchId: Int
        public let entries: [ParsedOtpEntry]

        public init(version: Int, batchSize: Int, batchIndex: Int, batchId: Int, entries: [ParsedOtpEntry]) {
            self.version = version
            self.batchSize = batchSize
            self.batchIndex = batchIndex
            self.batchId = batchId
            self.entries = entries
        }

        public func wipeAll() {
            entries.forEach { $0.wipeSecret() }
        }

        deinit {
            wipeAll()
        }
    }

    public static func decodeFrame(_ rawUri: String?) -> Result<MigrationFrame, MigrationError> {
        guard let rawUri else { return .failure(.unsupportedUri) }
        let uri = rawUri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard uri.count <= maxUriLength else { return .failure(.uriTooLong) }
        guard uri.lowercased().hasPrefix("otpauth-migration://offline?") else { return .failure(.unsupportedUri) }

        let query = String(uri[uri.index(after: uri.firstIndex(of: "?")!)...])
        var dataParam: String?
        for pair in query.split(separator: "&") {
            let kv = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            if kv.count == 2 && kv[0].lowercased() == "data" {
                dataParam = String(kv[1])
                break
            }
        }
        guard let rawDataParam = dataParam else { return .failure(.unsupportedUri) }
        let decodedParam = rawDataParam.removingPercentEncoding ?? rawDataParam
        guard let decodedData = Data(base64Encoded: decodedParam) else { return .failure(.invalidBase64) }
        var protoBytes = Array(decodedData)
        defer { ZeroableBytes.wipe(&protoBytes) }

        guard !protoBytes.isEmpty else { return .failure(.malformedProtobuf) }
        guard protoBytes.count <= maxProtoBytes else { return .failure(.payloadTooLarge) }

        return parseMigrationPayload(protoBytes)
    }

    private static func parseMigrationPayload(_ bytes: [UInt8]) -> Result<MigrationFrame, MigrationError> {
        var entries: [ParsedOtpEntry] = []
        var version = 1
        var batchSize = 1
        var batchIndex = 0
        var batchId = 0

        func fail(_ err: MigrationError) -> Result<MigrationFrame, MigrationError> {
            entries.forEach { $0.wipeSecret() }
            return .failure(err)
        }

        var reader = ProtoReader(bytes)
        while !reader.isAtEnd {
            guard let tag = reader.readVarint() else { return fail(.malformedProtobuf) }
            let field = Int(tag >> 3)
            let wire = Int(tag & 0x07)
            switch field {
            case 1:
                guard wire == 2 else { return fail(.malformedProtobuf) }
                guard entries.count < maxAccountsPerFrame else { return fail(.tooManyAccounts) }
                guard var sub = reader.readLengthDelimited() else { return fail(.malformedProtobuf) }
                defer { ZeroableBytes.wipe(&sub) }
                guard let entry = parseOtpParameters(sub) else { return fail(.malformedProtobuf) }
                entries.append(entry)
            case 2:
                guard wire == 0, let v = reader.readVarint() else { return fail(.malformedProtobuf) }
                version = Int(truncatingIfNeeded: v)
            case 3:
                guard wire == 0, let v = reader.readVarint() else { return fail(.malformedProtobuf) }
                batchSize = Int(truncatingIfNeeded: v)
            case 4:
                guard wire == 0, let v = reader.readVarint() else { return fail(.malformedProtobuf) }
                batchIndex = Int(truncatingIfNeeded: v)
            case 5:
                guard wire == 0, let v = reader.readVarint() else { return fail(.malformedProtobuf) }
                batchId = Int(truncatingIfNeeded: v)
            default:
                guard reader.skipField(wireType: wire) else { return fail(.malformedProtobuf) }
            }
        }

        guard (1...maxFramesPerBatch).contains(batchSize), (0..<batchSize).contains(batchIndex) else {
            return fail(.invalidBatch)
        }

        return .success(MigrationFrame(version: version, batchSize: batchSize, batchIndex: batchIndex, batchId: batchId, entries: entries))
    }

    private static func parseOtpParameters(_ bytes: [UInt8]) -> ParsedOtpEntry? {
        var secret: [UInt8]?
        var name = ""
        var issuer = ""
        var algEnum = 1
        var digitsEnum = 1
        var typeEnum = 2
        var counter: UInt64 = 0

        func fail() -> ParsedOtpEntry? {
            if var s = secret { ZeroableBytes.wipe(&s) }
            return nil
        }

        var reader = ProtoReader(bytes)
        while !reader.isAtEnd {
            guard let tag = reader.readVarint() else { return fail() }
            let field = Int(tag >> 3)
            let wire = Int(tag & 0x07)
            switch field {
            case 1:
                guard wire == 2, let s = reader.readLengthDelimited() else { return fail() }
                if var prev = secret { ZeroableBytes.wipe(&prev) }
                secret = s
            case 2:
                guard wire == 2, var b = reader.readLengthDelimited() else { return fail() }
                name = String(bytes: b, encoding: .utf8) ?? ""
                ZeroableBytes.wipe(&b)
            case 3:
                guard wire == 2, var b = reader.readLengthDelimited() else { return fail() }
                issuer = String(bytes: b, encoding: .utf8) ?? ""
                ZeroableBytes.wipe(&b)
            case 4:
                guard wire == 0, let v = reader.readVarint() else { return fail() }
                algEnum = Int(truncatingIfNeeded: v)
            case 5:
                guard wire == 0, let v = reader.readVarint() else { return fail() }
                digitsEnum = Int(truncatingIfNeeded: v)
            case 6:
                guard wire == 0, let v = reader.readVarint() else { return fail() }
                typeEnum = Int(truncatingIfNeeded: v)
            case 7:
                guard wire == 0, let v = reader.readVarint() else { return fail() }
                counter = v
            default:
                guard reader.skipField(wireType: wire) else { return fail() }
            }
        }

        guard let finalSecret = secret,
              (Base32Codec.minSecretBytes...Base32Codec.maxSecretBytes).contains(finalSecret.count) else {
            return fail()
        }

        let alg: OtpAlgorithm
        switch algEnum {
        case 0, 1: alg = .sha1
        case 2: alg = .sha256
        case 3: alg = .sha512
        default: return fail()
        }
        let digits: Int
        switch digitsEnum {
        case 0, 1: digits = 6
        case 2: digits = 8
        default: return fail()
        }
        let type: OtpType
        switch typeEnum {
        case 1: type = .hotp
        case 0, 2: type = .totp
        default: return fail()
        }

        let trimmedIssuer = issuer.trimmingCharacters(in: .whitespaces)
        let parsedIssuer: String
        let parsedLabel: String
        if let colon = name.firstIndex(of: ":") {
            parsedIssuer = trimmedIssuer.isEmpty ? String(name[..<colon]).trimmingCharacters(in: .whitespaces) : trimmedIssuer
            parsedLabel = String(name[name.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
        } else {
            parsedIssuer = trimmedIssuer.isEmpty ? "Imported Account" : trimmedIssuer
            parsedLabel = name.trimmingCharacters(in: .whitespaces)
        }

        return ParsedOtpEntry(
            type: type,
            issuer: parsedIssuer,
            accountLabel: parsedLabel.isEmpty ? parsedIssuer : parsedLabel,
            secretBytes: finalSecret,
            algorithm: alg,
            digits: digits,
            periodSeconds: OtpDefaults.defaultTotpPeriodSeconds,
            hotpCounter: type == .hotp ? counter : 0
        )
    }

    private struct ProtoReader {
        private let data: [UInt8]
        private var pos = 0

        init(_ data: [UInt8]) {
            self.data = data
        }

        var isAtEnd: Bool { pos >= data.count }

        mutating func readVarint() -> UInt64? {
            var result: UInt64 = 0
            var shift: UInt64 = 0
            while shift < 64 {
                guard pos < data.count else { return nil }
                let b = UInt64(data[pos])
                pos += 1
                result |= (b & 0x7F) << shift
                if (b & 0x80) == 0 { return result }
                shift += 7
            }
            return nil
        }

        mutating func readLengthDelimited() -> [UInt8]? {
            guard let lenU = readVarint(), lenU <= UInt64(data.count - pos) else { return nil }
            let len = Int(lenU)
            let slice = Array(data[pos..<(pos + len)])
            pos += len
            return slice
        }

        mutating func skipField(wireType: Int) -> Bool {
            switch wireType {
            case 0: return readVarint() != nil
            case 1:
                guard pos + 8 <= data.count else { return false }
                pos += 8
                return true
            case 2:
                guard let lenU = readVarint(), lenU <= UInt64(data.count - pos) else { return false }
                pos += Int(lenU)
                return true
            case 5:
                guard pos + 4 <= data.count else { return false }
                pos += 4
                return true
            default:
                return false
            }
        }
    }
}
