import Foundation

/// Minimal JSON value for IPC params/results. Mirrors serde_json::Value usage
/// in the Rust daemon: params are always objects, unknown fields are rejected
/// by the daemon, so the client must only send allowlisted keys.
public enum JSONValue: Codable, Equatable, Sendable {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() {
            self = .null
        } else if let b = try? c.decode(Bool.self) {
            self = .bool(b)
        } else if let i = try? c.decode(Int64.self) {
            self = .int(i)
        } else if let d = try? c.decode(Double.self) {
            self = .double(d)
        } else if let s = try? c.decode(String.self) {
            self = .string(s)
        } else if let a = try? c.decode([JSONValue].self) {
            self = .array(a)
        } else if let o = try? c.decode([String: JSONValue].self) {
            self = .object(o)
        } else {
            throw DecodingError.dataCorruptedError(in: c, debugDescription: "unsupported JSON value")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let b): try c.encode(b)
        case .int(let i): try c.encode(i)
        case .double(let d): try c.encode(d)
        case .string(let s): try c.encode(s)
        case .array(let a): try c.encode(a)
        case .object(let o): try c.encode(o)
        }
    }

    public var stringValue: String? {
        if case .string(let s) = self { return s }
        return nil
    }

    public var boolValue: Bool? {
        if case .bool(let b) = self { return b }
        return nil
    }

    public var intValue: Int64? {
        switch self {
        case .int(let i): return i
        case .double(let d): return Int64(d)
        default: return nil
        }
    }
}

/// Flexible RFC3339 decoding for chrono timestamps
/// (`2026-12-25T10:15:30.123456+00:00`, with or without fractional seconds).
public struct FlexibleDate: Codable, Equatable, Sendable, Comparable {
    public var date: Date
    public init(_ date: Date) { self.date = date }

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        let s = try c.decode(String.self)
        guard let d = FlexibleDate.parse(s) else {
            throw DecodingError.dataCorruptedError(in: c, debugDescription: "bad RFC3339 date: \(s)")
        }
        self.date = d
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(FlexibleDate.format(date))
    }

    public static func < (lhs: FlexibleDate, rhs: FlexibleDate) -> Bool { lhs.date < rhs.date }

    public static func parse(_ s: String) -> Date? {
        // Try fractional-seconds formatter first, then plain.
        if let d = FlexibleDate.withFraction.date(from: s) { return d }
        if let d = FlexibleDate.plain.date(from: s) { return d }
        // Chrono may emit `+00:00`; ISO8601DateFormatter handles that. Also
        // tolerate a trailing `Z`.
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = iso.date(from: s) { return d }
        iso.formatOptions = [.withInternetDateTime]
        return iso.date(from: s)
    }

    public static func format(_ date: Date) -> String {
        FlexibleDate.plain.string(from: date)
    }

    private static let withFraction: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(secondsFromGMT: 0)
        f.dateFormat = "yyyy-MM-dd'T'HH:mm:ss.SSSSSSXXXXX"
        return f
    }()

    private static let plain: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(secondsFromGMT: 0)
        f.dateFormat = "yyyy-MM-dd'T'HH:mm:ssXXXXX"
        return f
    }()
}

/// Lossy enum decoding: unknown raw values map to `.unknown` instead of
/// failing the whole payload (forward compatibility with newer daemons).
/// The daemon remains strict server-side; the client never guesses meaning
/// for values it does not know.
public protocol UnknownRepresentable: RawRepresentable where RawValue == String {
    static var unknownValue: Self { get }
}

public struct LossyEnum<Raw: UnknownRepresentable & Equatable> {
    public var value: Raw
    public init(_ value: Raw) { self.value = value }
}

extension LossyEnum: Codable where Raw: Codable {
    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        let s = try c.decode(String.self)
        self.value = Raw(rawValue: s) ?? Raw.unknownValue
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(value.rawValue)
    }
}

extension LossyEnum: Equatable where Raw: Equatable {}
extension LossyEnum: Hashable where Raw: Hashable {}
extension LossyEnum: Sendable where Raw: Sendable {}
