import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// Typed errors mirroring outpost-ipc `ProtocolError` plus client-side
/// transport failures. Daemon error codes pass through unchanged; the UI
/// never invents a "safe" state from an error.
public enum OutpostIPCError: Error, Equatable, Sendable {
    case invalidRequest
    case unsupportedVersion
    case denied
    case unavailable
    case busy
    case timeout
    case notFound
    case coverageUnknown
    case internalError
    case malformedResponse(String)
    case peerValidationFailed(String)
    case transport(String)

    public init(protocolCode: String) {
        switch protocolCode {
        case "INVALID_REQUEST": self = .invalidRequest
        case "UNSUPPORTED_VERSION": self = .unsupportedVersion
        case "DENIED": self = .denied
        case "UNAVAILABLE": self = .unavailable
        case "BUSY": self = .busy
        case "TIMEOUT": self = .timeout
        case "NOT_FOUND": self = .notFound
        case "COVERAGE_UNKNOWN": self = .coverageUnknown
        default: self = .internalError
        }
    }

    public var displayText: String {
        switch self {
        case .invalidRequest: return "Invalid request"
        case .unsupportedVersion: return "Incompatible daemon version"
        case .denied: return "Access denied"
        case .unavailable: return "Daemon unavailable"
        case .busy: return "Daemon busy"
        case .timeout: return "Daemon timed out"
        case .notFound: return "Not found"
        case .coverageUnknown: return "Coverage unknown"
        case .internalError: return "Daemon error"
        case .malformedResponse(let m): return "Malformed daemon response: \(m)"
        case .peerValidationFailed(let m): return "Peer validation failed: \(m)"
        case .transport(let m): return "Connection failed: \(m)"
        }
    }
}

public struct IPCResponseEnvelope: Codable, Sendable {
    public var protocolVersion: UInt64
    public var requestId: String
    public var ok: Bool
    public var generation: UInt64?
    public var observedAt: FlexibleDate?
    public var result: JSONValue?
    public var error: String?

    enum CodingKeys: String, CodingKey {
        case protocolVersion = "protocol_version"
        case requestId = "request_id"
        case ok, generation
        case observedAt = "observed_at"
        case result, error
    }
}

/// Async Unix-socket client for protocol v1: 4-byte big-endian length prefix
/// + JSON, one request per connection, 1 MiB frame cap, bounded deadlines,
/// peer/socket ownership verification before sending. Runs off the main
/// actor; no synchronous IO on the UI thread.
public actor IPCClient {
    public static let maxFrameBytes = 1 << 20
    public static let protocolVersion: UInt64 = 1

    public let socketPath: String
    public let timeoutSeconds: Double

    public init(socketPath: String, timeoutSeconds: Double = 5) {
        self.socketPath = socketPath
        self.timeoutSeconds = timeoutSeconds
    }

    /// Default socket path mirroring outpost-ipc `socket_path()`:
    /// `OUTPOST_SOCKET` (absolute only) or `/tmp/outpost-daemon.sock`.
    public static func defaultSocketPath(environment: [String: String] = ProcessInfo.processInfo.environment) -> String {
        if let v = environment["OUTPOST_SOCKET"], v.hasPrefix("/") {
            return v
        }
        return "/tmp/outpost-daemon.sock"
    }

    public func call<T: Decodable & Sendable>(
        method: String,
        params: [String: JSONValue] = [:]
    ) async throws -> (value: T, generation: UInt64?) {
        let requestId = "swift-\(UUID().uuidString.lowercased())"
        let requestObject: [String: JSONValue] = [
            "protocol_version": .int(Int64(Self.protocolVersion)),
            "request_id": .string(requestId),
            "method": .string(method),
            "params": .object(params),
        ]
        let body = try JSONEncoder().encode(requestObject)
        let raw = try await Self.performCall(socketPath: socketPath, body: body, timeoutSeconds: timeoutSeconds)
        let envelope: IPCResponseEnvelope
        do {
            envelope = try JSONDecoder().decode(IPCResponseEnvelope.self, from: raw)
        } catch {
            throw OutpostIPCError.malformedResponse(String(describing: error))
        }
        guard envelope.protocolVersion == Self.protocolVersion else {
            throw OutpostIPCError.unsupportedVersion
        }
        guard envelope.requestId == requestId else {
            throw OutpostIPCError.malformedResponse("request_id mismatch")
        }
        guard envelope.ok else {
            throw OutpostIPCError(protocolCode: envelope.error ?? "INTERNAL")
        }
        guard let result = envelope.result else {
            throw OutpostIPCError.malformedResponse("missing result")
        }
        do {
            let value = try JSONDecoder().decode(T.self, from: JSONEncoder().encode(result))
            return (value, envelope.generation)
        } catch {
            throw OutpostIPCError.malformedResponse(String(describing: error))
        }
    }

    /// Blocking-socket round trip, executed on the actor with SO_RCVTIMEO /
    /// SO_SNDTIMEO deadlines. Cancellation is honored between connect and
    /// send; in-flight reads are bounded by the socket timeout (<=5s), which
    /// is also the daemon's own read deadline.
    static func performCall(socketPath: String, body: Data, timeoutSeconds: Double) async throws -> Data {
        if Task.isCancelled { throw OutpostIPCError.transport("cancelled") }
        try verifySocketFileOwnership(socketPath)

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw OutpostIPCError.transport("socket() failed: \(String(cString: strerror(errno)))")
        }
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: Int(timeoutSeconds), tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8)
        guard pathBytes.count < MemoryLayout.size(ofValue: addr.sun_path) else {
            throw OutpostIPCError.transport("socket path too long")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { dst in
            dst.copyBytes(from: pathBytes)
        }
        let connectResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connectResult == 0 else {
            let err = errno
            if err == ENOENT || err == ECONNREFUSED {
                throw OutpostIPCError.unavailable
            }
            throw OutpostIPCError.transport("connect failed: \(String(cString: strerror(err)))")
        }

        try verifyPeer(fd: fd)
        if Bundle.main.bundleURL.pathExtension == "app" {
            var pid: pid_t = 0
            var size = socklen_t(MemoryLayout<pid_t>.size)
            var buffer = [UInt8](repeating: 0, count: 4096)
            let expected = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/outpost-daemon").resolvingSymlinksInPath()
            guard getsockopt(fd, SOL_LOCAL, 2, &pid, &size) == 0, pid > 0,
                  proc_pidpath(pid, &buffer, 4096) > 0,
                  String(decoding: buffer.prefix { $0 != 0 }, as: UTF8.self) == expected.path else {
                throw OutpostIPCError.peerValidationFailed("Wrong Outpost build.")
            }
        }

        var frame = Data()
        var len = UInt32(body.count).bigEndian
        frame.append(Data(bytes: &len, count: 4))
        frame.append(body)
        try writeAll(fd: fd, data: frame)

        let header = try readExact(fd: fd, count: 4)
        let frameLen = header.withUnsafeBytes { $0.load(as: UInt32.self).bigEndian }
        guard frameLen > 0, Int(frameLen) <= maxFrameBytes else {
            throw OutpostIPCError.malformedResponse("frame length \(frameLen) out of bounds")
        }
        if Task.isCancelled { throw OutpostIPCError.transport("cancelled") }
        return try readExact(fd: fd, count: Int(frameLen))
    }

    /// The socket file must be a socket owned by the effective user and not
    /// group/world accessible (daemon creates it 0600). A symlink is refused:
    /// lstat (not stat) is used so a planted link is detected as such.
    static func verifySocketFileOwnership(_ path: String) throws {
        var st = stat()
        guard lstat(path, &st) == 0 else {
            if errno == ENOENT { throw OutpostIPCError.unavailable }
            throw OutpostIPCError.peerValidationFailed("lstat failed")
        }
        guard (st.st_mode & S_IFMT) == S_IFSOCK else {
            throw OutpostIPCError.peerValidationFailed("socket path is not a socket")
        }
        guard st.st_uid == geteuid() else {
            throw OutpostIPCError.peerValidationFailed("socket owned by another user")
        }
        guard (st.st_mode & 0o077) == 0 else {
            throw OutpostIPCError.peerValidationFailed("socket permissions too open")
        }
    }

    /// Peer effective UID via LOCAL_PEERCRED must equal ours (same-user only,
    /// matching the daemon's getpeereid check). Same-user attackers are
    /// outside the trust boundary; this stops cross-user access only.
    static func verifyPeer(fd: Int32) throws {
        var peer = xucred()
        var len = socklen_t(MemoryLayout<xucred>.size)
        // LOCAL_PEERCRED is 0x001 under SOL_LOCAL in <sys/un.h> (verified
        // empirically: 0x002 is LOCAL_PEERPID and returns a pid, not a uid).
        // The Darwin Swift overlay does not export the macro name.
        let localPeerCred: Int32 = 0x001
        let rc = withUnsafeMutablePointer(to: &peer) { ptr in
            ptr.withMemoryRebound(to: UInt8.self, capacity: Int(len)) { raw in
                getsockopt(fd, SOL_LOCAL, localPeerCred, raw, &len)
            }
        }
        guard rc == 0 else {
            throw OutpostIPCError.peerValidationFailed("LOCAL_PEEREID failed")
        }
        guard peer.cr_uid == geteuid() else {
            throw OutpostIPCError.peerValidationFailed("peer uid \(peer.cr_uid) != euid \(geteuid())")
        }
    }

    static func writeAll(fd: Int32, data: Data) throws {
        try data.withUnsafeBytes { raw in
            var offset = 0
            let total = raw.count
            while offset < total {
                let n = Darwin.write(fd, raw.baseAddress!.advanced(by: offset), total - offset)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw OutpostIPCError.transport("write failed: \(String(cString: strerror(errno)))")
                }
                offset += n
            }
        }
    }

    static func readExact(fd: Int32, count: Int) throws -> Data {
        var data = Data(capacity: count)
        var buffer = [UInt8](repeating: 0, count: 8192)
        while data.count < count {
            let want = min(buffer.count, count - data.count)
            let n = Darwin.read(fd, &buffer, want)
            if n < 0 {
                if errno == EINTR { continue }
                if errno == EAGAIN || errno == EWOULDBLOCK { throw OutpostIPCError.timeout }
                throw OutpostIPCError.transport("read failed: \(String(cString: strerror(errno)))")
            }
            if n == 0 {
                throw OutpostIPCError.unavailable
            }
            data.append(contentsOf: buffer[..<n])
        }
        return data
    }
}
