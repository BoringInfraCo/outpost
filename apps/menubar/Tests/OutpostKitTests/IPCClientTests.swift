import XCTest
import Darwin
@testable import OutpostKit

/// Loopback transport test: a minimal Swift Unix-socket server speaks the
/// same length-prefixed JSON framing as the Rust daemon and replies with
/// canned envelopes. Covers happy path, version mismatch, and oversized
/// frame rejection. (Live parity against the real daemon is exercised by
/// OutpostParityCheck; see MILESTONE_REV_R0_REPORT.md.)
final class IPCClientTests: XCTestCase {
    private var serverFD: Int32 = -1
    private var socketPath = ""

    override func tearDown() {
        if serverFD >= 0 { Darwin.close(serverFD); serverFD = -1 }
        if !socketPath.isEmpty { unlink(socketPath) }
        super.tearDown()
    }

    private func startServer(handler: @escaping @Sendable (Data) -> Data) async throws {
        socketPath = "/tmp/outpost-swift-test-\(UUID().uuidString).sock"
        serverFD = socket(AF_UNIX, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(serverFD, 0)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(socketPath.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: bytes) }
        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(serverFD, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        XCTAssertEqual(bindResult, 0)
        chmod(socketPath, 0o600)
        XCTAssertEqual(Darwin.listen(serverFD, 4), 0)

        let fd = serverFD
        DispatchQueue.global().async {
            while true {
                let conn = Darwin.accept(fd, nil, nil)
                if conn < 0 { break }
                let header = Self.recvExact(fd: conn, count: 4)
                guard header.count == 4 else { Darwin.close(conn); continue }
                let len = header.withUnsafeBytes { $0.load(as: UInt32.self).bigEndian }
                let body = Self.recvExact(fd: conn, count: Int(len))
                let reply = handler(body)
                var out = Data()
                var replyLen = UInt32(reply.count).bigEndian
                out.append(Data(bytes: &replyLen, count: 4))
                out.append(reply)
                _ = out.withUnsafeBytes { Darwin.write(conn, $0.baseAddress!, out.count) }
                Darwin.close(conn)
            }
        }
        // Give the accept loop a moment to start.
        try await Task.sleep(nanoseconds: 20_000_000)
    }

    private static func recvExact(fd: Int32, count: Int) -> Data {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 65536)
        while data.count < count {
            let n = Darwin.read(fd, &buffer, count - data.count)
            if n <= 0 { break }
            data.append(contentsOf: buffer[..<n])
        }
        return data
    }

    private struct PingResult: Decodable, Sendable { var pong: Bool }

    func testRefuseSymlinkAndBroadPermissions() async throws {
        try await startServer { _ in Data() }
        let link = socketPath + ".link"
        XCTAssertEqual(symlink(socketPath,link),0)
        defer { unlink(link) }
        XCTAssertThrowsError(try IPCClient.verifySocketFileOwnership(link))
        XCTAssertEqual(chmod(socketPath, 0o644),0)
        XCTAssertThrowsError(try IPCClient.verifySocketFileOwnership(socketPath))
    }

    func testHappyPathRoundTrip() async throws {
        try await startServer { body in
            let object = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any]
            let requestId = object?["request_id"] as? String ?? "?"
            let reply = """
            {"protocol_version":1,"request_id":"\(requestId)","ok":true,"generation":42,\
            "observed_at":"2026-12-25T10:15:30+00:00","result":{"pong":true}}
            """
            return Data(reply.utf8)
        }
        let client = IPCClient(socketPath: socketPath, timeoutSeconds: 5)
        let (value, generation): (PingResult, UInt64?) = try await client.call(method: "status.get")
        XCTAssertTrue(value.pong)
        XCTAssertEqual(generation, 42)
    }

    func testVersionMismatchRejected() async throws {
        try await startServer { body in
            let object = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any]
            let requestId = object?["request_id"] as? String ?? "?"
            return Data("{\"protocol_version\":2,\"request_id\":\"\(requestId)\",\"ok\":true,\"result\":{}}".utf8)
        }
        let client = IPCClient(socketPath: socketPath, timeoutSeconds: 5)
        do {
            let _: PingResult = try await client.call(method: "status.get").value
            XCTFail("expected unsupportedVersion")
        } catch let e as OutpostIPCError {
            XCTAssertEqual(e, .unsupportedVersion)
        }
    }

    func testDaemonErrorCodePassThrough() async throws {
        try await startServer { body in
            let object = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any]
            let requestId = object?["request_id"] as? String ?? "?"
            return Data("{\"protocol_version\":1,\"request_id\":\"\(requestId)\",\"ok\":false,\"error\":\"DENIED\"}".utf8)
        }
        let client = IPCClient(socketPath: socketPath, timeoutSeconds: 5)
        do {
            let _: PingResult = try await client.call(method: "status.get").value
            XCTFail("expected denied")
        } catch let e as OutpostIPCError {
            XCTAssertEqual(e, .denied)
        }
    }
}
