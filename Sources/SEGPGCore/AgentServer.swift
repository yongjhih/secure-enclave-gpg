import Foundation
import Darwin

public enum AgentServerError: Error, LocalizedError {
    case socketPathTooLong(String)
    case socketFailed(Int32)
    case bindFailed(Int32)
    case listenFailed(Int32)

    public var errorDescription: String? {
        switch self {
        case .socketPathTooLong(let p):
            return "Unix socket path exceeds macOS 104-byte limit: \(p)"
        case .socketFailed(let e):
            return "socket() failed: \(String(cString: strerror(e)))"
        case .bindFailed(let e):
            return "bind() failed: \(String(cString: strerror(e)))"
        case .listenFailed(let e):
            return "listen() failed: \(String(cString: strerror(e)))"
        }
    }
}

/// Local per-user Unix domain socket daemon serving Secure Enclave signing requests.
public final class AgentServer {
    private let store: ConfigStore
    private let session: AgentSession
    private var listenFD: Int32 = -1
    private var shouldStop = false
    private let stopLock = NSLock()

    public init(store: ConfigStore, session: AgentSession) {
        self.store = store
        self.session = session
    }

    public func start() throws {
        try store.ensureHomeDirectory()
        signal(SIGPIPE, SIG_IGN)

        let sockPath = store.socketURL.path
        guard sockPath.utf8.count < 104 else {
            throw AgentServerError.socketPathTooLong(sockPath)
        }

        // Remove stale socket if present
        unlink(sockPath)

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw AgentServerError.socketFailed(errno)
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            let utf8 = Array(sockPath.utf8)
            for i in 0..<utf8.count {
                buf[i] = utf8[i]
            }
            buf[utf8.count] = 0
        }

        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRes == 0 else {
            let err = errno
            Darwin.close(fd)
            throw AgentServerError.bindFailed(err)
        }

        chmod(sockPath, 0o600)

        guard Darwin.listen(fd, 16) == 0 else {
            let err = errno
            Darwin.close(fd)
            unlink(sockPath)
            throw AgentServerError.listenFailed(err)
        }

        self.listenFD = fd
        try? "\(getpid())\n".write(to: store.pidURL, atomically: true, encoding: .utf8)
        chmod(store.pidURL.path, 0o600)

        defer {
            session.lock()
            if listenFD >= 0 {
                Darwin.close(listenFD)
                listenFD = -1
            }
            unlink(sockPath)
            try? FileManager.default.removeItem(at: store.pidURL)
        }

        while !isStopped() {
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ready = Darwin.poll(&pfd, 1, 500)
            if ready < 0 {
                if errno == EINTR { continue }
                break
            }
            if ready == 0 {
                continue
            }

            let clientFD = Darwin.accept(fd, nil, nil)
            if clientFD < 0 { continue }

            handleClient(fd: clientFD)
        }
    }

    public func stop() {
        stopLock.lock()
        shouldStop = true
        stopLock.unlock()
    }

    private func isStopped() -> Bool {
        stopLock.lock()
        defer { stopLock.unlock() }
        return shouldStop
    }

    private func handleClient(fd: Int32) {
        defer { Darwin.close(fd) }

        // Enforce same-user peer credentials
        var peerUID: uid_t = 0
        var peerGID: gid_t = 0
        guard Darwin.getpeereid(fd, &peerUID, &peerGID) == 0, peerUID == geteuid() else {
            sendResponse(.failure("Unauthorized peer UID"), fd: fd)
            return
        }

        guard let line = readLine(fd: fd) else {
            return
        }

        let request: AgentRequest
        do {
            request = try JSONDecoder().decode(AgentRequest.self, from: line)
        } catch {
            sendResponse(.failure("Malformed request: \(error.localizedDescription)"), fd: fd)
            return
        }

        let response = dispatch(request)
        sendResponse(response, fd: fd)
    }

    private func dispatch(_ request: AgentRequest) -> AgentResponse {
        do {
            switch request.action {
            case .status:
                let info = try session.status()
                return .success(status: info)

            case .unlock:
                let info = try session.unlock(
                    method: request.authMethod ?? .auto,
                    reason: request.reason
                )
                return .success(status: info)

            case .lock:
                session.lock()
                let info = try session.status()
                return .success(status: info)

            case .sign:
                guard let b64 = request.payloadBase64, let payload = Data(base64Encoded: b64) else {
                    return .failure("Missing or invalid payloadBase64")
                }
                let rawSig = try session.sign(
                    data: payload,
                    authMethod: request.authMethod ?? .auto,
                    reason: request.reason
                )
                return .success(signatureBase64: rawSig.base64EncodedString())

            case .shutdown:
                stop()
                return .success()
            }
        } catch {
            return .failure(error.localizedDescription)
        }
    }

    private func readLine(fd: Int32) -> Data? {
        var tv = timeval(tv_sec: 10, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var data = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.read(fd, &buf, buf.count)
            if n <= 0 { break }
            for i in 0..<n {
                if buf[i] == 0x0A { // '\n'
                    return data
                }
                data.append(buf[i])
            }
            if data.count > 10 * 1024 * 1024 { // 10 MB safety cap
                return nil
            }
        }
        return data.isEmpty ? nil : data
    }

    private func sendResponse(_ response: AgentResponse, fd: Int32) {
        guard var encoded = try? JSONEncoder().encode(response) else { return }
        encoded.append(0x0A)
        encoded.withUnsafeBytes { ptr in
            guard let base = ptr.baseAddress else { return }
            var sent = 0
            while sent < encoded.count {
                let n = Darwin.write(fd, base.advanced(by: sent), encoded.count - sent)
                if n <= 0 { break }
                sent += n
            }
        }
    }
}
