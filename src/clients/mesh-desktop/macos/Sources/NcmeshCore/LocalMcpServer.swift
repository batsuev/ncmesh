import Darwin
import Foundation
import Security
import os

/// Result of a single MCP tool execution dispatched by `LocalMcpServer`.
public struct LocalMcpToolResult: Sendable {
    public let text: String
    public let isError: Bool

    public init(text: String, isError: Bool = false) {
        self.text = text
        self.isError = isError
    }

    public static func json(_ value: Any, isError: Bool = false) -> LocalMcpToolResult {
        if JSONSerialization.isValidJSONObject(value),
           let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]),
           let str = String(data: data, encoding: .utf8) {
            return LocalMcpToolResult(text: str, isError: isError)
        }
        return LocalMcpToolResult(text: "{}", isError: isError)
    }
}

/// Resource descriptor returned by MCP `resources/list`.
public struct LocalMcpResource: Sendable {
    public let uri: String
    public let name: String
    public let description: String
    public let mimeType: String

    public init(uri: String, name: String, description: String, mimeType: String) {
        self.uri = uri
        self.name = name
        self.description = description
        self.mimeType = mimeType
    }
}

/// Content returned by MCP `resources/read`.
public struct LocalMcpResourceContent: Sendable {
    public let uri: String
    public let mimeType: String
    public let text: String

    public init(uri: String, mimeType: String, text: String) {
        self.uri = uri
        self.mimeType = mimeType
        self.text = text
    }
}

/// Handler bridging `LocalMcpServer` HTTP JSON-RPC calls to `VpnStore`.
public protocol LocalMcpRequestHandling: Sendable {
    func callTool(name: String, arguments: [String: Any]) async -> LocalMcpToolResult
    func listResources() async -> [LocalMcpResource]
    func readResource(uri: String) async -> LocalMcpResourceContent?
}

/// Hardened loopback-only MCP Streamable HTTP server (`127.0.0.1:<port>/mcp/<token>`).
///
/// Security invariants:
/// - Binds strictly to `127.0.0.1` (`INADDR_LOOPBACK`) only.
/// - Requires a 128-bit CSPRNG capability token via URL path (`/mcp/<token>`) or
///   `Authorization: Bearer <token>` on `/mcp`, compared in constant time (fail-closed CSPRNG).
/// - Rejects any non-loopback `Host` header (anti-DNS-rebinding).
/// - Rejects any request carrying an `Origin` header and sends zero CORS headers (anti-CSRF).
/// - Requires exact `application/json` media type for `POST` requests, supports bounded chunked
///   transfer decoding, rejects conflicting duplicate `Content-Length` headers, and bounds
///   payload size and dispatch latency.
public final class LocalMcpServer: @unchecked Sendable {
    private struct ServerState {
        var listenFd: Int32 = -1
        var port: UInt16 = 0
        var token: String = ""
        var activeConnections: Int = 0
        var isRunning: Bool = false
        var wroteDiscoveryFile: Bool = false
    }

    private let settings: NcmeshSettings
    private let handler: any LocalMcpRequestHandling
    public let discoveryFileURL: URL
    private let stateLock = OSAllocatedUnfairLock(initialState: ServerState())
    private let acceptQueue = DispatchQueue(label: "net.normacore.ncmesh.local-mcp.accept", qos: .userInitiated)
    private let workerQueue = DispatchQueue(
        label: "net.normacore.ncmesh.local-mcp.worker",
        qos: .userInitiated,
        attributes: .concurrent
    )

    public init(
        settings: NcmeshSettings = .standard,
        handler: any LocalMcpRequestHandling,
        discoveryFileURL: URL? = nil
    ) {
        self.settings = settings
        self.handler = handler
        self.discoveryFileURL = discoveryFileURL ?? settings.localMcpDiscoveryFileURL()
    }

    deinit {
        stop()
    }

    public var isRunning: Bool {
        stateLock.withLock { $0.isRunning }
    }

    public var listeningPort: UInt16 {
        stateLock.withLock { $0.port }
    }

    public var currentToken: String {
        stateLock.withLock { $0.token }
    }

    /// Full local URL to copy and hand to a local AI agent (`http://127.0.0.1:<port>/mcp/<token>`).
    public var endpointURLString: String? {
        stateLock.withLock { state in
            guard state.isRunning, state.port > 0, !state.token.isEmpty else { return nil }
            return "http://127.0.0.1:\(state.port)\(settings.localMcp.pathPrefix)/\(state.token)"
        }
    }

    /// Redacted preview URL safe for display on screen without exposing the capability token.
    public var maskedEndpointDisplay: String? {
        stateLock.withLock { state in
            guard state.isRunning, state.port > 0 else { return nil }
            return "127.0.0.1:\(state.port)\(settings.localMcp.pathPrefix)/••••"
        }
    }

    /// Starts listening on `127.0.0.1:<preferredPort>` (falling back to `:0` if busy).
    @discardableResult
    public func start(preferredPort: UInt16? = nil) throws -> UInt16 {
        let alreadyPort: UInt16? = stateLock.withLock { $0.isRunning ? $0.port : nil }
        if let alreadyPort {
            return alreadyPort
        }

        // Fail closed before binding if OS CSPRNG fails.
        let token = try Self.generateToken(byteLength: settings.localMcp.tokenByteLength)
        let targetPort = preferredPort ?? settings.localMcp.defaultPort
        let (fd, boundPort) = try Self.openLoopbackListener(preferredPort: targetPort)

        let wroteFile = Self.writeDiscoveryFile(
            at: discoveryFileURL,
            port: boundPort,
            pathPrefix: settings.localMcp.pathPrefix,
            token: token
        )

        stateLock.withLock { state in
            state.listenFd = fd
            state.port = boundPort
            state.token = token
            state.isRunning = true
            state.wroteDiscoveryFile = wroteFile
        }

        acceptQueue.async { [weak self] in
            self?.acceptLoop(listenFd: fd)
        }
        return boundPort
    }

    /// Stops listening, invalidates the current session token, and removes the discovery file.
    public func stop() {
        let (fdToClose, shouldDeleteDiscovery): (Int32, Bool) = stateLock.withLock { state in
            let fd = state.listenFd
            let wrote = state.wroteDiscoveryFile
            state.listenFd = -1
            state.port = 0
            state.token = ""
            state.isRunning = false
            state.wroteDiscoveryFile = false
            return (fd, wrote)
        }
        if fdToClose >= 0 {
            _ = Darwin.shutdown(fdToClose, SHUT_RDWR)
            _ = Darwin.close(fdToClose)
        }
        if shouldDeleteDiscovery {
            try? FileManager.default.removeItem(at: discoveryFileURL)
        }
    }

    /// Immediately rotates the 128-bit capability token without restarting the listening socket.
    @discardableResult
    public func rotateToken() throws -> String {
        let fresh = try Self.generateToken(byteLength: settings.localMcp.tokenByteLength)
        let activePort: UInt16? = stateLock.withLock { state in
            guard state.isRunning else { return nil }
            state.token = fresh
            return state.port
        }
        if let activePort, activePort > 0 {
            let wrote = Self.writeDiscoveryFile(
                at: discoveryFileURL,
                port: activePort,
                pathPrefix: settings.localMcp.pathPrefix,
                token: fresh
            )
            if wrote {
                stateLock.withLock { $0.wroteDiscoveryFile = true }
            }
        }
        return fresh
    }

    @discardableResult
    private static func writeDiscoveryFile(
        at url: URL,
        port: UInt16,
        pathPrefix: String,
        token: String
    ) -> Bool {
        let normalizedPrefix = pathPrefix.hasSuffix("/") ? String(pathPrefix.dropLast()) : pathPrefix
        let payload: [String: Any] = [
            "url": "http://127.0.0.1:\(port)\(normalizedPrefix)/\(token)",
            "port": Int(port),
            "pid": Int(ProcessInfo.processInfo.processIdentifier)
        ]
        guard let data = try? JSONSerialization.data(
            withJSONObject: payload,
            options: [.sortedKeys, .withoutEscapingSlashes]
        ) else {
            return false
        }
        let fm = FileManager.default
        let dir = url.deletingLastPathComponent()
        do {
            if !fm.fileExists(atPath: dir.path) {
                try fm.createDirectory(at: dir, withIntermediateDirectories: true)
                try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
            }
            let tmpURL = dir.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
            let fd = Darwin.open(tmpURL.path, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
            guard fd >= 0 else { return false }
            var writeOk = true
            data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var written = 0
                while written < raw.count {
                    let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
                    if n <= 0 {
                        writeOk = false
                        break
                    }
                    written += n
                }
            }
            _ = Darwin.fchmod(fd, 0o600)
            _ = Darwin.close(fd)
            guard writeOk else {
                try? fm.removeItem(at: tmpURL)
                return false
            }
            if Darwin.rename(tmpURL.path, url.path) != 0 {
                try? fm.removeItem(at: tmpURL)
                return false
            }
            try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            return true
        } catch {
            return false
        }
    }

    // MARK: - Socket Lifecycle

    private static func openLoopbackListener(preferredPort: UInt16) throws -> (Int32, UInt16) {
        if preferredPort > 0, let bound = tryBindLoopback(port: preferredPort) {
            return bound
        }
        if let ephemeral = tryBindLoopback(port: 0) {
            return ephemeral
        }
        throw NSError(
            domain: "net.normacore.ncmesh.local-mcp",
            code: Int(errno),
            userInfo: [NSLocalizedDescriptionKey: "Failed to bind 127.0.0.1 loopback MCP listener (errno \(errno))."]
        )
    }

    private static func tryBindLoopback(port: UInt16) -> (Int32, UInt16)? {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }

        var one: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)

        let bindRc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.bind(fd, saPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRc == 0 else {
            _ = Darwin.close(fd)
            return nil
        }
        guard Darwin.listen(fd, 16) == 0 else {
            _ = Darwin.close(fd)
            return nil
        }

        var actual = sockaddr_in()
        var actualLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameRc = withUnsafeMutablePointer(to: &actual) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.getsockname(fd, saPtr, &actualLen)
            }
        }
        guard nameRc == 0 else {
            _ = Darwin.close(fd)
            return nil
        }
        return (fd, UInt16(bigEndian: actual.sin_port))
    }

    private func acceptLoop(listenFd: Int32) {
        while true {
            var clientAddr = sockaddr_in()
            var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let clientFd = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                    Darwin.accept(listenFd, saPtr, &clientLen)
                }
            }
            if clientFd < 0 {
                let err = errno
                if err == EINTR { continue }
                let stillRunning = stateLock.withLock { $0.isRunning && $0.listenFd == listenFd }
                if !stillRunning {
                    break
                }
                usleep(20_000)
                continue
            }

            var one: Int32 = 1
            _ = Darwin.setsockopt(clientFd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            var tv = timeval(tv_sec: 10, tv_usec: 0)
            _ = Darwin.setsockopt(clientFd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            _ = Darwin.setsockopt(clientFd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

            let maxConn = settings.localMcp.maxConcurrentConnections
            let admitted = stateLock.withLock { state -> Bool in
                guard state.isRunning, state.activeConnections < maxConn else { return false }
                state.activeConnections += 1
                return true
            }
            if !admitted {
                Self.writeHttpResponse(
                    fd: clientFd,
                    status: 503,
                    reason: "Service Unavailable",
                    body: Data(#"{"error":"Too many concurrent MCP connections"}"#.utf8)
                )
                _ = Darwin.close(clientFd)
                continue
            }

            workerQueue.async { [weak self] in
                guard let self else {
                    _ = Darwin.close(clientFd)
                    return
                }
                self.handleConnection(clientFd: clientFd)
            }
        }
    }

    private func handleConnection(clientFd: Int32) {
        defer {
            _ = Darwin.close(clientFd)
            stateLock.withLock { state in
                state.activeConnections = max(0, state.activeConnections - 1)
            }
        }

        let maxBody = settings.localMcp.maxRequestBytes
        let req: ParsedHttpRequest
        switch Self.readHttpRequest(fd: clientFd, maxBodyBytes: maxBody) {
        case .success(let parsed):
            req = parsed
        case .failure(.payloadTooLarge):
            Self.writeHttpResponse(
                fd: clientFd,
                status: 413,
                reason: "Payload Too Large",
                body: Data(#"{"error":"Request payload exceeds maximum allowed size"}"#.utf8)
            )
            return
        case .failure(.badRequest(let reason)):
            let safeBody = (try? JSONSerialization.data(withJSONObject: ["error": reason]))
                ?? Data(#"{"error":"Malformed HTTP request"}"#.utf8)
            Self.writeHttpResponse(
                fd: clientFd,
                status: 400,
                reason: "Bad Request",
                body: safeBody
            )
            return
        case .failure(.eof):
            return
        }

        let snapshot: (port: UInt16, token: String, running: Bool) = stateLock.withLock {
            ($0.port, $0.token, $0.isRunning)
        }
        guard snapshot.running, !snapshot.token.isEmpty else {
            Self.writeHttpResponse(fd: clientFd, status: 503, reason: "Service Unavailable", body: Data())
            return
        }

        // 1. Anti-DNS-rebinding: enforce strict loopback Host header.
        guard let hostHeader = req.headers["host"],
              Self.isAllowedLoopbackHost(hostHeader, port: snapshot.port) else {
            Self.writeHttpResponse(
                fd: clientFd,
                status: 403,
                reason: "Forbidden",
                body: Data(#"{"error":"Forbidden Host header"}"#.utf8)
            )
            return
        }

        // 2. Anti-CSRF: reject any browser request with an Origin header.
        if req.headers["origin"] != nil {
            Self.writeHttpResponse(
                fd: clientFd,
                status: 403,
                reason: "Forbidden",
                body: Data(#"{"error":"Browser Origin requests are rejected"}"#.utf8)
            )
            return
        }

        // 3. Validate MCP path (404 on unknown paths) & 128-bit capability token (401 with WWW-Authenticate).
        let prefix = settings.localMcp.pathPrefix
        let cleanPath = req.path.split(separator: "?", maxSplits: 1).first.map(String.init) ?? req.path
        let pathMatch = Self.matchMcpPath(cleanPath, prefix: prefix)
        if case .notFound = pathMatch {
            Self.writeHttpResponse(
                fd: clientFd,
                status: 404,
                reason: "Not Found",
                body: Data(#"{"error":"Not Found"}"#.utf8)
            )
            return
        }
        guard Self.isAuthorizedRequest(
            path: cleanPath,
            prefix: prefix,
            authHeader: req.headers["authorization"],
            expectedToken: snapshot.token
        ) else {
            Self.writeHttpResponse(
                fd: clientFd,
                status: 401,
                reason: "Unauthorized",
                extraHeaders: ["WWW-Authenticate": #"Bearer realm="ncmesh-mcp""#],
                body: Data(#"{"error":"Invalid or missing MCP capability token"}"#.utf8)
            )
            return
        }

        switch req.method {
        case "DELETE":
            Self.writeHttpResponse(
                fd: clientFd,
                status: 200,
                reason: "OK",
                body: Data(#"{"ok":true}"#.utf8)
            )
            return
        case "GET":
            Self.writeHttpResponse(
                fd: clientFd,
                status: 405,
                reason: "Method Not Allowed",
                extraHeaders: ["Allow": "POST, DELETE"],
                body: Data(#"{"error":"Use HTTP POST for MCP JSON-RPC requests"}"#.utf8)
            )
            return
        case "POST":
            break
        default:
            Self.writeHttpResponse(
                fd: clientFd,
                status: 405,
                reason: "Method Not Allowed",
                extraHeaders: ["Allow": "POST, DELETE"],
                body: Data()
            )
            return
        }

        // 4. Enforce exact application/json media type (splitting parameters on ';').
        let mediaType = req.headers["content-type"]?
            .split(separator: ";", maxSplits: 1)
            .first?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        guard mediaType == "application/json" else {
            Self.writeHttpResponse(
                fd: clientFd,
                status: 415,
                reason: "Unsupported Media Type",
                body: Data(#"{"error":"Content-Type must be application/json"}"#.utf8)
            )
            return
        }

        // 5. Dispatch JSON-RPC 2.0 request asynchronously with bounded wait so stalled IPC never pins worker slots.
        let semaphore = DispatchSemaphore(value: 0)
        let responseLock = OSAllocatedUnfairLock<(status: Int, reason: String, body: Data)?>(initialState: nil)
        let bodyData = req.body
        let dispatchTask = Task {
            let outcome = await self.handleJsonRpc(bodyData)
            responseLock.withLock { $0 = outcome }
            semaphore.signal()
        }
        let timeoutSeconds = max(0.1, settings.localMcp.dispatchTimeoutSeconds)
        if semaphore.wait(timeout: .now() + timeoutSeconds) == .timedOut {
            dispatchTask.cancel()
            Self.writeHttpResponse(
                fd: clientFd,
                status: 504,
                reason: "Gateway Timeout",
                body: Data(#"{"error":"MCP request timed out"}"#.utf8)
            )
            return
        }

        let resolved = responseLock.withLock { $0 }
            ?? (500, "Internal Server Error", Data(#"{"error":"Internal MCP dispatch error"}"#.utf8))
        Self.writeHttpResponse(
            fd: clientFd,
            status: resolved.status,
            reason: resolved.reason,
            includeContentType: resolved.status != 202,
            body: resolved.body
        )
    }

    // MARK: - MCP JSON-RPC 2.0 Dispatch

    private func handleJsonRpc(_ body: Data) async -> (status: Int, reason: String, body: Data) {
        guard let rawObj = try? JSONSerialization.jsonObject(with: body),
              let req = rawObj as? [String: Any],
              (req["jsonrpc"] as? String) == "2.0",
              let method = req["method"] as? String else {
            let err = Self.jsonRpcError(id: NSNull(), code: -32600, message: "Invalid JSON-RPC 2.0 request")
            return (400, "Bad Request", err)
        }

        let id = req["id"]
        let params = (req["params"] as? [String: Any]) ?? [:]

        // Notifications carry no id -> HTTP 202 Accepted per MCP Streamable HTTP spec.
        if id == nil {
            return (202, "Accepted", Data())
        }
        let reqId = id!

        switch method {
        case "initialize":
            let requested = (params["protocolVersion"] as? String) ?? settings.localMcp.protocolVersion
            let negotiated = (requested == "2024-11-05" || requested == "2025-03-26")
                ? requested
                : settings.localMcp.protocolVersion
            let result: [String: Any] = [
                "protocolVersion": negotiated,
                "capabilities": [
                    "tools": [:],
                    "resources": [:]
                ],
                "serverInfo": [
                    "name": settings.localMcp.serverName,
                    "version": settings.bundle.versionString
                ]
            ]
            return (200, "OK", Self.jsonRpcResult(id: reqId, result: result))

        case "ping":
            return (200, "OK", Self.jsonRpcResult(id: reqId, result: [:]))

        case "tools/list":
            return (200, "OK", Self.jsonRpcResult(id: reqId, result: ["tools": Self.toolDefinitions()]))

        case "tools/call":
            guard let toolName = params["name"] as? String, !toolName.isEmpty else {
                return (200, "OK", Self.jsonRpcError(id: reqId, code: -32602, message: "Missing tool name"))
            }
            let arguments = (params["arguments"] as? [String: Any]) ?? [:]
            let outcome = await handler.callTool(name: toolName, arguments: arguments)
            let result: [String: Any] = [
                "content": [
                    ["type": "text", "text": outcome.text]
                ],
                "isError": outcome.isError
            ]
            return (200, "OK", Self.jsonRpcResult(id: reqId, result: result))

        case "resources/list":
            let resources = await handler.listResources().map { r -> [String: Any] in
                [
                    "uri": r.uri,
                    "name": r.name,
                    "description": r.description,
                    "mimeType": r.mimeType
                ]
            }
            return (200, "OK", Self.jsonRpcResult(id: reqId, result: ["resources": resources]))

        case "resources/read":
            guard let uri = params["uri"] as? String, !uri.isEmpty else {
                return (200, "OK", Self.jsonRpcError(id: reqId, code: -32602, message: "Missing resource uri"))
            }
            guard let content = await handler.readResource(uri: uri) else {
                return (200, "OK", Self.jsonRpcError(id: reqId, code: -32002, message: "Resource not found: \(uri)"))
            }
            let result: [String: Any] = [
                "contents": [
                    [
                        "uri": content.uri,
                        "mimeType": content.mimeType,
                        "text": content.text
                    ]
                ]
            ]
            return (200, "OK", Self.jsonRpcResult(id: reqId, result: result))

        default:
            return (200, "OK", Self.jsonRpcError(id: reqId, code: -32601, message: "Method not found: \(method)"))
        }
    }

    // MARK: - Tool Schema Catalog

    public static func toolDefinitions() -> [[String: Any]] {
        [
            [
                "name": "identity_list",
                "description": "List all local ncmesh identities (default + derived + imported) with simultaneous running state, NodeId, overlay IPv6/IPv4, peer counts, and DNS binding counts.",
                "inputSchema": [
                    "type": "object",
                    "properties": [:],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "identity_create",
                "description": "Create a new simultaneous local identity derived from the single macOS Keychain master key (adds zero extra Keychain entries).",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "name": ["type": "string", "description": "Lowercase DNS-safe identity name (e.g. 'work', 'agent-ci')."],
                        "ephemeral": ["type": "boolean", "default": false],
                        "auto_start": ["type": "boolean", "default": true]
                    ],
                    "required": ["name"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "identity_start",
                "description": "Start a local identity simultaneously on the active ncmesh hub / single utun interface.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"]
                    ],
                    "required": ["identity"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "identity_stop",
                "description": "Stop a running local identity without affecting sibling active identities.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"]
                    ],
                    "required": ["identity"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "identity_delete",
                "description": "Stop and permanently delete a non-default local identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"]
                    ],
                    "required": ["identity"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_status",
                "description": "Return live status snapshot for an identity (defaults to the focused identity): local NodeId, overlay IPs, peers, relays, DNS bindings, and counters.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"]
                    ],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_diagnostics",
                "description": "Return the redacted diagnostics bundle for an identity (never includes seeds or ?query secrets).",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"]
                    ],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_pair_uri",
                "description": "Pair a peer using an ncmesh:// URI on the specified identity (defaults to focused identity).",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "uri": ["type": "string"]
                    ],
                    "required": ["uri"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_share_uri",
                "description": "Generate a shareable ncmesh:// URI for an identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "permanent_private": ["type": "boolean", "default": true],
                        "include_relays": ["type": "boolean", "default": true],
                        "include_direct": ["type": "boolean", "default": false]
                    ],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_unpair",
                "description": "Remove a paired peer (preserving anti-replay .seq/.floor counters).",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "peer": ["type": "string", "description": "Peer NodeId, short_id, or name."]
                    ],
                    "required": ["peer"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_rename_peer",
                "description": "Rename a paired peer (updates *.mesh split DNS without restarting).",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "peer": ["type": "string"],
                        "new_name": ["type": "string"]
                    ],
                    "required": ["peer", "new_name"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_ping_peer",
                "description": "Send an authenticated E2E diagnostic ping to a connected peer.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "peer": ["type": "string"]
                    ],
                    "required": ["peer"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_reprobe_peer",
                "description": "Trigger manual path re-probe / reconnect for a peer.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "peer": ["type": "string"]
                    ],
                    "required": ["peer"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_add_relay",
                "description": "Add a UDP or TCP/443 relay endpoint to an identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "address": ["type": "string"],
                        "is_tcp": ["type": "boolean", "default": false]
                    ],
                    "required": ["address"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_remove_relay",
                "description": "Remove a configured relay endpoint from an identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "address": ["type": "string"],
                        "is_tcp": ["type": "boolean", "default": false]
                    ],
                    "required": ["address"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_set_relay_only",
                "description": "Enable or disable relay-only privacy mode on an identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "enabled": ["type": "boolean"]
                    ],
                    "required": ["enabled"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_set_community_relays_enabled",
                "description": "Enable or disable opt-in pure-mesh community/volunteer edge relay discovery on an identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "enabled": ["type": "boolean"]
                    ],
                    "required": ["enabled"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_set_exit_node",
                "description": "Set or clear (omit peer / pass empty string) the active Exit Node for an identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "peer": ["type": "string"]
                    ],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_set_peer_exit_allowed",
                "description": "Grant or revoke exit-node L3 anti-spoof authorization for a paired peer on an identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "peer_id": ["type": "string", "description": "Peer NodeId, short_id, or name."],
                        "allowed": ["type": "boolean"]
                    ],
                    "required": ["peer_id", "allowed"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_system_exit_status",
                "description": "Return effective macOS system default-route (0/0) exit ownership state, owning identity, peer, conflicting identities, and per-identity active exits.",
                "inputSchema": [
                    "type": "object",
                    "properties": [:],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_clear_system_exit",
                "description": "Clear active exit nodes across all local identities, returning macOS to mesh-only overlay routing.",
                "inputSchema": [
                    "type": "object",
                    "properties": [:],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_pair_local",
                "description": "Mutually pair two running local identities in-process without returning private pairing URIs in tool output.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "a": ["type": "string", "description": "First local identity ID (e.g. 'default')."],
                        "b": ["type": "string", "description": "Second local identity ID (e.g. 'work')."]
                    ],
                    "required": ["a", "b"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_disconnect_peer",
                "description": "Immediately disconnect a peer without removing or revoking it.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "peer_id": ["type": "string", "description": "Peer NodeId, short_id, or name."]
                    ],
                    "required": ["peer_id"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "mesh_set_inbound_pairing_allowed",
                "description": "Enable or disable accepting new inbound peer enrollments (Lock Pairing when false) on an identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "allowed": ["type": "boolean"]
                    ],
                    "required": ["allowed"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "dns_list",
                "description": "List custom *.mesh DNS name bindings on an identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"]
                    ],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "dns_bind",
                "description": "Bind a custom *.mesh DNS alias (e.g. 'api' or 'db.staging') to a paired peer.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "label": ["type": "string"],
                        "peer": ["type": "string"]
                    ],
                    "required": ["label", "peer"],
                    "additionalProperties": false
                ]
            ],
            [
                "name": "dns_unbind",
                "description": "Remove a custom *.mesh DNS alias binding from an identity.",
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "identity": ["type": "string"],
                        "label": ["type": "string"]
                    ],
                    "required": ["label"],
                    "additionalProperties": false
                ]
            ]
        ]
    }

    // MARK: - HTTP & Security Helpers

    private struct ParsedHttpRequest {
        let method: String
        let path: String
        let headers: [String: String]
        let body: Data
    }

    private enum HttpReadError: Error {
        case eof
        case badRequest(String)
        case payloadTooLarge
    }

    enum McpPathMatch: Equatable {
        case notFound
        case basePath
        case tokenPath(String)
    }

    static func matchMcpPath(_ cleanPath: String, prefix: String) -> McpPathMatch {
        let normalizedPrefix = prefix.hasSuffix("/") ? String(prefix.dropLast()) : prefix
        if cleanPath == normalizedPrefix || cleanPath == normalizedPrefix + "/" {
            return .basePath
        }
        let prefixWithSlash = normalizedPrefix + "/"
        if cleanPath.hasPrefix(prefixWithSlash) {
            var remainder = String(cleanPath.dropFirst(prefixWithSlash.count))
            if remainder.hasSuffix("/") {
                remainder.removeLast()
            }
            if !remainder.isEmpty && !remainder.contains("/") {
                return .tokenPath(remainder)
            }
        }
        return .notFound
    }

    static func isAllowedLoopbackHost(_ rawHost: String, port: UInt16) -> Bool {
        let lower = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let allowed: Set<String> = [
            "127.0.0.1",
            "127.0.0.1:\(port)",
            "localhost",
            "localhost:\(port)",
            "[::1]",
            "[::1]:\(port)"
        ]
        return allowed.contains(lower)
    }

    static func isAuthorizedRequest(
        path: String,
        prefix: String,
        authHeader: String?,
        expectedToken: String
    ) -> Bool {
        guard !expectedToken.isEmpty else { return false }
        switch matchMcpPath(path, prefix: prefix) {
        case .tokenPath(let candidate):
            return constantTimeEquals(candidate, expectedToken)
        case .basePath:
            guard let authHeader else { return false }
            let trimmed = authHeader.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.lowercased().hasPrefix("bearer ") {
                let candidate = String(trimmed.dropFirst(7)).trimmingCharacters(in: .whitespacesAndNewlines)
                return constantTimeEquals(candidate, expectedToken)
            }
            return false
        case .notFound:
            return false
        }
    }

    static func constantTimeEquals(_ lhs: String, _ rhs: String) -> Bool {
        let a = Array(lhs.utf8)
        let b = Array(rhs.utf8)
        guard a.count == b.count, !a.isEmpty else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count {
            diff |= a[i] ^ b[i]
        }
        return diff == 0
    }

    private static func generateToken(byteLength: Int) throws -> String {
        let len = max(16, byteLength)
        var bytes = [UInt8](repeating: 0, count: len)
        let rc = SecRandomCopyBytes(kSecRandomDefault, len, &bytes)
        guard rc == errSecSuccess else {
            throw NSError(
                domain: "net.normacore.ncmesh.local-mcp",
                code: Int(rc),
                userInfo: [NSLocalizedDescriptionKey: "CSPRNG failure generating MCP capability token (OSStatus \(rc))."]
            )
        }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    private static func readHttpRequest(
        fd: Int32,
        maxBodyBytes: Int
    ) -> Result<ParsedHttpRequest, HttpReadError> {
        let maxHeaderBytes = 16_384
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        let delimiter = Data([0x0d, 0x0a, 0x0d, 0x0a])
        var headerEndRange: Range<Data.Index>? = nil

        while headerEndRange == nil {
            let n = Darwin.recv(fd, &chunk, chunk.count, 0)
            if n <= 0 {
                return buffer.isEmpty ? .failure(.eof) : .failure(.badRequest("Incomplete HTTP headers"))
            }
            buffer.append(contentsOf: chunk[0..<n])
            if let range = buffer.range(of: delimiter) {
                headerEndRange = range
                break
            }
            if buffer.count > maxHeaderBytes {
                return .failure(.badRequest("HTTP headers exceed maximum size"))
            }
        }

        guard let headerRange = headerEndRange else {
            return .failure(.badRequest("Malformed HTTP headers"))
        }
        let headerData = buffer.subdata(in: buffer.startIndex..<headerRange.lowerBound)
        guard let headerText = String(data: headerData, encoding: .utf8) else {
            return .failure(.badRequest("Non-UTF-8 HTTP headers"))
        }
        let lines = headerText.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else {
            return .failure(.badRequest("Missing HTTP request line"))
        }
        let parts = requestLine.split(separator: " ", omittingEmptySubsequences: true)
        guard parts.count >= 2 else {
            return .failure(.badRequest("Malformed HTTP request line"))
        }
        let method = String(parts[0]).uppercased()
        let path = String(parts[1])

        var headers: [String: String] = [:]
        var contentLengths: [Int] = []
        var transferEncodingValues: [String] = []

        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else {
                return .failure(.badRequest("Malformed HTTP header line"))
            }
            let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            guard !key.isEmpty else {
                return .failure(.badRequest("Empty HTTP header name"))
            }
            if key == "content-length" {
                let commaParts = val.split(separator: ",", omittingEmptySubsequences: false)
                for part in commaParts {
                    let trimmed = part.trimmingCharacters(in: .whitespaces)
                    guard !trimmed.isEmpty, trimmed.allSatisfy({ $0.isASCII && $0.isNumber }) else {
                        return .failure(.badRequest("Invalid Content-Length header"))
                    }
                    guard let parsed = Int(trimmed) else {
                        return .failure(.payloadTooLarge)
                    }
                    if let existing = contentLengths.first, existing != parsed {
                        return .failure(.badRequest("Conflicting duplicate Content-Length headers"))
                    }
                    contentLengths.append(parsed)
                }
            } else if key == "transfer-encoding" {
                transferEncodingValues.append(val)
            }
            headers[key] = val
        }

        if !transferEncodingValues.isEmpty && !contentLengths.isEmpty {
            return .failure(.badRequest("Conflicting Transfer-Encoding and Content-Length headers"))
        }

        let initialBodyBytes = Data(buffer[headerRange.upperBound...])

        if !transferEncodingValues.isEmpty {
            let codings = transferEncodingValues
                .flatMap { $0.split(separator: ",") }
                .map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
                .filter { !$0.isEmpty }
            guard codings == ["chunked"] else {
                return .failure(.badRequest("Unsupported Transfer-Encoding"))
            }
            switch readChunkedBody(fd: fd, initialBuffer: initialBodyBytes, maxBodyBytes: maxBodyBytes) {
            case .success(let decodedBody):
                return .success(ParsedHttpRequest(method: method, path: path, headers: headers, body: decodedBody))
            case .failure(let err):
                return .failure(err)
            }
        }

        let contentLength = contentLengths.first ?? 0
        if contentLength > maxBodyBytes {
            return .failure(.payloadTooLarge)
        }

        var body = initialBodyBytes
        while body.count < contentLength {
            let remaining = contentLength - body.count
            let toRead = min(chunk.count, remaining)
            let n = Darwin.recv(fd, &chunk, toRead, 0)
            if n <= 0 {
                return .failure(.badRequest("Incomplete HTTP body"))
            }
            body.append(contentsOf: chunk[0..<n])
        }
        if body.count > contentLength {
            body = body.subdata(in: 0..<contentLength)
        }

        return .success(ParsedHttpRequest(method: method, path: path, headers: headers, body: body))
    }

    private static func readChunkedBody(
        fd: Int32,
        initialBuffer: Data,
        maxBodyBytes: Int
    ) -> Result<Data, HttpReadError> {
        var pending = initialBuffer
        var readBuf = [UInt8](repeating: 0, count: 4096)
        let crlf = Data([0x0d, 0x0a])

        func ensureBytes(_ count: Int) -> Bool {
            while pending.count < count {
                let n = Darwin.recv(fd, &readBuf, readBuf.count, 0)
                if n <= 0 { return false }
                pending.append(contentsOf: readBuf[0..<n])
            }
            return true
        }

        func readLineCRLF(maxLineBytes: Int) -> String? {
            while true {
                if let range = pending.range(of: crlf) {
                    let lineData = pending.subdata(in: pending.startIndex..<range.lowerBound)
                    pending.removeSubrange(pending.startIndex..<range.upperBound)
                    return String(data: lineData, encoding: .utf8)
                }
                if pending.count > maxLineBytes {
                    return nil
                }
                let n = Darwin.recv(fd, &readBuf, readBuf.count, 0)
                if n <= 0 { return nil }
                pending.append(contentsOf: readBuf[0..<n])
            }
        }

        var decoded = Data()
        while true {
            guard let sizeLine = readLineCRLF(maxLineBytes: 1024) else {
                return .failure(.badRequest("Malformed chunk size line"))
            }
            let rawSizeToken = sizeLine
                .split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false)
                .first
                .map(String.init)?
                .trimmingCharacters(in: .whitespaces) ?? ""
            guard !rawSizeToken.isEmpty,
                  rawSizeToken.allSatisfy({ $0.isASCII && $0.isHexDigit }) else {
                return .failure(.badRequest("Invalid hex chunk size"))
            }
            guard let chunkSizeU64 = UInt64(rawSizeToken, radix: 16) else {
                return .failure(.payloadTooLarge)
            }

            if chunkSizeU64 == 0 {
                // Consume optional trailer headers up to terminating empty CRLF line.
                var trailerBytes = 0
                while true {
                    guard let trailerLine = readLineCRLF(maxLineBytes: 4096) else {
                        return .failure(.badRequest("Malformed chunked trailer"))
                    }
                    if trailerLine.isEmpty {
                        return .success(decoded)
                    }
                    trailerBytes += trailerLine.utf8.count + 2
                    if trailerBytes > 8192 {
                        return .failure(.badRequest("Oversized chunked trailer"))
                    }
                }
            }

            let remainingAllowed = maxBodyBytes - decoded.count
            if chunkSizeU64 > UInt64(remainingAllowed) {
                return .failure(.payloadTooLarge)
            }
            let chunkSize = Int(chunkSizeU64)
            guard ensureBytes(chunkSize + 2) else {
                return .failure(.badRequest("Truncated chunk payload"))
            }
            let chunkEnd = pending.index(pending.startIndex, offsetBy: chunkSize)
            let crlfEnd = pending.index(chunkEnd, offsetBy: 2)
            let termBytes = pending[chunkEnd..<crlfEnd]
            guard termBytes.count == 2,
                  termBytes[termBytes.startIndex] == 0x0d,
                  termBytes[termBytes.index(after: termBytes.startIndex)] == 0x0a else {
                return .failure(.badRequest("Missing CRLF after chunk payload"))
            }
            decoded.append(pending[pending.startIndex..<chunkEnd])
            pending.removeSubrange(pending.startIndex..<crlfEnd)
        }
    }

    private static func writeHttpResponse(
        fd: Int32,
        status: Int,
        reason: String,
        extraHeaders: [String: String] = [:],
        includeContentType: Bool = true,
        body: Data
    ) {
        var headerLines = [
            "HTTP/1.1 \(status) \(reason)"
        ]
        if includeContentType && status != 202 {
            headerLines.append("Content-Type: application/json; charset=utf-8")
        }
        headerLines.append("Content-Length: \(body.count)")
        headerLines.append("Cache-Control: no-store")
        headerLines.append("Connection: close")
        for (k, v) in extraHeaders {
            headerLines.append("\(k): \(v)")
        }
        let headerString = headerLines.joined(separator: "\r\n") + "\r\n\r\n"
        var full = Data(headerString.utf8)
        full.append(body)

        full.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < raw.count {
                let n = Darwin.send(fd, base.advanced(by: sent), raw.count - sent, 0)
                if n <= 0 { break }
                sent += n
            }
        }
    }

    private static func jsonRpcResult(id: Any, result: [String: Any]) -> Data {
        let payload: [String: Any] = [
            "jsonrpc": "2.0",
            "id": id,
            "result": result
        ]
        return (try? JSONSerialization.data(withJSONObject: payload)) ?? Data("{}".utf8)
    }

    private static func jsonRpcError(id: Any, code: Int, message: String) -> Data {
        let payload: [String: Any] = [
            "jsonrpc": "2.0",
            "id": id,
            "error": [
                "code": code,
                "message": message
            ]
        ]
        return (try? JSONSerialization.data(withJSONObject: payload)) ?? Data("{}".utf8)
    }
}

// MARK: - Self-Contained Stdio-to-Loopback MCP Bridge

/// Synchronous newline-delimited JSON-RPC stdio bridge used by `NcmeshApp --mcp-stdio` so
/// MCP clients (Claude Desktop, Cursor, Windsurf, etc.) can invoke `NcmeshApp` directly
/// without external Python/Node scripts or hardcoded capability tokens.
public enum LocalMcpStdioBridge {
    public enum ForwardOutcome: Equatable, Sendable {
        case responseLine(String)
        case acceptedNoContent
        case unauthorized
        case error(String)
    }

    /// Reads the loopback endpoint URL from a `local-mcp.json` discovery file.
    public static func readDiscoveryURL(from fileURL: URL) throws -> URL {
        let data = try Data(contentsOf: fileURL)
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let urlString = obj["url"] as? String,
              let url = validatedLoopbackEndpoint(urlString) else {
            throw NSError(
                domain: "net.normacore.ncmesh.local-mcp-stdio",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Invalid or non-loopback URL in \(fileURL.lastPathComponent)."]
            )
        }
        return url
    }

    /// Validates that `rawURL` is an `http://` URL targeting a strict loopback host (`127.0.0.1`, `localhost`, or `::1`).
    public static func validatedLoopbackEndpoint(_ rawURL: String) -> URL? {
        let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: trimmed),
              components.scheme?.lowercased() == "http",
              let host = components.host?.lowercased(),
              let port = components.port, port > 0, port <= 65535 else {
            return nil
        }
        let allowedHosts: Set<String> = ["127.0.0.1", "localhost", "::1", "[::1]"]
        guard allowedHosts.contains(host) else {
            return nil
        }
        return components.url
    }

    /// Redacts `/mcp/<token>` before emitting any diagnostic message to stderr.
    public static func redactedEndpointDescription(_ url: URL) -> String {
        let host = url.host ?? "127.0.0.1"
        let port = url.port ?? 0
        return "http://\(host):\(port)/mcp/••••"
    }

    /// Posts a single newline-delimited JSON-RPC line to the loopback MCP server synchronously.
    public static func forwardLine(
        _ line: String,
        to endpointURL: URL,
        timeoutSeconds: TimeInterval = 30.0
    ) -> ForwardOutcome {
        let config = URLSessionConfiguration.ephemeral
        config.connectionProxyDictionary = [:]
        config.httpCookieAcceptPolicy = .never
        config.httpShouldSetCookies = false
        config.urlCache = nil
        config.timeoutIntervalForRequest = max(1.0, timeoutSeconds)
        config.timeoutIntervalForResource = max(1.0, timeoutSeconds)

        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: endpointURL)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(line.utf8)

        let semaphore = DispatchSemaphore(value: 0)
        let outcomeLock = OSAllocatedUnfairLock<ForwardOutcome>(initialState: .error("No response from local MCP server"))

        let task = session.dataTask(with: request) { data, response, error in
            defer { semaphore.signal() }
            if let error {
                outcomeLock.withLock {
                    $0 = .error("MCP loopback request failed (\(redactedEndpointDescription(endpointURL))): \(error.localizedDescription)")
                }
                return
            }
            guard let http = response as? HTTPURLResponse else {
                outcomeLock.withLock { $0 = .error("Non-HTTP response from local MCP server.") }
                return
            }
            switch http.statusCode {
            case 200:
                let rawText = String(decoding: data ?? Data(), as: UTF8.self)
                let cleaned = rawText
                    .replacingOccurrences(of: "\r\n", with: " ")
                    .replacingOccurrences(of: "\n", with: " ")
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                outcomeLock.withLock { $0 = .responseLine(cleaned) }
            case 202:
                outcomeLock.withLock { $0 = .acceptedNoContent }
            case 401:
                outcomeLock.withLock { $0 = .unauthorized }
            default:
                let detail = String(decoding: data ?? Data(), as: UTF8.self)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                outcomeLock.withLock {
                    $0 = .error("Local MCP server returned HTTP \(http.statusCode): \(detail)")
                }
            }
        }
        task.resume()
        _ = semaphore.wait(timeout: .now() + max(2.0, timeoutSeconds + 2.0))
        return outcomeLock.withLock { $0 }
    }

    /// Runs the stdio JSON-RPC bridge loop: reads lines from `stdin`, POSTs to the loopback URL
    /// discovered via `local-mcp.json` (or `explicitURL`), writes HTTP 200 JSON responses to `stdout`
    /// with `fflush`, emits nothing on HTTP 202, and prints all errors strictly to `stderr`.
    public static func run(
        discoveryFileURL: URL? = nil,
        explicitURL: String? = nil
    ) -> Int32 {
        let resolvedDiscoveryURL = discoveryFileURL ?? NcmeshSettings.standard.localMcpDiscoveryFileURL()
        var currentEndpoint: URL
        if let explicitURL, !explicitURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            guard let validated = validatedLoopbackEndpoint(explicitURL) else {
                writeStderr("ncmesh --mcp-stdio: rejected non-loopback or malformed MCP URL.\n")
                return 1
            }
            currentEndpoint = validated
        } else {
            do {
                currentEndpoint = try readDiscoveryURL(from: resolvedDiscoveryURL)
            } catch {
                writeStderr("ncmesh --mcp-stdio: could not read active MCP endpoint from \(resolvedDiscoveryURL.path): \(error.localizedDescription). Is ncmesh.app running with Local Agent MCP enabled?\n")
                return 1
            }
        }

        while let rawLine = readLine(strippingNewline: true) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }

            var outcome = forwardLine(trimmed, to: currentEndpoint)
            if case .unauthorized = outcome, explicitURL == nil {
                // Token may have been rotated in the running app; refresh discovery file once and retry.
                if let refreshed = try? readDiscoveryURL(from: resolvedDiscoveryURL),
                   refreshed != currentEndpoint {
                    currentEndpoint = refreshed
                    outcome = forwardLine(trimmed, to: currentEndpoint)
                }
            }

            switch outcome {
            case .responseLine(let responseText):
                if !responseText.isEmpty {
                    let lineOut = responseText + "\n"
                    lineOut.withCString { cstr in
                        _ = Darwin.fputs(cstr, Darwin.stdout)
                    }
                    _ = Darwin.fflush(Darwin.stdout)
                }
            case .acceptedNoContent:
                break
            case .unauthorized:
                writeStderr("ncmesh --mcp-stdio: unauthorized (401) from \(redactedEndpointDescription(currentEndpoint)).\n")
            case .error(let message):
                writeStderr("ncmesh --mcp-stdio: \(message)\n")
            }
        }
        return 0
    }

    private static func writeStderr(_ message: String) {
        message.withCString { cstr in
            _ = Darwin.fputs(cstr, Darwin.stderr)
        }
        _ = Darwin.fflush(Darwin.stderr)
    }
}
