import CNcmeshVoice
import Foundation

public enum VoiceFfiError: Error, LocalizedError, Sendable {
    case closed
    case nativeError(String)

    public var errorDescription: String? {
        switch self {
        case .closed: return "Voice engine handle is closed"
        case .nativeError(let msg): return msg
        }
    }
}

private final class AudioCallbackBox: @unchecked Sendable {
    let handler: @Sendable (String, UInt8, UInt8, UInt32, UInt8, Data) -> Void
    init(_ handler: @escaping @Sendable (String, UInt8, UInt8, UInt32, UInt8, Data) -> Void) {
        self.handler = handler
    }
}

private final class EventCallbackBox: @unchecked Sendable {
    let handler: @Sendable (String) -> Void
    init(_ handler: @escaping @Sendable (String) -> Void) {
        self.handler = handler
    }
}

private func cAudioTrampoline(
    peerId: UnsafePointer<CChar>?,
    codec: UInt8,
    flags: UInt8,
    seq: UInt32,
    level: UInt8,
    payload: UnsafePointer<UInt8>?,
    payloadLen: Int,
    ctx: UnsafeMutableRawPointer?
) {
    guard let ctx, let payload, payloadLen > 0 else { return }
    let peer = peerId.map { String(cString: $0) } ?? ""
    let box = Unmanaged<AudioCallbackBox>.fromOpaque(ctx).takeUnretainedValue()
    box.handler(peer, codec, flags, seq, level, Data(bytes: payload, count: payloadLen))
}

private func cEventTrampoline(
    eventJson: UnsafePointer<CChar>?,
    ctx: UnsafeMutableRawPointer?
) {
    guard let ctx, let eventJson else { return }
    let box = Unmanaged<EventCallbackBox>.fromOpaque(ctx).takeUnretainedValue()
    box.handler(String(cString: eventJson))
}

/// Thread-safe (`pthread_rwlock_t`) Swift 6 bridge over `ncmesh_voice.h` / `libncmesh_voice_core.a`.
public final class VoiceFfiBridge: @unchecked Sendable {
    private var rwlock = pthread_rwlock_t()
    private var handle: OpaquePointer?
    private var audioBox: Unmanaged<AudioCallbackBox>?
    private var eventBox: Unmanaged<EventCallbackBox>?

    public init(
        stateDir: String,
        seedDir: String? = nil,
        displayName: String = "iPhone",
        listenAddr: String = "[::]:0",
        relaysCsv: String = "",
        useDefaultRelays: Bool = true
    ) throws {
        pthread_rwlock_init(&rwlock, nil)
        var errBuf = [CChar](repeating: 0, count: 512)
        let created: OpaquePointer? = stateDir.withCString { cState in
            withOptionalCString(seedDir) { cSeed in
                displayName.withCString { cName in
                    listenAddr.withCString { cListen in
                        relaysCsv.withCString { cRelays in
                            errBuf.withUnsafeMutableBufferPointer { errPtr in
                                ncmesh_voice_engine_new(
                                    cState,
                                    cSeed,
                                    cName,
                                    cListen,
                                    cRelays,
                                    useDefaultRelays ? 1 : 0,
                                    errPtr.baseAddress,
                                    errPtr.count
                                )
                            }
                        }
                    }
                }
            }
        }
        guard let created else {
            pthread_rwlock_destroy(&rwlock)
            throw VoiceFfiError.nativeError(extractErrorString(errBuf, fallback: "ncmesh_voice_engine_new failed"))
        }
        self.handle = created
    }

    deinit {
        close()
        pthread_rwlock_destroy(&rwlock)
    }

    public func close() {
        pthread_rwlock_wrlock(&rwlock)
        let oldHandle = handle
        handle = nil
        let oldAudio = audioBox
        audioBox = nil
        let oldEvent = eventBox
        eventBox = nil
        pthread_rwlock_unlock(&rwlock)

        if let oldHandle {
            ncmesh_voice_set_audio_callback(oldHandle, nil, nil)
            ncmesh_voice_set_event_callback(oldHandle, nil, nil)
            ncmesh_voice_engine_stop(oldHandle)
            ncmesh_voice_engine_free(oldHandle)
        }
        oldAudio?.release()
        oldEvent?.release()
    }

    private func withReadHandle<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
        pthread_rwlock_rdlock(&rwlock)
        defer { pthread_rwlock_unlock(&rwlock) }
        guard let handle else { throw VoiceFfiError.closed }
        return try body(handle)
    }

    public func start() throws {
        try withReadHandle { h in
            var errBuf = [CChar](repeating: 0, count: 512)
            let rc = errBuf.withUnsafeMutableBufferPointer { ptr in
                ncmesh_voice_engine_start(h, ptr.baseAddress, ptr.count)
            }
            if rc != 0 {
                throw VoiceFfiError.nativeError(extractErrorString(errBuf, fallback: "engine start failed"))
            }
        }
    }

    public func stop() {
        pthread_rwlock_rdlock(&rwlock)
        let h = handle
        pthread_rwlock_unlock(&rwlock)
        if let h {
            ncmesh_voice_engine_stop(h)
        }
    }

    public func setAudioCallback(_ handler: (@Sendable (String, UInt8, UInt8, UInt32, UInt8, Data) -> Void)?) {
        pthread_rwlock_wrlock(&rwlock)
        guard let h = handle else {
            pthread_rwlock_unlock(&rwlock)
            return
        }
        let prev = audioBox
        if let handler {
            let retained = Unmanaged.passRetained(AudioCallbackBox(handler))
            audioBox = retained
            ncmesh_voice_set_audio_callback(h, cAudioTrampoline, retained.toOpaque())
        } else {
            audioBox = nil
            ncmesh_voice_set_audio_callback(h, nil, nil)
        }
        pthread_rwlock_unlock(&rwlock)
        prev?.release()
    }

    public func setEventCallback(_ handler: (@Sendable (String) -> Void)?) {
        pthread_rwlock_wrlock(&rwlock)
        guard let h = handle else {
            pthread_rwlock_unlock(&rwlock)
            return
        }
        let prev = eventBox
        if let handler {
            let retained = Unmanaged.passRetained(EventCallbackBox(handler))
            eventBox = retained
            ncmesh_voice_set_event_callback(h, cEventTrampoline, retained.toOpaque())
        } else {
            eventBox = nil
            ncmesh_voice_set_event_callback(h, nil, nil)
        }
        pthread_rwlock_unlock(&rwlock)
        prev?.release()
    }

    @discardableResult
    public func sendAudioFrame(codec: UInt8, speaking: Bool, dtx: Bool = false, level: UInt8, payload: Data) -> Bool {
        pthread_rwlock_rdlock(&rwlock)
        defer { pthread_rwlock_unlock(&rwlock) }
        guard let h = handle, !payload.isEmpty else { return false }
        return payload.withUnsafeBytes { raw in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return false }
            return ncmesh_voice_send_audio_frame(
                h,
                codec,
                speaking ? 1 : 0,
                dtx ? 1 : 0,
                level,
                base,
                raw.count
            ) == 0
        }
    }

    public func createRoom(name: String) throws -> String {
        try withReadHandle { h in
            var errBuf = [CChar](repeating: 0, count: 512)
            let ptr: UnsafeMutablePointer<CChar>? = name.withCString { cName in
                errBuf.withUnsafeMutableBufferPointer { errPtr in
                    ncmesh_voice_create_room(h, cName, errPtr.baseAddress, errPtr.count)
                }
            }
            guard let ptr else {
                throw VoiceFfiError.nativeError(extractErrorString(errBuf, fallback: "create_room failed"))
            }
            defer { ncmesh_voice_free_str(ptr) }
            return String(cString: ptr)
        }
    }

    public func joinRoom(inviteOrShortLink: String) throws {
        try withReadHandle { h in
            var errBuf = [CChar](repeating: 0, count: 512)
            let rc: Int32 = inviteOrShortLink.withCString { cInv in
                errBuf.withUnsafeMutableBufferPointer { errPtr in
                    ncmesh_voice_join_room(h, cInv, errPtr.baseAddress, errPtr.count)
                }
            }
            if rc != 0 {
                throw VoiceFfiError.nativeError(extractErrorString(errBuf, fallback: "join_room failed"))
            }
        }
    }

    public func placeCall(callAddress: String, roomName: String?) throws -> String {
        try withReadHandle { h in
            var errBuf = [CChar](repeating: 0, count: 512)
            let ptr: UnsafeMutablePointer<CChar>? = callAddress.withCString { cAddr in
                withOptionalCString(roomName) { cRoom in
                    errBuf.withUnsafeMutableBufferPointer { errPtr in
                        ncmesh_voice_place_call(h, cAddr, cRoom, errPtr.baseAddress, errPtr.count)
                    }
                }
            }
            guard let ptr else {
                throw VoiceFfiError.nativeError(extractErrorString(errBuf, fallback: "place_call failed"))
            }
            defer { ncmesh_voice_free_str(ptr) }
            return String(cString: ptr)
        }
    }

    public func cancelOutgoingRing() {
        _ = try? withReadHandle { _ = ncmesh_voice_cancel_outgoing_ring($0) }
    }

    public func acceptIncomingCall(callId: String) throws {
        try withReadHandle { h in
            var errBuf = [CChar](repeating: 0, count: 512)
            let rc: Int32 = callId.withCString { cId in
                errBuf.withUnsafeMutableBufferPointer { errPtr in
                    ncmesh_voice_accept_incoming_call(h, cId, errPtr.baseAddress, errPtr.count)
                }
            }
            if rc != 0 {
                throw VoiceFfiError.nativeError(extractErrorString(errBuf, fallback: "accept_incoming_call failed"))
            }
        }
    }

    public func declineIncomingCall(callId: String, reason: String = "declined") {
        _ = try? withReadHandle { h in
            _ = callId.withCString { cId in
                reason.withCString { cReason in
                    ncmesh_voice_decline_incoming_call(h, cId, cReason)
                }
            }
        }
    }

    public func leaveCall() {
        _ = try? withReadHandle { _ = ncmesh_voice_leave_call($0) }
    }

    public func setMuted(_ muted: Bool) {
        _ = try? withReadHandle { _ = ncmesh_voice_set_muted($0, muted ? 1 : 0) }
    }

    public func setRoomLocked(_ locked: Bool) throws {
        try withReadHandle { h in
            var errBuf = [CChar](repeating: 0, count: 512)
            let rc = errBuf.withUnsafeMutableBufferPointer { errPtr in
                ncmesh_voice_set_room_locked(h, locked ? 1 : 0, errPtr.baseAddress, errPtr.count)
            }
            if rc != 0 {
                throw VoiceFfiError.nativeError(extractErrorString(errBuf, fallback: "set_room_locked failed"))
            }
        }
    }

    public func setDisplayName(_ name: String) {
        _ = try? withReadHandle { h in
            _ = name.withCString { ncmesh_voice_set_display_name(h, $0) }
        }
    }

    public func statusSnapshot() -> VoiceStatusSnapshot {
        guard let jsonStr: String = try? withReadHandle({ h in
            guard let ptr = ncmesh_voice_get_status_json(h) else { return "{}" }
            defer { ncmesh_voice_free_str(ptr) }
            return String(cString: ptr)
        }),
              let data = jsonStr.data(using: .utf8),
              let decoded = try? JSONDecoder().decode(VoiceStatusSnapshot.self, from: data)
        else {
            return VoiceStatusSnapshot()
        }
        return decoded
    }
}

private func withOptionalCString<R>(_ value: String?, _ body: (UnsafePointer<CChar>?) throws -> R) rethrows -> R {
    guard let value else { return try body(nil) }
    return try value.withCString(body)
}

private func extractErrorString(_ buf: [CChar], fallback: String) -> String {
    let text = buf.withUnsafeBufferPointer { ptr -> String in
        guard let base = ptr.baseAddress else { return "" }
        return String(cString: base)
    }
    return text.isEmpty ? fallback : text
}
