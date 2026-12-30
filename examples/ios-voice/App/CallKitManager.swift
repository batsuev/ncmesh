@preconcurrency import AVFoundation
@preconcurrency import CallKit
import Foundation

/// Native iOS CallKit (`CXProvider` + `CXCallController`) adapter.
/// Integrates incoming/outgoing calls with the iOS lock screen, CarPlay, Bluetooth headsets,
/// and system audio-session activation. Falls back cleanly on simulators or restricted devices.
@MainActor
final class CallKitManager: NSObject {
    private let provider: CXProvider
    private let callController = CXCallController()

    private var activeCallUUID: UUID?
    private var incomingCallIdByUUID: [UUID: String] = [:]

    var onAnswerIncoming: ((String) -> Void)?
    var onDeclineIncoming: ((String) -> Void)?
    var onEndActiveCall: (() -> Void)?
    var onMuteChanged: ((Bool) -> Void)?
    var onHoldChanged: ((Bool) -> Void)?
    var onAudioSessionActivated: (() -> Void)?
    var onAudioSessionDeactivated: (() -> Void)?

    override init() {
        let config = CXProviderConfiguration()
        config.supportsVideo = false
        config.maximumCallsPerCallGroup = 1
        config.maximumCallGroups = 1
        config.supportedHandleTypes = [.generic]
        config.includesCallsInRecents = true
        self.provider = CXProvider(configuration: config)
        super.init()
        self.provider.setDelegate(self, queue: DispatchQueue.main)
    }

    func reportIncomingCall(callId: String, callerName: String, completion: @escaping @Sendable (Bool) -> Void) {
        let uuid = UUID()
        incomingCallIdByUUID[uuid] = callId
        let update = CXCallUpdate()
        update.remoteHandle = CXHandle(type: .generic, value: callerName)
        update.localizedCallerName = callerName
        update.hasVideo = false
        update.supportsGrouping = false
        update.supportsUngrouping = false
        update.supportsHolding = true
        update.supportsDTMF = false

        provider.reportNewIncomingCall(with: uuid, update: update) { [weak self] error in
            Task { @MainActor in
                if let error {
                    _ = error
                    self?.incomingCallIdByUUID.removeValue(forKey: uuid)
                    completion(false)
                } else {
                    self?.activeCallUUID = uuid
                    completion(true)
                }
            }
        }
    }

    func startOutgoingCall(handleLabel: String, completion: @escaping @Sendable (Bool) -> Void) {
        let uuid = UUID()
        let handle = CXHandle(type: .generic, value: handleLabel)
        let action = CXStartCallAction(call: uuid, handle: handle)
        action.isVideo = false
        let transaction = CXTransaction(action: action)

        callController.request(transaction) { [weak self] error in
            Task { @MainActor in
                if error == nil {
                    self?.activeCallUUID = uuid
                    self?.provider.reportOutgoingCall(with: uuid, startedConnectingAt: Date())
                    completion(true)
                } else {
                    completion(false)
                }
            }
        }
    }

    func markOutgoingConnected() {
        guard let uuid = activeCallUUID else { return }
        provider.reportOutgoingCall(with: uuid, connectedAt: Date())
    }

    func endCall(reason: CXCallEndedReason = .remoteEnded) {
        guard let uuid = activeCallUUID else { return }
        activeCallUUID = nil
        incomingCallIdByUUID.removeValue(forKey: uuid)
        provider.reportCall(with: uuid, endedAt: Date(), reason: reason)
    }

    func requestEndCall() {
        guard let uuid = activeCallUUID else { return }
        let action = CXEndCallAction(call: uuid)
        callController.request(CXTransaction(action: action)) { [weak self] error in
            if error != nil {
                Task { @MainActor in
                    self?.endCall(reason: .remoteEnded)
                }
            }
        }
    }

    func setMuted(_ muted: Bool) {
        guard let uuid = activeCallUUID else { return }
        let action = CXSetMutedCallAction(call: uuid, muted: muted)
        callController.request(CXTransaction(action: action)) { _ in }
    }

    func setHeld(_ held: Bool) {
        guard let uuid = activeCallUUID else { return }
        let action = CXSetHeldCallAction(call: uuid, onHold: held)
        callController.request(CXTransaction(action: action)) { _ in }
    }
}

extension CallKitManager: CXProviderDelegate {
    nonisolated func providerDidReset(_ provider: CXProvider) {
        Task { @MainActor in
            activeCallUUID = nil
            incomingCallIdByUUID.removeAll()
            onAudioSessionDeactivated?()
            onEndActiveCall?()
        }
    }

    nonisolated func provider(_ provider: CXProvider, perform action: CXStartCallAction) {
        action.fulfill()
    }

    nonisolated func provider(_ provider: CXProvider, perform action: CXAnswerCallAction) {
        let uuid = action.callUUID
        Task { @MainActor in
            if let callId = incomingCallIdByUUID.removeValue(forKey: uuid) {
                activeCallUUID = uuid
                onAnswerIncoming?(callId)
            }
        }
        action.fulfill()
    }

    nonisolated func provider(_ provider: CXProvider, perform action: CXEndCallAction) {
        let uuid = action.callUUID
        Task { @MainActor in
            if let pendingId = incomingCallIdByUUID.removeValue(forKey: uuid) {
                activeCallUUID = nil
                onDeclineIncoming?(pendingId)
            } else {
                activeCallUUID = nil
                onEndActiveCall?()
            }
        }
        action.fulfill()
    }

    nonisolated func provider(_ provider: CXProvider, perform action: CXSetMutedCallAction) {
        let muted = action.isMuted
        Task { @MainActor in
            onMuteChanged?(muted)
        }
        action.fulfill()
    }

    nonisolated func provider(_ provider: CXProvider, perform action: CXSetHeldCallAction) {
        let held = action.isOnHold
        Task { @MainActor in
            onHoldChanged?(held)
        }
        action.fulfill()
    }

    nonisolated func provider(_ provider: CXProvider, didActivate audioSession: AVAudioSession) {
        Task { @MainActor in
            onAudioSessionActivated?()
        }
    }

    nonisolated func provider(_ provider: CXProvider, didDeactivate audioSession: AVAudioSession) {
        Task { @MainActor in
            onAudioSessionDeactivated?()
        }
    }
}
