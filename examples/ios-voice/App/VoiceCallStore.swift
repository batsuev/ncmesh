@preconcurrency import AVFoundation
import Foundation
import NcmeshVoiceCore
import Observation
import os
import UIKit

@MainActor
@Observable
final class VoiceCallStore {
    let settings: NcmeshVoiceSettings

    var selectedTab: VoiceTab = .calls
    var status: VoiceStatusSnapshot = VoiceStatusSnapshot()
    var seedCustodyLabel: String = "iOS Keychain (pending start)"
    var hasMicPermission: Bool = true
    var speakerEnabled: Bool = false
    var onHold: Bool = false
    var localSpeaking: Bool = false
    var localLevel: Int = 0
    var callDurationSec: Int64 = 0
    var rxCodecLabel: String = "G.711 u-law 16k / Opus 48k"
    var contacts: [SavedContact] = []
    var callHistory: [CallHistoryEntry] = []
    var relaysCsv: String
    var toast: String?
    var lastError: String?

    var prefillDial: String?
    var prefillInvite: String?

    private let seedStore: VoiceKeychainSeedStore
    private let callKit = CallKitManager()
    private let audioEngineLock = OSAllocatedUnfairLock<VoiceAudioEngine?>(initialState: nil)
    private var bridge: VoiceFfiBridge?
    private var preparedSeed: PreparedVoiceSeedDir?
    private var pollTask: Task<Void, Never>?
    private var callStartedAt: Date?
    private var activeHistoryId: String?

    private static let keyDisplayName = "ncmesh_voice_display_name"
    private static let keyRelays = "ncmesh_voice_relays_csv"
    private static let keyContacts = "ncmesh_voice_contacts_json"
    private static let keyHistory = "ncmesh_voice_history_json"

    init(settings: NcmeshVoiceSettings = .standard) {
        self.settings = settings
        self.seedStore = VoiceKeychainSeedStore(settings: settings)
        self.relaysCsv = UserDefaults.standard.string(forKey: Self.keyRelays)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .nilIfEmpty ?? settings.network.defaultRelaysCsv
        self.contacts = Self.loadContacts()
        self.callHistory = Self.loadHistory()
        self.status = VoiceStatusSnapshot(displayName: Self.loadDisplayName(settings: settings))
        refreshMicPermission()
        wireCallKit()
    }

    var inActiveCall: Bool {
        status.state == "in_call"
            || status.state == "dialing"
            || (status.state == "ringing" && !status.outgoingRingStatus.isEmpty)
    }

    func refreshMicPermission() {
        hasMicPermission = AVAudioApplication.shared.recordPermission == .granted
    }

    func requestMicPermission() {
        AVAudioApplication.requestRecordPermission { [weak self] granted in
            Task { @MainActor in
                self?.hasMicPermission = granted
            }
        }
    }

    func handleIncomingUrl(_ url: URL) {
        let raw = url.absoluteString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { return }
        if VoiceAddressClassifier.isRoomInvite(raw) {
            prefillInvite = raw
            selectedTab = .rooms
        } else if VoiceAddressClassifier.isCallAddress(raw) {
            prefillDial = raw
            selectedTab = .calls
        }
    }

    func setDisplayName(_ raw: String) {
        let clean = String(raw.trimmingCharacters(in: .whitespacesAndNewlines).prefix(settings.ui.maxDisplayNameChars))
        let finalName = clean.isEmpty ? "iPhone" : clean
        UserDefaults.standard.set(finalName, forKey: Self.keyDisplayName)
        status.displayName = finalName
        bridge?.setDisplayName(finalName)
        refreshStatusNow()
    }

    func saveRelaysCsv(_ raw: String) {
        let clean = raw.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty ?? settings.network.defaultRelaysCsv
        relaysCsv = clean
        UserDefaults.standard.set(clean, forKey: Self.keyRelays)
        showToast("Relays saved (re-toggle Online to apply)")
    }

    func toggleAvailability(_ enable: Bool) {
        if enable {
            Task { await ensureEngineStarted() }
        } else {
            shutdownEngine()
        }
    }

    @discardableResult
    func ensureEngineStarted() async -> Bool {
        if bridge != nil { return true }
        let stateDir = settings.resolveStateDirectory()
        let prep = seedStore.prepareRuntimeSeedDir(stateDir: stateDir)
        preparedSeed = prep
        seedCustodyLabel = prep.posture.displayLabel
        lastError = nil

        let displayName = Self.loadDisplayName(settings: settings)
        let relays = relaysCsv
        let listen = settings.network.defaultListenAddr
        let useDefaults = relays.contains("mesh.normacore.dev")

        do {
            let created = try await Task.detached(priority: .userInitiated) {
                let b = try VoiceFfiBridge(
                    stateDir: stateDir.path,
                    seedDir: prep.seedDir.path,
                    displayName: displayName,
                    listenAddr: listen,
                    relaysCsv: relays,
                    useDefaultRelays: useDefaults
                )
                try b.start()
                return b
            }.value

            if prep.managedTransientDir {
                let sealed = seedStore.sealFromRuntime(seedDir: prep.seedDir)
                seedCustodyLabel = sealed.displayLabel
            }

            let audioBox = audioEngineLock
            created.setAudioCallback { peerId, codec, _, _, _, payload in
                audioBox.withLock { $0 }?.decodeAndEnqueue(peerId: peerId, codec: codec, payload: payload)
            }
            created.setEventCallback { [weak self] json in
                Task { @MainActor in
                    self?.handleNativeEvent(json)
                }
            }

            bridge = created
            startStatusPoller()
            refreshStatusNow()
            return true
        } catch {
            lastError = error.localizedDescription
            showToast(error.localizedDescription)
            return false
        }
    }

    func shutdownEngine() {
        finalizeActiveHistoryDuration()
        stopAudioEngine()
        callKit.endCall(reason: .remoteEnded)
        pollTask?.cancel()
        pollTask = nil

        if let current = bridge {
            bridge = nil
            current.close()
        }
        if let prep = preparedSeed {
            preparedSeed = nil
            seedStore.wipeRuntimeSeed(seedDir: prep.seedDir, managedTransientDir: prep.managedTransientDir)
        }
        callStartedAt = nil
        callDurationSec = 0
        onHold = false
        localSpeaking = false
        localLevel = 0
        status = VoiceStatusSnapshot(displayName: Self.loadDisplayName(settings: settings))
    }

    func startGroupRoom(_ rawName: String) {
        let name = rawName.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
            ?? "\(Self.loadDisplayName(settings: settings))'s Room"
        Task {
            guard await ensureEngineStarted(), let b = bridge else { return }
            lastError = nil
            do {
                let invite = try await Task.detached(priority: .userInitiated) {
                    try b.createRoom(name: name)
                }.value
                recordHistory(title: name, direction: .room, targetPayload: invite)
                callStartedAt = Date()
                callKit.startOutgoingCall(handleLabel: name) { [weak self] accepted in
                    Task { @MainActor in
                        if accepted {
                            self?.callKit.markOutgoingConnected()
                        }
                        self?.startAudioEngine()
                    }
                }
                refreshStatusNow()
            } catch {
                lastError = error.localizedDescription
                showToast(error.localizedDescription)
            }
        }
    }

    func dialOrJoin(_ rawInput: String) {
        let token = VoiceAddressClassifier.extractNormalizedToken(rawInput)
        guard !token.isEmpty else { return }

        if VoiceAddressClassifier.isCallAddress(token) {
            let savedName = contacts.first(where: { $0.callCard == token })?.name
            let targetName = savedName ?? VoiceAddressClassifier.extractDisplayName(token)
            Task {
                guard await ensureEngineStarted(), let b = bridge else { return }
                lastError = nil
                do {
                    _ = try await Task.detached(priority: .userInitiated) {
                        try b.placeCall(callAddress: token, roomName: "Call with \(targetName)")
                    }.value
                    recordHistory(title: targetName, direction: .outgoing, targetPayload: token)
                    callStartedAt = Date()
                    callKit.startOutgoingCall(handleLabel: targetName) { [weak self] _ in
                        Task { @MainActor in
                            self?.startAudioEngine()
                        }
                    }
                    refreshStatusNow()
                } catch {
                    lastError = error.localizedDescription
                    showToast(error.localizedDescription)
                }
            }
        } else if VoiceAddressClassifier.isRoomInvite(token) {
            let roomLabel = VoiceAddressClassifier.extractRoomName(token)
            Task {
                guard await ensureEngineStarted(), let b = bridge else { return }
                lastError = nil
                showToast(VoiceAddressClassifier.isShortCallLink(token) ? "Verifying call link…" : "Joining room…")
                do {
                    try await Task.detached(priority: .userInitiated) {
                        try b.joinRoom(inviteOrShortLink: token)
                    }.value
                    recordHistory(title: roomLabel, direction: .room, targetPayload: token)
                    callStartedAt = Date()
                    callKit.startOutgoingCall(handleLabel: roomLabel) { [weak self] accepted in
                        Task { @MainActor in
                            if accepted {
                                self?.callKit.markOutgoingConnected()
                            }
                            self?.startAudioEngine()
                        }
                    }
                    refreshStatusNow()
                } catch {
                    lastError = error.localizedDescription
                    showToast(error.localizedDescription)
                }
            }
        } else {
            showToast("Paste a valid Call Link, Room Key, or Call Card")
        }
    }

    func answerIncomingCall(callId: String) {
        Task {
            guard let b = bridge else { return }
            let ring = status.incomingRing
            do {
                try await Task.detached(priority: .userInitiated) {
                    try b.acceptIncomingCall(callId: callId)
                }.value
                callStartedAt = Date()
                recordHistory(
                    title: ring?.callerName.nilIfEmpty ?? "Incoming Call",
                    direction: .incoming,
                    targetPayload: ring?.rawInvite ?? ""
                )
                startAudioEngine()
                refreshStatusNow()
            } catch {
                callKit.endCall(reason: .failed)
                showToast(error.localizedDescription)
            }
        }
    }

    func declineIncomingCall(callId: String, reason: String = "declined") {
        if let ring = status.incomingRing, callId.isEmpty || ring.callId == callId {
            recordHistory(
                title: ring.callerName.nilIfEmpty ?? "Caller",
                direction: .missed,
                targetPayload: "",
                trackAsActive: false
            )
        }
        bridge?.declineIncomingCall(callId: callId, reason: reason)
        callKit.endCall(reason: .declinedElsewhere)
        refreshStatusNow()
    }

    func hangupCall() {
        finalizeActiveHistoryDuration()
        stopAudioEngine()
        bridge?.leaveCall()
        callKit.requestEndCall()
        callStartedAt = nil
        callDurationSec = 0
        onHold = false
        localSpeaking = false
        localLevel = 0
        refreshStatusNow()
    }

    func cancelOutgoingRing() {
        bridge?.cancelOutgoingRing()
        refreshStatusNow()
    }

    func toggleMute() {
        let next = !status.muted
        applyMute(next)
        callKit.setMuted(next)
    }

    func toggleHold() {
        let next = !onHold
        applyHold(next)
        callKit.setHeld(next)
    }

    func toggleSpeaker() {
        speakerEnabled.toggle()
        audioEngineLock.withLock { $0 }?.setSpeakerEnabled(speakerEnabled)
    }

    func toggleRoomLocked() {
        guard status.isHost, let b = bridge else { return }
        let nextLocked = !status.locked
        Task {
            do {
                try await Task.detached(priority: .userInitiated) {
                    try b.setRoomLocked(nextLocked)
                }.value
                refreshStatusNow()
                showToast(
                    nextLocked
                        ? "Room locked — shared links disabled"
                        : "Room unlocked — fresh call link ready"
                )
            } catch {
                showToast(error.localizedDescription)
            }
        }
    }

    func saveContact(name: String, callCard: String) -> Bool {
        let cleanCard = VoiceAddressClassifier.extractNormalizedToken(callCard)
        guard VoiceAddressClassifier.isCallAddress(cleanCard) else {
            showToast("Enter a valid ncmesh-call: card or ncmesh:// address")
            return false
        }
        let cleanName = String(
            (name.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
                ?? VoiceAddressClassifier.extractDisplayName(cleanCard))
                .prefix(settings.ui.maxDisplayNameChars)
        )
        contacts = ([SavedContact(name: cleanName, callCard: cleanCard)]
            + contacts.filter { $0.callCard != cleanCard })
            .prefix(settings.storage.maxSavedContacts)
            .map { $0 }
        Self.persistContacts(contacts)
        showToast("Saved \(cleanName)")
        return true
    }

    func removeContact(_ callCard: String) {
        contacts.removeAll { $0.callCard == callCard }
        Self.persistContacts(contacts)
    }

    func clearHistory() {
        callHistory = []
        Self.persistHistory([])
        showToast("Call history cleared")
    }

    func showToast(_ message: String) {
        toast = message
    }

    func clearToast() {
        toast = nil
    }

    // MARK: - Private

    private func wireCallKit() {
        callKit.onAnswerIncoming = { [weak self] callId in
            self?.answerIncomingCall(callId: callId)
        }
        callKit.onDeclineIncoming = { [weak self] callId in
            self?.declineIncomingCall(callId: callId, reason: "declined")
        }
        callKit.onEndActiveCall = { [weak self] in
            guard let self else { return }
            self.finalizeActiveHistoryDuration()
            self.stopAudioEngine()
            self.bridge?.leaveCall()
            self.callStartedAt = nil
            self.callDurationSec = 0
            self.onHold = false
            self.refreshStatusNow()
        }
        callKit.onMuteChanged = { [weak self] muted in
            self?.applyMute(muted)
        }
        callKit.onHoldChanged = { [weak self] held in
            self?.applyHold(held)
        }
        callKit.onAudioSessionActivated = { [weak self] in
            self?.startAudioEngine()
        }
        callKit.onAudioSessionDeactivated = { [weak self] in
            self?.stopAudioEngine()
        }
    }

    private func applyMute(_ muted: Bool) {
        audioEngineLock.withLock { $0 }?.setMuted(muted)
        bridge?.setMuted(muted)
        refreshStatusNow()
    }

    private func applyHold(_ held: Bool) {
        onHold = held
        audioEngineLock.withLock { $0 }?.setOnHold(held)
    }

    private func startAudioEngine() {
        if audioEngineLock.withLock({ $0 != nil }) { return }
        guard let b = bridge else { return }
        let eng = VoiceAudioEngine(
            settings: settings,
            onEncodedFrame: { codec, speaking, level, payload in
                b.sendAudioFrame(codec: codec, speaking: speaking, dtx: false, level: level, payload: payload)
            },
            onLocalLevel: { [weak self] speaking, level in
                Task { @MainActor in
                    self?.localSpeaking = speaking
                    self?.localLevel = level
                }
            }
        )
        eng.setMuted(status.muted)
        eng.setOnHold(onHold)
        eng.start(speaker: speakerEnabled)
        audioEngineLock.withLock { $0 = eng }
    }

    private func stopAudioEngine() {
        let eng = audioEngineLock.withLock { current -> VoiceAudioEngine? in
            let prev = current
            current = nil
            return prev
        }
        eng?.stop()
    }

    private func handleNativeEvent(_ json: String) {
        guard let data = json.data(using: .utf8),
              let ev = try? JSONDecoder().decode(NativeEventEnvelope.self, from: data)
        else { return }

        switch ev.type {
        case "incoming_call":
            let callId = ev.callId ?? ""
            let caller = ev.callerName?.nilIfEmpty ?? "ncmesh Caller"
            refreshStatusNow()
            callKit.reportIncomingCall(callId: callId, callerName: caller) { _ in }
        case "call_cancelled":
            if let ring = status.incomingRing {
                recordHistory(
                    title: ring.callerName.nilIfEmpty ?? "Caller",
                    direction: .missed,
                    targetPayload: "",
                    trackAsActive: false
                )
            }
            callKit.endCall(reason: .unanswered)
            showToast(ev.reason == "timeout" ? "Missed call" : "Caller hung up")
            refreshStatusNow()
        case "outgoing_ring_status":
            switch ev.status {
            case "accepted":
                callKit.markOutgoingConnected()
                showToast("\(ev.detail ?? "Peer") answered")
            case "declined":
                showToast("Call declined (\(ev.detail ?? "declined"))")
                hangupCall()
            case "timeout":
                showToast("No answer")
                hangupCall()
            case "error":
                showToast("Call failed: \(ev.detail ?? "unreachable")")
                hangupCall()
            default:
                break
            }
            refreshStatusNow()
        case "peer_left":
            if let pid = ev.peerId { audioEngineLock.withLock { $0 }?.removePeer(pid) }
            refreshStatusNow()
        case "state_changed":
            refreshStatusNow()
        default:
            break
        }
    }

    private func startStatusPoller() {
        pollTask?.cancel()
        pollTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                self.refreshStatusNow()
                try? await Task.sleep(for: .seconds(self.settings.network.statusPollIntervalSeconds))
            }
        }
    }

    private func refreshStatusNow() {
        guard let b = bridge else { return }
        let snap = b.statusSnapshot()
        status = snap
        if let start = callStartedAt, inActiveCall {
            callDurationSec = max(0, Int64(Date().timeIntervalSince(start)))
        } else {
            callDurationSec = 0
        }
        if let label = audioEngineLock.withLock({ $0 })?.lastDecodedCodecLabel {
            rxCodecLabel = label
        }
    }

    private func recordHistory(
        title: String,
        direction: CallDirection,
        targetPayload: String,
        trackAsActive: Bool = true
    ) {
        let entry = CallHistoryEntry(title: title, direction: direction, targetPayload: targetPayload)
        if trackAsActive { activeHistoryId = entry.id }
        callHistory = ([entry] + callHistory).prefix(settings.storage.maxCallHistoryItems).map { $0 }
        Self.persistHistory(callHistory)
    }

    private func finalizeActiveHistoryDuration() {
        guard let hid = activeHistoryId else { return }
        activeHistoryId = nil
        guard let start = callStartedAt else { return }
        let dur = max(0, Int64(Date().timeIntervalSince(start)))
        callHistory = callHistory.map { item in
            guard item.id == hid else { return item }
            var copy = item
            copy.durationSec = dur
            return copy
        }
        Self.persistHistory(callHistory)
    }

    private static func loadDisplayName(settings: NcmeshVoiceSettings) -> String {
        if let saved = UserDefaults.standard.string(forKey: keyDisplayName)?.nilIfEmpty {
            return String(saved.prefix(settings.ui.maxDisplayNameChars))
        }
        let dev = UIDevice.current.name.trimmingCharacters(in: .whitespacesAndNewlines)
        return String((dev.isEmpty ? "iPhone" : dev).prefix(settings.ui.maxDisplayNameChars))
    }

    private static func loadContacts() -> [SavedContact] {
        guard let data = UserDefaults.standard.data(forKey: keyContacts),
              let list = try? JSONDecoder().decode([SavedContact].self, from: data)
        else { return [] }
        return list
    }

    private static func persistContacts(_ list: [SavedContact]) {
        if let data = try? JSONEncoder().encode(list) {
            UserDefaults.standard.set(data, forKey: keyContacts)
        }
    }

    private static func loadHistory() -> [CallHistoryEntry] {
        guard let data = UserDefaults.standard.data(forKey: keyHistory),
              let list = try? JSONDecoder().decode([CallHistoryEntry].self, from: data)
        else { return [] }
        return list
    }

    private static func persistHistory(_ list: [CallHistoryEntry]) {
        if let data = try? JSONEncoder().encode(list) {
            UserDefaults.standard.set(data, forKey: keyHistory)
        }
    }
}

private extension String {
    var nilIfEmpty: String? {
        let trimmed = trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}
