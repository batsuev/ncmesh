package dev.normacore.ncmesh.voice.service

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.media.AudioManager
import android.os.Build
import android.telecom.DisconnectCause
import androidx.core.content.ContextCompat
import dev.normacore.ncmesh.voice.VoiceAppSettings
import dev.normacore.ncmesh.voice.audio.VoiceAudioEngine
import dev.normacore.ncmesh.voice.model.AudioRouteKind
import dev.normacore.ncmesh.voice.model.CallDirection
import dev.normacore.ncmesh.voice.model.CallHistoryEntry
import dev.normacore.ncmesh.voice.model.NativeEventEnvelope
import dev.normacore.ncmesh.voice.model.SavedContact
import dev.normacore.ncmesh.voice.model.VoiceAddressClassifier
import dev.normacore.ncmesh.voice.model.VoiceStatusSnapshot
import dev.normacore.ncmesh.voice.model.VoiceUiState
import dev.normacore.ncmesh.voice.nativebridge.VoiceNativeBridge
import dev.normacore.ncmesh.voice.nativebridge.VoiceNativeCallback
import dev.normacore.ncmesh.voice.security.PreparedVoiceSeed
import dev.normacore.ncmesh.voice.security.VoiceKeystoreSeedStore
import dev.normacore.ncmesh.voice.telecom.NcmeshCallConnection
import dev.normacore.ncmesh.voice.telecom.NcmeshPhoneAccountManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.util.UUID

/**
 * Single-owner orchestrator bridging:
 * - Rust `ncmesh-voice-core` via `VoiceNativeBridge`
 * - Android Telecom `ConnectionService` / `NcmeshCallConnection`
 * - Native `VoiceAudioEngine` (AudioRecord/AudioTrack + u-law + MediaCodec Opus)
 * - Hardware Android Keystore AES-256-GCM seed custody
 * - Real persisted Call History & Contacts + Jetpack Compose `StateFlow<VoiceUiState>`
 */
object VoiceCallController : VoiceNativeCallback {
    private val settings = VoiceAppSettings.Standard
    private val json = Json { ignoreUnknownKeys = true; isLenient = true }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val _uiState = MutableStateFlow(VoiceUiState())
    val uiState: StateFlow<VoiceUiState> = _uiState.asStateFlow()

    private lateinit var appContext: Context
    private var initialized = false
    private var phoneAccountManager: NcmeshPhoneAccountManager? = null
    private val seedStore = VoiceKeystoreSeedStore(settings)

    @Volatile
    private var boundService: VoiceCallService? = null

    @Volatile
    private var activeConnection: NcmeshCallConnection? = null

    @Volatile
    private var nativeHandle: Long = 0L

    private var preparedSeed: PreparedVoiceSeed? = null
    private var audioEngine: VoiceAudioEngine? = null
    private var statusPollJob: Job? = null
    private var callStartedAtMs: Long = 0L
    private var activeHistoryId: String? = null
    private var pendingOutgoingFallback: Triple<String, String, String>? = null

    private val engineLock = Any()

    fun refreshMicPermission() {
        if (!initialized) return
        val granted = ContextCompat.checkSelfPermission(
            appContext,
            Manifest.permission.RECORD_AUDIO,
        ) == PackageManager.PERMISSION_GRANTED
        _uiState.update { it.copy(hasMicPermission = granted) }
    }

    fun init(context: Context) {
        if (initialized) return
        synchronized(this) {
            if (initialized) return
            appContext = context.applicationContext
            phoneAccountManager = NcmeshPhoneAccountManager(appContext, settings)
            val registered = phoneAccountManager?.registerPhoneAccount() == true
            val contacts = loadContacts()
            val history = loadHistory()
            val savedName = loadDisplayName()
            _uiState.update {
                it.copy(
                    phoneAccountRegistered = registered,
                    hasMicPermission = ContextCompat.checkSelfPermission(
                        appContext,
                        Manifest.permission.RECORD_AUDIO,
                    ) == PackageManager.PERMISSION_GRANTED,
                    contacts = contacts,
                    callHistory = history,
                    status = it.status.copy(displayName = savedName),
                )
            }
            initialized = true
        }
    }

    fun bindService(service: VoiceCallService) {
        boundService = service
    }

    fun unbindService(service: VoiceCallService) {
        if (boundService === service) boundService = null
    }

    fun setDisplayName(name: String) {
        val clean = name.trim().take(settings.ui.maxDisplayNameChars).ifEmpty { "Android" }
        saveDisplayName(clean)
        _uiState.update { it.copy(status = it.status.copy(displayName = clean)) }
        scope.launch {
            synchronized(engineLock) {
                if (nativeHandle != 0L) {
                    VoiceNativeBridge.nativeSetDisplayName(nativeHandle, clean)
                }
            }
            refreshStatusNow()
        }
    }

    fun setRelaysCsv(csv: String) {
        val prefs = appContext.getSharedPreferences(settings.storage.prefsName, Context.MODE_PRIVATE)
        prefs.edit().putString(KEY_RELAYS, csv.trim()).apply()
    }

    fun getRelaysCsv(): String {
        val prefs = appContext.getSharedPreferences(settings.storage.prefsName, Context.MODE_PRIVATE)
        return prefs.getString(KEY_RELAYS, settings.network.defaultRelaysCsv)
            ?.ifBlank { settings.network.defaultRelaysCsv }
            ?: settings.network.defaultRelaysCsv
    }

    fun toggleAvailability(enable: Boolean) {
        if (enable) {
            VoiceCallService.startStandby(appContext)
        } else {
            VoiceCallService.stopAll(appContext)
        }
    }

    fun ensureEngineStarted() {
        scope.launch {
            startEngineInternal()
        }
    }

    private fun startEngineInternal(): Boolean {
        synchronized(engineLock) {
            if (nativeHandle != 0L) return true
            return try {
                VoiceNativeBridge.ensureLoaded()
                val stateDir = File(appContext.filesDir, settings.storage.stateDirName)
                val prepared = seedStore.prepareRuntimeSeedDir(stateDir)
                preparedSeed = prepared
                _uiState.update { it.copy(seedCustodyLabel = prepared.custodyLabel, lastError = null) }

                val relaysCsv = getRelaysCsv()
                val handle = VoiceNativeBridge.nativeCreate(
                    stateDir = stateDir.absolutePath,
                    seedDir = prepared.seedDir.absolutePath,
                    displayName = loadDisplayName(),
                    listenAddr = settings.network.defaultListenAddr,
                    relaysCsv = relaysCsv,
                    useDefaultRelays = relaysCsv.contains("mesh.normacore.dev"),
                )
                VoiceNativeBridge.nativeSetCallback(handle, this)
                VoiceNativeBridge.nativeStart(handle)
                nativeHandle = handle

                if (prepared.managedTransient) {
                    val sealedLabel = seedStore.sealFromRuntime(stateDir, prepared.seedDir)
                    _uiState.update { it.copy(seedCustodyLabel = sealedLabel) }
                }

                startStatusPoller()
                refreshStatusNow()
                true
            } catch (t: Throwable) {
                _uiState.update { it.copy(lastError = t.message ?: "Failed to start voice engine") }
                showToast(t.message ?: "Failed to start voice engine")
                false
            }
        }
    }

    fun shutdownEngine() {
        scope.launch {
            finalizeActiveHistoryDuration()
            stopAudioEngine()
            detachAndFinishConnection(DisconnectCause.LOCAL)
            statusPollJob?.cancel()
            statusPollJob = null
            synchronized(engineLock) {
                val h = nativeHandle
                nativeHandle = 0L
                if (h != 0L) {
                    runCatching { VoiceNativeBridge.nativeDestroy(h) }
                }
                val prep = preparedSeed
                preparedSeed = null
                if (prep != null) {
                    val stateDir = File(appContext.filesDir, settings.storage.stateDirName)
                    seedStore.wipeRuntimeSeed(stateDir, prep)
                }
            }
            callStartedAtMs = 0L
            _uiState.update {
                it.copy(
                    status = VoiceStatusSnapshot(displayName = loadDisplayName()),
                    onHold = false,
                    callDurationSec = 0,
                    localSpeaking = false,
                    localLevel = 0,
                )
            }
        }
    }

    fun startGroupRoom(roomName: String) {
        val label = roomName.trim().ifEmpty { "${loadDisplayName()}'s Room" }
        runCatching { VoiceCallService.startStandby(appContext) }
        pendingOutgoingFallback = Triple(MODE_HOST_ROOM, label, label)
        val placed = phoneAccountManager?.placeOutgoingCall(label, MODE_HOST_ROOM, label) == true
        if (!placed) {
            pendingOutgoingFallback = null
            scope.launch { executeOutgoingInternal(null, MODE_HOST_ROOM, label, label) }
        }
    }

    fun dialOrJoin(rawInput: String) {
        val trimmed = VoiceAddressClassifier.extractNormalizedToken(rawInput)
        if (trimmed.isEmpty()) return
        runCatching { VoiceCallService.startStandby(appContext) }
        if (VoiceAddressClassifier.isCallAddress(trimmed)) {
            val savedContactName = _uiState.value.contacts.firstOrNull { it.callCard == trimmed }?.name
            val targetName = savedContactName ?: VoiceAddressClassifier.extractDisplayName(trimmed)
            pendingOutgoingFallback = Triple(MODE_DIRECT_CALL, trimmed, targetName)
            val placed = phoneAccountManager?.placeOutgoingCall(targetName, MODE_DIRECT_CALL, trimmed) == true
            if (!placed) {
                pendingOutgoingFallback = null
                scope.launch { executeOutgoingInternal(null, MODE_DIRECT_CALL, trimmed, targetName) }
            }
        } else if (VoiceAddressClassifier.isRoomInvite(trimmed)) {
            val roomLabel = VoiceAddressClassifier.extractRoomName(trimmed)
            pendingOutgoingFallback = Triple(MODE_JOIN_ROOM, trimmed, roomLabel)
            val placed = phoneAccountManager?.placeOutgoingCall(roomLabel, MODE_JOIN_ROOM, trimmed) == true
            if (!placed) {
                pendingOutgoingFallback = null
                scope.launch { executeOutgoingInternal(null, MODE_JOIN_ROOM, trimmed, roomLabel) }
            }
        } else {
            showToast("Paste a valid Call Link, Room Key, or Call Card")
        }
    }

    fun attachTelecomConnection(conn: NcmeshCallConnection) {
        pendingOutgoingFallback = null
        activeConnection = conn
    }

    fun executeOutgoingCallFromTelecom(
        conn: NcmeshCallConnection,
        mode: String,
        payload: String,
        displayName: String,
    ) {
        scope.launch {
            executeOutgoingInternal(conn, mode, payload, displayName)
        }
    }

    private fun executeOutgoingInternal(
        conn: NcmeshCallConnection?,
        mode: String,
        payload: String,
        displayName: String,
    ) {
        if (!startEngineInternal()) {
            conn?.finishWithCause(DisconnectCause.ERROR)
            return
        }
        try {
            val h = nativeHandle
            if (h == 0L) error("Engine not running")
            when (mode) {
                MODE_HOST_ROOM -> {
                    val invite = VoiceNativeBridge.nativeCreateRoom(h, payload)
                    recordHistoryEntry(displayName, CallDirection.ROOM, invite)
                    conn?.setActive()
                }
                MODE_JOIN_ROOM -> {
                    VoiceNativeBridge.nativeJoinRoom(h, payload)
                    recordHistoryEntry(displayName, CallDirection.ROOM, payload)
                    conn?.setActive()
                }
                MODE_DIRECT_CALL -> {
                    VoiceNativeBridge.nativePlaceCall(h, payload, "Call with $displayName")
                    recordHistoryEntry(displayName, CallDirection.OUTGOING, payload)
                    conn?.setDialing()
                }
            }
            callStartedAtMs = System.currentTimeMillis()
            startAudioEngine()
            boundService?.promoteOngoingCallNotification(displayName, _uiState.value.audioRoute)
            refreshStatusNow()
        } catch (t: Throwable) {
            stopAudioEngine()
            conn?.finishWithCause(DisconnectCause.ERROR)
            if (activeConnection === conn) activeConnection = null
            boundService?.promoteStandbyNotification()
            _uiState.update { it.copy(lastError = t.message ?: "Call failed") }
            showToast(t.message ?: "Call failed")
        }
    }

    fun onTelecomShowIncomingCallUi(callId: String, callerName: String, roomName: String) {
        boundService?.showIncomingCallNotification(callId, callerName, roomName)
    }

    fun onTelecomIncomingFailed(callId: String) {
        val snap = _uiState.value.status.incomingRing
        if (snap != null && snap.callId == callId) {
            boundService?.showIncomingCallNotification(snap.callId, snap.callerName, snap.roomName)
        }
    }

    fun onTelecomOutgoingFailed(mode: String, payload: String, displayName: String) {
        val fallback = if (mode.isNotBlank() && payload.isNotBlank()) {
            Triple(mode, payload, displayName)
        } else {
            pendingOutgoingFallback
        }
        pendingOutgoingFallback = null
        if (fallback != null) {
            // Seamlessly continue the call/room join via direct VoIP audio without blocking the user
            scope.launch {
                executeOutgoingInternal(null, fallback.first, fallback.second, fallback.third)
            }
        } else {
            showToast("Could not place call via Phone API")
        }
    }

    fun onTelecomAnswer(callId: String) {
        answerIncomingCall(callId)
    }

    fun onTelecomReject(callId: String, reason: String) {
        declineIncomingCall(callId, reason)
    }

    fun onTelecomDisconnect(conn: NcmeshCallConnection) {
        if (activeConnection === conn) activeConnection = null
        hangupCallInternal(finishTelecom = false)
    }

    fun onTelecomHoldChanged(held: Boolean) {
        audioEngine?.setOnHold(held)
        _uiState.update { it.copy(onHold = held) }
    }

    fun answerIncomingCall(callId: String) {
        scope.launch {
            boundService?.dismissIncomingCallUi()
            val h = nativeHandle
            if (h == 0L) return@launch
            val ring = _uiState.value.status.incomingRing
            try {
                VoiceNativeBridge.nativeAcceptIncomingCall(h, callId)
                activeConnection?.setActive()
                callStartedAtMs = System.currentTimeMillis()
                recordHistoryEntry(
                    title = ring?.callerName?.ifBlank { "Incoming Call" } ?: "Incoming Call",
                    direction = CallDirection.INCOMING,
                    targetPayload = ring?.rawInvite.orEmpty(),
                )
                startAudioEngine()
                val room = ring?.roomName ?: "ncmesh Call"
                boundService?.promoteOngoingCallNotification(room, _uiState.value.audioRoute)
                refreshStatusNow()
            } catch (t: Throwable) {
                detachAndFinishConnection(DisconnectCause.ERROR)
                boundService?.promoteStandbyNotification()
                showToast(t.message ?: "Failed to answer call")
            }
        }
    }

    fun declineIncomingCall(callId: String, reason: String = "declined") {
        scope.launch {
            boundService?.dismissIncomingCallUi()
            val ring = _uiState.value.status.incomingRing
            if (ring != null && (callId.isEmpty() || ring.callId == callId)) {
                recordHistoryEntry(
                    title = ring.callerName.ifBlank { "Caller" },
                    direction = CallDirection.MISSED,
                    targetPayload = "",
                    trackAsActive = false,
                )
            }
            val h = nativeHandle
            if (h != 0L) {
                runCatching { VoiceNativeBridge.nativeDeclineIncomingCall(h, callId, reason) }
            }
            detachAndFinishConnection(DisconnectCause.REJECTED)
            refreshStatusNow()
        }
    }

    fun hangupCall() {
        hangupCallInternal(finishTelecom = true)
    }

    private fun hangupCallInternal(finishTelecom: Boolean) {
        scope.launch {
            finalizeActiveHistoryDuration()
            stopAudioEngine()
            val h = nativeHandle
            if (h != 0L) {
                runCatching { VoiceNativeBridge.nativeLeaveCall(h) }
            }
            if (finishTelecom) {
                detachAndFinishConnection(DisconnectCause.LOCAL)
            }
            callStartedAtMs = 0L
            _uiState.update {
                it.copy(
                    onHold = false,
                    callDurationSec = 0,
                    localSpeaking = false,
                    localLevel = 0,
                )
            }
            boundService?.promoteStandbyNotification()
            refreshStatusNow()
        }
    }

    fun cancelOutgoingRing() {
        scope.launch {
            val h = nativeHandle
            if (h != 0L) {
                runCatching { VoiceNativeBridge.nativeCancelOutgoingRing(h) }
            }
            refreshStatusNow()
        }
    }

    fun toggleMute() {
        val nextMuted = !_uiState.value.status.muted
        audioEngine?.setMuted(nextMuted)
        scope.launch {
            val h = nativeHandle
            if (h != 0L) {
                runCatching { VoiceNativeBridge.nativeSetMuted(h, nextMuted) }
            }
            refreshStatusNow()
        }
    }

    fun toggleRoomLocked() {
        val status = _uiState.value.status
        if (!status.isHost) return
        val nextLocked = !status.locked
        scope.launch {
            val h = nativeHandle
            if (h == 0L) return@launch
            try {
                VoiceNativeBridge.nativeSetRoomLocked(h, nextLocked)
                refreshStatusNow()
                showToast(
                    if (nextLocked) {
                        "Room locked — shared links disabled"
                    } else {
                        "Room unlocked — fresh call link ready"
                    },
                )
            } catch (t: Throwable) {
                showToast(t.message ?: "Failed to update room lock")
            }
        }
    }

    fun toggleHold() {
        val next = !_uiState.value.onHold
        val conn = activeConnection
        if (conn != null) {
            if (next) conn.onHold() else conn.onUnhold()
        } else {
            onTelecomHoldChanged(next)
        }
    }

    fun selectAudioRoute(route: AudioRouteKind) {
        val conn = activeConnection
        if (conn != null) {
            conn.selectAudioRoute(route)
        } else {
            applyFallbackAudioRoute(route)
        }
        _uiState.update { it.copy(audioRoute = route) }
        val inCall = _uiState.value.status.state in setOf("in_call", "dialing", "ringing")
        boundService?.updateAudioRouteEffects(inCall, route)
        if (inCall) {
            boundService?.promoteOngoingCallNotification(_uiState.value.status.roomName, route)
        }
    }

    fun onAudioRouteUpdated(current: AudioRouteKind, available: List<AudioRouteKind>) {
        _uiState.update { it.copy(audioRoute = current, availableRoutes = available) }
        val inCall = _uiState.value.status.state in setOf("in_call", "dialing", "ringing")
        boundService?.updateAudioRouteEffects(inCall, current)
    }

    fun saveContact(name: String, callCard: String): Boolean {
        val cleanCard = VoiceAddressClassifier.extractNormalizedToken(callCard)
        if (!VoiceAddressClassifier.isCallAddress(cleanCard)) {
            showToast("Enter a valid ncmesh-call: card or ncmesh:// address")
            return false
        }
        val cleanName = name.trim().ifEmpty { VoiceAddressClassifier.extractDisplayName(cleanCard) }
            .take(settings.ui.maxDisplayNameChars)
        val updated = (listOf(SavedContact(cleanName, cleanCard)) +
            _uiState.value.contacts.filterNot { it.callCard == cleanCard })
            .take(settings.storage.maxSavedContacts)
        persistContacts(updated)
        _uiState.update { it.copy(contacts = updated) }
        showToast("Saved $cleanName")
        return true
    }

    fun renameContact(callCard: String, newName: String) {
        val clean = newName.trim().take(settings.ui.maxDisplayNameChars)
        if (clean.isEmpty()) return
        val updated = _uiState.value.contacts.map {
            if (it.callCard == callCard) it.copy(name = clean) else it
        }
        persistContacts(updated)
        _uiState.update { it.copy(contacts = updated) }
        showToast("Updated contact")
    }

    fun removeContact(callCard: String) {
        val updated = _uiState.value.contacts.filterNot { it.callCard == callCard }
        persistContacts(updated)
        _uiState.update { it.copy(contacts = updated) }
    }

    fun clearCallHistory() {
        persistHistory(emptyList())
        _uiState.update { it.copy(callHistory = emptyList()) }
        showToast("Call history cleared")
    }

    fun showToast(message: String) {
        _uiState.update { it.copy(toast = message) }
        scope.launch {
            delay(settings.ui.toastDurationMs)
            _uiState.update { if (it.toast == message) it.copy(toast = null) else it }
        }
    }

    // --- Native Callbacks ---

    override fun onNativeAudioFrame(
        peerId: String,
        codec: Int,
        flags: Int,
        seq: Int,
        level: Int,
        payload: ByteArray,
    ) {
        val engine = audioEngine ?: return
        engine.decodeAndEnqueue(peerId, codec, seq, payload)
    }

    override fun onNativeEvent(eventJson: String) {
        val env = runCatching { json.decodeFromString<NativeEventEnvelope>(eventJson) }.getOrNull()
            ?: return
        when (env.type) {
            "incoming_call" -> {
                val callId = env.callId.orEmpty()
                val caller = env.callerName.orEmpty().ifBlank { "ncmesh Caller" }
                val room = env.roomName.orEmpty().ifBlank { "ncmesh Voice Call" }
                refreshStatusNow()
                val reported = phoneAccountManager?.reportIncomingCall(callId, caller, room) == true
                if (!reported) {
                    boundService?.showIncomingCallNotification(callId, caller, room)
                }
            }
            "call_cancelled" -> {
                val ring = _uiState.value.status.incomingRing
                if (ring != null) {
                    recordHistoryEntry(
                        title = ring.callerName.ifBlank { "Caller" },
                        direction = CallDirection.MISSED,
                        targetPayload = "",
                        trackAsActive = false,
                    )
                }
                boundService?.dismissIncomingCallUi()
                detachAndFinishConnection(DisconnectCause.MISSED)
                showToast(if (env.reason == "timeout") "Missed call" else "Caller hung up")
                refreshStatusNow()
            }
            "outgoing_ring_status" -> {
                when (env.status) {
                    "accepted" -> {
                        activeConnection?.setActive()
                        showToast("${env.detail ?: "Peer"} answered")
                    }
                    "declined" -> {
                        showToast("Call declined (${env.detail ?: "declined"})")
                        hangupCall()
                    }
                    "timeout" -> {
                        showToast("No answer")
                        hangupCall()
                    }
                    "error" -> {
                        showToast("Call failed: ${env.detail ?: "unreachable"}")
                        hangupCall()
                    }
                }
                refreshStatusNow()
            }
            "peer_left" -> {
                env.peerId?.let { audioEngine?.removePeer(it) }
                refreshStatusNow()
            }
            "state_changed" -> {
                refreshStatusNow()
            }
        }
    }

    private fun recordHistoryEntry(
        title: String,
        direction: CallDirection,
        targetPayload: String,
        trackAsActive: Boolean = true,
    ) {
        val id = UUID.randomUUID().toString()
        if (trackAsActive) activeHistoryId = id
        val entry = CallHistoryEntry(
            id = id,
            title = title,
            direction = direction,
            timestampMs = System.currentTimeMillis(),
            durationSec = 0L,
            targetPayload = targetPayload,
        )
        val updated = (listOf(entry) + _uiState.value.callHistory).take(MAX_HISTORY_ITEMS)
        persistHistory(updated)
        _uiState.update { it.copy(callHistory = updated) }
    }

    private fun finalizeActiveHistoryDuration() {
        val hid = activeHistoryId ?: return
        activeHistoryId = null
        if (callStartedAtMs <= 0L) return
        val durSec = ((System.currentTimeMillis() - callStartedAtMs) / 1000L).coerceAtLeast(0L)
        val updated = _uiState.value.callHistory.map {
            if (it.id == hid) it.copy(durationSec = durSec) else it
        }
        persistHistory(updated)
        _uiState.update { it.copy(callHistory = updated) }
    }

    private fun startAudioEngine() {
        if (audioEngine != null) return
        val am = appContext.getSystemService(AudioManager::class.java)
        runCatching { am?.mode = AudioManager.MODE_IN_COMMUNICATION }
        val engine = VoiceAudioEngine(
            settings = settings,
            onEncodedFrame = { codec, speaking, level, payload ->
                val h = nativeHandle
                if (h != 0L) {
                    VoiceNativeBridge.nativeSendAudioFrame(
                        handle = h,
                        codec = codec,
                        speaking = speaking,
                        dtx = false,
                        level = level,
                        payload = payload,
                        payloadLen = payload.size,
                    )
                }
            },
            onLocalLevel = { speaking, level ->
                _uiState.update { it.copy(localSpeaking = speaking, localLevel = level) }
            },
        )
        engine.setMuted(_uiState.value.status.muted)
        engine.setOnHold(_uiState.value.onHold)
        engine.start()
        audioEngine = engine
    }

    private fun stopAudioEngine() {
        audioEngine?.stop()
        audioEngine = null
        val am = appContext.getSystemService(AudioManager::class.java)
        runCatching { am?.mode = AudioManager.MODE_NORMAL }
    }

    private fun applyFallbackAudioRoute(route: AudioRouteKind) {
        val am = appContext.getSystemService(AudioManager::class.java) ?: return
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val wanted = when (route) {
                    AudioRouteKind.SPEAKER -> android.media.AudioDeviceInfo.TYPE_BUILTIN_SPEAKER
                    AudioRouteKind.BLUETOOTH -> android.media.AudioDeviceInfo.TYPE_BLUETOOTH_SCO
                    AudioRouteKind.WIRED_HEADSET -> android.media.AudioDeviceInfo.TYPE_WIRED_HEADSET
                    AudioRouteKind.EARPIECE -> android.media.AudioDeviceInfo.TYPE_BUILTIN_EARPIECE
                }
                val dev = am.availableCommunicationDevices.firstOrNull { it.type == wanted }
                if (dev != null) am.setCommunicationDevice(dev) else am.clearCommunicationDevice()
            } else {
                @Suppress("DEPRECATION")
                am.isSpeakerphoneOn = (route == AudioRouteKind.SPEAKER)
            }
        }
    }

    private fun detachAndFinishConnection(cause: Int) {
        val conn = activeConnection
        activeConnection = null
        runCatching { conn?.finishWithCause(cause) }
    }

    private fun startStatusPoller() {
        statusPollJob?.cancel()
        statusPollJob = scope.launch {
            while (isActive) {
                refreshStatusNow()
                delay(settings.network.statusPollIntervalMs)
            }
        }
    }

    private fun refreshStatusNow() {
        val h = nativeHandle
        if (h == 0L) return
        val raw = runCatching { VoiceNativeBridge.nativeGetStatusJson(h) }.getOrNull() ?: return
        val snap = runCatching { json.decodeFromString<VoiceStatusSnapshot>(raw) }.getOrNull() ?: return
        val durSec = if (callStartedAtMs > 0L && snap.state in setOf("in_call", "dialing", "ringing")) {
            ((System.currentTimeMillis() - callStartedAtMs) / 1000L).coerceAtLeast(0L)
        } else {
            0L
        }
        _uiState.update {
            it.copy(
                status = snap,
                callDurationSec = durSec,
                rxCodecLabel = audioEngine?.lastDecodedCodecLabel ?: it.rxCodecLabel,
            )
        }
    }

    private fun loadDisplayName(): String {
        val prefs = appContext.getSharedPreferences(settings.storage.prefsName, Context.MODE_PRIVATE)
        val rawModel = Build.MODEL.orEmpty().trim()
        val friendlyDefault = if (
            rawModel.isBlank() ||
            rawModel.contains("sdk_gphone", ignoreCase = true) ||
            rawModel.contains("emulator", ignoreCase = true)
        ) {
            "My Phone"
        } else {
            rawModel.take(settings.ui.maxDisplayNameChars)
        }
        return prefs.getString(KEY_DISPLAY_NAME, friendlyDefault)?.ifBlank { friendlyDefault }
            ?: friendlyDefault
    }

    private fun saveDisplayName(name: String) {
        val prefs = appContext.getSharedPreferences(settings.storage.prefsName, Context.MODE_PRIVATE)
        prefs.edit().putString(KEY_DISPLAY_NAME, name).apply()
    }

    private fun loadContacts(): List<SavedContact> {
        val prefs = appContext.getSharedPreferences(settings.storage.prefsName, Context.MODE_PRIVATE)
        val raw = prefs.getString(KEY_CONTACTS, null) ?: return emptyList()
        return runCatching { json.decodeFromString<List<SavedContact>>(raw) }.getOrDefault(emptyList())
    }

    private fun persistContacts(list: List<SavedContact>) {
        val prefs = appContext.getSharedPreferences(settings.storage.prefsName, Context.MODE_PRIVATE)
        prefs.edit().putString(KEY_CONTACTS, json.encodeToString(list)).apply()
    }

    private fun loadHistory(): List<CallHistoryEntry> {
        val prefs = appContext.getSharedPreferences(settings.storage.prefsName, Context.MODE_PRIVATE)
        val raw = prefs.getString(KEY_HISTORY, null) ?: return emptyList()
        return runCatching { json.decodeFromString<List<CallHistoryEntry>>(raw) }.getOrDefault(emptyList())
    }

    private fun persistHistory(list: List<CallHistoryEntry>) {
        val prefs = appContext.getSharedPreferences(settings.storage.prefsName, Context.MODE_PRIVATE)
        prefs.edit().putString(KEY_HISTORY, json.encodeToString(list)).apply()
    }

    private const val MODE_HOST_ROOM = "host_room"
    private const val MODE_JOIN_ROOM = "join_room"
    private const val MODE_DIRECT_CALL = "direct_call"
    private const val KEY_DISPLAY_NAME = "display_name"
    private const val KEY_RELAYS = "relays_csv"
    private const val KEY_CONTACTS = "saved_contacts_json"
    private const val KEY_HISTORY = "call_history_json"
    private const val MAX_HISTORY_ITEMS = 50
}
