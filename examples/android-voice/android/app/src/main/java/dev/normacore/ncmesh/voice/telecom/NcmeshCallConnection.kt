package dev.normacore.ncmesh.voice.telecom

import android.net.Uri
import android.os.Build
import android.os.OutcomeReceiver
import android.telecom.CallAudioState
import android.telecom.CallEndpoint
import android.telecom.CallEndpointException
import android.telecom.Connection
import android.telecom.DisconnectCause
import android.telecom.TelecomManager
import dev.normacore.ncmesh.voice.model.AudioRouteKind
import dev.normacore.ncmesh.voice.service.VoiceCallController
import java.util.concurrent.Executors

/**
 * Self-managed Android Telecom `Connection` representing one live incoming or outgoing ncmesh call.
 * Handles system Answer / Reject / Hold / Hangup events and native audio routing
 * (Earpiece / Speaker / Bluetooth / Wired Headset) across API 26..35.
 */
class NcmeshCallConnection(
    val callId: String,
    val remoteDisplayName: String,
    val roomName: String,
    val isIncoming: Boolean,
) : Connection() {

    private var cachedEndpoints: List<CallEndpoint> = emptyList()
    private val endpointExecutor = Executors.newSingleThreadExecutor()

    init {
        connectionProperties = PROPERTY_SELF_MANAGED
        connectionCapabilities = CAPABILITY_MUTE or CAPABILITY_SUPPORT_HOLD or CAPABILITY_HOLD
        audioModeIsVoip = true
        setCallerDisplayName(remoteDisplayName, TelecomManager.PRESENTATION_ALLOWED)
        setAddress(
            Uri.fromParts("ncmesh-call", callId.ifBlank { "room" }, null),
            TelecomManager.PRESENTATION_ALLOWED,
        )
    }

    override fun onShowIncomingCallUi() {
        VoiceCallController.onTelecomShowIncomingCallUi(callId, remoteDisplayName, roomName)
    }

    override fun onAnswer() {
        setActive()
        VoiceCallController.onTelecomAnswer(callId)
    }

    override fun onAnswer(videoState: Int) {
        onAnswer()
    }

    override fun onReject() {
        VoiceCallController.onTelecomReject(callId, "declined")
        finishWithCause(DisconnectCause.REJECTED)
    }

    override fun onReject(rejectReason: Int) {
        onReject()
    }

    override fun onDisconnect() {
        VoiceCallController.onTelecomDisconnect(this)
        finishWithCause(DisconnectCause.LOCAL)
    }

    override fun onAbort() {
        VoiceCallController.onTelecomDisconnect(this)
        finishWithCause(DisconnectCause.CANCELED)
    }

    override fun onHold() {
        setOnHold()
        VoiceCallController.onTelecomHoldChanged(true)
    }

    override fun onUnhold() {
        setActive()
        VoiceCallController.onTelecomHoldChanged(false)
    }

    @Deprecated("Handled for API 26..33; API 34+ uses onCallEndpointChanged")
    override fun onCallAudioStateChanged(state: CallAudioState?) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE || state == null) return
        val current = routeFromLegacyMask(state.route)
        val avail = buildList {
            if ((state.supportedRouteMask and CallAudioState.ROUTE_EARPIECE) != 0) add(AudioRouteKind.EARPIECE)
            if ((state.supportedRouteMask and CallAudioState.ROUTE_SPEAKER) != 0) add(AudioRouteKind.SPEAKER)
            if ((state.supportedRouteMask and CallAudioState.ROUTE_BLUETOOTH) != 0) add(AudioRouteKind.BLUETOOTH)
            if ((state.supportedRouteMask and CallAudioState.ROUTE_WIRED_HEADSET) != 0) add(AudioRouteKind.WIRED_HEADSET)
        }.ifEmpty { listOf(AudioRouteKind.EARPIECE, AudioRouteKind.SPEAKER) }
        VoiceCallController.onAudioRouteUpdated(current, avail)
    }

    override fun onCallEndpointChanged(callEndpoint: CallEndpoint) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return
        val current = routeFromEndpointType(callEndpoint.endpointType)
        val avail = cachedEndpoints.map { routeFromEndpointType(it.endpointType) }.distinct()
            .ifEmpty { listOf(AudioRouteKind.EARPIECE, AudioRouteKind.SPEAKER) }
        VoiceCallController.onAudioRouteUpdated(current, avail)
    }

    override fun onAvailableCallEndpointsChanged(availableEndpoints: List<CallEndpoint>) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return
        cachedEndpoints = availableEndpoints
        val avail = availableEndpoints.map { routeFromEndpointType(it.endpointType) }.distinct()
            .ifEmpty { listOf(AudioRouteKind.EARPIECE, AudioRouteKind.SPEAKER) }
        val current = currentCallEndpoint?.let { routeFromEndpointType(it.endpointType) }
            ?: avail.first()
        VoiceCallController.onAudioRouteUpdated(current, avail)
    }

    fun selectAudioRoute(target: AudioRouteKind) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val wantedType = when (target) {
                AudioRouteKind.EARPIECE -> CallEndpoint.TYPE_EARPIECE
                AudioRouteKind.SPEAKER -> CallEndpoint.TYPE_SPEAKER
                AudioRouteKind.BLUETOOTH -> CallEndpoint.TYPE_BLUETOOTH
                AudioRouteKind.WIRED_HEADSET -> CallEndpoint.TYPE_WIRED_HEADSET
            }
            val match = cachedEndpoints.firstOrNull { it.endpointType == wantedType } ?: return
            requestCallEndpointChange(
                match,
                endpointExecutor,
                object : OutcomeReceiver<Void, CallEndpointException> {
                    override fun onResult(result: Void?) {}
                    override fun onError(error: CallEndpointException) {}
                },
            )
        } else {
            @Suppress("DEPRECATION")
            val mask = when (target) {
                AudioRouteKind.EARPIECE -> CallAudioState.ROUTE_EARPIECE
                AudioRouteKind.SPEAKER -> CallAudioState.ROUTE_SPEAKER
                AudioRouteKind.BLUETOOTH -> CallAudioState.ROUTE_BLUETOOTH
                AudioRouteKind.WIRED_HEADSET -> CallAudioState.ROUTE_WIRED_HEADSET
            }
            @Suppress("DEPRECATION")
            setAudioRoute(mask)
        }
    }

    fun finishWithCause(causeCode: Int) {
        setDisconnected(DisconnectCause(causeCode))
        destroy()
        endpointExecutor.shutdown()
    }

    private fun routeFromLegacyMask(mask: Int): AudioRouteKind = when (mask) {
        CallAudioState.ROUTE_SPEAKER -> AudioRouteKind.SPEAKER
        CallAudioState.ROUTE_BLUETOOTH -> AudioRouteKind.BLUETOOTH
        CallAudioState.ROUTE_WIRED_HEADSET -> AudioRouteKind.WIRED_HEADSET
        else -> AudioRouteKind.EARPIECE
    }

    private fun routeFromEndpointType(type: Int): AudioRouteKind =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            when (type) {
                CallEndpoint.TYPE_SPEAKER -> AudioRouteKind.SPEAKER
                CallEndpoint.TYPE_BLUETOOTH -> AudioRouteKind.BLUETOOTH
                CallEndpoint.TYPE_WIRED_HEADSET -> AudioRouteKind.WIRED_HEADSET
                else -> AudioRouteKind.EARPIECE
            }
        } else {
            AudioRouteKind.EARPIECE
        }
}
