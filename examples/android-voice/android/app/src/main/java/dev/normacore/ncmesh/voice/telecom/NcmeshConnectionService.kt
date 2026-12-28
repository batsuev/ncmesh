package dev.normacore.ncmesh.voice.telecom

import android.telecom.Connection
import android.telecom.ConnectionRequest
import android.telecom.ConnectionService
import android.telecom.DisconnectCause
import android.telecom.PhoneAccountHandle
import dev.normacore.ncmesh.voice.service.VoiceCallController

/**
 * Android Telecom `ConnectionService` registered in `AndroidManifest.xml`.
 * Creates self-managed `NcmeshCallConnection` instances for both incoming and outgoing calls.
 */
class NcmeshConnectionService : ConnectionService() {

    override fun onCreateIncomingConnection(
        connectionManagerPhoneAccount: PhoneAccountHandle?,
        request: ConnectionRequest?,
    ): Connection {
        val extras = request?.extras
        val callId = extras?.getString(NcmeshPhoneAccountManager.EXTRA_CALL_ID).orEmpty()
        val callerName = extras?.getString(NcmeshPhoneAccountManager.EXTRA_CALLER_NAME)
            ?.ifBlank { "ncmesh Caller" } ?: "ncmesh Caller"
        val roomName = extras?.getString(NcmeshPhoneAccountManager.EXTRA_ROOM_NAME)
            ?.ifBlank { "ncmesh Voice Call" } ?: "ncmesh Voice Call"

        val conn = NcmeshCallConnection(
            callId = callId,
            remoteDisplayName = callerName,
            roomName = roomName,
            isIncoming = true,
        )
        conn.setRinging()
        VoiceCallController.attachTelecomConnection(conn)
        return conn
    }

    override fun onCreateIncomingConnectionFailed(
        connectionManagerPhoneAccount: PhoneAccountHandle?,
        request: ConnectionRequest?,
    ) {
        val callId = request?.extras?.getString(NcmeshPhoneAccountManager.EXTRA_CALL_ID).orEmpty()
        VoiceCallController.onTelecomIncomingFailed(callId)
    }

    override fun onCreateOutgoingConnection(
        connectionManagerPhoneAccount: PhoneAccountHandle?,
        request: ConnectionRequest?,
    ): Connection {
        val extras = request?.extras
        val displayName = extras?.getString(NcmeshPhoneAccountManager.EXTRA_CALLER_NAME)
            ?.ifBlank { "Voice Room" } ?: "Voice Room"
        val mode = extras?.getString(NcmeshPhoneAccountManager.EXTRA_OUTGOING_MODE).orEmpty()
        val payload = extras?.getString(NcmeshPhoneAccountManager.EXTRA_OUTGOING_PAYLOAD).orEmpty()

        val conn = NcmeshCallConnection(
            callId = "outgoing-${System.currentTimeMillis()}",
            remoteDisplayName = displayName,
            roomName = displayName,
            isIncoming = false,
        )
        conn.setDialing()
        VoiceCallController.attachTelecomConnection(conn)
        VoiceCallController.executeOutgoingCallFromTelecom(conn, mode, payload, displayName)
        return conn
    }

    override fun onCreateOutgoingConnectionFailed(
        connectionManagerPhoneAccount: PhoneAccountHandle?,
        request: ConnectionRequest?,
    ) {
        val extras = request?.extras
        val displayName = extras?.getString(NcmeshPhoneAccountManager.EXTRA_CALLER_NAME)
            ?.ifBlank { "Voice Room" } ?: "Voice Room"
        val mode = extras?.getString(NcmeshPhoneAccountManager.EXTRA_OUTGOING_MODE).orEmpty()
        val payload = extras?.getString(NcmeshPhoneAccountManager.EXTRA_OUTGOING_PAYLOAD).orEmpty()
        VoiceCallController.onTelecomOutgoingFailed(mode, payload, displayName)
    }
}
