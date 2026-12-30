package dev.normacore.ncmesh.voice.telecom

import android.annotation.SuppressLint
import android.content.ComponentName
import android.content.Context
import android.net.Uri
import android.os.Bundle
import android.telecom.PhoneAccount
import android.telecom.PhoneAccountHandle
import android.telecom.TelecomManager
import dev.normacore.ncmesh.voice.R
import dev.normacore.ncmesh.voice.VoiceAppSettings

/**
 * Registers and drives the self-managed Android Telecom `PhoneAccount` (`CAPABILITY_SELF_MANAGED`)
 * so incoming and outgoing ncmesh calls integrate with Android's native Phone API, audio routing,
 * Bluetooth headsets, and system call management.
 */
class NcmeshPhoneAccountManager(
    private val context: Context,
    private val settings: VoiceAppSettings = VoiceAppSettings.Standard,
) {
    private val telecomManager: TelecomManager? =
        context.getSystemService(TelecomManager::class.java)

    val phoneAccountHandle: PhoneAccountHandle = PhoneAccountHandle(
        ComponentName(context, NcmeshConnectionService::class.java),
        settings.telecom.phoneAccountId,
    )

    fun registerPhoneAccount(): Boolean {
        val tm = telecomManager ?: return false
        return runCatching {
            val account = PhoneAccount.builder(
                phoneAccountHandle,
                context.getString(R.string.phone_account_label),
            )
                .setCapabilities(PhoneAccount.CAPABILITY_SELF_MANAGED)
                .addSupportedUriScheme(settings.telecom.callUriScheme)
                .setShortDescription("Post-quantum encrypted ncmesh voice calls")
                .build()
            tm.registerPhoneAccount(account)
            true
        }.getOrDefault(false)
    }

    fun reportIncomingCall(callId: String, callerName: String, roomName: String): Boolean {
        val tm = telecomManager ?: return false
        registerPhoneAccount()
        return runCatching {
            val extras = Bundle().apply {
                putString(EXTRA_CALL_ID, callId)
                putString(EXTRA_CALLER_NAME, callerName)
                putString(EXTRA_ROOM_NAME, roomName)
                putParcelable(
                    TelecomManager.EXTRA_INCOMING_CALL_ADDRESS,
                    Uri.fromParts(settings.telecom.callUriScheme, callId, null),
                )
            }
            tm.addNewIncomingCall(phoneAccountHandle, extras)
            true
        }.getOrDefault(false)
    }

    @SuppressLint("MissingPermission")
    fun placeOutgoingCall(displayName: String, mode: String, payload: String): Boolean {
        val tm = telecomManager ?: return false
        registerPhoneAccount()
        return runCatching {
            if (!tm.isOutgoingCallPermitted(phoneAccountHandle)) {
                return false
            }
            val outgoingExtras = Bundle().apply {
                putString(EXTRA_CALLER_NAME, displayName)
                putString(EXTRA_OUTGOING_MODE, mode)
                putString(EXTRA_OUTGOING_PAYLOAD, payload)
            }
            val bundle = Bundle().apply {
                putParcelable(TelecomManager.EXTRA_PHONE_ACCOUNT_HANDLE, phoneAccountHandle)
                putBundle(TelecomManager.EXTRA_OUTGOING_CALL_EXTRAS, outgoingExtras)
            }
            val uri = Uri.fromParts(
                settings.telecom.callUriScheme,
                displayName.ifBlank { "ncmesh" },
                null,
            )
            tm.placeCall(uri, bundle)
            true
        }.getOrDefault(false)
    }

    companion object {
        const val EXTRA_CALL_ID = "ncmesh_call_id"
        const val EXTRA_CALLER_NAME = "ncmesh_caller_name"
        const val EXTRA_ROOM_NAME = "ncmesh_room_name"
        const val EXTRA_OUTGOING_MODE = "ncmesh_outgoing_mode"
        const val EXTRA_OUTGOING_PAYLOAD = "ncmesh_outgoing_payload"
    }
}
