package dev.normacore.ncmesh.voice.service

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Person
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.media.AudioAttributes
import android.media.Ringtone
import android.media.RingtoneManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import dev.normacore.ncmesh.voice.IncomingCallActivity
import dev.normacore.ncmesh.voice.MainActivity
import dev.normacore.ncmesh.voice.R
import dev.normacore.ncmesh.voice.VoiceAppSettings
import dev.normacore.ncmesh.voice.model.AudioRouteKind

/**
 * Foreground service hosting the live ncmesh voice engine, CallStyle notifications
 * (incoming full-screen + ongoing call), native ringtone/vibration, and ear proximity lock.
 */
class VoiceCallService : Service() {

    private val settings = VoiceAppSettings.Standard
    private var ringtone: Ringtone? = null
    private var proximityWakeLock: PowerManager.WakeLock? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannels()
        VoiceCallController.init(applicationContext)
        VoiceCallController.bindService(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START_STANDBY -> {
                promoteStandbyNotification()
                VoiceCallController.ensureEngineStarted()
            }
            ACTION_STOP_ALL -> {
                stopRingingEffects()
                releaseProximityLock()
                VoiceCallController.shutdownEngine()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            ACTION_ANSWER_FROM_NOTIFICATION -> {
                val callId = intent.getStringExtra(EXTRA_CALL_ID).orEmpty()
                VoiceCallController.answerIncomingCall(callId)
            }
            ACTION_DECLINE_FROM_NOTIFICATION -> {
                val callId = intent.getStringExtra(EXTRA_CALL_ID).orEmpty()
                VoiceCallController.declineIncomingCall(callId, "declined")
            }
            ACTION_HANGUP_FROM_NOTIFICATION -> {
                VoiceCallController.hangupCall()
            }
            else -> {
                promoteStandbyNotification()
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        stopRingingEffects()
        releaseProximityLock()
        VoiceCallController.unbindService(this)
        super.onDestroy()
    }

    fun promoteStandbyNotification() {
        stopRingingEffects()
        releaseProximityLock()
        cancelNotification(settings.telecom.incomingCallNotificationId)

        val openIntent = PendingIntent.getActivity(
            this,
            10,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this,
            11,
            Intent(this, VoiceCallService::class.java).setAction(ACTION_STOP_ALL),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val notification = Notification.Builder(this, settings.telecom.standbyChannelId)
            .setSmallIcon(R.drawable.ic_stat_call)
            .setContentTitle("ncmesh Voice Ready")
            .setContentText("Listening for encrypted calls on ncmesh")
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(null, "Go Offline", stopIntent).build(),
            )
            .build()

        startForegroundCompat(
            settings.telecom.standbyNotificationId,
            notification,
            includeMicrophone = false,
        )
    }

    fun showIncomingCallNotification(callId: String, callerName: String, roomName: String) {
        startRingingEffects()
        val fullScreenIntent = PendingIntent.getActivity(
            this,
            20,
            IncomingCallActivity.createIntent(this, callId, callerName, roomName),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val answerIntent = PendingIntent.getService(
            this,
            21,
            Intent(this, VoiceCallService::class.java)
                .setAction(ACTION_ANSWER_FROM_NOTIFICATION)
                .putExtra(EXTRA_CALL_ID, callId),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val declineIntent = PendingIntent.getService(
            this,
            22,
            Intent(this, VoiceCallService::class.java)
                .setAction(ACTION_DECLINE_FROM_NOTIFICATION)
                .putExtra(EXTRA_CALL_ID, callId),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val builder = Notification.Builder(this, settings.telecom.incomingCallChannelId)
            .setSmallIcon(R.drawable.ic_stat_call)
            .setContentTitle(callerName)
            .setContentText("Encrypted ncmesh voice call · $roomName")
            .setCategory(Notification.CATEGORY_CALL)
            .setOngoing(true)
            .setFullScreenIntent(fullScreenIntent, true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val caller = Person.Builder().setName(callerName).setImportant(true).build()
            builder.setStyle(
                Notification.CallStyle.forIncomingCall(caller, declineIntent, answerIntent),
            )
        } else {
            builder.addAction(Notification.Action.Builder(null, "Decline", declineIntent).build())
            builder.addAction(Notification.Action.Builder(null, "Answer", answerIntent).build())
        }

        val nm = getSystemService(NotificationManager::class.java)
        nm?.notify(settings.telecom.incomingCallNotificationId, builder.build())

        runCatching {
            startActivity(IncomingCallActivity.createIntent(this, callId, callerName, roomName))
        }
    }

    fun promoteOngoingCallNotification(roomName: String, route: AudioRouteKind) {
        stopRingingEffects()
        cancelNotification(settings.telecom.incomingCallNotificationId)
        updateProximityLock(route == AudioRouteKind.EARPIECE)

        val openIntent = PendingIntent.getActivity(
            this,
            30,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val hangupIntent = PendingIntent.getService(
            this,
            31,
            Intent(this, VoiceCallService::class.java).setAction(ACTION_HANGUP_FROM_NOTIFICATION),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val builder = Notification.Builder(this, settings.telecom.ongoingCallChannelId)
            .setSmallIcon(R.drawable.ic_stat_call)
            .setContentTitle(roomName.ifBlank { "ncmesh Voice Call" })
            .setContentText("Encrypted call active · ${route.label}")
            .setCategory(Notification.CATEGORY_CALL)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setUsesChronometer(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val peer = Person.Builder().setName(roomName.ifBlank { "ncmesh Call" }).setImportant(true).build()
            builder.setStyle(Notification.CallStyle.forOngoingCall(peer, hangupIntent))
        } else {
            builder.addAction(Notification.Action.Builder(null, "Hang Up", hangupIntent).build())
        }

        startForegroundCompat(
            settings.telecom.standbyNotificationId,
            builder.build(),
            includeMicrophone = true,
        )
    }

    fun dismissIncomingCallUi() {
        stopRingingEffects()
        cancelNotification(settings.telecom.incomingCallNotificationId)
    }

    fun updateAudioRouteEffects(inActiveCall: Boolean, route: AudioRouteKind) {
        updateProximityLock(inActiveCall && route == AudioRouteKind.EARPIECE)
    }

    private fun startForegroundCompat(id: Int, notification: Notification, includeMicrophone: Boolean) {
        val hasMic = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.RECORD_AUDIO,
        ) == PackageManager.PERMISSION_GRANTED

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val preferredType = when {
                includeMicrophone && hasMic ->
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_PHONE_CALL or
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE
                includeMicrophone ->
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_PHONE_CALL
                else ->
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING
            }
            val started = runCatching {
                ServiceCompat.startForeground(this, id, notification, preferredType)
                true
            }.getOrDefault(false)
            if (!started) {
                runCatching {
                    ServiceCompat.startForeground(
                        this,
                        id,
                        notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING,
                    )
                }
            }
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val type = if (includeMicrophone && hasMic) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE
            } else {
                0
            }
            runCatching {
                ServiceCompat.startForeground(this, id, notification, type)
            }.onFailure {
                runCatching { startForeground(id, notification) }
            }
        } else {
            runCatching { startForeground(id, notification) }
        }
    }

    private fun startRingingEffects() {
        runCatching {
            if (ringtone == null) {
                val uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
                ringtone = RingtoneManager.getRingtone(this, uri)?.apply {
                    audioAttributes = AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                        .build()
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        isLooping = true
                    }
                }
            }
            if (ringtone?.isPlaying == false) {
                ringtone?.play()
            }
        }
        runCatching {
            val pattern = longArrayOf(0, 600, 1000)
            val vib = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                getSystemService(VibratorManager::class.java)?.defaultVibrator
            } else {
                @Suppress("DEPRECATION")
                getSystemService(Vibrator::class.java)
            }
            vib?.vibrate(VibrationEffect.createWaveform(pattern, 0))
        }
    }

    private fun stopRingingEffects() {
        runCatching { ringtone?.stop() }
        ringtone = null
        runCatching {
            val vib = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                getSystemService(VibratorManager::class.java)?.defaultVibrator
            } else {
                @Suppress("DEPRECATION")
                getSystemService(Vibrator::class.java)
            }
            vib?.cancel()
        }
    }

    private fun updateProximityLock(enable: Boolean) {
        if (enable) {
            if (proximityWakeLock == null) {
                val pm = getSystemService(PowerManager::class.java)
                if (pm != null && pm.isWakeLockLevelSupported(PowerManager.PROXIMITY_SCREEN_OFF_WAKE_LOCK)) {
                    proximityWakeLock = pm.newWakeLock(
                        PowerManager.PROXIMITY_SCREEN_OFF_WAKE_LOCK,
                        "ncmesh:voice-proximity",
                    )
                }
            }
            if (proximityWakeLock?.isHeld == false) {
                runCatching { proximityWakeLock?.acquire(2 * 60 * 60 * 1000L) }
            }
        } else {
            releaseProximityLock()
        }
    }

    private fun releaseProximityLock() {
        runCatching {
            if (proximityWakeLock?.isHeld == true) {
                proximityWakeLock?.release()
            }
        }
        proximityWakeLock = null
    }

    private fun cancelNotification(id: Int) {
        getSystemService(NotificationManager::class.java)?.cancel(id)
    }

    private fun ensureNotificationChannels() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.createNotificationChannel(
            NotificationChannel(
                settings.telecom.standbyChannelId,
                "Call Availability",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Keeps ncmesh listening for direct incoming voice calls"
            },
        )
        nm.createNotificationChannel(
            NotificationChannel(
                settings.telecom.ongoingCallChannelId,
                "Active Voice Calls",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Ongoing encrypted ncmesh voice call controls"
            },
        )
        nm.createNotificationChannel(
            NotificationChannel(
                settings.telecom.incomingCallChannelId,
                "Incoming Voice Calls",
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                description = "Full-screen ringing notifications for incoming ncmesh calls"
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            },
        )
    }

    companion object {
        const val ACTION_START_STANDBY = "dev.normacore.ncmesh.voice.START_STANDBY"
        const val ACTION_STOP_ALL = "dev.normacore.ncmesh.voice.STOP_ALL"
        const val ACTION_ANSWER_FROM_NOTIFICATION = "dev.normacore.ncmesh.voice.ANSWER"
        const val ACTION_DECLINE_FROM_NOTIFICATION = "dev.normacore.ncmesh.voice.DECLINE"
        const val ACTION_HANGUP_FROM_NOTIFICATION = "dev.normacore.ncmesh.voice.HANGUP"
        const val EXTRA_CALL_ID = "call_id"

        fun startStandby(context: Context) {
            val intent = Intent(context, VoiceCallService::class.java).setAction(ACTION_START_STANDBY)
            context.startForegroundService(intent)
        }

        fun stopAll(context: Context) {
            val intent = Intent(context, VoiceCallService::class.java).setAction(ACTION_STOP_ALL)
            context.startService(intent)
        }
    }
}
