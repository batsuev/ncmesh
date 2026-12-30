package dev.normacore.ncmesh.voice.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.normacore.ncmesh.voice.VoiceAppSettings
import java.io.File
import java.io.RandomAccessFile
import java.security.KeyStore
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class PreparedVoiceSeed(
    val seedDir: File,
    val custodyLabel: String,
    val managedTransient: Boolean,
)

/**
 * Hardware/TEE Android Keystore AES-256-GCM custody for the node's 32-byte root seed.
 * Hydrates `.crypto_seed` into a private transient `.runtime-seed/` while running and
 * zero-overwrites + deletes it on shutdown so no plaintext seed rests on disk.
 */
class VoiceKeystoreSeedStore(
    private val settings: VoiceAppSettings = VoiceAppSettings.Standard,
) {
    fun prepareRuntimeSeedDir(stateDir: File): PreparedVoiceSeed {
        stateDir.mkdirs()
        val runtimeDir = File(stateDir, settings.storage.runtimeSeedDirName)
        val runtimeFile = File(runtimeDir, settings.storage.rawSeedFileName)
        val wrappedFile = File(stateDir, settings.storage.wrappedSeedFileName)
        val legacyFile = File(stateDir, settings.storage.rawSeedFileName)

        return try {
            val key = getOrCreateKey()
            runtimeDir.mkdirs()
            runtimeDir.setReadable(false, false)
            runtimeDir.setWritable(false, false)
            runtimeDir.setExecutable(false, false)
            runtimeDir.setReadable(true, true)
            runtimeDir.setWritable(true, true)
            runtimeDir.setExecutable(true, true)

            if (wrappedFile.isFile) {
                val plain = unwrap(key, wrappedFile.readBytes())
                try {
                    if (plain.size != settings.storage.seedByteLength) {
                        error("invalid sealed seed length")
                    }
                    writeAtomicPrivate(runtimeFile, plain)
                    if (legacyFile.isFile) secureWipeAndDelete(legacyFile)
                } finally {
                    Arrays.fill(plain, 0)
                }
            } else if (legacyFile.isFile && legacyFile.length() == settings.storage.seedByteLength.toLong()) {
                val legacy = legacyFile.readBytes()
                try {
                    writeAtomicPrivate(wrappedFile, wrap(key, legacy))
                    writeAtomicPrivate(runtimeFile, legacy)
                    secureWipeAndDelete(legacyFile)
                } finally {
                    Arrays.fill(legacy, 0)
                }
            }

            PreparedVoiceSeed(
                seedDir = runtimeDir,
                custodyLabel = "Android Keystore AES-256-GCM (zero plaintext at rest)",
                managedTransient = true,
            )
        } catch (t: Throwable) {
            secureWipeAndDelete(runtimeFile)
            PreparedVoiceSeed(
                seedDir = stateDir,
                custodyLabel = "App Private Storage (${t.message?.take(48) ?: "Keystore unavailable"})",
                managedTransient = false,
            )
        }
    }

    fun sealFromRuntime(stateDir: File, runtimeSeedDir: File): String {
        val rawFile = File(runtimeSeedDir, settings.storage.rawSeedFileName)
        val wrappedFile = File(stateDir, settings.storage.wrappedSeedFileName)
        if (!rawFile.isFile || rawFile.length() != settings.storage.seedByteLength.toLong()) {
            return "App Private Storage (pending seed)"
        }
        return try {
            val key = getOrCreateKey()
            val plain = rawFile.readBytes()
            try {
                writeAtomicPrivate(wrappedFile, wrap(key, plain))
            } finally {
                Arrays.fill(plain, 0)
            }
            "Android Keystore AES-256-GCM (zero plaintext at rest)"
        } catch (t: Throwable) {
            "App Private Storage (${t.message?.take(48) ?: "seal failed"})"
        }
    }

    fun wipeRuntimeSeed(stateDir: File, prepared: PreparedVoiceSeed) {
        if (!prepared.managedTransient) return
        val rawFile = File(prepared.seedDir, settings.storage.rawSeedFileName)
        if (rawFile.isFile) {
            val label = sealFromRuntime(stateDir, prepared.seedDir)
            if (label.startsWith("Android Keystore")) {
                secureWipeAndDelete(rawFile)
            }
        }
        if (prepared.seedDir.listFiles()?.isEmpty() == true) {
            prepared.seedDir.delete()
        }
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore")
        ks.load(null)
        val existing = ks.getKey(settings.storage.keystoreAlias, null) as? SecretKey
        if (existing != null) return existing
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            settings.storage.keystoreAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        gen.init(spec)
        return gen.generateKey()
    }

    private fun wrap(key: SecretKey, plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val ct = cipher.doFinal(plain)
        return ByteArray(1 + iv.size + ct.size).apply {
            this[0] = iv.size.toByte()
            System.arraycopy(iv, 0, this, 1, iv.size)
            System.arraycopy(ct, 0, this, 1 + iv.size, ct.size)
        }
    }

    private fun unwrap(key: SecretKey, blob: ByteArray): ByteArray {
        require(blob.size > 16) { "corrupt sealed seed blob" }
        val ivLen = blob[0].toInt() and 0xff
        require(ivLen in 12..16 && blob.size > 1 + ivLen + 16) { "invalid GCM IV length" }
        val iv = blob.copyOfRange(1, 1 + ivLen)
        val ct = blob.copyOfRange(1 + ivLen, blob.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        return cipher.doFinal(ct)
    }

    private fun writeAtomicPrivate(target: File, data: ByteArray) {
        val tmp = File(target.parentFile, ".${target.name}.tmp")
        tmp.writeBytes(data)
        tmp.setReadable(false, false)
        tmp.setWritable(false, false)
        tmp.setReadable(true, true)
        tmp.setWritable(true, true)
        if (!tmp.renameTo(target)) {
            target.writeBytes(data)
            secureWipeAndDelete(tmp)
        }
    }

    private fun secureWipeAndDelete(file: File) {
        if (!file.exists()) return
        runCatching {
            val len = file.length().coerceIn(0L, 4096L).toInt()
            if (len > 0) {
                RandomAccessFile(file, "rws").use { raf ->
                    raf.seek(0)
                    raf.write(ByteArray(len))
                }
            }
        }
        file.delete()
    }
}
