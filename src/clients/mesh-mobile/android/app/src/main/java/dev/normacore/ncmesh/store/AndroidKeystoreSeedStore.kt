package dev.normacore.ncmesh.store

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.normacore.ncmesh.settings.NcmeshSettings
import java.io.File
import java.io.FileOutputStream
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed Android Keystore AES-256-GCM vault for protecting an encrypted mirror of
 * the node's cryptographic seed in app-private storage (atomic temp -> fsync -> rename).
 */
class AndroidKeystoreSeedStore(
    private val settings: NcmeshSettings = NcmeshSettings.Standard,
) {
    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = keyStore.getKey(settings.storage.keystoreAlias, null) as? SecretKey
        if (existing != null) return existing

        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            settings.storage.keystoreAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }

    fun saveProtectedSeed(stateDir: File, rawSeed: ByteArray) {
        require(rawSeed.isNotEmpty() && rawSeed.size <= settings.security.maxSeedBytes) {
            "Invalid seed byte length"
        }
        val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        require(iv.size == settings.security.gcmIvBytes) { "Unexpected GCM IV length" }
        val ciphertext = cipher.doFinal(rawSeed)

        val payload = ByteArray(1 + iv.size + ciphertext.size)
        payload[0] = FORMAT_VERSION
        System.arraycopy(iv, 0, payload, 1, iv.size)
        System.arraycopy(ciphertext, 0, payload, 1 + iv.size, ciphertext.size)

        val target = File(stateDir, settings.storage.seedVaultFileName)
        val temp = File(stateDir, "${settings.storage.seedVaultFileName}.tmp")
        FileOutputStream(temp).use { fos ->
            fos.write(payload)
            fos.fd.sync()
        }
        if (!temp.renameTo(target)) {
            temp.delete()
            throw GeneralSecurityException("Atomic rename failed for seed vault")
        }
    }

    fun loadProtectedSeed(stateDir: File): ByteArray? {
        val target = File(stateDir, settings.storage.seedVaultFileName)
        if (!target.exists()) return null
        val payload = target.readBytes()
        val ivLen = settings.security.gcmIvBytes
        if (payload.size <= 1 + ivLen + 16 || payload[0] != FORMAT_VERSION) {
            throw GeneralSecurityException("Corrupted seed vault payload")
        }
        val iv = payload.copyOfRange(1, 1 + ivLen)
        val ciphertext = payload.copyOfRange(1 + ivLen, payload.size)

        val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
        val spec = GCMParameterSpec(settings.security.gcmTagBits, iv)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), spec)
        return cipher.doFinal(ciphertext)
    }

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val FORMAT_VERSION: Byte = 1
    }
}
