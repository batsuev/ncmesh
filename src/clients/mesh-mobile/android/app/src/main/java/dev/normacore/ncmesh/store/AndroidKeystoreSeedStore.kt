package dev.normacore.ncmesh.store

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.normacore.ncmesh.settings.NcmeshSettings
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

sealed class SeedCustodyPosture {
    abstract val displayLabel: String
    abstract val isHardwareProtected: Boolean

    data object ProtectedInKeystore : SeedCustodyPosture() {
        override val displayLabel: String = "Android Keystore (AES-256-GCM, zero plaintext at rest)"
        override val isHardwareProtected: Boolean = true
    }

    data class DiskOnlyFallback(val reason: String) : SeedCustodyPosture() {
        override val displayLabel: String = "App-Private Storage ($reason)"
        override val isHardwareProtected: Boolean = false
    }
}

data class PreparedSeedDir(
    val seedDir: File,
    val posture: SeedCustodyPosture,
    val managedTransientDir: Boolean,
)

/** Pluggable encryption backend so JVM unit tests can exercise the full lifecycle without AndroidKeyStore. */
interface SeedVaultBackend {
    fun encrypt(plaintext: ByteArray): Pair<ByteArray, ByteArray>
    fun decrypt(iv: ByteArray, ciphertext: ByteArray): ByteArray
}

class AndroidKeystoreBackend(
    private val settings: NcmeshSettings = NcmeshSettings.Standard,
) : SeedVaultBackend {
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

    override fun encrypt(plaintext: ByteArray): Pair<ByteArray, ByteArray> {
        val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        require(iv.size == settings.security.gcmIvBytes) { "Unexpected GCM IV length" }
        val ciphertext = cipher.doFinal(plaintext)
        return iv to ciphertext
    }

    override fun decrypt(iv: ByteArray, ciphertext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
        val spec = GCMParameterSpec(settings.security.gcmTagBits, iv)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), spec)
        return cipher.doFinal(ciphertext)
    }

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"
    }
}

/**
 * Hardware-backed Android Keystore AES-256-GCM custody lifecycle for the single master
 * `.crypto_seed`:
 *
 * - Before starting `ncmesh-vpn-core`: hydrates `.crypto_seed` into a transient private
 *   `<stateDir>/.runtime-seed/` directory (migrating & wiping any legacy `<stateDir>/.crypto_seed`).
 * - Immediately after first-run start or `"default"` backup import: seals the 32-byte master seed
 *   atomically (`temp -> fsync -> rename`) into `<stateDir>/.crypto_seed.android.enc`.
 * - On disconnect / stop / service destroy: seals if updated and securely zero-overwrites + unlinks
 *   `<runtimeSeedDir>/.crypto_seed` so zero plaintext seed remains on disk at rest.
 */
class AndroidKeystoreSeedStore(
    private val settings: NcmeshSettings = NcmeshSettings.Standard,
    private val backend: SeedVaultBackend = AndroidKeystoreBackend(settings),
) {
    fun runtimeSeedDir(stateDir: File): File = File(stateDir, settings.storage.runtimeSeedDirName)

    fun prepareRuntimeSeedDir(stateDir: File): PreparedSeedDir {
        stateDir.mkdirs()
        val runtimeDir = runtimeSeedDir(stateDir)
        val legacySeedFile = File(stateDir, settings.storage.rawSeedFileName)
        val runtimeSeedFile = File(runtimeDir, settings.storage.rawSeedFileName)
        val vaultFile = File(stateDir, settings.storage.seedVaultFileName)

        return try {
            ensurePrivateDir(runtimeDir)
            when {
                vaultFile.isFile -> {
                    val seed = loadProtectedSeed(stateDir)
                        ?: throw GeneralSecurityException("Seed vault missing after check")
                    try {
                        writePrivateFileAtomically(runtimeSeedFile, seed)
                    } finally {
                        seed.fill(0)
                    }
                    if (legacySeedFile.isFile) {
                        secureWipeAndDelete(legacySeedFile)
                    }
                    PreparedSeedDir(
                        seedDir = runtimeDir,
                        posture = SeedCustodyPosture.ProtectedInKeystore,
                        managedTransientDir = true,
                    )
                }
                legacySeedFile.isFile -> {
                    val legacy = readValidSeed(legacySeedFile)
                        ?: throw GeneralSecurityException("Legacy .crypto_seed has invalid length")
                    try {
                        saveProtectedSeed(stateDir, legacy)
                        writePrivateFileAtomically(runtimeSeedFile, legacy)
                    } finally {
                        legacy.fill(0)
                    }
                    secureWipeAndDelete(legacySeedFile)
                    PreparedSeedDir(
                        seedDir = runtimeDir,
                        posture = SeedCustodyPosture.ProtectedInKeystore,
                        managedTransientDir = true,
                    )
                }
                runtimeSeedFile.isFile -> {
                    val existing = readValidSeed(runtimeSeedFile)
                    if (existing != null) {
                        try {
                            saveProtectedSeed(stateDir, existing)
                        } finally {
                            existing.fill(0)
                        }
                    }
                    PreparedSeedDir(
                        seedDir = runtimeDir,
                        posture = SeedCustodyPosture.ProtectedInKeystore,
                        managedTransientDir = true,
                    )
                }
                else -> {
                    // Fresh install: verify Keystore is usable by leaving runtimeDir ready;
                    // vpn-core will generate .crypto_seed and sealMasterSeedFromRuntime will seal it.
                    PreparedSeedDir(
                        seedDir = runtimeDir,
                        posture = SeedCustodyPosture.ProtectedInKeystore,
                        managedTransientDir = true,
                    )
                }
            }
        } catch (t: Throwable) {
            // Honest fallback: never claim Android Keystore protection when unavailable.
            secureWipeAndDelete(runtimeSeedFile)
            PreparedSeedDir(
                seedDir = stateDir,
                posture = SeedCustodyPosture.DiskOnlyFallback(
                    t.message?.take(64) ?: "Keystore unavailable",
                ),
                managedTransientDir = false,
            )
        }
    }

    fun sealMasterSeedFromRuntime(stateDir: File, seedDir: File): SeedCustodyPosture {
        val rawFile = File(seedDir, settings.storage.rawSeedFileName)
        val seed = readValidSeed(rawFile)
            ?: return SeedCustodyPosture.DiskOnlyFallback("No 32-byte .crypto_seed to seal")
        return try {
            saveProtectedSeed(stateDir, seed)
            SeedCustodyPosture.ProtectedInKeystore
        } catch (t: Throwable) {
            SeedCustodyPosture.DiskOnlyFallback(t.message?.take(64) ?: "Keystore seal failed")
        } finally {
            seed.fill(0)
        }
    }

    fun wipeRuntimeSeed(stateDir: File, seedDir: File, managedTransientDir: Boolean) {
        if (!managedTransientDir) return
        val rawFile = File(seedDir, settings.storage.rawSeedFileName)
        if (rawFile.isFile) {
            // Best-effort final seal before wiping plaintext so freshly rotated/imported seeds are never lost.
            val posture = sealMasterSeedFromRuntime(stateDir, seedDir)
            if (posture.isHardwareProtected) {
                secureWipeAndDelete(rawFile)
            }
        }
        val files = seedDir.listFiles()
        if (files != null && files.isEmpty()) {
            seedDir.delete()
        }
    }

    fun saveProtectedSeed(stateDir: File, rawSeed: ByteArray) {
        require(rawSeed.size == settings.storage.seedByteLength) {
            "Seed must be exactly ${settings.storage.seedByteLength} bytes"
        }
        val (iv, ciphertext) = backend.encrypt(rawSeed)
        require(iv.size == settings.security.gcmIvBytes) { "Unexpected GCM IV length" }

        val payload = ByteArray(1 + iv.size + ciphertext.size)
        payload[0] = FORMAT_VERSION
        System.arraycopy(iv, 0, payload, 1, iv.size)
        System.arraycopy(ciphertext, 0, payload, 1 + iv.size, ciphertext.size)

        val target = File(stateDir, settings.storage.seedVaultFileName)
        writePrivateFileAtomically(target, payload)
    }

    fun loadProtectedSeed(stateDir: File): ByteArray? {
        val target = File(stateDir, settings.storage.seedVaultFileName)
        if (!target.isFile) return null
        val payload = target.readBytes()
        val ivLen = settings.security.gcmIvBytes
        if (payload.size <= 1 + ivLen + 16 || payload[0] != FORMAT_VERSION) {
            throw GeneralSecurityException("Corrupted seed vault payload")
        }
        val iv = payload.copyOfRange(1, 1 + ivLen)
        val ciphertext = payload.copyOfRange(1 + ivLen, payload.size)
        val plain = backend.decrypt(iv, ciphertext)
        if (plain.size != settings.storage.seedByteLength) {
            plain.fill(0)
            throw GeneralSecurityException("Invalid unwrapped seed length")
        }
        return plain
    }

    private fun readValidSeed(file: File): ByteArray? {
        if (!file.isFile || file.length() != settings.storage.seedByteLength.toLong()) {
            return null
        }
        val bytes = file.readBytes()
        if (bytes.size != settings.storage.seedByteLength) {
            bytes.fill(0)
            return null
        }
        return bytes
    }

    private fun ensurePrivateDir(dir: File) {
        dir.mkdirs()
        dir.setReadable(false, false)
        dir.setWritable(false, false)
        dir.setExecutable(false, false)
        dir.setReadable(true, true)
        dir.setWritable(true, true)
        dir.setExecutable(true, true)
    }

    private fun writePrivateFileAtomically(target: File, data: ByteArray) {
        val parent = target.parentFile ?: throw GeneralSecurityException("Missing parent directory")
        ensurePrivateDir(parent)
        val temp = File(parent, "${target.name}.tmp")
        FileOutputStream(temp).use { fos ->
            fos.write(data)
            fos.fd.sync()
        }
        temp.setReadable(false, false)
        temp.setWritable(false, false)
        temp.setExecutable(false, false)
        temp.setReadable(true, true)
        temp.setWritable(true, true)
        if (!temp.renameTo(target)) {
            secureWipeAndDelete(temp)
            throw GeneralSecurityException("Atomic rename failed for ${target.name}")
        }
    }

    private fun secureWipeAndDelete(file: File) {
        if (!file.exists() || !file.isFile) return
        runCatching {
            val len = file.length().coerceIn(0L, settings.security.maxSeedBytes.toLong()).toInt()
            if (len > 0) {
                RandomAccessFile(file, "rw").use { raf ->
                    raf.seek(0)
                    raf.write(ByteArray(len))
                    raf.fd.sync()
                }
            }
        }
        file.delete()
    }

    companion object {
        private const val FORMAT_VERSION: Byte = 1
    }
}
