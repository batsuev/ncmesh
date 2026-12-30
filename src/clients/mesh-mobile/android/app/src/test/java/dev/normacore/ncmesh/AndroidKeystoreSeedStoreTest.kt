package dev.normacore.ncmesh

import dev.normacore.ncmesh.settings.NcmeshSettings
import dev.normacore.ncmesh.store.AndroidKeystoreSeedStore
import dev.normacore.ncmesh.store.SeedCustodyPosture
import dev.normacore.ncmesh.store.SeedVaultBackend
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

class AndroidKeystoreSeedStoreTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    /** Real AES-256-GCM in-memory backend exercising the full wrap/unwrap/tamper path on JVM. */
    private class InMemoryAesGcmBackend : SeedVaultBackend {
        private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        private val rng = SecureRandom()

        override fun encrypt(plaintext: ByteArray): Pair<ByteArray, ByteArray> {
            val iv = ByteArray(12).also { rng.nextBytes(it) }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
            return iv to cipher.doFinal(plaintext)
        }

        override fun decrypt(iv: ByteArray, ciphertext: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            return cipher.doFinal(ciphertext)
        }
    }

    private class FailingBackend : SeedVaultBackend {
        override fun encrypt(plaintext: ByteArray): Pair<ByteArray, ByteArray> =
            throw GeneralSecurityException("TEE unavailable")

        override fun decrypt(iv: ByteArray, ciphertext: ByteArray): ByteArray =
            throw GeneralSecurityException("TEE unavailable")
    }

    @Test
    fun firstRunSealWipeAtRestAndRehydrateExactSeed() {
        val stateDir = tempFolder.newFolder("android-fresh")
        val settings = NcmeshSettings.Standard
        val store = AndroidKeystoreSeedStore(settings, InMemoryAesGcmBackend())

        // 1. Fresh install prepares transient runtime dir.
        val prep1 = store.prepareRuntimeSeedDir(stateDir)
        assertTrue(prep1.managedTransientDir)
        assertTrue(prep1.posture is SeedCustodyPosture.ProtectedInKeystore)

        // Simulate vpn-core generating a 32-byte .crypto_seed in runtime dir.
        val generatedSeed = ByteArray(32) { (it * 7 + 3).toByte() }
        File(prep1.seedDir, settings.storage.rawSeedFileName).writeBytes(generatedSeed)

        // 2. Seal immediately after start.
        val sealed = store.sealMasterSeedFromRuntime(stateDir, prep1.seedDir)
        assertTrue(sealed.isHardwareProtected)
        assertTrue(File(stateDir, settings.storage.seedVaultFileName).isFile)

        // 3. Stop / disconnect wipes plaintext runtime .crypto_seed so ZERO plaintext sits on disk at rest.
        store.wipeRuntimeSeed(stateDir, prep1.seedDir, prep1.managedTransientDir)
        assertFalse(File(prep1.seedDir, settings.storage.rawSeedFileName).exists())
        assertFalse(File(stateDir, settings.storage.rawSeedFileName).exists())
        assertTrue(File(stateDir, settings.storage.seedVaultFileName).isFile)

        // 4. Next start re-hydrates exact 32 bytes from Keystore vault.
        val prep2 = store.prepareRuntimeSeedDir(stateDir)
        assertTrue(prep2.posture.isHardwareProtected)
        val rehydrated = File(prep2.seedDir, settings.storage.rawSeedFileName).readBytes()
        assertArrayEquals(generatedSeed, rehydrated)
    }

    @Test
    fun legacyPlaintextSeedIsMigratedToVaultAndWiped() {
        val stateDir = tempFolder.newFolder("android-legacy")
        val settings = NcmeshSettings.Standard
        val store = AndroidKeystoreSeedStore(settings, InMemoryAesGcmBackend())

        val legacySeed = ByteArray(32) { (0xA0 + it).toByte() }
        val legacyFile = File(stateDir, settings.storage.rawSeedFileName)
        legacyFile.writeBytes(legacySeed)

        val prep = store.prepareRuntimeSeedDir(stateDir)
        assertTrue(prep.posture.isHardwareProtected)
        assertFalse("Legacy plaintext .crypto_seed must be securely removed", legacyFile.exists())
        assertTrue(File(stateDir, settings.storage.seedVaultFileName).isFile)
        assertArrayEquals(legacySeed, File(prep.seedDir, settings.storage.rawSeedFileName).readBytes())
    }

    @Test
    fun tamperedVaultBlobIsRejectedAndFailingKeystoreFallsBackHonestly() {
        val stateDir = tempFolder.newFolder("android-tamper")
        val settings = NcmeshSettings.Standard
        val backend = InMemoryAesGcmBackend()
        val store = AndroidKeystoreSeedStore(settings, backend)

        val seed = ByteArray(32) { (it + 1).toByte() }
        store.saveProtectedSeed(stateDir, seed)

        val vaultFile = File(stateDir, settings.storage.seedVaultFileName)
        val raw = vaultFile.readBytes()
        raw[raw.lastIndex] = (raw[raw.lastIndex].toInt() xor 0xFF).toByte()
        vaultFile.writeBytes(raw)

        var threw = false
        try {
            store.loadProtectedSeed(stateDir)
        } catch (_: GeneralSecurityException) {
            threw = true
        }
        assertTrue("Tampered GCM blob must fail authentication", threw)

        // Failing keystore falls back honestly and NEVER claims Android Keystore.
        val fallbackDir = tempFolder.newFolder("android-fallback")
        File(fallbackDir, settings.storage.rawSeedFileName).writeBytes(seed)
        val failingStore = AndroidKeystoreSeedStore(settings, FailingBackend())
        val prep = failingStore.prepareRuntimeSeedDir(fallbackDir)
        assertFalse(prep.managedTransientDir)
        assertFalse(prep.posture.isHardwareProtected)
        assertFalse(prep.posture.displayLabel.contains("Android Keystore"))
    }
}
