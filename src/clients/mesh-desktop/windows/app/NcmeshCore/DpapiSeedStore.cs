using System.Security.Cryptography;

namespace NcmeshCore;

public sealed record SeedCustodyPosture(bool IsDpapiProtected, string DisplayLabel)
{
    public static SeedCustodyPosture ProtectedCurrentUser { get; } =
        new(true, "Windows DPAPI (CurrentUser, zero plaintext at rest)");

    public static SeedCustodyPosture DiskOnlyFallback(string reason) =>
        new(false, $"LocalAppData ACL ({reason})");
}

public sealed record PreparedSeedDir(
    string SeedDir,
    SeedCustodyPosture Posture,
    bool ManagedTransientDir);

public interface IDpapiSeedBackend
{
    byte[] Protect(byte[] plaintext, byte[] entropy);
    byte[] Unprotect(byte[] ciphertext, byte[] entropy);
}

public sealed class WindowsDpapiSeedBackend : IDpapiSeedBackend
{
    public byte[] Protect(byte[] plaintext, byte[] entropy) =>
        ProtectedData.Protect(plaintext, entropy, DataProtectionScope.CurrentUser);

    public byte[] Unprotect(byte[] ciphertext, byte[] entropy) =>
        ProtectedData.Unprotect(ciphertext, entropy, DataProtectionScope.CurrentUser);
}

/// <summary>
/// Windows DPAPI (<see cref="ProtectedData"/>, <see cref="DataProtectionScope.CurrentUser"/>)
/// custody lifecycle for the single master <c>.crypto_seed</c>:
/// - Hydrates <c>.crypto_seed</c> into a transient <c>.runtime-seed</c> dir before start (migrating
///   and wiping any legacy plaintext <c>.crypto_seed</c> in <c>stateDir</c>).
/// - Seals freshly generated or imported master seeds atomically into <c>seed.dpapi</c>.
/// - Securely zero-overwrites and deletes <c>.runtime-seed\.crypto_seed</c> on stop/dispose so zero
///   plaintext seed remains on disk at rest.
/// </summary>
public sealed class DpapiSeedStore
{
    private readonly NcmeshSettings _settings;
    private readonly IDpapiSeedBackend _backend;

    public DpapiSeedStore(NcmeshSettings? settings = null, IDpapiSeedBackend? backend = null)
    {
        _settings = settings ?? NcmeshSettings.Standard;
        _backend = backend ?? new WindowsDpapiSeedBackend();
    }

    public string ResolveDefaultStateDir()
    {
        var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(baseDir))
        {
            baseDir = Path.GetTempPath();
        }
        var dir = Path.Combine(baseDir, _settings.Storage.AppFolderName, _settings.Storage.DefaultStateSubdir);
        Directory.CreateDirectory(dir);
        return dir;
    }

    public string RuntimeSeedDir(string stateDir) =>
        Path.Combine(stateDir, _settings.Storage.RuntimeSeedSubdir);

    public PreparedSeedDir PrepareRuntimeSeedDir(string stateDir)
    {
        Directory.CreateDirectory(stateDir);
        var runtimeDir = RuntimeSeedDir(stateDir);
        var legacySeedPath = Path.Combine(stateDir, _settings.Storage.RawSeedFileName);
        var runtimeSeedPath = Path.Combine(runtimeDir, _settings.Storage.RawSeedFileName);
        var vaultPath = Path.Combine(stateDir, _settings.Storage.SeedVaultFileName);

        try
        {
            Directory.CreateDirectory(runtimeDir);
            if (File.Exists(vaultPath))
            {
                var seed = LoadProtectedSeedFile(stateDir)
                    ?? throw new CryptographicException("DPAPI seed vault missing after check.");
                try
                {
                    WriteFileAtomically(runtimeSeedPath, seed);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(seed);
                }
                if (File.Exists(legacySeedPath))
                {
                    SecureWipeAndDelete(legacySeedPath);
                }
                return new PreparedSeedDir(runtimeDir, SeedCustodyPosture.ProtectedCurrentUser, true);
            }

            if (File.Exists(legacySeedPath))
            {
                var legacy = ReadValidSeed(legacySeedPath)
                    ?? throw new CryptographicException("Legacy .crypto_seed has invalid length.");
                try
                {
                    SaveProtectedSeedFile(stateDir, legacy);
                    WriteFileAtomically(runtimeSeedPath, legacy);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(legacy);
                }
                SecureWipeAndDelete(legacySeedPath);
                return new PreparedSeedDir(runtimeDir, SeedCustodyPosture.ProtectedCurrentUser, true);
            }

            if (File.Exists(runtimeSeedPath))
            {
                var existing = ReadValidSeed(runtimeSeedPath);
                if (existing is not null)
                {
                    try
                    {
                        SaveProtectedSeedFile(stateDir, existing);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(existing);
                    }
                }
                return new PreparedSeedDir(runtimeDir, SeedCustodyPosture.ProtectedCurrentUser, true);
            }

            // Fresh install: probe DPAPI availability with a throwaway zero block before claiming custody.
            var probe = new byte[_settings.Storage.SeedByteLength];
            var sealedProbe = _backend.Protect(probe, _settings.Storage.DpapiEntropy);
            var openedProbe = _backend.Unprotect(sealedProbe, _settings.Storage.DpapiEntropy);
            CryptographicOperations.ZeroMemory(openedProbe);
            return new PreparedSeedDir(runtimeDir, SeedCustodyPosture.ProtectedCurrentUser, true);
        }
        catch (Exception ex)
        {
            SecureWipeAndDelete(runtimeSeedPath);
            var reason = string.IsNullOrWhiteSpace(ex.Message) ? "DPAPI unavailable" : ex.Message;
            if (reason.Length > 64)
            {
                reason = reason[..64];
            }
            return new PreparedSeedDir(stateDir, SeedCustodyPosture.DiskOnlyFallback(reason), false);
        }
    }

    public SeedCustodyPosture SealMasterSeedFromRuntime(string stateDir, string seedDir)
    {
        var rawPath = Path.Combine(seedDir, _settings.Storage.RawSeedFileName);
        var seed = ReadValidSeed(rawPath);
        if (seed is null)
        {
            return SeedCustodyPosture.DiskOnlyFallback("No 32-byte .crypto_seed to seal");
        }
        try
        {
            SaveProtectedSeedFile(stateDir, seed);
            return SeedCustodyPosture.ProtectedCurrentUser;
        }
        catch (Exception ex)
        {
            var reason = string.IsNullOrWhiteSpace(ex.Message) ? "DPAPI seal failed" : ex.Message;
            return SeedCustodyPosture.DiskOnlyFallback(reason.Length > 64 ? reason[..64] : reason);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    public void WipeRuntimeSeed(string stateDir, string seedDir, bool managedTransientDir)
    {
        if (!managedTransientDir)
        {
            return;
        }
        var rawPath = Path.Combine(seedDir, _settings.Storage.RawSeedFileName);
        if (File.Exists(rawPath))
        {
            var posture = SealMasterSeedFromRuntime(stateDir, seedDir);
            if (posture.IsDpapiProtected)
            {
                SecureWipeAndDelete(rawPath);
            }
        }
        try
        {
            if (Directory.Exists(seedDir) && !Directory.EnumerateFileSystemEntries(seedDir).Any())
            {
                Directory.Delete(seedDir, recursive: false);
            }
        }
        catch
        {
        }
    }

    public byte[] ProtectSeed(ReadOnlySpan<byte> plaintextSeed)
    {
        if (plaintextSeed.Length != _settings.Storage.SeedByteLength)
        {
            throw new ArgumentException($"Seed must be exactly {_settings.Storage.SeedByteLength} bytes.", nameof(plaintextSeed));
        }
        var copy = plaintextSeed.ToArray();
        try
        {
            return _backend.Protect(copy, _settings.Storage.DpapiEntropy);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    public byte[] UnprotectSeed(byte[] protectedBlob)
    {
        if (protectedBlob is null || protectedBlob.Length == 0)
        {
            throw new ArgumentException("Protected seed blob cannot be empty.", nameof(protectedBlob));
        }
        var plain = _backend.Unprotect(protectedBlob, _settings.Storage.DpapiEntropy);
        if (plain.Length != _settings.Storage.SeedByteLength)
        {
            CryptographicOperations.ZeroMemory(plain);
            throw new CryptographicException("Unprotected seed length is invalid.");
        }
        return plain;
    }

    public void SaveProtectedSeedFile(string directory, ReadOnlySpan<byte> plaintextSeed)
    {
        Directory.CreateDirectory(directory);
        var blob = ProtectSeed(plaintextSeed);
        var target = Path.Combine(directory, _settings.Storage.SeedVaultFileName);
        WriteFileAtomically(target, blob);
    }

    public byte[]? LoadProtectedSeedFile(string directory)
    {
        var target = Path.Combine(directory, _settings.Storage.SeedVaultFileName);
        if (!File.Exists(target))
        {
            return null;
        }
        var blob = File.ReadAllBytes(target);
        return UnprotectSeed(blob);
    }

    private byte[]? ReadValidSeed(string path)
    {
        if (!File.Exists(path))
        {
            return null;
        }
        var info = new FileInfo(path);
        if (info.Length != _settings.Storage.SeedByteLength)
        {
            return null;
        }
        var bytes = File.ReadAllBytes(path);
        if (bytes.Length != _settings.Storage.SeedByteLength)
        {
            CryptographicOperations.ZeroMemory(bytes);
            return null;
        }
        return bytes;
    }

    private static void WriteFileAtomically(string target, byte[] data)
    {
        var parent = Path.GetDirectoryName(target);
        if (!string.IsNullOrEmpty(parent))
        {
            Directory.CreateDirectory(parent);
        }
        var temp = target + ".tmp";
        using (var fs = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.Write(data, 0, data.Length);
            fs.Flush(flushToDisk: true);
        }
        File.Move(temp, target, overwrite: true);
    }

    private static void SecureWipeAndDelete(string path)
    {
        if (!File.Exists(path))
        {
            return;
        }
        try
        {
            var len = (int)Math.Min(new FileInfo(path).Length, 4096);
            if (len > 0)
            {
                var zeros = new byte[len];
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None);
                fs.Write(zeros, 0, zeros.Length);
                fs.Flush(flushToDisk: true);
            }
        }
        catch
        {
        }
        try
        {
            File.Delete(path);
        }
        catch
        {
        }
    }
}
