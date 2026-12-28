using System.Security.Cryptography;

namespace NcmeshCore;

/// <summary>
/// Windows DPAPI (<see cref="ProtectedData"/>, <see cref="DataProtectionScope.CurrentUser"/>)
/// custody for local identity seed backup and `%LOCALAPPDATA%\ncmesh` directory resolution.
/// Mirrors macOS <c>KeychainSeedStore.swift</c> + <c>AppGroupStorage.swift</c>.
/// </summary>
public sealed class DpapiSeedStore
{
    private readonly NcmeshSettings _settings;

    public DpapiSeedStore(NcmeshSettings? settings = null)
    {
        _settings = settings ?? NcmeshSettings.Standard;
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

    public byte[] ProtectSeed(ReadOnlySpan<byte> plaintextSeed)
    {
        if (plaintextSeed.Length != 32)
        {
            throw new ArgumentException("Seed must be exactly 32 bytes.", nameof(plaintextSeed));
        }
        var copy = plaintextSeed.ToArray();
        try
        {
            return ProtectedData.Protect(copy, _settings.Storage.DpapiEntropy, DataProtectionScope.CurrentUser);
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
        var plain = ProtectedData.Unprotect(protectedBlob, _settings.Storage.DpapiEntropy, DataProtectionScope.CurrentUser);
        if (plain.Length != 32)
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
        var temp = target + ".tmp";
        File.WriteAllBytes(temp, blob);
        File.Move(temp, target, overwrite: true);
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
}
