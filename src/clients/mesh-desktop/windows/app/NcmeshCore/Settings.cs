namespace NcmeshCore;

/// <summary>
/// Centralized settings for the Windows ncmesh desktop app and core bridge.
/// All pipe names, timeouts, caps, and layout dimensions are exposed via scoped views
/// rather than inline constants.
/// </summary>
public sealed class NcmeshSettings
{
    public static NcmeshSettings Standard { get; } = new();

    public IpcSettings Ipc { get; init; } = new();
    public RuntimeSettings Runtime { get; init; } = new();
    public LayoutSettings Layout { get; init; } = new();
    public StorageSettings Storage { get; init; } = new();

    public sealed class IpcSettings
    {
        public string PipeName { get; init; } = "ncmesh-vpnd";
        public string FullPipePath => $@"\\.\pipe\{PipeName}";
        public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(5);
        public int MaxRequestBytes { get; init; } = 64 * 1024;
        public int MaxResponseBytes { get; init; } = 2 * 1024 * 1024;
    }

    public sealed class RuntimeSettings
    {
        public string VersionString { get; init; } = "0.4.0";
        public string DefaultIdentityId { get; init; } = "default";
        public string DefaultListenAddr { get; init; } = "[::]:0";
        public TimeSpan ActivePollInterval { get; init; } = TimeSpan.FromSeconds(1);
        public TimeSpan IdlePollInterval { get; init; } = TimeSpan.FromSeconds(3);
        public TimeSpan ToastDuration { get; init; } = TimeSpan.FromSeconds(4);
        public int MinBackupPassphraseBytes { get; init; } = 8;
    }

    public sealed class LayoutSettings
    {
        public int WindowDefaultWidth { get; init; } = 1180;
        public int WindowDefaultHeight { get; init; } = 760;
        public int WindowMinWidth { get; init; } = 920;
        public int WindowMinHeight { get; init; } = 620;
        public double SidebarWidth { get; init; } = 232.0;
        public double MinFontSize { get; init; } = 12.0;
    }

    public sealed class StorageSettings
    {
        public string AppFolderName { get; init; } = "ncmesh";
        public string DefaultStateSubdir { get; init; } = "default";
        public string RuntimeSeedSubdir { get; init; } = ".runtime-seed";
        public string RawSeedFileName { get; init; } = ".crypto_seed";
        public int SeedByteLength { get; init; } = 32;
        public string SeedVaultFileName { get; init; } = "seed.dpapi";
        public byte[] DpapiEntropy { get; init; } = "ncmesh-windows-seed-custody-v1"u8.ToArray();
    }
}
