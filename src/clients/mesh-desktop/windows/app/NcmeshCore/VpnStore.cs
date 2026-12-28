using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace NcmeshCore;

public sealed record ToastNotice(string Message, SemanticTone Tone, DateTimeOffset CreatedAt);

/// <summary>
/// Central observable store driving the WinUI 3 desktop UI, supporting both:
/// - <see cref="RuntimeMode.WindowsService"/> (attached to <c>ncmesh-vpnd-win</c> Wintun service over Named Pipe)
/// - <see cref="RuntimeMode.LocalMesh"/> (in-process <c>ncmesh_vpn_core.dll</c> via <see cref="VpnFfiBridge"/>)
/// </summary>
public sealed class VpnStore : INotifyPropertyChanged, IDisposable
{
    private readonly NcmeshSettings _settings;
    private readonly DpapiSeedStore _seedStore;
    private readonly NamedPipeIpcClient _ipcClient;
    private readonly string _localStateDir;
    private readonly CancellationTokenSource _lifetimeCts = new();
    private VpnFfiBridge? _localBridge;
    private PreparedSeedDir? _localPreparedSeed;
    private Task? _pollLoop;

    private RuntimeMode _mode = RuntimeMode.LocalMesh;
    private bool _serviceAvailable;
    private string _activeAdapter = "ncmesh0";
    private string _selectedIdentityId;
    private string _seedCustodyPosture = "Not initialized";
    private VpnSnapshot _snapshot = new();
    private HubIdentitiesSnapshot _identities = new();
    private string _shareUri = "";
    private string _diagnosticsText = "";
    private ToastNotice? _toast;
    private bool _isBusy;

    public event PropertyChangedEventHandler? PropertyChanged;

    public VpnStore(
        NcmeshSettings? settings = null,
        NamedPipeIpcClient? ipcClient = null,
        string? localStateDir = null)
    {
        _settings = settings ?? NcmeshSettings.Standard;
        _seedStore = new DpapiSeedStore(_settings);
        _ipcClient = ipcClient ?? new NamedPipeIpcClient(settings: _settings);
        _localStateDir = localStateDir ?? _seedStore.ResolveDefaultStateDir();
        _selectedIdentityId = _settings.Runtime.DefaultIdentityId;
    }

    public NcmeshSettings Settings => _settings;

    public RuntimeMode Mode
    {
        get => _mode;
        private set => SetField(ref _mode, value);
    }

    public bool ServiceAvailable
    {
        get => _serviceAvailable;
        private set => SetField(ref _serviceAvailable, value);
    }

    public string ActiveAdapter
    {
        get => _activeAdapter;
        private set => SetField(ref _activeAdapter, value);
    }

    public string SelectedIdentityId
    {
        get => _selectedIdentityId;
        private set => SetField(ref _selectedIdentityId, value);
    }

    public string SeedCustodyPosture
    {
        get => _seedCustodyPosture;
        private set => SetField(ref _seedCustodyPosture, value);
    }

    public VpnSnapshot Snapshot
    {
        get => _snapshot;
        private set => SetField(ref _snapshot, value);
    }

    public HubIdentitiesSnapshot Identities
    {
        get => _identities;
        private set => SetField(ref _identities, value);
    }

    public string ShareUri
    {
        get => _shareUri;
        private set => SetField(ref _shareUri, value);
    }

    public string DiagnosticsText
    {
        get => _diagnosticsText;
        private set => SetField(ref _diagnosticsText, value);
    }

    public ToastNotice? Toast
    {
        get => _toast;
        private set => SetField(ref _toast, value);
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set => SetField(ref _isBusy, value);
    }

    public string ModeLabel => Mode == RuntimeMode.WindowsService
        ? $"Windows Service ({ActiveAdapter} Wintun)"
        : "Local Mesh (in-process ncmesh_vpn_core.dll)";

    public string ConnectionStatusLabel => Snapshot.Running ? "Connected" : "Disconnected";

    /// <summary>
    /// Auto-detects a running <c>ncmesh-vpnd-win</c> service; if unavailable, initializes
    /// in-process <see cref="RuntimeMode.LocalMesh"/> mode and begins background polling.
    /// </summary>
    public async Task InitializeAsync(bool autoStartLocalMesh = true, CancellationToken ct = default)
    {
        IsBusy = true;
        try
        {
            var tunnels = await TryProbeServiceAsync(ct).ConfigureAwait(false);
            if (tunnels is { Count: > 0 })
            {
                ServiceAvailable = true;
                ActiveAdapter = tunnels[0].Interface;
                Mode = RuntimeMode.WindowsService;
                SeedCustodyPosture = string.IsNullOrWhiteSpace(tunnels[0].SeedCustody)
                    ? "Windows Service state directory"
                    : tunnels[0].SeedCustody!;
                await RefreshAsync(ct).ConfigureAwait(false);
            }
            else
            {
                ServiceAvailable = false;
                Mode = RuntimeMode.LocalMesh;
                EnsureLocalBridge();
                if (autoStartLocalMesh)
                {
                    await _localBridge!.StartAsync(ct).ConfigureAwait(false);
                    SealLocalMasterSeedIfManaged();
                }
                await RefreshAsync(ct).ConfigureAwait(false);
            }
            _pollLoop ??= Task.Run(() => RunPollLoopAsync(_lifetimeCts.Token));
        }
        catch (Exception ex)
        {
            ShowToast($"Startup error: {ex.Message}", SemanticTone.Error);
        }
        finally
        {
            IsBusy = false;
            OnPropertyChanged(nameof(ModeLabel));
            OnPropertyChanged(nameof(ConnectionStatusLabel));
        }
    }

    public async Task SwitchModeAsync(RuntimeMode nextMode, CancellationToken ct = default)
    {
        if (Mode == nextMode)
        {
            return;
        }
        IsBusy = true;
        try
        {
            if (nextMode == RuntimeMode.WindowsService)
            {
                var tunnels = await _ipcClient.ListTunnelsAsync(ct).ConfigureAwait(false);
                if (tunnels.Count == 0)
                {
                    ShowToast("ncmesh-vpnd-win service has no active Wintun adapters.", SemanticTone.Warning);
                    return;
                }
                ServiceAvailable = true;
                ActiveAdapter = tunnels[0].Interface;
                Mode = RuntimeMode.WindowsService;
                SeedCustodyPosture = string.IsNullOrWhiteSpace(tunnels[0].SeedCustody)
                    ? "Windows Service state directory"
                    : tunnels[0].SeedCustody!;
                ShowToast($"Attached to Windows Service ({ActiveAdapter}).", SemanticTone.Success);
            }
            else
            {
                EnsureLocalBridge();
                Mode = RuntimeMode.LocalMesh;
                ShowToast("Switched to Local Mesh (in-process ncmesh_vpn_core.dll).", SemanticTone.Primary);
            }
            await RefreshAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            ShowToast($"Mode switch failed: {ex.Message}", SemanticTone.Error);
        }
        finally
        {
            IsBusy = false;
            OnPropertyChanged(nameof(ModeLabel));
        }
    }

    public async Task SelectIdentityAsync(string identityId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(identityId))
        {
            return;
        }
        SelectedIdentityId = identityId;
        await RefreshAsync(ct).ConfigureAwait(false);
    }

    public async Task ConnectAsync(CancellationToken ct = default)
    {
        IsBusy = true;
        try
        {
            if (Mode == RuntimeMode.LocalMesh)
            {
                EnsureLocalBridge();
                if (SelectedIdentityId == _settings.Runtime.DefaultIdentityId)
                {
                    await _localBridge!.StartAsync(ct).ConfigureAwait(false);
                    SealLocalMasterSeedIfManaged();
                }
                else
                {
                    await _localBridge!.StartIdentityAsync(SelectedIdentityId, ct).ConfigureAwait(false);
                }
            }
            else
            {
                await _ipcClient.StartIdentityAsync(SelectedIdentityId, ct).ConfigureAwait(false);
            }
            await RefreshAsync(ct).ConfigureAwait(false);
            ShowToast($"Identity '{SelectedIdentityId}' started.", SemanticTone.Success);
        }
        catch (Exception ex)
        {
            ShowToast($"Connect failed: {ex.Message}", SemanticTone.Error);
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task DisconnectAsync(CancellationToken ct = default)
    {
        IsBusy = true;
        try
        {
            if (Mode == RuntimeMode.LocalMesh && _localBridge is not null)
            {
                if (SelectedIdentityId == _settings.Runtime.DefaultIdentityId)
                {
                    await _localBridge.StopAsync(ct).ConfigureAwait(false);
                    DisposeLocalBridgeAndWipeRuntimeSeed();
                }
                else
                {
                    await _localBridge.StopIdentityAsync(SelectedIdentityId, ct).ConfigureAwait(false);
                }
            }
            else if (Mode == RuntimeMode.WindowsService)
            {
                await _ipcClient.StopIdentityAsync(SelectedIdentityId, ct).ConfigureAwait(false);
            }
            await RefreshAsync(ct).ConfigureAwait(false);
            ShowToast($"Identity '{SelectedIdentityId}' stopped.", SemanticTone.Neutral);
        }
        catch (Exception ex)
        {
            ShowToast($"Disconnect failed: {ex.Message}", SemanticTone.Error);
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task RefreshAsync(CancellationToken ct = default)
    {
        var backend = ActiveBackend();
        if (backend is null)
        {
            return;
        }
        try
        {
            var ids = await backend.ListIdentitiesAsync(ct).ConfigureAwait(false);
            Identities = ids;
            if (!ids.Identities.Any(i => i.Id == SelectedIdentityId) && ids.Identities.Count > 0)
            {
                SelectedIdentityId = ids.Identities[0].Id;
            }
            Snapshot = await backend.GetSnapshotAsync(SelectedIdentityId, ct).ConfigureAwait(false);
            OnPropertyChanged(nameof(ConnectionStatusLabel));
        }
        catch (Exception ex)
        {
            if (Mode == RuntimeMode.WindowsService)
            {
                ServiceAvailable = false;
            }
            ShowToast($"Refresh failed: {ex.Message}", SemanticTone.Warning);
        }
    }

    public async Task RefreshShareUriAsync(
        bool permanentPrivate,
        bool includeRelays,
        bool includeDirect,
        CancellationToken ct = default)
    {
        await RunActionAsync(async b =>
        {
            ShareUri = await b.ShareUriAsync(SelectedIdentityId, permanentPrivate, includeRelays, includeDirect, ct)
                .ConfigureAwait(false);
        }, null, ct).ConfigureAwait(false);
    }

    public async Task RefreshDiagnosticsAsync(CancellationToken ct = default)
    {
        await RunActionAsync(async b =>
        {
            DiagnosticsText = await b.GetDiagnosticsAsync(SelectedIdentityId, ct).ConfigureAwait(false);
        }, null, ct).ConfigureAwait(false);
    }

    public Task PairUriAsync(string uri, CancellationToken ct = default) =>
        RunActionAsync(b => b.PairUriAsync(SelectedIdentityId, uri, ct), "Peer paired.", ct);

    public Task SetRelayOnlyAsync(bool enabled, CancellationToken ct = default) =>
        RunActionAsync(b => b.SetRelayOnlyAsync(SelectedIdentityId, enabled, ct), null, ct);

    public Task SetCommunityRelaysEnabledAsync(bool enabled, CancellationToken ct = default) =>
        RunActionAsync(b => b.SetCommunityRelaysEnabledAsync(SelectedIdentityId, enabled, ct), null, ct);

    public Task SetSplitDnsAsync(bool enabled, CancellationToken ct = default) =>
        RunActionAsync(b => b.SetSplitDnsAsync(SelectedIdentityId, enabled, ct), null, ct);

    public Task SetCgnatIpv4Async(bool enabled, CancellationToken ct = default) =>
        RunActionAsync(b => b.SetCgnatIpv4Async(SelectedIdentityId, enabled, ct), null, ct);

    public Task SetInboundPairingAllowedAsync(bool allowed, CancellationToken ct = default) =>
        RunActionAsync(b => b.SetInboundPairingAllowedAsync(SelectedIdentityId, allowed, ct), null, ct);

    public Task SetExitNodeAsync(string? peerId, CancellationToken ct = default) =>
        RunActionAsync(b => b.SetExitNodeAsync(SelectedIdentityId, peerId, ct),
            string.IsNullOrEmpty(peerId) ? "Exit Node cleared." : "Exit Node updated.", ct);

    public Task SetPeerExitAllowedAsync(string peerId, bool allowed, CancellationToken ct = default) =>
        RunActionAsync(b => b.SetPeerExitAllowedAsync(SelectedIdentityId, peerId, allowed, ct), null, ct);

    public Task AddRelayAsync(string endpoint, bool isTcp, CancellationToken ct = default) =>
        RunActionAsync(b => b.AddRelayAsync(SelectedIdentityId, endpoint, isTcp, ct), $"Added relay {endpoint}.", ct);

    public Task RemoveRelayAsync(string endpoint, bool isTcp, CancellationToken ct = default) =>
        RunActionAsync(b => b.RemoveRelayAsync(SelectedIdentityId, endpoint, isTcp, ct), $"Removed relay {endpoint}.", ct);

    public Task RestoreDefaultRelaysAsync(CancellationToken ct = default) =>
        RunActionAsync(b => b.RestoreDefaultRelaysAsync(SelectedIdentityId, ct), "Default relays restored.", ct);

    public Task PingPeerAsync(string peerId, CancellationToken ct = default) =>
        RunActionAsync(b => b.PingPeerAsync(SelectedIdentityId, peerId, ct), "Diagnostic ping sent.", ct);

    public Task ReprobePeerAsync(string peerId, CancellationToken ct = default) =>
        RunActionAsync(b => b.ReprobePeerAsync(SelectedIdentityId, peerId, ct), "Path re-probe triggered.", ct);

    public Task RenamePeerAsync(string peerId, string newName, CancellationToken ct = default) =>
        RunActionAsync(b => b.RenamePeerAsync(SelectedIdentityId, peerId, newName, ct), $"Renamed peer to {newName}.", ct);

    public Task DisconnectPeerAsync(string peerIdHex, CancellationToken ct = default) =>
        RunActionAsync(b => b.DisconnectPeerAsync(SelectedIdentityId, peerIdHex, ct), "Peer disconnected.", ct);

    public Task RemovePeerAsync(string peerId, CancellationToken ct = default) =>
        RunActionAsync(b => b.RemovePeerAsync(SelectedIdentityId, peerId, ct), "Peer unpaired and revoked.", ct);

    public Task BindDnsNameAsync(string label, string peerId, CancellationToken ct = default) =>
        RunActionAsync(b => b.BindDnsNameAsync(SelectedIdentityId, label, peerId, ct), $"Bound {label}.mesh.", ct);

    public Task UnbindDnsNameAsync(string label, CancellationToken ct = default) =>
        RunActionAsync(b => b.UnbindDnsNameAsync(SelectedIdentityId, label, ct), $"Unbound {label}.mesh.", ct);

    public Task NotifyWakeAsync(CancellationToken ct = default) =>
        RunActionAsync(b => b.NotifyWakeAsync(ct), "Network paths re-probed.", ct);

    public async Task CreateIdentityAsync(string id, bool ephemeral, bool autoStart, CancellationToken ct = default)
    {
        await RunActionAsync(async b =>
        {
            Identities = await b.CreateIdentityAsync(id, ephemeral, autoStart, ct).ConfigureAwait(false);
        }, $"Created identity '{id}'.", ct).ConfigureAwait(false);
    }

    public async Task StartIdentityAsync(string id, CancellationToken ct = default)
    {
        await RunActionAsync(async b =>
        {
            Identities = await b.StartIdentityAsync(id, ct).ConfigureAwait(false);
        }, $"Started identity '{id}'.", ct).ConfigureAwait(false);
    }

    public async Task StopIdentityAsync(string id, CancellationToken ct = default)
    {
        await RunActionAsync(async b =>
        {
            Identities = await b.StopIdentityAsync(id, ct).ConfigureAwait(false);
        }, $"Stopped identity '{id}'.", ct).ConfigureAwait(false);
    }

    public async Task DeleteIdentityAsync(string id, CancellationToken ct = default)
    {
        await RunActionAsync(async b =>
        {
            Identities = await b.DeleteIdentityAsync(id, ct).ConfigureAwait(false);
        }, $"Deleted identity '{id}'.", ct).ConfigureAwait(false);
    }

    public async Task<ExportBackupResult> ExportIdentityBackupAsync(string id, string passphrase, CancellationToken ct = default)
    {
        var backend = ActiveBackend();
        if (backend is null)
        {
            return new ExportBackupResult { Ok = false, Error = "Backend not initialized." };
        }
        return await backend.ExportIdentityBackupAsync(id, passphrase, ct).ConfigureAwait(false);
    }

    public async Task<ImportBackupResult> ImportIdentityBackupAsync(
        string id,
        string armored,
        string passphrase,
        CancellationToken ct = default)
    {
        var backend = ActiveBackend();
        if (backend is null)
        {
            return new ImportBackupResult { Ok = false, Error = "Backend not initialized." };
        }
        var res = await backend.ImportIdentityBackupAsync(id, armored, passphrase, ct).ConfigureAwait(false);
        if (res.Ok)
        {
            if (Mode == RuntimeMode.LocalMesh &&
                (string.IsNullOrWhiteSpace(id) || id == _settings.Runtime.DefaultIdentityId))
            {
                SealLocalMasterSeedIfManaged();
            }
            await RefreshAsync(ct).ConfigureAwait(false);
            ShowToast($"Imported identity '{id}'.", SemanticTone.Success);
        }
        return res;
    }

    public void DismissToast() => Toast = null;

    private void ShowToast(string message, SemanticTone tone) =>
        Toast = new ToastNotice(message, tone, DateTimeOffset.UtcNow);

    private IVpnBackend? ActiveBackend() =>
        Mode == RuntimeMode.WindowsService ? _ipcClient : _localBridge;

    private void EnsureLocalBridge()
    {
        if (_localBridge is not null)
        {
            return;
        }
        var prepared = _seedStore.PrepareRuntimeSeedDir(_localStateDir);
        _localPreparedSeed = prepared;
        SeedCustodyPosture = prepared.Posture.DisplayLabel;
        var hostRoutes = VpnFfiBridge.ProbeHostOccupiedCidrs();
        _localBridge = new VpnFfiBridge(
            stateDir: _localStateDir,
            seedDir: prepared.SeedDir,
            listenAddr: _settings.Runtime.DefaultListenAddr,
            useDefaultRelays: true,
            relayOnly: false,
            extraOccupiedCidrs: hostRoutes);
    }

    private void SealLocalMasterSeedIfManaged()
    {
        if (_localPreparedSeed is { ManagedTransientDir: true } prepared)
        {
            var posture = _seedStore.SealMasterSeedFromRuntime(_localStateDir, prepared.SeedDir);
            SeedCustodyPosture = posture.DisplayLabel;
        }
    }

    private void DisposeLocalBridgeAndWipeRuntimeSeed()
    {
        _localBridge?.Dispose();
        _localBridge = null;
        if (_localPreparedSeed is { } prepared)
        {
            _localPreparedSeed = null;
            _seedStore.WipeRuntimeSeed(_localStateDir, prepared.SeedDir, prepared.ManagedTransientDir);
        }
    }

    private async Task<List<TunnelSummary>?> TryProbeServiceAsync(CancellationToken ct)
    {
        try
        {
            return await _ipcClient.ListTunnelsAsync(ct).ConfigureAwait(false);
        }
        catch
        {
            return null;
        }
    }

    private async Task RunActionAsync(Func<IVpnBackend, Task> action, string? successToast, CancellationToken ct)
    {
        var backend = ActiveBackend();
        if (backend is null)
        {
            ShowToast("VPN backend is not ready.", SemanticTone.Warning);
            return;
        }
        try
        {
            await action(backend).ConfigureAwait(false);
            await RefreshAsync(ct).ConfigureAwait(false);
            if (!string.IsNullOrEmpty(successToast))
            {
                ShowToast(successToast, SemanticTone.Success);
            }
        }
        catch (Exception ex)
        {
            ShowToast(ex.Message, SemanticTone.Error);
        }
    }

    private async Task RunPollLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var delay = Snapshot.Running
                ? _settings.Runtime.ActivePollInterval
                : _settings.Runtime.IdlePollInterval;
            try
            {
                await Task.Delay(delay, ct).ConfigureAwait(false);
                await RefreshAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                // Transient poll failure surfaced via Toast inside RefreshAsync.
            }
        }
    }

    private void SetField<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return;
        }
        field = value;
        OnPropertyChanged(propertyName);
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));

    public void Dispose()
    {
        _lifetimeCts.Cancel();
        _lifetimeCts.Dispose();
        DisposeLocalBridgeAndWipeRuntimeSeed();
    }
}
