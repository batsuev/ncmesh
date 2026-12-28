using System.Text.Json;

namespace NcmeshCore;

/// <summary>
/// Common async backend contract implemented by both <see cref="VpnFfiBridge"/> (in-process
/// <c>ncmesh_vpn_core.dll</c>) and <see cref="NamedPipeIpcClient"/> (Windows Wintun service).
/// </summary>
public interface IVpnBackend
{
    Task<VpnSnapshot> GetSnapshotAsync(string identityId, CancellationToken ct = default);
    Task<HubIdentitiesSnapshot> ListIdentitiesAsync(CancellationToken ct = default);
    Task<string> GetDiagnosticsAsync(string identityId, CancellationToken ct = default);
    Task<string> ShareUriAsync(
        string identityId,
        bool permanentPrivate,
        bool includeRelays,
        bool includeDirect,
        CancellationToken ct = default);
    Task PairUriAsync(string identityId, string uri, CancellationToken ct = default);
    Task SetRelayOnlyAsync(string identityId, bool enabled, CancellationToken ct = default);
    Task SetCommunityRelaysEnabledAsync(string identityId, bool enabled, CancellationToken ct = default);
    Task SetSplitDnsAsync(string identityId, bool enabled, CancellationToken ct = default);
    Task SetCgnatIpv4Async(string identityId, bool enabled, CancellationToken ct = default);
    Task SetInboundPairingAllowedAsync(string identityId, bool allowed, CancellationToken ct = default);
    Task SetExitNodeAsync(string identityId, string? peerIdOrName, CancellationToken ct = default);
    Task SetPeerExitAllowedAsync(string identityId, string peerIdOrName, bool allowed, CancellationToken ct = default);
    Task AddRelayAsync(string identityId, string endpoint, bool isTcp, CancellationToken ct = default);
    Task RemoveRelayAsync(string identityId, string endpoint, bool isTcp, CancellationToken ct = default);
    Task RestoreDefaultRelaysAsync(string identityId, CancellationToken ct = default);
    Task ReprobePeerAsync(string identityId, string peerIdOrName, CancellationToken ct = default);
    Task RenamePeerAsync(string identityId, string peerIdOrName, string newName, CancellationToken ct = default);
    Task DisconnectPeerAsync(string identityId, string peerIdHex, CancellationToken ct = default);
    Task RemovePeerAsync(string identityId, string peerIdOrName, CancellationToken ct = default);
    Task PingPeerAsync(string identityId, string peerIdOrName, CancellationToken ct = default);
    Task BindDnsNameAsync(string identityId, string label, string peerIdOrName, CancellationToken ct = default);
    Task UnbindDnsNameAsync(string identityId, string label, CancellationToken ct = default);
    Task NotifyWakeAsync(CancellationToken ct = default);
    Task<HubIdentitiesSnapshot> CreateIdentityAsync(
        string newId,
        bool ephemeral,
        bool autoStart,
        CancellationToken ct = default);
    Task<HubIdentitiesSnapshot> StartIdentityAsync(string identityId, CancellationToken ct = default);
    Task<HubIdentitiesSnapshot> StopIdentityAsync(string identityId, CancellationToken ct = default);
    Task<HubIdentitiesSnapshot> DeleteIdentityAsync(string identityId, CancellationToken ct = default);
    Task<ExportBackupResult> ExportIdentityBackupAsync(
        string identityId,
        string passphrase,
        CancellationToken ct = default);
    Task<ImportBackupResult> ImportIdentityBackupAsync(
        string identityId,
        string armoredBackup,
        string passphrase,
        CancellationToken ct = default);
}

public sealed class VpnFfiException : Exception
{
    public NcmeshVpnStatus Status { get; }

    public VpnFfiException(string operation, NcmeshVpnStatus status)
        : base($"{operation} failed with status {status} ({(int)status}).")
    {
        Status = status;
    }

    public VpnFfiException(string message)
        : base(message)
    {
        Status = NcmeshVpnStatus.ErrInternal;
    }
}

/// <summary>
/// Thread-safe, <see cref="IDisposable"/> C# bridge over <c>ncmesh_vpn_core.dll</c>
/// mirroring macOS <c>VpnFFIBridge.swift</c>.
/// </summary>
public sealed class VpnFfiBridge : IVpnBackend, IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
    };

    private readonly object _gate = new();
    private IntPtr _handle;
    private bool _disposed;

    public VpnFfiBridge(
        string stateDir,
        string? seedDir = null,
        string? nodeName = null,
        string? listenAddr = null,
        bool useDefaultRelays = true,
        bool relayOnly = false,
        string? extraOccupiedCidrs = null)
    {
        Directory.CreateDirectory(stateDir);
        if (!string.IsNullOrWhiteSpace(seedDir))
        {
            Directory.CreateDirectory(seedDir);
        }

        _handle = string.IsNullOrEmpty(extraOccupiedCidrs)
            ? NcmeshVpnNative.ncmesh_vpn_create(
                stateDir,
                seedDir,
                nodeName,
                listenAddr,
                useDefaultRelays,
                relayOnly)
            : NcmeshVpnNative.ncmesh_vpn_create_with_host_routes(
                stateDir,
                seedDir,
                nodeName,
                listenAddr,
                useDefaultRelays,
                relayOnly,
                extraOccupiedCidrs);

        if (_handle == IntPtr.Zero)
        {
            throw new VpnFfiException("ncmesh_vpn_create returned NULL handle.");
        }
    }

    /// <summary>
    /// Statelessly probes host unicast interfaces and Windows IP Helper routes.
    /// </summary>
    public static string ProbeHostOccupiedCidrs()
    {
        return NcmeshVpnNative.TakeUtf8String(NcmeshVpnNative.ncmesh_vpn_probe_host_occupied_cidrs())
            ?? string.Empty;
    }

    /// <summary>
    /// Statelessly parses an <c>ncmesh://</c> URI with automatic secret/query redaction.
    /// </summary>
    public static UriPreviewModel ParseUriPreview(string uri)
    {
        var raw = NcmeshVpnNative.TakeUtf8String(
            NcmeshVpnNative.ncmesh_vpn_parse_uri_preview_json(uri ?? string.Empty));
        if (string.IsNullOrWhiteSpace(raw))
        {
            return new UriPreviewModel { Valid = false, Error = "Empty URI preview response." };
        }
        return JsonSerializer.Deserialize<UriPreviewModel>(raw, JsonOptions)
            ?? new UriPreviewModel { Valid = false, Error = "Failed to parse URI preview JSON." };
    }

    public void Start() => Check("ncmesh_vpn_start", WithHandle(NcmeshVpnNative.ncmesh_vpn_start));

    public void Stop() => Check("ncmesh_vpn_stop", WithHandle(NcmeshVpnNative.ncmesh_vpn_stop));

    public Task StartAsync(CancellationToken ct = default) => Task.Run(Start, ct);

    public Task StopAsync(CancellationToken ct = default) => Task.Run(Stop, ct);

    public Task<VpnSnapshot> GetSnapshotAsync(string identityId, CancellationToken ct = default) =>
        Task.Run(() =>
        {
            var raw = WithHandle(h =>
                NcmeshVpnNative.TakeUtf8String(NcmeshVpnNative.ncmesh_vpn_identity_snapshot_json(h, identityId)));
            if (string.IsNullOrWhiteSpace(raw))
            {
                throw new VpnFfiException("ncmesh_vpn_identity_snapshot_json returned NULL.");
            }
            return JsonSerializer.Deserialize<VpnSnapshot>(raw, JsonOptions)
                ?? throw new VpnFfiException("Failed to deserialize VpnSnapshot JSON.");
        }, ct);

    public Task<HubIdentitiesSnapshot> ListIdentitiesAsync(CancellationToken ct = default) =>
        Task.Run(() =>
        {
            var raw = WithHandle(h =>
                NcmeshVpnNative.TakeUtf8String(NcmeshVpnNative.ncmesh_vpn_identities_json(h)));
            if (string.IsNullOrWhiteSpace(raw))
            {
                throw new VpnFfiException("ncmesh_vpn_identities_json returned NULL.");
            }
            return JsonSerializer.Deserialize<HubIdentitiesSnapshot>(raw, JsonOptions)
                ?? throw new VpnFfiException("Failed to deserialize HubIdentitiesSnapshot JSON.");
        }, ct);

    public Task<string> GetDiagnosticsAsync(string identityId, CancellationToken ct = default) =>
        Task.Run(() =>
            WithHandle(h =>
                NcmeshVpnNative.TakeUtf8String(NcmeshVpnNative.ncmesh_vpn_identity_diagnostics_text(h, identityId)))
            ?? throw new VpnFfiException("ncmesh_vpn_identity_diagnostics_text returned NULL."), ct);

    public Task<string> ShareUriAsync(
        string identityId,
        bool permanentPrivate,
        bool includeRelays,
        bool includeDirect,
        CancellationToken ct = default) =>
        Task.Run(() =>
            WithHandle(h =>
                NcmeshVpnNative.TakeUtf8String(
                    NcmeshVpnNative.ncmesh_vpn_identity_share_uri(
                        h, identityId, permanentPrivate, includeRelays, includeDirect)))
            ?? throw new VpnFfiException("ncmesh_vpn_identity_share_uri returned NULL."), ct);

    public Task PairUriAsync(string identityId, string uri, CancellationToken ct = default) =>
        Task.Run(() => Check("pair_uri",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_pair_uri(h, identityId, uri))), ct);

    public Task SetRelayOnlyAsync(string identityId, bool enabled, CancellationToken ct = default) =>
        Task.Run(() => Check("set_relay_only",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_set_relay_only(h, identityId, enabled))), ct);

    public Task SetCommunityRelaysEnabledAsync(string identityId, bool enabled, CancellationToken ct = default) =>
        Task.Run(() => Check("set_community_relays_enabled",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_set_community_relays_enabled(h, identityId, enabled))), ct);

    public Task SetSplitDnsAsync(string identityId, bool enabled, CancellationToken ct = default) =>
        Task.Run(() => Check("set_split_dns",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_set_split_dns(h, identityId, enabled))), ct);

    public Task SetCgnatIpv4Async(string identityId, bool enabled, CancellationToken ct = default) =>
        Task.Run(() => Check("set_cgnat_ipv4",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_set_cgnat_ipv4(h, identityId, enabled))), ct);

    public Task SetInboundPairingAllowedAsync(string identityId, bool allowed, CancellationToken ct = default) =>
        Task.Run(() => Check("set_inbound_pairing_allowed",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_set_inbound_pairing_allowed(h, identityId, allowed))), ct);

    public Task SetExitNodeAsync(string identityId, string? peerIdOrName, CancellationToken ct = default) =>
        Task.Run(() => Check("set_exit_node",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_set_exit_node(h, identityId, peerIdOrName))), ct);

    public Task SetPeerExitAllowedAsync(string identityId, string peerIdOrName, bool allowed, CancellationToken ct = default) =>
        Task.Run(() => Check("set_peer_exit_allowed",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_set_peer_exit_allowed(h, identityId, peerIdOrName, allowed))), ct);

    public Task AddRelayAsync(string identityId, string endpoint, bool isTcp, CancellationToken ct = default) =>
        Task.Run(() => Check("add_relay",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_add_relay(h, identityId, endpoint, isTcp))), ct);

    public Task RemoveRelayAsync(string identityId, string endpoint, bool isTcp, CancellationToken ct = default) =>
        Task.Run(() => Check("remove_relay",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_remove_relay(h, identityId, endpoint, isTcp))), ct);

    public Task RestoreDefaultRelaysAsync(string identityId, CancellationToken ct = default) =>
        Task.Run(() => Check("restore_default_relays",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_restore_default_relays(h, identityId))), ct);

    public Task ReprobePeerAsync(string identityId, string peerIdOrName, CancellationToken ct = default) =>
        Task.Run(() => Check("reprobe_peer",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_reprobe_peer(h, identityId, peerIdOrName))), ct);

    public Task RenamePeerAsync(string identityId, string peerIdOrName, string newName, CancellationToken ct = default) =>
        Task.Run(() => Check("rename_peer",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_rename_peer(h, identityId, peerIdOrName, newName))), ct);

    public Task DisconnectPeerAsync(string identityId, string peerIdHex, CancellationToken ct = default) =>
        Task.Run(() => Check("disconnect_peer",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_disconnect_peer(h, identityId, peerIdHex))), ct);

    public Task RemovePeerAsync(string identityId, string peerIdOrName, CancellationToken ct = default) =>
        Task.Run(() => Check("remove_peer",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_remove_peer(h, identityId, peerIdOrName))), ct);

    public Task PingPeerAsync(string identityId, string peerIdOrName, CancellationToken ct = default) =>
        Task.Run(() => Check("ping_peer",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_ping_peer(h, identityId, peerIdOrName))), ct);

    public Task BindDnsNameAsync(string identityId, string label, string peerIdOrName, CancellationToken ct = default) =>
        Task.Run(() => Check("bind_dns_name",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_bind_dns_name(h, identityId, label, peerIdOrName))), ct);

    public Task UnbindDnsNameAsync(string identityId, string label, CancellationToken ct = default) =>
        Task.Run(() => Check("unbind_dns_name",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_unbind_dns_name(h, identityId, label))), ct);

    public Task NotifyWakeAsync(CancellationToken ct = default) =>
        Task.Run(() => Check("notify_wake", WithHandle(NcmeshVpnNative.ncmesh_vpn_notify_wake)), ct);

    public async Task<HubIdentitiesSnapshot> CreateIdentityAsync(
        string newId,
        bool ephemeral,
        bool autoStart,
        CancellationToken ct = default)
    {
        await Task.Run(() => Check("identity_create",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_create(h, newId, ephemeral, autoStart))), ct);
        return await ListIdentitiesAsync(ct);
    }

    public async Task<HubIdentitiesSnapshot> StartIdentityAsync(string identityId, CancellationToken ct = default)
    {
        await Task.Run(() => Check("identity_start",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_start(h, identityId))), ct);
        return await ListIdentitiesAsync(ct);
    }

    public async Task<HubIdentitiesSnapshot> StopIdentityAsync(string identityId, CancellationToken ct = default)
    {
        await Task.Run(() => Check("identity_stop",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_stop(h, identityId))), ct);
        return await ListIdentitiesAsync(ct);
    }

    public async Task<HubIdentitiesSnapshot> DeleteIdentityAsync(string identityId, CancellationToken ct = default)
    {
        await Task.Run(() => Check("identity_delete",
            WithHandle(h => NcmeshVpnNative.ncmesh_vpn_identity_delete(h, identityId))), ct);
        return await ListIdentitiesAsync(ct);
    }

    public Task<ExportBackupResult> ExportIdentityBackupAsync(
        string identityId,
        string passphrase,
        CancellationToken ct = default) =>
        Task.Run(() =>
        {
            var raw = WithHandle(h =>
                NcmeshVpnNative.TakeUtf8String(
                    NcmeshVpnNative.ncmesh_vpn_identity_export_backup_json(h, identityId, passphrase)));
            if (string.IsNullOrWhiteSpace(raw))
            {
                return new ExportBackupResult { Ok = false, Error = "Export returned empty response." };
            }
            return JsonSerializer.Deserialize<ExportBackupResult>(raw, JsonOptions)
                ?? new ExportBackupResult { Ok = false, Error = "Invalid export JSON." };
        }, ct);

    public Task<ImportBackupResult> ImportIdentityBackupAsync(
        string identityId,
        string armoredBackup,
        string passphrase,
        CancellationToken ct = default) =>
        Task.Run(() =>
        {
            var raw = WithHandle(h =>
                NcmeshVpnNative.TakeUtf8String(
                    NcmeshVpnNative.ncmesh_vpn_identity_import_backup_json(h, identityId, armoredBackup, passphrase)));
            if (string.IsNullOrWhiteSpace(raw))
            {
                return new ImportBackupResult { Ok = false, Error = "Import returned empty response." };
            }
            return JsonSerializer.Deserialize<ImportBackupResult>(raw, JsonOptions)
                ?? new ImportBackupResult { Ok = false, Error = "Invalid import JSON." };
        }, ct);

    private T WithHandle<T>(Func<IntPtr, T> call)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed || _handle == IntPtr.Zero, this);
            return call(_handle);
        }
    }

    private static void Check(string op, int code)
    {
        var status = (NcmeshVpnStatus)code;
        if (status != NcmeshVpnStatus.Ok)
        {
            throw new VpnFfiException(op, status);
        }
    }

    public void Dispose()
    {
        IntPtr handle;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            handle = _handle;
            _handle = IntPtr.Zero;
        }
        if (handle != IntPtr.Zero)
        {
            NcmeshVpnNative.ncmesh_vpn_destroy(handle);
        }
    }
}
