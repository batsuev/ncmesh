using System.IO.Pipes;
using System.Text;
using System.Text.Json;

namespace NcmeshCore;

public sealed class NamedPipeIpcException : Exception
{
    public NamedPipeIpcException(string message, Exception? inner = null)
        : base(message, inner)
    {
    }
}

/// <summary>
/// Abstract transport for newline-delimited JSON IPC so <see cref="NamedPipeIpcClient"/>
/// can be unit-tested deterministically without a live Windows Service.
/// </summary>
public interface INamedPipeTransport
{
    Task<string> SendRequestAsync(string requestJson, CancellationToken ct = default);
}

/// <summary>
/// Live Windows Named Pipe transport talking to <c>ncmesh-vpnd-win</c> over <c>\\.\pipe\ncmesh-vpnd</c>
/// with bounded timeouts and strict response byte caps.
/// </summary>
public sealed class WindowsNamedPipeTransport : INamedPipeTransport
{
    private readonly NcmeshSettings _settings;
    private readonly string _pipeName;

    public WindowsNamedPipeTransport(NcmeshSettings? settings = null, string? pipeName = null)
    {
        _settings = settings ?? NcmeshSettings.Standard;
        var raw = pipeName ?? _settings.Ipc.PipeName;
        // NamedPipeClientStream takes the leaf name without \\.\pipe\ prefix.
        _pipeName = raw.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase)
            ? raw[@"\\.\pipe\".Length..]
            : raw;
    }

    public async Task<string> SendRequestAsync(string requestJson, CancellationToken ct = default)
    {
        var payload = Encoding.UTF8.GetBytes(requestJson.EndsWith('\n') ? requestJson : requestJson + "\n");
        if (payload.Length > _settings.Ipc.MaxRequestBytes)
        {
            throw new NamedPipeIpcException("IPC request exceeds maximum byte cap.");
        }

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(_settings.Ipc.Timeout);

        try
        {
            await using var pipe = new NamedPipeClientStream(
                ".",
                _pipeName,
                PipeDirection.InOut,
                PipeOptions.Asynchronous);

            await pipe.ConnectAsync(linked.Token).ConfigureAwait(false);
            await pipe.WriteAsync(payload, linked.Token).ConfigureAwait(false);
            await pipe.FlushAsync(linked.Token).ConfigureAwait(false);

            var maxResp = _settings.Ipc.MaxResponseBytes;
            using var ms = new MemoryStream();
            var buf = new byte[8192];
            while (true)
            {
                var n = await pipe.ReadAsync(buf, linked.Token).ConfigureAwait(false);
                if (n == 0)
                {
                    break;
                }
                if (ms.Length + n > maxResp)
                {
                    throw new NamedPipeIpcException("IPC response exceeds maximum byte cap.");
                }
                ms.Write(buf, 0, n);
            }

            return Encoding.UTF8.GetString(ms.ToArray()).TrimEnd('\r', '\n');
        }
        catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
        {
            throw new NamedPipeIpcException(
                $"ncmesh-vpnd-win IPC timed out after {_settings.Ipc.Timeout.TotalSeconds:F1} s.", ex);
        }
        catch (NamedPipeIpcException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new NamedPipeIpcException($"ncmesh-vpnd-win IPC failed on '{_pipeName}': {ex.Message}", ex);
        }
    }
}

/// <summary>
/// Typed JSON IPC client talking to <c>ncmesh-vpnd-win</c> (Wintun service).
/// </summary>
public sealed class NamedPipeIpcClient : IVpnBackend
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
    };

    private readonly INamedPipeTransport _transport;
    private readonly int _maxResponseBytes;

    public NamedPipeIpcClient(INamedPipeTransport? transport = null, NcmeshSettings? settings = null)
    {
        var cfg = settings ?? NcmeshSettings.Standard;
        _transport = transport ?? new WindowsNamedPipeTransport(cfg);
        _maxResponseBytes = cfg.Ipc.MaxResponseBytes;
    }

    public async Task<List<TunnelSummary>> ListTunnelsAsync(CancellationToken ct = default)
    {
        var reply = await RequestAsync<DaemonTunnelListReply>(
            new { action = "list_tunnels" }, ct).ConfigureAwait(false);
        if (!reply.Ok)
        {
            throw new NamedPipeIpcException(reply.Error ?? "list_tunnels failed.");
        }
        return reply.Tunnels;
    }

    public Task<VpnSnapshot> GetSnapshotAsync(string identityId, CancellationToken ct = default) =>
        RequestAsync<VpnSnapshot>(new { action = "get_snapshot", identity_id = identityId }, ct);

    public Task<HubIdentitiesSnapshot> ListIdentitiesAsync(CancellationToken ct = default) =>
        RequestAsync<HubIdentitiesSnapshot>(new { action = "list_identities" }, ct);

    public Task<string> GetDiagnosticsAsync(string identityId, CancellationToken ct = default) =>
        SendRawAsync(new { action = "get_diagnostics", identity_id = identityId }, ct);

    public async Task<string> ShareUriAsync(
        string identityId,
        bool permanentPrivate,
        bool includeRelays,
        bool includeDirect,
        CancellationToken ct = default)
    {
        var reply = await RequestAsync<ShareUriReply>(new
        {
            action = "share_uri",
            identity_id = identityId,
            permanent_private = permanentPrivate,
            include_relays = includeRelays,
            include_direct = includeDirect,
        }, ct).ConfigureAwait(false);
        if (!reply.Ok || string.IsNullOrEmpty(reply.Uri))
        {
            throw new NamedPipeIpcException(reply.Error ?? "share_uri failed.");
        }
        return reply.Uri;
    }

    public Task PairUriAsync(string identityId, string uri, CancellationToken ct = default) =>
        RequestOkAsync(new { action = "pair_uri", identity_id = identityId, uri }, ct);

    public Task SetRelayOnlyAsync(string identityId, bool enabled, CancellationToken ct = default) =>
        RequestOkAsync(new { action = "set_relay_only", identity_id = identityId, enabled }, ct);

    public Task SetCommunityRelaysEnabledAsync(string identityId, bool enabled, CancellationToken ct = default) =>
        RequestOkAsync(new { action = "set_community_relays_enabled", identity_id = identityId, enabled }, ct);

    public Task SetSplitDnsAsync(string identityId, bool enabled, CancellationToken ct = default) =>
        RequestOkAsync(new { action = "set_split_dns", identity_id = identityId, enabled }, ct);

    public Task SetCgnatIpv4Async(string identityId, bool enabled, CancellationToken ct = default) =>
        RequestOkAsync(new { action = "set_cgnat_ipv4", identity_id = identityId, enabled }, ct);

    public Task SetInboundPairingAllowedAsync(string identityId, bool allowed, CancellationToken ct = default) =>
        RequestOkAsync(new { action = "set_inbound_pairing_allowed", identity_id = identityId, allowed }, ct);

    public Task SetExitNodeAsync(string identityId, string? peerIdOrName, CancellationToken ct = default) =>
        RequestOkAsync(new { action = "set_exit_node", identity_id = identityId, peer_id = peerIdOrName }, ct);

    public Task SetPeerExitAllowedAsync(string identityId, string peerIdOrName, bool allowed, CancellationToken ct = default) =>
        RequestOkAsync(new { action = "set_peer_exit_allowed", identity_id = identityId, peer_id = peerIdOrName, allowed }, ct);

    public Task AddRelayAsync(string identityId, string endpoint, bool isTcp, CancellationToken ct = default) =>
        RequestOkAsync(new { action = "add_relay", identity_id = identityId, endpoint, is_tcp = isTcp }, ct);

    public Task RemoveRelayAsync(string identityId, string endpoint, bool isTcp, CancellationToken ct = default) =>
        RequestOkAsync(new { action = "remove_relay", identity_id = identityId, endpoint, is_tcp = isTcp }, ct);

    public Task RestoreDefaultRelaysAsync(string identityId, CancellationToken ct = default) =>
        RequestOkAsync(new { action = "restore_default_relays", identity_id = identityId }, ct);

    public Task ReprobePeerAsync(string identityId, string peerIdOrName, CancellationToken ct = default) =>
        RequestOkAsync(new { action = "reprobe_peer", identity_id = identityId, peer_id = peerIdOrName }, ct);

    public Task RenamePeerAsync(string identityId, string peerIdOrName, string newName, CancellationToken ct = default) =>
        RequestOkAsync(new { action = "rename_peer", identity_id = identityId, peer_id = peerIdOrName, new_name = newName }, ct);

    public Task DisconnectPeerAsync(string identityId, string peerIdHex, CancellationToken ct = default) =>
        RequestOkAsync(new { action = "disconnect_peer", identity_id = identityId, peer_id = peerIdHex }, ct);

    public Task RemovePeerAsync(string identityId, string peerIdOrName, CancellationToken ct = default) =>
        RequestOkAsync(new { action = "remove_peer", identity_id = identityId, peer_id = peerIdOrName }, ct);

    public async Task PingPeerAsync(string identityId, string peerIdOrName, CancellationToken ct = default)
    {
        var reply = await RequestAsync<PingReply>(
            new { action = "ping_peer", identity_id = identityId, peer_id = peerIdOrName }, ct).ConfigureAwait(false);
        if (!reply.Ok)
        {
            throw new NamedPipeIpcException(reply.Error ?? "ping_peer failed.");
        }
    }

    public Task BindDnsNameAsync(string identityId, string label, string peerIdOrName, CancellationToken ct = default) =>
        RequestOkAsync(new { action = "bind_dns_name", identity_id = identityId, label, peer_id = peerIdOrName }, ct);

    public Task UnbindDnsNameAsync(string identityId, string label, CancellationToken ct = default) =>
        RequestOkAsync(new { action = "unbind_dns_name", identity_id = identityId, label }, ct);

    public Task NotifyWakeAsync(CancellationToken ct = default) =>
        RequestOkAsync(new { action = "notify_wake" }, ct);

    public Task<HubIdentitiesSnapshot> CreateIdentityAsync(
        string newId,
        bool ephemeral,
        bool autoStart,
        CancellationToken ct = default) =>
        RequestAsync<HubIdentitiesSnapshot>(new
        {
            action = "identity_create",
            id = newId,
            ephemeral,
            auto_start = autoStart,
        }, ct);

    public Task<HubIdentitiesSnapshot> StartIdentityAsync(string identityId, CancellationToken ct = default) =>
        RequestAsync<HubIdentitiesSnapshot>(new { action = "identity_start", id = identityId }, ct);

    public Task<HubIdentitiesSnapshot> StopIdentityAsync(string identityId, CancellationToken ct = default) =>
        RequestAsync<HubIdentitiesSnapshot>(new { action = "identity_stop", id = identityId }, ct);

    public Task<HubIdentitiesSnapshot> DeleteIdentityAsync(string identityId, CancellationToken ct = default) =>
        RequestAsync<HubIdentitiesSnapshot>(new { action = "identity_delete", id = identityId }, ct);

    public Task<ExportBackupResult> ExportIdentityBackupAsync(
        string identityId,
        string passphrase,
        CancellationToken ct = default) =>
        RequestAsync<ExportBackupResult>(new
        {
            action = "identity_export_backup",
            id = identityId,
            passphrase,
        }, ct);

    public Task<ImportBackupResult> ImportIdentityBackupAsync(
        string identityId,
        string armoredBackup,
        string passphrase,
        CancellationToken ct = default) =>
        RequestAsync<ImportBackupResult>(new
        {
            action = "identity_import_backup",
            id = identityId,
            armored = armoredBackup,
            passphrase,
        }, ct);

    private async Task<string> SendRawAsync(object payload, CancellationToken ct)
    {
        var json = JsonSerializer.Serialize(payload);
        var raw = await _transport.SendRequestAsync(json, ct).ConfigureAwait(false);
        if (Encoding.UTF8.GetByteCount(raw) > _maxResponseBytes)
        {
            throw new NamedPipeIpcException("IPC response exceeds maximum byte cap.");
        }
        return raw;
    }

    private async Task RequestOkAsync(object payload, CancellationToken ct)
    {
        var reply = await RequestAsync<GenericIpcReply>(payload, ct).ConfigureAwait(false);
        if (!reply.Ok)
        {
            throw new NamedPipeIpcException(reply.Error ?? "ncmesh-vpnd-win rejected request.");
        }
    }

    private async Task<T> RequestAsync<T>(object payload, CancellationToken ct)
    {
        var raw = await SendRawAsync(payload, ct).ConfigureAwait(false);
        using var doc = JsonDocument.Parse(raw);
        if (doc.RootElement.ValueKind == JsonValueKind.Object
            && doc.RootElement.TryGetProperty("ok", out var okProp)
            && okProp.ValueKind == JsonValueKind.False)
        {
            var err = doc.RootElement.TryGetProperty("error", out var errProp)
                ? errProp.GetString()
                : null;
            throw new NamedPipeIpcException(err ?? "ncmesh-vpnd-win returned an error.");
        }
        return JsonSerializer.Deserialize<T>(raw, JsonOptions)
            ?? throw new NamedPipeIpcException($"Failed to parse {typeof(T).Name} JSON.");
    }
}
