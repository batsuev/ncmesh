using System.Runtime.InteropServices;

namespace NcmeshCore;

/// <summary>
/// Status codes returned by `ncmesh_vpn_*` C ABI functions (mirrors `ncmesh_vpn.h`).
/// </summary>
public enum NcmeshVpnStatus : int
{
    Ok = 0,
    ErrInvalidArg = -1,
    ErrNotStarted = -2,
    ErrAlreadyStarted = -3,
    ErrBusy = -4,
    ErrNotFound = -5,
    ErrIo = -6,
    ErrInternal = -7,
    ErrPanic = -8,
}

/// <summary>
/// Direct P/Invoke bindings to `ncmesh_vpn_core.dll` matching
/// `src/clients/shared/vpn-core/include/ncmesh_vpn.h` byte-for-byte.
///
/// IMPORTANT: Every C99 `bool` parameter is explicitly marshaled with `[MarshalAs(UnmanagedType.I1)]`
/// because C#'s default `bool` P/Invoke marshaling uses 4-byte Win32 `BOOL`.
/// </summary>
internal static class NcmeshVpnNative
{
    private const string DllName = "ncmesh_vpn_core";

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern IntPtr ncmesh_vpn_create(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string stateDir,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? seedDir,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? nodeName,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? listenAddr,
        [MarshalAs(UnmanagedType.I1)] bool useDefaultRelays,
        [MarshalAs(UnmanagedType.I1)] bool relayOnly);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern IntPtr ncmesh_vpn_create_with_host_routes(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string stateDir,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? seedDir,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? nodeName,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? listenAddr,
        [MarshalAs(UnmanagedType.I1)] bool useDefaultRelays,
        [MarshalAs(UnmanagedType.I1)] bool relayOnly,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? extraOccupiedCidrs);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern IntPtr ncmesh_vpn_probe_host_occupied_cidrs();

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_start(IntPtr handle);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_stop(IntPtr handle);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern void ncmesh_vpn_destroy(IntPtr handle);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern IntPtr ncmesh_vpn_parse_uri_preview_json(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string uri);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_notify_wake(IntPtr handle);

    // Multi-identity hub API (NULL or "" targets "default").

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern IntPtr ncmesh_vpn_identities_json(IntPtr handle);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_create(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string identityId,
        [MarshalAs(UnmanagedType.I1)] bool ephemeral,
        [MarshalAs(UnmanagedType.I1)] bool autoStart);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_start(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string identityId);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_stop(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string identityId);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_delete(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string identityId);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern IntPtr ncmesh_vpn_identity_snapshot_json(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern IntPtr ncmesh_vpn_identity_diagnostics_text(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern IntPtr ncmesh_vpn_identity_share_uri(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.I1)] bool permanentPrivate,
        [MarshalAs(UnmanagedType.I1)] bool includeRelays,
        [MarshalAs(UnmanagedType.I1)] bool includeDirect);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_pair_uri(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string uri);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_add_relay(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string endpoint,
        [MarshalAs(UnmanagedType.I1)] bool isTcp);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_remove_relay(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string endpoint,
        [MarshalAs(UnmanagedType.I1)] bool isTcp);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_restore_default_relays(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_set_relay_only(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.I1)] bool relayOnly);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_set_community_relays_enabled(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.I1)] bool enabled);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_set_exit_node(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? peerIdOrName);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_set_peer_exit_allowed(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string peerIdOrName,
        [MarshalAs(UnmanagedType.I1)] bool allowed);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_set_split_dns(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.I1)] bool enabled);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_set_cgnat_ipv4(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.I1)] bool enabled);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_set_inbound_pairing_allowed(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.I1)] bool allowed);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_reprobe_peer(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string peerIdOrName);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_rename_peer(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string peerIdOrName,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string newName);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_disconnect_peer(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string peerNodeIdHex);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_remove_peer(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string peerIdOrName);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_ping_peer(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string peerIdOrName);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_bind_dns_name(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string label,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string peerIdOrName);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern int ncmesh_vpn_identity_unbind_dns_name(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string label);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern IntPtr ncmesh_vpn_identity_export_backup_json(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string passphrase);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern IntPtr ncmesh_vpn_identity_import_backup_json(
        IntPtr handle,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? identityId,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string armoredBackup,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string passphrase);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    internal static extern void ncmesh_vpn_free_string(IntPtr ptr);

    internal static string? TakeUtf8String(IntPtr ptr)
    {
        if (ptr == IntPtr.Zero)
        {
            return null;
        }
        try
        {
            return Marshal.PtrToStringUTF8(ptr);
        }
        finally
        {
            ncmesh_vpn_free_string(ptr);
        }
    }
}
