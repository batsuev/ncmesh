#ifndef NCMESH_VPN_H
#define NCMESH_VPN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque handle to an ncmesh VPN multi-identity hub instance. */
typedef struct NcmeshVpnHandle NcmeshVpnHandle;

/* Status codes returned by ncmesh_vpn_* functions. */
typedef enum NcmeshVpnStatus {
    NCMESH_VPN_OK = 0,
    NCMESH_VPN_ERR_INVALID_ARG = -1,
    NCMESH_VPN_ERR_NOT_STARTED = -2,
    NCMESH_VPN_ERR_ALREADY_STARTED = -3,
    NCMESH_VPN_ERR_BUSY = -4,
    NCMESH_VPN_ERR_NOT_FOUND = -5,
    NCMESH_VPN_ERR_IO = -6,
    NCMESH_VPN_ERR_INTERNAL = -7,
    NCMESH_VPN_ERR_PANIC = -8,
} NcmeshVpnStatus;

/*
 * Callback invoked on a background engine thread when an authenticated,
 * anti-spoof-validated inbound IP packet (or synthesized *.mesh DNS reply)
 * is ready to be written into the OS TUN / NEPacketTunnelFlow.
 *
 * - context: opaque pointer passed to ncmesh_vpn_set_inbound_callback.
 * - packet:  raw IPv4 or IPv6 packet bytes (valid only during the callback).
 * - len:     byte length of packet.
 * - af:      address family: 4 for IPv4, 6 for IPv6.
 */
typedef void (*NcmeshInboundPacketCallback)(
    void *context,
    const uint8_t *packet,
    size_t len,
    uint8_t af
);

/*
 * Creates a new VPN hub handle without starting sockets yet.
 * Manages "default" at state_dir / seed_dir plus any persisted child identities.
 *
 * - state_dir:          required UTF-8 path to durable peer/floor state directory.
 * - seed_dir:           optional UTF-8 path to external .crypto_seed dir (NULL => state_dir).
 * - node_name:          optional UTF-8 human node label without .mesh suffix (NULL => default).
 * - listen_addr:        optional UTF-8 UDP bind address (NULL => "[::]:0").
 * - use_default_relays: if true, includes default ncmesh 0.1.5 operator UDP/TCP relays.
 * - relay_only:         if true, disables direct UDP probes and address hints.
 *
 * Returns NULL on invalid arguments or internal failure.
 * Caller owns the returned handle and must free it via ncmesh_vpn_destroy.
 */
NcmeshVpnHandle *ncmesh_vpn_create(
    const char *state_dir,
    const char *seed_dir,
    const char *node_name,
    const char *listen_addr,
    bool use_default_relays,
    bool relay_only
);

/*
 * Probes the host's live interfaces and kernel routing table and returns a newly
 * allocated UTF-8 string of "<iface>\t<cidr>\n" lines (bounded and deduplicated)
 * suitable for handing off to a sandboxed Network Extension via
 * ncmesh_vpn_create_with_host_routes.
 *
 * Caller must release with ncmesh_vpn_free_string. Returns NULL on panic.
 */
char *ncmesh_vpn_probe_host_occupied_cidrs(void);

/*
 * Creates a new VPN hub handle with an optional serialized host-route handoff
 * ("<iface>\t<cidr>\n" lines produced by ncmesh_vpn_probe_host_occupied_cidrs).
 *
 * - extra_occupied_cidrs: optional UTF-8 host-route lines (NULL or "" => none).
 *
 * Returns NULL on invalid arguments or internal failure.
 * Caller owns the returned handle and must free it via ncmesh_vpn_destroy.
 */
NcmeshVpnHandle *ncmesh_vpn_create_with_host_routes(
    const char *state_dir,
    const char *seed_dir,
    const char *node_name,
    const char *listen_addr,
    bool use_default_relays,
    bool relay_only,
    const char *extra_occupied_cidrs
);

/* Starts the "default" identity's ncmesh MeshService (start_observed) and L3 packet loops. */
int32_t ncmesh_vpn_start(NcmeshVpnHandle *handle);

/* Gracefully stops ALL running identities in the hub and closes active sessions (idempotent). */
int32_t ncmesh_vpn_stop(NcmeshVpnHandle *handle);

/* Stops all running identities and destroys the handle. Safe to pass NULL. */
void ncmesh_vpn_destroy(NcmeshVpnHandle *handle);

/*
 * Injects an outbound raw L3 IPv4/IPv6 packet read from the single utun / NEPacketTunnelFlow.
 * Serves ALL simultaneously active identities:
 * - UDP/53 queries for *.mesh are answered locally across active identities
 *   (<peer>.<identity>.mesh, <alias>.mesh, and <peer>.mesh with "default" first).
 * - Direct source matches route directly with zero translation.
 * - Default/sibling-source packets targeting a unique peer on another active identity are
 *   auto-translated with exact L3/L4 checksums and restored on inbound reply.
 * - Ambiguous multi-identity targets are dropped and logged cleanly.
 * Non-blocking: drops at edge and returns NCMESH_VPN_ERR_BUSY if the TX queue is full.
 */
int32_t ncmesh_vpn_inject_outbound_packet(
    NcmeshVpnHandle *handle,
    const uint8_t *packet,
    size_t len
);

/*
 * Registers (or clears when callback == NULL) the single hub inbound L3 packet callback
 * serving ALL active identities.
 * Must remain valid until cleared or until ncmesh_vpn_stop / ncmesh_vpn_destroy returns.
 *
 * IMPORTANT: Do NOT re-enter ncmesh_vpn_set_inbound_callback (or call ncmesh_vpn_stop /
 * ncmesh_vpn_destroy) from inside the callback itself; the hub holds the callback
 * synchronization mutex across invocation to guarantee safe teardown, so re-entry
 * will self-deadlock.
 */
int32_t ncmesh_vpn_set_inbound_callback(
    NcmeshVpnHandle *handle,
    NcmeshInboundPacketCallback callback,
    void *context
);

/*
 * Returns a newly allocated UTF-8 JSON string containing the full VPN state snapshot for
 * "default" (including hub-aggregated active_local_ipv6_addrs, active_local_ipv4_addrs,
 * and unioned underlay_excluded_ips across all running identities).
 * Caller must release with ncmesh_vpn_free_string. Returns NULL on error.
 */
char *ncmesh_vpn_snapshot_json(NcmeshVpnHandle *handle);

/*
 * Returns a newly allocated UTF-8 redacted diagnostics bundle string for "default".
 * Never exposes private seeds, invite credentials, or ?query secrets.
 * Caller must release with ncmesh_vpn_free_string. Returns NULL on error.
 */
char *ncmesh_vpn_diagnostics_text(NcmeshVpnHandle *handle);

/* Toggles relay-only privacy mode at runtime on "default". */
int32_t ncmesh_vpn_set_relay_only(NcmeshVpnHandle *handle, bool relay_only);

/* Toggles opt-in community/volunteer edge relay discovery at runtime on "default". */
int32_t ncmesh_vpn_set_community_relays_enabled(NcmeshVpnHandle *handle, bool enabled);

/*
 * Sets or clears the active Exit Node on "default" by peer NodeId, short_id, or name.
 * Pass NULL or "" to return to mesh-only overlay routing.
 */
int32_t ncmesh_vpn_set_exit_node(NcmeshVpnHandle *handle, const char *peer_id_or_name);

/* Grants or revokes exit-node L3 anti-spoof authorization for a specific peer on "default". */
int32_t ncmesh_vpn_set_peer_exit_allowed(
    NcmeshVpnHandle *handle,
    const char *peer_id_or_name,
    bool allowed
);

/* Toggles local *.mesh split-DNS responder on "default" (default: true). */
int32_t ncmesh_vpn_set_split_dns(NcmeshVpnHandle *handle, bool enabled);

/* Toggles deterministic CGNAT IPv4 overlay mapping on "default" (default: true). */
int32_t ncmesh_vpn_set_cgnat_ipv4(NcmeshVpnHandle *handle, bool enabled);

/*
 * Enables or disables accepting new inbound peer enrollments on "default" (default: true).
 * Persisted atomically and enforced immediately via connect_hook without restarting.
 */
int32_t ncmesh_vpn_set_inbound_pairing_allowed(NcmeshVpnHandle *handle, bool allowed);

/*
 * Pairs or connects to a peer on "default" using an ncmesh:// URI.
 * Never logs raw credentials or ?query values.
 */
int32_t ncmesh_vpn_pair_uri(NcmeshVpnHandle *handle, const char *uri);

/*
 * Returns "default"'s shareable ncmesh:// URI.
 * - permanent_private: true => 0.1.5 permanent private address; false => public NodeId URI.
 * - include_relays:    true => embed configured operator relays.
 * - include_direct:    true => include direct LAN hint (suppressed when relay_only is enabled).
 * Caller must release with ncmesh_vpn_free_string. Returns NULL on error.
 */
char *ncmesh_vpn_share_uri(
    NcmeshVpnHandle *handle,
    bool permanent_private,
    bool include_relays,
    bool include_direct
);

/*
 * Parses an ncmesh:// URI without mutating engine state and returns a JSON preview
 * with automatic ?query / credential redaction.
 * Caller must release with ncmesh_vpn_free_string. Returns NULL on null input or panic.
 */
char *ncmesh_vpn_parse_uri_preview_json(const char *uri);

/* Adds a UDP (is_tcp=false) or TCP/443 (is_tcp=true) relay endpoint on "default". */
int32_t ncmesh_vpn_add_relay(NcmeshVpnHandle *handle, const char *endpoint, bool is_tcp);

/* Removes a configured relay endpoint on "default". */
int32_t ncmesh_vpn_remove_relay(NcmeshVpnHandle *handle, const char *endpoint, bool is_tcp);

/* Restores default operator UDP/TCP relays on "default". */
int32_t ncmesh_vpn_restore_default_relays(NcmeshVpnHandle *handle);

/* Triggers a manual path re-probe / reconnect nudge for a peer on "default". */
int32_t ncmesh_vpn_reprobe_peer(NcmeshVpnHandle *handle, const char *peer_id_or_name);

/* Renames a peer on "default" (collision-safe, updates split-DNS & persisted metadata without restart). */
int32_t ncmesh_vpn_rename_peer(
    NcmeshVpnHandle *handle,
    const char *peer_id_or_name,
    const char *new_name
);

/*
 * Binds a custom *.mesh DNS name (e.g. "api" or "db.staging", optional ".mesh" suffix)
 * to a paired peer on "default". Answers split-DNS queries immediately without restart.
 */
int32_t ncmesh_vpn_bind_dns_name(
    NcmeshVpnHandle *handle,
    const char *label,
    const char *peer_id_or_name
);

/*
 * Removes a custom *.mesh DNS name binding on "default" immediately without restart.
 * Returns NCMESH_VPN_ERR_NOT_FOUND if unbound.
 */
int32_t ncmesh_vpn_unbind_dns_name(
    NcmeshVpnHandle *handle,
    const char *label
);

/*
 * Immediately disconnects a peer on "default" (breaking active session, mid-handshake, and
 * pending enrollments and disabling redial) without removing or revoking it.
 */
int32_t ncmesh_vpn_disconnect_peer(NcmeshVpnHandle *handle, const char *peer_node_id_hex);

/*
 * Unpairs, revokes, and removes a peer on "default" (preserving .seq/.floor anti-replay files).
 */
int32_t ncmesh_vpn_remove_peer(NcmeshVpnHandle *handle, const char *peer_id_or_name);

/* Sends an authenticated E2E diagnostic ping to a connected peer on "default". */
int32_t ncmesh_vpn_ping_peer(NcmeshVpnHandle *handle, const char *peer_id_or_name);

/* Notifies ALL active identities in the hub of OS wake or underlay interface change. */
int32_t ncmesh_vpn_notify_wake(NcmeshVpnHandle *handle);

/* ============================================================================
 * Simultaneous Multi-Identity Hub API
 *
 * Unless noted otherwise, passing NULL or "" for identity_id targets "default".
 * ============================================================================ */

/*
 * Returns a newly allocated UTF-8 JSON summary of all managed identities and active
 * single-utun addresses ("default" always first when running):
 *   {"identities":[{"id":...,"kind":"default"|"derived"|"imported","generation":N,
 *     "ephemeral":bool,"running":bool,"relay_only":bool,"community_relays_enabled":bool,
 *     "split_dns_enabled":bool,"inbound_pairing_allowed":bool,"exit_node_id":...,"exit_node_name":...,
 *     "node_id":...,"short_id":...,"overlay_ipv6":...,"cgnat_ipv4":...,
 *     "peers_online":N,"peers_total":N,"rx_mbps":F,"tx_mbps":F,"dns_bindings_count":N}],
 *    "active_local_ipv6_addrs":[...],"active_local_ipv4_addrs":[...],
 *    "all_underlay_excluded_ips":[...]}
 * Caller must release with ncmesh_vpn_free_string. Returns NULL on error.
 */
char *ncmesh_vpn_identities_json(NcmeshVpnHandle *handle);

/*
 * Derives a new child local identity from the single master key (zero extra Keychain entries).
 * - identity_id: required lowercase [a-z0-9][a-z0-9_-]*[a-z0-9] (not "default").
 * - ephemeral:   if true, lives in a private 0700 temp dir wiped on delete/destroy.
 * - auto_start:  if true, hydrates and starts the identity immediately alongside running siblings.
 */
int32_t ncmesh_vpn_identity_create(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    bool ephemeral,
    bool auto_start
);

/* Hydrates and starts identity_id simultaneously alongside all other running identities. */
int32_t ncmesh_vpn_identity_start(
    NcmeshVpnHandle *handle,
    const char *identity_id
);

/*
 * Stops ONLY identity_id (without stopping other running identities), purges its reverse-NAT
 * flows, and securely wipes its transient hydrated .crypto_seed if non-default.
 */
int32_t ncmesh_vpn_identity_stop(
    NcmeshVpnHandle *handle,
    const char *identity_id
);

/*
 * Permanently deletes a non-default identity (stopping it first if running) and securely
 * wipes any seed/wrapped key material. Refuses deleting "default" (NCMESH_VPN_ERR_INVALID_ARG).
 */
int32_t ncmesh_vpn_identity_delete(
    NcmeshVpnHandle *handle,
    const char *identity_id
);

/*
 * Returns a newly allocated UTF-8 JSON snapshot for identity_id (including hub-aggregated
 * active_local_ipv6_addrs, active_local_ipv4_addrs, and unioned underlay_excluded_ips).
 * Caller must release with ncmesh_vpn_free_string. Returns NULL on error.
 */
char *ncmesh_vpn_identity_snapshot_json(
    NcmeshVpnHandle *handle,
    const char *identity_id
);

/*
 * Returns a newly allocated UTF-8 redacted diagnostics bundle for identity_id.
 * Caller must release with ncmesh_vpn_free_string. Returns NULL on error.
 */
char *ncmesh_vpn_identity_diagnostics_text(
    NcmeshVpnHandle *handle,
    const char *identity_id
);

/*
 * Returns identity_id's shareable ncmesh:// URI.
 * Caller must release with ncmesh_vpn_free_string. Returns NULL on error.
 */
char *ncmesh_vpn_identity_share_uri(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    bool permanent_private,
    bool include_relays,
    bool include_direct
);

/* Pairs/connects to a peer on identity_id via an ncmesh:// URI. */
int32_t ncmesh_vpn_identity_pair_uri(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    const char *uri
);

/* Adds a UDP or TCP/443 relay endpoint on identity_id. */
int32_t ncmesh_vpn_identity_add_relay(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    const char *endpoint,
    bool is_tcp
);

/* Removes a configured relay endpoint on identity_id. */
int32_t ncmesh_vpn_identity_remove_relay(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    const char *endpoint,
    bool is_tcp
);

/* Restores default operator UDP/TCP relays on identity_id. */
int32_t ncmesh_vpn_identity_restore_default_relays(
    NcmeshVpnHandle *handle,
    const char *identity_id
);

/* Toggles relay-only privacy mode at runtime on identity_id. */
int32_t ncmesh_vpn_identity_set_relay_only(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    bool relay_only
);

/* Toggles opt-in community/volunteer edge relay discovery at runtime on identity_id. */
int32_t ncmesh_vpn_identity_set_community_relays_enabled(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    bool enabled
);

/* Sets or clears the active Exit Node on identity_id (NULL or "" clears). */
int32_t ncmesh_vpn_identity_set_exit_node(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    const char *peer_id_or_name
);

/* Grants or revokes exit-node L3 anti-spoof authorization for a peer on identity_id. */
int32_t ncmesh_vpn_identity_set_peer_exit_allowed(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    const char *peer_id_or_name,
    bool allowed
);

/* Toggles local *.mesh split-DNS responder on identity_id. */
int32_t ncmesh_vpn_identity_set_split_dns(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    bool enabled
);

/* Toggles deterministic CGNAT IPv4 overlay mapping on identity_id. */
int32_t ncmesh_vpn_identity_set_cgnat_ipv4(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    bool enabled
);

/* Enables or disables accepting new inbound peer enrollments on identity_id (persisted, live). */
int32_t ncmesh_vpn_identity_set_inbound_pairing_allowed(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    bool allowed
);

/* Triggers a manual path re-probe / reconnect nudge for a peer on identity_id. */
int32_t ncmesh_vpn_identity_reprobe_peer(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    const char *peer_id_or_name
);

/* Renames a peer on identity_id without restart. */
int32_t ncmesh_vpn_identity_rename_peer(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    const char *peer_id_or_name,
    const char *new_name
);

/* Immediately disconnects a peer on identity_id without removing or revoking it. */
int32_t ncmesh_vpn_identity_disconnect_peer(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    const char *peer_node_id_hex
);

/* Unpairs, revokes, and removes a peer on identity_id (preserving .seq/.floor anti-replay files). */
int32_t ncmesh_vpn_identity_remove_peer(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    const char *peer_id_or_name
);

/* Sends an authenticated E2E diagnostic ping to a connected peer on identity_id. */
int32_t ncmesh_vpn_identity_ping_peer(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    const char *peer_id_or_name
);

/* Binds a custom *.mesh DNS name to a paired peer on identity_id without restart. */
int32_t ncmesh_vpn_identity_bind_dns_name(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    const char *label,
    const char *peer_id_or_name
);

/* Removes a custom *.mesh DNS name binding on identity_id without restart. */
int32_t ncmesh_vpn_identity_unbind_dns_name(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    const char *label
);

/*
 * Exports identity_id (NULL / "" => "default") managed by handle into a cross-OS
 * passphrase-encrypted, ASCII-armored .ncmesh-id JSON result:
 *   {"ok":true,"node_id":"...","short_id":"...","peer_files":N,"has_desktop_state":bool,
 *    "armored":"-----BEGIN NCMESH ENCRYPTED IDENTITY-----...","error":null}
 * Caller must release with ncmesh_vpn_free_string (which wipes memory before freeing).
 */
char *ncmesh_vpn_identity_export_backup_json(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    const char *passphrase
);

/*
 * Validates, stops identity_id if running, imports an ASCII-armored .ncmesh-id backup into
 * identity_id (wrapping non-default seeds under the single master key), and restarts
 * identity_id if it was running, returning a structured JSON result:
 *   {"ok":true,"node_id":"...","short_id":"...","peer_files":N,
 *    "restored_desktop_state":bool,"same_identity":bool,"error":null}
 * Supports creating a new persistent non-default slot or replacing an existing slot in place.
 * Caller must release with ncmesh_vpn_free_string.
 */
char *ncmesh_vpn_identity_import_backup_json(
    NcmeshVpnHandle *handle,
    const char *identity_id,
    const char *armored_backup,
    const char *passphrase
);

/* ============================================================================
 * Standalone Directory Identity Backup API (Backward-Compatible)
 * ============================================================================ */

/*
 * Exports <seed_dir>/.crypto_seed, <state_dir>/peers/ files, and optional desktop state
 * into a cross-OS passphrase-encrypted, ASCII-armored .ncmesh-id JSON result:
 *   {"ok":true,"node_id":"...","short_id":"...","peer_files":N,"has_desktop_state":bool,
 *    "armored":"-----BEGIN NCMESH ENCRYPTED IDENTITY-----...","error":null}
 *
 * - state_dir:  required UTF-8 path to durable state directory.
 * - seed_dir:   optional UTF-8 path to external .crypto_seed dir (NULL => state_dir).
 * - passphrase: required UTF-8 passphrase (>= 8 bytes).
 *
 * Caller must release with ncmesh_vpn_free_string (which wipes memory before freeing).
 * Returns NULL only on unexpected panic.
 */
char *ncmesh_vpn_export_identity_backup_json(
    const char *state_dir,
    const char *seed_dir,
    const char *passphrase
);

/*
 * Verifies, decrypts, and atomically restores an ASCII-armored .ncmesh-id backup into
 * state_dir / seed_dir, returning a structured JSON result:
 *   {"ok":true,"node_id":"...","short_id":"...","peer_files":N,
 *    "restored_desktop_state":bool,"same_identity":bool,"error":null}
 *
 * Refuses to overwrite while another ncmesh process holds <state_dir>/.store.lock.
 * Caller must release with ncmesh_vpn_free_string. Returns NULL only on unexpected panic.
 */
char *ncmesh_vpn_import_identity_backup_json(
    const char *state_dir,
    const char *seed_dir,
    const char *armored_backup,
    const char *passphrase
);

/* Frees a heap-allocated UTF-8 string returned by ncmesh_vpn_*. Safe to pass NULL. */
void ncmesh_vpn_free_string(char *ptr);

/* ============================================================================
 * Cross-Platform Hardware Security Key Custody (.crypto_seed.hwkey)
 * ============================================================================ */

/* Securely wipes len bytes in buf using mesh_crypto_wipe. Safe when buf == NULL or len == 0. */
void ncmesh_vpn_wipe_bytes(uint8_t *buf, size_t len);

/*
 * Generates a fresh 32-byte CSPRNG challenge/salt encoded as 64 lowercase hex characters.
 * Caller must release with ncmesh_vpn_free_string. Returns NULL on error.
 */
char *ncmesh_vpn_hwkey_generate_challenge_hex(void);

/*
 * Inspects <seed_dir> (or <state_dir> when seed_dir == NULL) for .crypto_seed.hwkey and
 * plaintext .crypto_seed, returning a JSON summary:
 *   {"ok":true,"has_envelope":bool,"has_plaintext_seed":bool,"node_id":"..."|null,
 *    "slots":[...],"error":null}
 * Caller must release with ncmesh_vpn_free_string.
 */
char *ncmesh_vpn_hwkey_inspect_json(
    const char *state_dir,
    const char *seed_dir
);

/*
 * Seals .crypto_seed (or generates a fresh 32-byte seed when generate_if_missing is true)
 * into a new 0600 .crypto_seed.hwkey envelope using the caller-provided hardware secret.
 * Wipes plaintext .crypto_seed on disk unless keep_plaintext is true.
 * Caller must release with ncmesh_vpn_free_string.
 */
char *ncmesh_vpn_hwkey_enroll_json(
    const char *state_dir,
    const char *seed_dir,
    const char *slot_meta_json,
    const uint8_t *secret,
    size_t secret_len,
    bool generate_if_missing,
    bool keep_plaintext
);

/*
 * Unwraps .crypto_seed.hwkey using an enrolled slot + hardware secret and appends a backup
 * hardware key slot. Caller must release with ncmesh_vpn_free_string.
 */
char *ncmesh_vpn_hwkey_add_slot_json(
    const char *state_dir,
    const char *seed_dir,
    const char *unlock_slot_selector,
    const uint8_t *unlock_secret,
    size_t unlock_secret_len,
    const char *new_slot_meta_json,
    const uint8_t *new_secret,
    size_t new_secret_len
);

/*
 * Verifies an enrolled slot + hardware secret against .crypto_seed.hwkey without writing
 * plaintext to disk. Caller must release with ncmesh_vpn_free_string.
 */
char *ncmesh_vpn_hwkey_verify_json(
    const char *state_dir,
    const char *seed_dir,
    const char *slot_selector,
    const uint8_t *secret,
    size_t secret_len
);

/*
 * Unwraps the 32-byte .crypto_seed from .crypto_seed.hwkey into out_seed_32.
 * Refuses if a plaintext .crypto_seed coexists on disk.
 * Returns NCMESH_VPN_OK (0) on success, negative NcmeshVpnStatus on error.
 */
int32_t ncmesh_vpn_hwkey_unwrap_seed(
    const char *state_dir,
    const char *seed_dir,
    const char *slot_selector,
    const uint8_t *secret,
    size_t secret_len,
    uint8_t *out_seed_32
);

/*
 * Removes an enrolled hardware key slot by ID or label. Refuses removing the last remaining slot.
 * Caller must release with ncmesh_vpn_free_string.
 */
char *ncmesh_vpn_hwkey_remove_slot_json(
    const char *state_dir,
    const char *seed_dir,
    const char *slot_selector
);

/*
 * Unseals .crypto_seed.hwkey back into a 0600 plaintext .crypto_seed on disk, removing
 * .crypto_seed.hwkey unless keep_sealed is true. Caller must release with ncmesh_vpn_free_string.
 */
char *ncmesh_vpn_hwkey_unseal_json(
    const char *state_dir,
    const char *seed_dir,
    const char *slot_selector,
    const uint8_t *secret,
    size_t secret_len,
    bool keep_sealed
);

#ifdef __cplusplus
}
#endif

#endif /* NCMESH_VPN_H */
