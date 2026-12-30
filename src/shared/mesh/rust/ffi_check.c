#if !defined(__FreeBSD__) && !defined(__OpenBSD__) && !defined(__NetBSD__) && \
    !defined(__DragonFly__)
#define _GNU_SOURCE
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#include <windows.h>
#elif !defined(__wasm__)
#include <fcntl.h>
#include <sys/file.h>
#include <time.h>
#endif

#include "mesh/crypto.h"
#include "mesh/mesh.h"
#define MESH_FFI_LAYOUT
#include "../src/control.h"

/* Enum signedness is implementation-defined. Both valid statuses have
   the same representation with either signedness. */
_Static_assert(sizeof(mesh_status) == sizeof(int32_t) &&
               _Alignof(mesh_status) == _Alignof(int32_t) &&
               MESH_OK == 0 && MESH_REJECT == 1, "mesh_status ABI");

size_t mesh_ffi_state_layout(size_t index)
{
    static const size_t layout[] = {
        sizeof(mesh_cookie_keys), _Alignof(mesh_cookie_keys),
        sizeof(mesh_rate_bucket), _Alignof(mesh_rate_bucket),
        sizeof(mesh_send), _Alignof(mesh_send),
        sizeof(mesh_verify), _Alignof(mesh_verify),
        sizeof(mesh_slot), _Alignof(mesh_slot),
        sizeof(mesh_session), _Alignof(mesh_session),
    };
    return index < sizeof layout / sizeof *layout ? layout[index] : SIZE_MAX;
}

size_t mesh_ffi_control_layout(size_t index)
{
    return index < sizeof mesh_control_layout / sizeof *mesh_control_layout
        ? mesh_control_layout[index] : SIZE_MAX;
}

/* The scoring API consists only of fixed-width values. Check the exact
   signatures used by rust/sys.rs without adding layout-dependent state. */
_Static_assert(_Generic(&mesh_path_loss_update, uint32_t (*)(uint32_t, uint8_t): 1, default: 0),
               "loss update ABI");
_Static_assert(_Generic(&mesh_path_score_ms, uint32_t (*)(uint32_t, uint32_t): 1, default: 0),
               "path score ABI");
_Static_assert(_Generic(&mesh_path_wins, uint8_t (*)(uint32_t, uint32_t): 1, default: 0),
               "path comparison ABI");

_Static_assert(_Generic(&mesh_relay_peers_nonce,
                        mesh_status (*)(const uint8_t *, uint32_t, uint8_t *): 1, default: 0),
               "Peers nonce ABI");

_Static_assert(_Generic(&mesh_rate_bucket_init,
                        void (*)(mesh_rate_bucket *, uint32_t, uint32_t, uint64_t): 1, default: 0),
               "rate bucket initialization ABI");
_Static_assert(_Generic(&mesh_rate_bucket_take,
                        mesh_status (*)(mesh_rate_bucket *, uint32_t, uint64_t): 1, default: 0),
               "rate bucket charge ABI");

size_t mesh_ffi_sizeof_path(void) { return sizeof(mesh_path); }
size_t mesh_ffi_alignof_path(void) { return _Alignof(mesh_path); }

_Static_assert(MESH_M1_SIZE == 3562 && MESH_HEADER_SIZE == 237 && MESH_TRANSCRIPT_SIZE == 11432,
               "pinned handshake ABI");
_Static_assert(_Generic(&mesh_link_init,
    mesh_status (*)(mesh_link *, const uint8_t *, const uint8_t *, const uint8_t *,
                    const uint8_t *, const uint8_t *, uint64_t): 1, default: 0), "link keys ABI");

/* Largest M1 fragment includes the cookie and a nonzero index. */
_Static_assert(MESH_FLIGHT_CHUNK + 154 <= MESH_RELAY_TRUNK_MAX_INNER, "handshake trunk MTU");
_Static_assert(MESH_INTRO_SIZE == 4240 && MESH_INTRO_PART_SIZE == 848 &&
               MESH_INTRO_PUSH_SIZE == 1035, "sealed introduction ABI");
_Static_assert(MESH_INTRO_PARTS * MESH_INTRO_PART_SIZE == MESH_INTRO_SIZE, "whole fragments");
_Static_assert(MESH_INTRO_PUSH_SIZE <= MESH_RELAY_TRUNK_MAX_INNER, "enrollment trunk MTU");
_Static_assert(MESH_DATA_HEADER_SIZE + MESH_CHUNK + MESH_RECORD_OVERHEAD <=
                   MESH_RELAY_TRUNK_MAX_INNER,
               "record trunk MTU");
_Static_assert(MESH_STREAM_HEADER_SIZE + MESH_STREAM_MAX_PAYLOAD == MESH_CHUNK, "stream MTU");
_Static_assert(MESH_STREAM_HEADER_SIZE + MESH_STREAM_TRUNK_PAYLOAD + MESH_DATA_HEADER_SIZE +
                       MESH_RECORD_OVERHEAD + MESH_RELAY_TRUNK_HEADER_SIZE <=
                   1120u,
               "stream trunk payload fits in one inter-relay trunk frame");
size_t mesh_ffi_data_payload_offset(void) { return offsetof(mesh_data, payload_offset); }
size_t mesh_ffi_sizeof_data(void) { return sizeof(mesh_data); }
size_t mesh_ffi_alignof_data(void) { return _Alignof(mesh_data); }

size_t mesh_ffi_sizeof_node(void) { return sizeof(mesh_node); }
size_t mesh_ffi_alignof_node(void) { return _Alignof(mesh_node); }

size_t mesh_ffi_sizeof_link(void) { return sizeof(mesh_link); }
size_t mesh_ffi_alignof_link(void) { return _Alignof(mesh_link); }

size_t mesh_ffi_sizeof_entry(void) { return sizeof(mesh_entry); }
size_t mesh_ffi_alignof_entry(void) { return _Alignof(mesh_entry); }

size_t mesh_ffi_sizeof_relay_candidate(void) { return sizeof(mesh_relay_candidate); }
size_t mesh_ffi_alignof_relay_candidate(void) { return _Alignof(mesh_relay_candidate); }

size_t mesh_ffi_sizeof_relay_peers(void) { return sizeof(mesh_relay_peers); }
size_t mesh_ffi_alignof_relay_peers(void) { return _Alignof(mesh_relay_peers); }

size_t mesh_ffi_sizeof_relay_slot(void) { return sizeof(mesh_relay_slot); }
size_t mesh_ffi_alignof_relay_slot(void) { return _Alignof(mesh_relay_slot); }

size_t mesh_ffi_sizeof_relay(void) { return sizeof(mesh_relay); }
size_t mesh_ffi_alignof_relay(void) { return _Alignof(mesh_relay); }

size_t mesh_ffi_sizeof_relay_trunk(void) { return sizeof(mesh_relay_trunk); }
size_t mesh_ffi_alignof_relay_trunk(void) { return _Alignof(mesh_relay_trunk); }

size_t mesh_ffi_sizeof_stream_header(void) { return sizeof(mesh_stream_header); }
size_t mesh_ffi_alignof_stream_header(void) { return _Alignof(mesh_stream_header); }

void mesh_ffi_node_offsets(size_t out[6])
{
    out[0] = offsetof(mesh_node, node_id);
    out[1] = offsetof(mesh_node, boot_id);
    out[2] = offsetof(mesh_node, cookies);
    out[3] = offsetof(mesh_node, work);
    out[4] = offsetof(mesh_node, cookie_work);
    out[5] = offsetof(mesh_node, failures);
}

void mesh_ffi_link_offsets(size_t out[9])
{
    out[0] = offsetof(mesh_link, pair);
    out[1] = offsetof(mesh_link, local_is_a);
    out[2] = offsetof(mesh_link, seed);
    out[3] = offsetof(mesh_link, peer_pk);
    out[4] = offsetof(mesh_link, path);
    out[5] = offsetof(mesh_link, active_path);
    out[6] = offsetof(mesh_link, floor);
    out[7] = offsetof(mesh_link, session);
    out[8] = offsetof(mesh_link, resp);
}

void mesh_ffi_relay_offsets(size_t out[8])
{
    out[0] = offsetof(mesh_relay, boot_id);
    out[1] = offsetof(mesh_relay, cookies);
    out[2] = offsetof(mesh_relay, work);
    out[3] = offsetof(mesh_relay, total_pkts);
    out[4] = offsetof(mesh_relay, total_bytes);
    out[5] = offsetof(mesh_relay, slot_pkt_cap);
    out[6] = offsetof(mesh_relay, trace_id);
    out[7] = offsetof(mesh_relay, trace_transport);
}

void mesh_ffi_relay_slot_offsets(size_t out[9])
{
    out[0] = offsetof(mesh_relay_slot, active);
    out[1] = offsetof(mesh_relay_slot, expires);
    out[2] = offsetof(mesh_relay_slot, ip);
    out[3] = offsetof(mesh_relay_slot, circuit_id);
    out[4] = offsetof(mesh_relay_slot, token);
    out[5] = offsetof(mesh_relay_slot, node_id);
    out[6] = offsetof(mesh_relay_slot, fwd_pkts);
    out[7] = offsetof(mesh_relay_slot, fwd_bytes);
    out[8] = offsetof(mesh_relay_slot, report_path);
}

void mesh_ffi_relay_trunk_offsets(size_t out[6])
{
    out[0] = offsetof(mesh_relay_trunk, hop_ttl);
    out[1] = offsetof(mesh_relay_trunk, inner_len);
    out[2] = offsetof(mesh_relay_trunk, src_relay);
    out[3] = offsetof(mesh_relay_trunk, dst_relay);
    out[4] = offsetof(mesh_relay_trunk, src_slot);
    out[5] = offsetof(mesh_relay_trunk, dst_slot);
}

void mesh_ffi_stream_header_offsets(size_t out[8])
{
    out[0] = offsetof(mesh_stream_header, flags);
    out[1] = offsetof(mesh_stream_header, port);
    out[2] = offsetof(mesh_stream_header, stream_id);
    out[3] = offsetof(mesh_stream_header, seq);
    out[4] = offsetof(mesh_stream_header, ack_next);
    out[5] = offsetof(mesh_stream_header, sack_bits);
    out[6] = offsetof(mesh_stream_header, rwnd_segs);
    out[7] = offsetof(mesh_stream_header, payload_len);
}

void mesh_ffi_node_wipe(mesh_node *n)
{
    mesh_crypto_wipe((uint8_t *)n, (uint32_t)sizeof(*n));
}

void mesh_ffi_relay_wipe(mesh_relay *r, mesh_relay_slot *slots,
                         uint32_t slot_count)
{
    mesh_crypto_wipe((uint8_t *)r, (uint32_t)sizeof(*r));
    for (uint32_t i = 0; i < slot_count; i++) {
        mesh_crypto_wipe((uint8_t *)&slots[i], (uint32_t)sizeof(slots[i]));
    }
}

void mesh_ffi_link_abort_attempt(mesh_link *l, uint64_t restore_floor)
{
    mesh_initiator_wipe(&l->init);
    mesh_responder_wipe(&l->resp);
    mesh_assembly_reset(&l->in);
    mesh_crypto_wipe(l->generation, MESH_GENERATION_SIZE);
    mesh_crypto_wipe(l->tag, MESH_HASH_SIZE);
    l->phase = 0;
    l->out_flight = 0;
    l->out_index = 0;
    l->out_count = 0;
    l->floor = restore_floor;
}

void mesh_ffi_link_teardown(mesh_link *l, uint64_t restore_floor)
{
    mesh_ffi_link_abort_attempt(l, restore_floor);
    mesh_session_close(&l->session);
    l->ack_due = 0;
    l->rekey_requested = 0;
    l->rekey_req_active = 0;
    l->probing = 0;
    l->response_due = 0;
    l->tx_route = 0;
    l->cand_path_len = 0;
    l->active_path_len = 0;
    l->probe_path_len = 0;
    l->response_path_len = 0;
    l->active_num = 0;
    mesh_crypto_wipe(l->probe_token, MESH_NONCE_SIZE);
    mesh_crypto_wipe(l->response_token, MESH_NONCE_SIZE);
}

mesh_status mesh_ffi_link_close_previous(mesh_link *l, uint8_t reason,
                                         uint8_t *out, uint32_t cap,
                                         uint32_t *written, uint64_t now)
{
    uint8_t body[1];
    uint8_t saved;
    mesh_status rc;

    if (l == NULL || l->session.previous >= MESH_NO_SLOT) {
        return MESH_REJECT;
    }
    body[0] = reason;
    saved = l->session.current;
    l->session.current = l->session.previous;
    rc = mesh_session_seal(&l->session, out, cap, written, MESH_RECORD_CLOSE,
                           body, 1, now);
    l->session.current = saved;
    return rc;
}

int mesh_ffi_continuous_ms(uint64_t *out_ms)
{
    if (out_ms == NULL) {
        return -1;
    }
#if defined(_WIN32)
    *out_ms = (uint64_t)GetTickCount64();
    return 0;
#elif defined(__wasm__)
    /* rust/browser.rs reads the clocks of the page. */
    return -1;
#else
    struct timespec ts;
#if defined(CLOCK_BOOTTIME)
    if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0 && ts.tv_sec >= 0) {
        *out_ms = (uint64_t)ts.tv_sec * 1000ULL +
                  (uint64_t)(ts.tv_nsec / 1000000L);
        return 0;
    }
#endif
#if defined(CLOCK_MONOTONIC)
    /* On macOS >= 10.12, CLOCK_MONOTONIC uses mach_continuous_time() and
       continues advancing while the machine is suspended. */
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0 && ts.tv_sec >= 0) {
        *out_ms = (uint64_t)ts.tv_sec * 1000ULL +
                  (uint64_t)(ts.tv_nsec / 1000000L);
        return 0;
    }
#endif
    return -1;
#endif
}

#if defined(_WIN32)
int mesh_ffi_try_lock_handle(void *handle)
{
    OVERLAPPED ov;
    if (handle == NULL || handle == INVALID_HANDLE_VALUE) {
        return -1;
    }
    ZeroMemory(&ov, sizeof(ov));
    return LockFileEx((HANDLE)handle,
                      LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1,
                      0, &ov)
               ? 0
               : -1;
}
#elif !defined(__wasm__)
int mesh_ffi_try_lock_fd(int fd)
{
    if (fd < 0) {
        return -1;
    }
    return flock(fd, LOCK_EX | LOCK_NB) == 0 ? 0 : -1;
}

int mesh_ffi_o_nofollow(void)
{
#if defined(O_NOFOLLOW)
    return (int)O_NOFOLLOW;
#else
    return 0;
#endif
}
#endif
