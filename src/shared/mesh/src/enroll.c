#include "internal.h"
#include "mesh/crypto.h"
#include "pb.h"
#include "../gremlin/relay.pb.h"

static const uint8_t MESH_ENROLL_COOKIE_DOMAIN[21] = {
    'm', 'e', 's', 'h', '-', 'e', 'n', 'r', 'o', 'l', 'l',
    '-', 'c', 'o', 'o', 'k', 'i', 'e', '-', 'r', '1'};

static const uint8_t MESH_ENROLL_INVITE_DOMAIN[14] = {
    'm', 'e', 's', 'h', '-', 'i', 'n', 'v', 'i', 't', 'e', '-', 'r', '1'};

static const uint8_t enrollment_zeros[58] = {0};

static bool read_enroll_probe(wire_EnrollProbe_reader *r, const uint8_t *d, uint32_t n)
{
    return packet_read_EnrollProbe(r, d, n) &&
           packet_size(r->src_len, PACKET_ENROLL_PROBE) == MESH_ENROLL_HELLO_SIZE &&
           r->nonce.len == 16 && r->sender.len == 48 && r->target.len == 48 &&
           pb_equal(r->padding, enrollment_zeros, 58);
}
static bool read_enroll_cookie(wire_EnrollCookie_reader *r, const uint8_t *d, uint32_t n)
{
    return packet_read_EnrollCookie(r, d, n) &&
           packet_size(r->src_len, PACKET_ENROLL_COOKIE) == MESH_ENROLL_HELLO_SIZE &&
           r->nonce.len == 16 && r->sender.len == 48 && r->target.len == 48 &&
           r->generation.len == 8 && r->cookie.len == 48;
}
static bool read_enroll_push(wire_EnrollPush_reader *r, const uint8_t *d, uint32_t n)
{
    return packet_read_EnrollPush(r, d, n) &&
           packet_size(r->src_len, PACKET_ENROLL_PUSH) == MESH_ENROLL_PUSH_SIZE &&
           r->nonce.len == 16 && r->sender.len == 48 && r->generation.len == 8 &&
           r->cookie.len == 48 &&
           (r->invite.len == 48 || pb_equal(r->padding, enrollment_zeros, 48)) &&
           r->part >= 1 && r->part <= 2 && r->key_chunk.len == MESH_ENROLL_PART_SIZE;
}
static bool read_enroll_reply(wire_EnrollReply_reader *r, const uint8_t *d, uint32_t n)
{
    return packet_read_EnrollReply(r, d, n) &&
           packet_size(r->src_len, PACKET_ENROLL_REPLY) == MESH_ENROLL_REPLY_SIZE &&
           r->nonce.len == 16 && r->sender.len == 48 && r->target.len == 48 && r->part >= 1 &&
           r->part <= 2 && r->key_chunk.len == MESH_ENROLL_PART_SIZE;
}

uint8_t mesh_enroll_datagram_kind(const uint8_t *d, uint32_t len)
{
    switch (mesh_packet_kind(d, len)) {
    case PACKET_ENROLL_PROBE: {
        wire_EnrollProbe_reader r;
        return read_enroll_probe(&r, d, len) ? MESH_ENROLL_KIND_PROBE : 0;
    }
    case PACKET_ENROLL_COOKIE: {
        wire_EnrollCookie_reader r;
        return read_enroll_cookie(&r, d, len) ? MESH_ENROLL_KIND_COOKIE : 0;
    }
    case PACKET_ENROLL_PUSH: {
        wire_EnrollPush_reader r;
        return read_enroll_push(&r, d, len) ? MESH_ENROLL_KIND_PUSH : 0;
    }
    case PACKET_ENROLL_REPLY: {
        wire_EnrollReply_reader r;
        return read_enroll_reply(&r, d, len) ? MESH_ENROLL_KIND_REPLY : 0;
    }
    default:
        return 0;
    }
}

mesh_status mesh_enroll_peer(const uint8_t *d, uint32_t len, uint8_t *id)
{
    wire_EnrollCookie_reader cookie;
    wire_EnrollReply_reader reply;
    if (read_enroll_cookie(&cookie, d, len))
        mesh_copy(id, cookie.target.data, 48);
    else if (read_enroll_reply(&reply, d, len))
        mesh_copy(id, reply.sender.data, 48);
    else
        return MESH_REJECT;
    return MESH_OK;
}
/* tag = HMAC(secret, E("mesh-enroll-cookie-r1", boot_id, generation, path,
                        sender_id, target_id, nonce)) */
/*@ requires 1 <= path_len <= MESH_PATH_MAX_SIZE;
    requires \valid(tag + (0 .. 47));
    requires \valid_read(secret + (0 .. 31));
    requires \valid_read(boot_id + (0 .. 31));
    requires \valid_read(generation + (0 .. 7));
    requires \valid_read(path + (0 .. path_len - 1));
    requires \valid_read(sender_id + (0 .. 47));
    requires \valid_read(target_id + (0 .. 47));
    requires \valid_read(nonce + (0 .. 15));
    requires \separated(tag + (0 .. 47), secret + (0 .. 31));
    assigns tag[0 .. 47]; */
static void mesh_enroll_cookie_tag(uint8_t *tag, const uint8_t *secret,
                                   const uint8_t *boot_id,
                                   const uint8_t *generation,
                                   const uint8_t *path, uint32_t path_len,
                                   const uint8_t *sender_id,
                                   const uint8_t *target_id,
                                   const uint8_t *nonce)
{
    uint8_t input[384];
    uint32_t off;

    input[0] = 0;
    input[1] = 7;
    mesh_put_field(input, 2, MESH_ENROLL_COOKIE_DOMAIN, 21);
    mesh_put_field(input, 27, boot_id, MESH_BOOT_ID_SIZE);
    mesh_put_field(input, 63, generation, MESH_GENERATION_SIZE);
    mesh_put_field(input, 75, path, path_len);
    off = 79 + path_len;
    mesh_put_field(input, off, sender_id, MESH_ID_SIZE);
    off += 52;
    mesh_put_field(input, off, target_id, MESH_ID_SIZE);
    off += 52;
    mesh_put_field(input, off, nonce, MESH_ENROLL_NONCE_SIZE);
    off += 20;
    mesh_crypto_hmac_sha384(tag, secret, 32, input, off);
}

/* tag = HMAC(invite_secret, E("mesh-invite-r1", nonce, sender_id, target_id)) */
/*@ requires \valid(tag + (0 .. 47));
    requires \valid_read(invite_secret + (0 .. 31));
    requires \valid_read(nonce + (0 .. 15));
    requires \valid_read(sender_id + (0 .. 47));
    requires \valid_read(target_id + (0 .. 47));
    requires \separated(tag + (0 .. 47), invite_secret + (0 .. 31));
    assigns tag[0 .. 47]; */
static void mesh_enroll_invite_tag(uint8_t *tag, const uint8_t *invite_secret,
                                   const uint8_t *nonce,
                                   const uint8_t *sender_id,
                                   const uint8_t *target_id)
{
    uint8_t input[144];

    input[0] = 0;
    input[1] = 4;
    mesh_put_field(input, 2, MESH_ENROLL_INVITE_DOMAIN, 14);
    mesh_put_field(input, 20, nonce, MESH_ENROLL_NONCE_SIZE);
    mesh_put_field(input, 40, sender_id, MESH_ID_SIZE);
    mesh_put_field(input, 92, target_id, MESH_ID_SIZE);
    mesh_crypto_hmac_sha384(tag, invite_secret, MESH_INVITE_SECRET_SIZE, input,
                            144);
}

void mesh_enroll_probe_encode(uint8_t *out, const uint8_t *nonce, const uint8_t *sender_id,
                              const uint8_t *target_id)
{
    wire_EnrollProbe m = {.nonce = PB_BYTES(nonce, 16),
                          .sender = PB_BYTES(sender_id, 48),
                          .target = PB_BYTES(target_id, 48),
                          .padding = PB_BYTES(enrollment_zeros, 58)};
    (void)packet_write_EnrollProbe(&m, out, MESH_ENROLL_HELLO_SIZE);
}

mesh_status mesh_enroll_cookie_issue(const mesh_cookie_keys *k, uint8_t *out,
                                     const uint8_t *probe, uint32_t len,
                                     const uint8_t *local_id, const uint8_t *boot_id,
                                     const uint8_t *path, uint32_t path_len, uint64_t now)
{
    wire_EnrollProbe_reader r;
    if (!read_enroll_probe(&r, probe, len) || mesh_is_zero(r.nonce.data, 16) ||
        mesh_is_zero(r.sender.data, 48) || !pb_equal(r.target, local_id, 48) ||
        pb_equal(r.sender, local_id, 48) || !k->live[0] || now >= k->expires[0])
        return MESH_REJECT;
    uint8_t tag[48];
    mesh_enroll_cookie_tag(tag, k->secret[0], boot_id, k->generation[0], path, path_len,
                           r.sender.data, local_id, r.nonce.data);
    wire_EnrollCookie m = {.nonce = r.nonce,
                           .sender = r.sender,
                           .target = r.target,
                           .generation = PB_BYTES(k->generation[0], 8),
                           .cookie = PB_BYTES(tag, 48)};
    return packet_write_EnrollCookie(&m, out, MESH_ENROLL_HELLO_SIZE) ==
                   MESH_ENROLL_HELLO_SIZE
               ? MESH_OK
               : MESH_REJECT;
}

mesh_status mesh_enroll_push_encode(uint8_t *out, uint8_t part, const uint8_t *cookie_pkt,
                                    uint32_t cookie_len, const uint8_t *sender_id,
                                    const uint8_t *target_id, const uint8_t *nonce,
                                    const uint8_t *sender_pk, uint8_t has_invite,
                                    const uint8_t *invite_secret)
{
    wire_EnrollCookie_reader r;
    if (part > 1 || has_invite > 1 || !read_enroll_cookie(&r, cookie_pkt, cookie_len) ||
        mesh_is_zero(nonce, 16) || mesh_is_zero(sender_id, 48) ||
        mesh_is_zero(target_id, 48) || mesh_equal(sender_id, target_id, 48) ||
        !pb_equal(r.nonce, nonce, 16) || !pb_equal(r.sender, sender_id, 48) ||
        !pb_equal(r.target, target_id, 48))
        return MESH_REJECT;
    wire_EnrollPush m = {.nonce = r.nonce,
                         .sender = r.sender,
                         .generation = r.generation,
                         .cookie = r.cookie,
                         .part = part + 1u,
                         .key_chunk = PB_BYTES(sender_pk + part * MESH_ENROLL_PART_SIZE,
                                               MESH_ENROLL_PART_SIZE)};
    uint8_t tag[48];
    if (has_invite) {
        mesh_enroll_invite_tag(tag, invite_secret, nonce, sender_id, target_id);
        m.invite = PB_BYTES(tag, 48);
    } else
        m.padding = PB_BYTES(enrollment_zeros, 48);
    return packet_write_EnrollPush(&m, out, MESH_ENROLL_PUSH_SIZE) == MESH_ENROLL_PUSH_SIZE
               ? MESH_OK
               : MESH_REJECT;
}

mesh_status mesh_enroll_push_verify(const mesh_cookie_keys *k, const uint8_t *d, uint32_t len,
                                    const uint8_t *local_id, const uint8_t *boot_id,
                                    const uint8_t *path, uint32_t path_len, uint64_t now,
                                    uint8_t *part_out, uint8_t *has_invite_out,
                                    uint8_t *nonce_out, uint8_t *sender_id_out,
                                    uint8_t *invite_tag_out, uint8_t *pk_part_out)
{
    wire_EnrollPush_reader r;
    if (!read_enroll_push(&r, d, len) || mesh_is_zero(r.nonce.data, 16) ||
        mesh_is_zero(r.sender.data, 48) || pb_equal(r.sender, local_id, 48))
        return MESH_REJECT;
    uint32_t g;
    for (g = 0; g < 2; g++)
        if (k->live[g] && now < k->expires[g] && pb_equal(r.generation, k->generation[g], 8))
            break;
    if (g == 2)
        return MESH_REJECT;
    uint8_t tag[48];
    mesh_enroll_cookie_tag(tag, k->secret[g], boot_id, k->generation[g], path, path_len,
                           r.sender.data, local_id, r.nonce.data);
    if (!mesh_crypto_equal(tag, r.cookie.data, 48))
        return MESH_REJECT;
    *part_out = (uint8_t)(r.part - 1u);
    *has_invite_out = (uint8_t)(r.invite.len == 48);
    mesh_copy(nonce_out, r.nonce.data, 16);
    mesh_copy(sender_id_out, r.sender.data, 48);
    mesh_copy(invite_tag_out, r.invite.len == 48 ? r.invite.data : enrollment_zeros, 48);
    mesh_copy(pk_part_out, r.key_chunk.data, MESH_ENROLL_PART_SIZE);
    return MESH_OK;
}
mesh_status mesh_enroll_invite_check(const uint8_t *invite_secret,
                                     const uint8_t *nonce,
                                     const uint8_t *sender_id,
                                     const uint8_t *local_id,
                                     const uint8_t *invite_tag)
{
    uint8_t expected[MESH_HASH_SIZE];

    mesh_enroll_invite_tag(expected, invite_secret, nonce, sender_id, local_id);
    return mesh_crypto_equal(expected, invite_tag, MESH_HASH_SIZE)
               ? MESH_OK
               : MESH_REJECT;
}

mesh_status mesh_enroll_reply_encode(uint8_t *out, uint8_t part, const uint8_t *nonce,
                                     const uint8_t *local_id, const uint8_t *recipient_id,
                                     const uint8_t *local_pk)
{
    if (part > 1)
        return MESH_REJECT;
    wire_EnrollReply m = {.nonce = PB_BYTES(nonce, 16),
                          .sender = PB_BYTES(local_id, 48),
                          .target = PB_BYTES(recipient_id, 48),
                          .part = part + 1u,
                          .key_chunk = PB_BYTES(local_pk + part * MESH_ENROLL_PART_SIZE,
                                                MESH_ENROLL_PART_SIZE)};
    return packet_write_EnrollReply(&m, out, MESH_ENROLL_REPLY_SIZE) == MESH_ENROLL_REPLY_SIZE
               ? MESH_OK
               : MESH_REJECT;
}

mesh_status mesh_enroll_reply_decode(const uint8_t *d, uint32_t len,
                                     const uint8_t *expected_nonce,
                                     const uint8_t *expected_sender_id,
                                     const uint8_t *local_id, uint8_t *part_out,
                                     uint8_t *pk_part_out)
{
    wire_EnrollReply_reader r;
    if (!read_enroll_reply(&r, d, len) || !pb_equal(r.nonce, expected_nonce, 16) ||
        !pb_equal(r.sender, expected_sender_id, 48) || !pb_equal(r.target, local_id, 48) ||
        mesh_equal(expected_sender_id, local_id, 48))
        return MESH_REJECT;
    *part_out = (uint8_t)(r.part - 1u);
    mesh_copy(pk_part_out, r.key_chunk.data, MESH_ENROLL_PART_SIZE);
    return MESH_OK;
}
mesh_status mesh_enroll_key_check(const uint8_t *pk, const uint8_t *expected_id,
                                  const uint8_t *local_id)
{
    uint8_t derived_id[MESH_ID_SIZE];

    if (mesh_is_zero(expected_id, MESH_ID_SIZE) ||
        mesh_equal(expected_id, local_id, MESH_ID_SIZE)) {
        return MESH_REJECT;
    }
    mesh_identity(derived_id, pk);
    return mesh_equal(derived_id, expected_id, MESH_ID_SIZE) ? MESH_OK
                                                             : MESH_REJECT;
}
