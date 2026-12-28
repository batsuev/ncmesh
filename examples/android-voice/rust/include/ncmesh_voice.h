#ifndef NCMESH_VOICE_H
#define NCMESH_VOICE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ncmesh_voice_engine ncmesh_voice_engine_t;

typedef void (*ncmesh_voice_audio_cb)(
    const char *peer_id,
    uint8_t codec,
    uint8_t flags,
    uint32_t seq,
    uint8_t level,
    const uint8_t *payload,
    size_t payload_len,
    void *ctx);

typedef void (*ncmesh_voice_event_cb)(
    const char *event_json,
    void *ctx);

ncmesh_voice_engine_t *ncmesh_voice_engine_new(
    const char *state_dir,
    const char *seed_dir,
    const char *display_name,
    const char *listen_addr,
    const char *relays_csv,
    int use_default_relays,
    char *err_buf,
    size_t err_len);

int ncmesh_voice_engine_start(
    ncmesh_voice_engine_t *eng,
    char *err_buf,
    size_t err_len);

void ncmesh_voice_engine_stop(ncmesh_voice_engine_t *eng);

void ncmesh_voice_engine_free(ncmesh_voice_engine_t *eng);

void ncmesh_voice_set_audio_callback(
    ncmesh_voice_engine_t *eng,
    ncmesh_voice_audio_cb cb,
    void *ctx);

void ncmesh_voice_set_event_callback(
    ncmesh_voice_engine_t *eng,
    ncmesh_voice_event_cb cb,
    void *ctx);

int ncmesh_voice_send_audio_frame(
    ncmesh_voice_engine_t *eng,
    uint8_t codec,
    int speaking,
    int dtx,
    uint8_t level,
    const uint8_t *payload,
    size_t payload_len);

char *ncmesh_voice_create_room(
    ncmesh_voice_engine_t *eng,
    const char *room_name,
    char *err_buf,
    size_t err_len);

int ncmesh_voice_join_room(
    ncmesh_voice_engine_t *eng,
    const char *invite_token,
    char *err_buf,
    size_t err_len);

char *ncmesh_voice_place_call(
    ncmesh_voice_engine_t *eng,
    const char *call_address,
    const char *room_name,
    char *err_buf,
    size_t err_len);

int ncmesh_voice_cancel_outgoing_ring(ncmesh_voice_engine_t *eng);

int ncmesh_voice_accept_incoming_call(
    ncmesh_voice_engine_t *eng,
    const char *call_id,
    char *err_buf,
    size_t err_len);

int ncmesh_voice_decline_incoming_call(
    ncmesh_voice_engine_t *eng,
    const char *call_id,
    const char *reason);

int ncmesh_voice_leave_call(ncmesh_voice_engine_t *eng);

int ncmesh_voice_set_muted(ncmesh_voice_engine_t *eng, int muted);

int ncmesh_voice_set_room_locked(
    ncmesh_voice_engine_t *eng,
    int locked,
    char *err_buf,
    size_t err_len);

int ncmesh_voice_set_display_name(
    ncmesh_voice_engine_t *eng,
    const char *display_name);

char *ncmesh_voice_get_status_json(ncmesh_voice_engine_t *eng);

void ncmesh_voice_free_str(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* NCMESH_VOICE_H */
