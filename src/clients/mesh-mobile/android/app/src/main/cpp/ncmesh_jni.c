#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef __ANDROID__
#include <android/log.h>
#define NCMESH_LOG_TAG "ncmesh-vpn-jni"
#define NCMESH_LOGW(...) __android_log_print(ANDROID_LOG_WARN, NCMESH_LOG_TAG, __VA_ARGS__)
#define NCMESH_LOGE(...) __android_log_print(ANDROID_LOG_ERROR, NCMESH_LOG_TAG, __VA_ARGS__)
#else
#define NCMESH_LOGW(...) ((void)0)
#define NCMESH_LOGE(...) ((void)0)
#endif

#include "ncmesh_vpn.h"

/* Centralized Android TUN dataplane buffer sizing (matches NcmeshSettings). */
#define NCMESH_ANDROID_TUN_BUF_SIZE 4096U
#define NCMESH_ANDROID_TUN_POLL_MS  250

typedef struct NcmeshAndroidSession {
    NcmeshVpnHandle *vpn;
    pthread_mutex_t tun_lock;
    int tun_fd;
    int wake_pipe[2];
    pthread_t reader_thread;
    bool reader_running;
    atomic_int active_tun_fd;
    atomic_uint_least64_t tun_rx_packets;
    atomic_uint_least64_t tun_tx_packets;
    atomic_uint_least64_t tun_write_errors;
} NcmeshAndroidSession;

static NcmeshAndroidSession *session_from_jlong(jlong handle) {
    if (handle == 0) {
        return NULL;
    }
    return (NcmeshAndroidSession *)(uintptr_t)handle;
}

static jstring jstring_from_owned_cstr(JNIEnv *env, char *owned) {
    if (owned == NULL) {
        return NULL;
    }
    jstring result = (*env)->NewStringUTF(env, owned);
    ncmesh_vpn_free_string(owned);
    return result;
}

static const char *get_opt_utf(JNIEnv *env, jstring str) {
    if (str == NULL) {
        return NULL;
    }
    return (*env)->GetStringUTFChars(env, str, NULL);
}

static void release_opt_utf(JNIEnv *env, jstring str, const char *chars) {
    if (str != NULL && chars != NULL) {
        (*env)->ReleaseStringUTFChars(env, str, chars);
    }
}

/*
 * Hot-path inbound callback invoked directly on the vpn-core Rust engine thread.
 * Writes raw IPv4/IPv6 packets straight into Android's TUN fd with ZERO JNI transitions
 * and ZERO lock acquisition (atomic_load only), preventing any lock-order inversion
 * during detach/stop/destroy.
 */
static void android_inbound_packet_cb(
    void *context,
    const uint8_t *packet,
    size_t len,
    uint8_t af
) {
    (void)af;
    NcmeshAndroidSession *session = (NcmeshAndroidSession *)context;
    if (session == NULL || packet == NULL || len == 0) {
        return;
    }

    int fd = atomic_load_explicit(&session->active_tun_fd, memory_order_acquire);
    if (fd < 0) {
        return;
    }

    ssize_t written;
    do {
        written = write(fd, packet, len);
    } while (written < 0 && errno == EINTR);

    if (written == (ssize_t)len) {
        atomic_fetch_add_explicit(&session->tun_rx_packets, 1, memory_order_relaxed);
    } else {
        atomic_fetch_add_explicit(&session->tun_write_errors, 1, memory_order_relaxed);
    }
}

/*
 * Dedicated native reader thread pulling raw L3 packets from Android's TUN fd and
 * injecting them into ncmesh_vpn_inject_outbound_packet without crossing JNI.
 */
static void *android_tun_reader_main(void *arg) {
    NcmeshAndroidSession *session = (NcmeshAndroidSession *)arg;
    uint8_t buf[NCMESH_ANDROID_TUN_BUF_SIZE];

    struct pollfd pfds[2];
    pfds[0].fd = session->tun_fd;
    pfds[0].events = POLLIN;
    pfds[1].fd = session->wake_pipe[0];
    pfds[1].events = POLLIN;

    for (;;) {
        pfds[0].revents = 0;
        pfds[1].revents = 0;

        int ready = poll(pfds, 2, NCMESH_ANDROID_TUN_POLL_MS);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            NCMESH_LOGW("TUN poll error: errno=%d", errno);
            break;
        }
        if (ready == 0) {
            continue;
        }

        if ((pfds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0) {
            break;
        }

        if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            NCMESH_LOGW("Android TUN descriptor closed or errored");
            break;
        }

        if ((pfds[0].revents & POLLIN) != 0) {
            ssize_t nread = read(session->tun_fd, buf, sizeof(buf));
            if (nread < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                    continue;
                }
                NCMESH_LOGW("TUN read error: errno=%d", errno);
                break;
            }
            if (nread == 0) {
                break;
            }

            (void)ncmesh_vpn_inject_outbound_packet(session->vpn, buf, (size_t)nread);
            atomic_fetch_add_explicit(&session->tun_tx_packets, 1, memory_order_relaxed);
        }
    }

    return NULL;
}

static void detach_tun_locked(NcmeshAndroidSession *session) {
    atomic_store_explicit(&session->active_tun_fd, -1, memory_order_release);

    if (session->vpn != NULL) {
        /* Guarantees no inbound callback is executing before closing tun_fd. */
        (void)ncmesh_vpn_set_inbound_callback(session->vpn, NULL, NULL);
    }

    if (session->wake_pipe[1] >= 0) {
        uint8_t byte = 1;
        ssize_t ignored = write(session->wake_pipe[1], &byte, sizeof(byte));
        (void)ignored;
    }

    if (session->reader_running) {
        (void)pthread_join(session->reader_thread, NULL);
        session->reader_running = false;
    }

    if (session->wake_pipe[0] >= 0) {
        close(session->wake_pipe[0]);
        session->wake_pipe[0] = -1;
    }
    if (session->wake_pipe[1] >= 0) {
        close(session->wake_pipe[1]);
        session->wake_pipe[1] = -1;
    }
    if (session->tun_fd >= 0) {
        close(session->tun_fd);
        session->tun_fd = -1;
    }
}

static int set_nonblocking_fd(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

JNIEXPORT jstring JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeProbeHostOccupiedCidrs(
    JNIEnv *env,
    jclass clazz
) {
    (void)clazz;
    return jstring_from_owned_cstr(env, ncmesh_vpn_probe_host_occupied_cidrs());
}

JNIEXPORT jlong JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeCreateWithHostRoutes(
    JNIEnv *env,
    jclass clazz,
    jstring stateDir,
    jstring seedDir,
    jstring nodeName,
    jstring listenAddr,
    jboolean useDefaultRelays,
    jboolean relayOnly,
    jstring extraOccupiedCidrs
) {
    (void)clazz;
    const char *c_state = get_opt_utf(env, stateDir);
    const char *c_seed = get_opt_utf(env, seedDir);
    const char *c_node = get_opt_utf(env, nodeName);
    const char *c_listen = get_opt_utf(env, listenAddr);
    const char *c_extra = get_opt_utf(env, extraOccupiedCidrs);

    NcmeshVpnHandle *vpn = NULL;
    if (c_state != NULL) {
        vpn = ncmesh_vpn_create_with_host_routes(
            c_state,
            c_seed,
            c_node,
            c_listen,
            useDefaultRelays == JNI_TRUE,
            relayOnly == JNI_TRUE,
            c_extra
        );
    }

    release_opt_utf(env, extraOccupiedCidrs, c_extra);
    release_opt_utf(env, listenAddr, c_listen);
    release_opt_utf(env, nodeName, c_node);
    release_opt_utf(env, seedDir, c_seed);
    release_opt_utf(env, stateDir, c_state);

    if (vpn == NULL) {
        return 0;
    }

    NcmeshAndroidSession *session = (NcmeshAndroidSession *)calloc(1, sizeof(*session));
    if (session == NULL) {
        ncmesh_vpn_destroy(vpn);
        return 0;
    }

    session->vpn = vpn;
    session->tun_fd = -1;
    session->wake_pipe[0] = -1;
    session->wake_pipe[1] = -1;
    session->reader_running = false;
    atomic_init(&session->active_tun_fd, -1);
    atomic_init(&session->tun_rx_packets, 0);
    atomic_init(&session->tun_tx_packets, 0);
    atomic_init(&session->tun_write_errors, 0);

    if (pthread_mutex_init(&session->tun_lock, NULL) != 0) {
        ncmesh_vpn_destroy(vpn);
        free(session);
        return 0;
    }

    return (jlong)(uintptr_t)session;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeStart(
    JNIEnv *env,
    jclass clazz,
    jlong handle
) {
    (void)env;
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    return ncmesh_vpn_start(session->vpn);
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeStop(
    JNIEnv *env,
    jclass clazz,
    jlong handle
) {
    (void)env;
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    pthread_mutex_lock(&session->tun_lock);
    detach_tun_locked(session);
    pthread_mutex_unlock(&session->tun_lock);
    return ncmesh_vpn_stop(session->vpn);
}

JNIEXPORT void JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeDestroy(
    JNIEnv *env,
    jclass clazz,
    jlong handle
) {
    (void)env;
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL) {
        return;
    }

    pthread_mutex_lock(&session->tun_lock);
    detach_tun_locked(session);
    pthread_mutex_unlock(&session->tun_lock);

    if (session->vpn != NULL) {
        ncmesh_vpn_destroy(session->vpn);
        session->vpn = NULL;
    }

    pthread_mutex_destroy(&session->tun_lock);
    free(session);
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeAttachTunFd(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jint rawTunFd
) {
    (void)env;
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL || rawTunFd < 0) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }

    pthread_mutex_lock(&session->tun_lock);
    detach_tun_locked(session);

    int dup_fd = dup(rawTunFd);
    if (dup_fd < 0) {
        NCMESH_LOGE("dup(tun_fd) failed: errno=%d", errno);
        pthread_mutex_unlock(&session->tun_lock);
        return NCMESH_VPN_ERR_IO;
    }

    int wake_pipe[2] = { -1, -1 };
    if (pipe(wake_pipe) != 0) {
        NCMESH_LOGE("pipe() failed: errno=%d", errno);
        close(dup_fd);
        pthread_mutex_unlock(&session->tun_lock);
        return NCMESH_VPN_ERR_IO;
    }

    if (set_nonblocking_fd(wake_pipe[0]) != 0 || set_nonblocking_fd(wake_pipe[1]) != 0) {
        close(wake_pipe[0]);
        close(wake_pipe[1]);
        close(dup_fd);
        pthread_mutex_unlock(&session->tun_lock);
        return NCMESH_VPN_ERR_IO;
    }

    session->tun_fd = dup_fd;
    session->wake_pipe[0] = wake_pipe[0];
    session->wake_pipe[1] = wake_pipe[1];
    atomic_store_explicit(&session->active_tun_fd, dup_fd, memory_order_release);

    int32_t cb_rc = ncmesh_vpn_set_inbound_callback(
        session->vpn,
        android_inbound_packet_cb,
        session
    );
    if (cb_rc != NCMESH_VPN_OK) {
        detach_tun_locked(session);
        pthread_mutex_unlock(&session->tun_lock);
        return cb_rc;
    }

    if (pthread_create(&session->reader_thread, NULL, android_tun_reader_main, session) != 0) {
        NCMESH_LOGE("pthread_create(tun_reader) failed");
        detach_tun_locked(session);
        pthread_mutex_unlock(&session->tun_lock);
        return NCMESH_VPN_ERR_INTERNAL;
    }

    session->reader_running = true;
    pthread_mutex_unlock(&session->tun_lock);
    return NCMESH_VPN_OK;
}

JNIEXPORT void JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeDetachTunFd(
    JNIEnv *env,
    jclass clazz,
    jlong handle
) {
    (void)env;
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL) {
        return;
    }
    pthread_mutex_lock(&session->tun_lock);
    detach_tun_locked(session);
    pthread_mutex_unlock(&session->tun_lock);
}

JNIEXPORT jlongArray JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeGetTunStats(
    JNIEnv *env,
    jclass clazz,
    jlong handle
) {
    (void)clazz;
    jlong stats[3] = { 0, 0, 0 };
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session != NULL) {
        stats[0] = (jlong)atomic_load_explicit(&session->tun_rx_packets, memory_order_relaxed);
        stats[1] = (jlong)atomic_load_explicit(&session->tun_tx_packets, memory_order_relaxed);
        stats[2] = (jlong)atomic_load_explicit(&session->tun_write_errors, memory_order_relaxed);
    }
    jlongArray out = (*env)->NewLongArray(env, 3);
    if (out != NULL) {
        (*env)->SetLongArrayRegion(env, out, 0, 3, stats);
    }
    return out;
}

JNIEXPORT jstring JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeParseUriPreviewJson(
    JNIEnv *env,
    jclass clazz,
    jstring uri
) {
    (void)clazz;
    const char *c_uri = get_opt_utf(env, uri);
    char *json = (c_uri != NULL) ? ncmesh_vpn_parse_uri_preview_json(c_uri) : NULL;
    release_opt_utf(env, uri, c_uri);
    return jstring_from_owned_cstr(env, json);
}

JNIEXPORT jstring JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentitiesJson(
    JNIEnv *env,
    jclass clazz,
    jlong handle
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NULL;
    }
    return jstring_from_owned_cstr(env, ncmesh_vpn_identities_json(session->vpn));
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityCreate(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jboolean ephemeral,
    jboolean autoStart
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    int32_t rc = (c_id != NULL)
        ? ncmesh_vpn_identity_create(
              session->vpn,
              c_id,
              ephemeral == JNI_TRUE,
              autoStart == JNI_TRUE
          )
        : NCMESH_VPN_ERR_INVALID_ARG;
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityStart(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    int32_t rc = ncmesh_vpn_identity_start(session->vpn, c_id);
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityStop(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    int32_t rc = ncmesh_vpn_identity_stop(session->vpn, c_id);
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityDelete(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    int32_t rc = (c_id != NULL)
        ? ncmesh_vpn_identity_delete(session->vpn, c_id)
        : NCMESH_VPN_ERR_INVALID_ARG;
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jstring JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentitySnapshotJson(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NULL;
    }
    const char *c_id = get_opt_utf(env, identityId);
    char *json = ncmesh_vpn_identity_snapshot_json(session->vpn, c_id);
    release_opt_utf(env, identityId, c_id);
    return jstring_from_owned_cstr(env, json);
}

JNIEXPORT jstring JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityDiagnosticsText(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NULL;
    }
    const char *c_id = get_opt_utf(env, identityId);
    char *diag = ncmesh_vpn_identity_diagnostics_text(session->vpn, c_id);
    release_opt_utf(env, identityId, c_id);
    return jstring_from_owned_cstr(env, diag);
}

JNIEXPORT jstring JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityShareUri(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jboolean permanentPrivate,
    jboolean includeRelays,
    jboolean includeDirect
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NULL;
    }
    const char *c_id = get_opt_utf(env, identityId);
    char *uri = ncmesh_vpn_identity_share_uri(
        session->vpn,
        c_id,
        permanentPrivate == JNI_TRUE,
        includeRelays == JNI_TRUE,
        includeDirect == JNI_TRUE
    );
    release_opt_utf(env, identityId, c_id);
    return jstring_from_owned_cstr(env, uri);
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityPairUri(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jstring uri
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    const char *c_uri = get_opt_utf(env, uri);
    int32_t rc = (c_uri != NULL)
        ? ncmesh_vpn_identity_pair_uri(session->vpn, c_id, c_uri)
        : NCMESH_VPN_ERR_INVALID_ARG;
    release_opt_utf(env, uri, c_uri);
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityAddRelay(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jstring endpoint,
    jboolean isTcp
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    const char *c_ep = get_opt_utf(env, endpoint);
    int32_t rc = (c_ep != NULL)
        ? ncmesh_vpn_identity_add_relay(session->vpn, c_id, c_ep, isTcp == JNI_TRUE)
        : NCMESH_VPN_ERR_INVALID_ARG;
    release_opt_utf(env, endpoint, c_ep);
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityRemoveRelay(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jstring endpoint,
    jboolean isTcp
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    const char *c_ep = get_opt_utf(env, endpoint);
    int32_t rc = (c_ep != NULL)
        ? ncmesh_vpn_identity_remove_relay(session->vpn, c_id, c_ep, isTcp == JNI_TRUE)
        : NCMESH_VPN_ERR_INVALID_ARG;
    release_opt_utf(env, endpoint, c_ep);
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityRestoreDefaultRelays(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    int32_t rc = ncmesh_vpn_identity_restore_default_relays(session->vpn, c_id);
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentitySetRelayOnly(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jboolean relayOnly
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    int32_t rc = ncmesh_vpn_identity_set_relay_only(session->vpn, c_id, relayOnly == JNI_TRUE);
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentitySetCommunityRelaysEnabled(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jboolean enabled
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    int32_t rc = ncmesh_vpn_identity_set_community_relays_enabled(
        session->vpn,
        c_id,
        enabled == JNI_TRUE
    );
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentitySetExitNode(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jstring peerIdOrName
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    const char *c_peer = get_opt_utf(env, peerIdOrName);
    int32_t rc = ncmesh_vpn_identity_set_exit_node(session->vpn, c_id, c_peer);
    release_opt_utf(env, peerIdOrName, c_peer);
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentitySetPeerExitAllowed(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jstring peerIdOrName,
    jboolean allowed
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    const char *c_peer = get_opt_utf(env, peerIdOrName);
    int32_t rc = (c_peer != NULL)
        ? ncmesh_vpn_identity_set_peer_exit_allowed(
              session->vpn,
              c_id,
              c_peer,
              allowed == JNI_TRUE
          )
        : NCMESH_VPN_ERR_INVALID_ARG;
    release_opt_utf(env, peerIdOrName, c_peer);
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentitySetSplitDns(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jboolean enabled
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    int32_t rc = ncmesh_vpn_identity_set_split_dns(session->vpn, c_id, enabled == JNI_TRUE);
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentitySetCgnatIpv4(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jboolean enabled
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    int32_t rc = ncmesh_vpn_identity_set_cgnat_ipv4(session->vpn, c_id, enabled == JNI_TRUE);
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentitySetInboundPairingAllowed(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jboolean allowed
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    int32_t rc = ncmesh_vpn_identity_set_inbound_pairing_allowed(
        session->vpn,
        c_id,
        allowed == JNI_TRUE
    );
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityReprobePeer(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jstring peerIdOrName
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    const char *c_peer = get_opt_utf(env, peerIdOrName);
    int32_t rc = (c_peer != NULL)
        ? ncmesh_vpn_identity_reprobe_peer(session->vpn, c_id, c_peer)
        : NCMESH_VPN_ERR_INVALID_ARG;
    release_opt_utf(env, peerIdOrName, c_peer);
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityRenamePeer(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jstring peerIdOrName,
    jstring newName
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    const char *c_peer = get_opt_utf(env, peerIdOrName);
    const char *c_new = get_opt_utf(env, newName);
    int32_t rc = (c_peer != NULL && c_new != NULL)
        ? ncmesh_vpn_identity_rename_peer(session->vpn, c_id, c_peer, c_new)
        : NCMESH_VPN_ERR_INVALID_ARG;
    release_opt_utf(env, newName, c_new);
    release_opt_utf(env, peerIdOrName, c_peer);
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityDisconnectPeer(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jstring peerNodeIdHex
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    const char *c_peer = get_opt_utf(env, peerNodeIdHex);
    int32_t rc = (c_peer != NULL)
        ? ncmesh_vpn_identity_disconnect_peer(session->vpn, c_id, c_peer)
        : NCMESH_VPN_ERR_INVALID_ARG;
    release_opt_utf(env, peerNodeIdHex, c_peer);
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityRemovePeer(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jstring peerIdOrName
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    const char *c_peer = get_opt_utf(env, peerIdOrName);
    int32_t rc = (c_peer != NULL)
        ? ncmesh_vpn_identity_remove_peer(session->vpn, c_id, c_peer)
        : NCMESH_VPN_ERR_INVALID_ARG;
    release_opt_utf(env, peerIdOrName, c_peer);
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityPingPeer(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jstring peerIdOrName
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    const char *c_peer = get_opt_utf(env, peerIdOrName);
    int32_t rc = (c_peer != NULL)
        ? ncmesh_vpn_identity_ping_peer(session->vpn, c_id, c_peer)
        : NCMESH_VPN_ERR_INVALID_ARG;
    release_opt_utf(env, peerIdOrName, c_peer);
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityBindDnsName(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jstring label,
    jstring peerIdOrName
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    const char *c_label = get_opt_utf(env, label);
    const char *c_peer = get_opt_utf(env, peerIdOrName);
    int32_t rc = (c_label != NULL && c_peer != NULL)
        ? ncmesh_vpn_identity_bind_dns_name(session->vpn, c_id, c_label, c_peer)
        : NCMESH_VPN_ERR_INVALID_ARG;
    release_opt_utf(env, peerIdOrName, c_peer);
    release_opt_utf(env, label, c_label);
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityUnbindDnsName(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jstring label
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    const char *c_id = get_opt_utf(env, identityId);
    const char *c_label = get_opt_utf(env, label);
    int32_t rc = (c_label != NULL)
        ? ncmesh_vpn_identity_unbind_dns_name(session->vpn, c_id, c_label)
        : NCMESH_VPN_ERR_INVALID_ARG;
    release_opt_utf(env, label, c_label);
    release_opt_utf(env, identityId, c_id);
    return rc;
}

JNIEXPORT jstring JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityExportBackupJson(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jstring passphrase
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NULL;
    }
    const char *c_id = get_opt_utf(env, identityId);
    const char *c_pass = get_opt_utf(env, passphrase);
    char *json = (c_pass != NULL)
        ? ncmesh_vpn_identity_export_backup_json(session->vpn, c_id, c_pass)
        : NULL;
    release_opt_utf(env, passphrase, c_pass);
    release_opt_utf(env, identityId, c_id);
    return jstring_from_owned_cstr(env, json);
}

JNIEXPORT jstring JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeIdentityImportBackupJson(
    JNIEnv *env,
    jclass clazz,
    jlong handle,
    jstring identityId,
    jstring armoredBackup,
    jstring passphrase
) {
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NULL;
    }
    const char *c_id = get_opt_utf(env, identityId);
    const char *c_armored = get_opt_utf(env, armoredBackup);
    const char *c_pass = get_opt_utf(env, passphrase);
    char *json = (c_armored != NULL && c_pass != NULL)
        ? ncmesh_vpn_identity_import_backup_json(session->vpn, c_id, c_armored, c_pass)
        : NULL;
    release_opt_utf(env, passphrase, c_pass);
    release_opt_utf(env, armoredBackup, c_armored);
    release_opt_utf(env, identityId, c_id);
    return jstring_from_owned_cstr(env, json);
}

JNIEXPORT jint JNICALL
Java_dev_normacore_ncmesh_nativebridge_NcmeshNative_nativeNotifyWake(
    JNIEnv *env,
    jclass clazz,
    jlong handle
) {
    (void)env;
    (void)clazz;
    NcmeshAndroidSession *session = session_from_jlong(handle);
    if (session == NULL || session->vpn == NULL) {
        return NCMESH_VPN_ERR_INVALID_ARG;
    }
    return ncmesh_vpn_notify_wake(session->vpn);
}
