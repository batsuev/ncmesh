#include <android/log.h>
#include <jni.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "ncmesh_voice.h"

#define LOG_TAG "NcmeshVoiceJNI"
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

typedef struct {
    JavaVM *jvm;
    jobject callback_ref;
    jmethodID on_audio_mid;
    jmethodID on_event_mid;
} voice_jni_ctx_t;

static JavaVM *g_jvm = NULL;
static pthread_key_t g_detach_key;
static pthread_once_t g_key_once = PTHREAD_ONCE_INIT;

static void detach_thread_destructor(void *value) {
    (void)value;
    if (g_jvm != NULL) {
        (*g_jvm)->DetachCurrentThread(g_jvm);
    }
}

static void init_detach_key(void) {
    pthread_key_create(&g_detach_key, detach_thread_destructor);
}

static JNIEnv *attach_jni_env(JavaVM *jvm) {
    JNIEnv *env = NULL;
    jint rc = (*jvm)->GetEnv(jvm, (void **)&env, JNI_VERSION_1_6);
    if (rc == JNI_OK) {
        return env;
    }
    if (rc == JNI_EDETACHED) {
        if ((*jvm)->AttachCurrentThread(jvm, &env, NULL) == JNI_OK) {
            pthread_once(&g_key_once, init_detach_key);
            pthread_setspecific(g_detach_key, (void *)1);
            return env;
        }
    }
    return NULL;
}

static void throw_runtime(JNIEnv *env, const char *msg) {
    jclass cls = (*env)->FindClass(env, "java/lang/RuntimeException");
    if (cls != NULL) {
        (*env)->ThrowNew(env, cls, (msg != NULL && msg[0] != '\0') ? msg : "ncmesh voice error");
    }
}

static void native_audio_trampoline(
    const char *peer_id,
    uint8_t codec,
    uint8_t flags,
    uint32_t seq,
    uint8_t level,
    const uint8_t *payload,
    size_t payload_len,
    void *raw_ctx
) {
    voice_jni_ctx_t *ctx = (voice_jni_ctx_t *)raw_ctx;
    if (ctx == NULL || ctx->jvm == NULL || ctx->callback_ref == NULL || ctx->on_audio_mid == NULL) {
        return;
    }
    JNIEnv *env = attach_jni_env(ctx->jvm);
    if (env == NULL) {
        return;
    }
    jstring j_peer = (*env)->NewStringUTF(env, peer_id != NULL ? peer_id : "");
    jbyteArray j_payload = (*env)->NewByteArray(env, (jsize)payload_len);
    if (j_peer != NULL && j_payload != NULL) {
        if (payload_len > 0 && payload != NULL) {
            (*env)->SetByteArrayRegion(env, j_payload, 0, (jsize)payload_len, (const jbyte *)payload);
        }
        (*env)->CallVoidMethod(
            env,
            ctx->callback_ref,
            ctx->on_audio_mid,
            j_peer,
            (jint)codec,
            (jint)flags,
            (jint)seq,
            (jint)level,
            j_payload
        );
    }
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
    }
    if (j_payload != NULL) (*env)->DeleteLocalRef(env, j_payload);
    if (j_peer != NULL) (*env)->DeleteLocalRef(env, j_peer);
}

static void native_event_trampoline(const char *event_json, void *raw_ctx) {
    voice_jni_ctx_t *ctx = (voice_jni_ctx_t *)raw_ctx;
    if (ctx == NULL || ctx->jvm == NULL || ctx->callback_ref == NULL || ctx->on_event_mid == NULL) {
        return;
    }
    JNIEnv *env = attach_jni_env(ctx->jvm);
    if (env == NULL) {
        return;
    }
    jstring j_json = (*env)->NewStringUTF(env, event_json != NULL ? event_json : "{}");
    if (j_json != NULL) {
        (*env)->CallVoidMethod(env, ctx->callback_ref, ctx->on_event_mid, j_json);
    }
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
    }
    if (j_json != NULL) (*env)->DeleteLocalRef(env, j_json);
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    g_jvm = vm;
    pthread_once(&g_key_once, init_detach_key);
    return JNI_VERSION_1_6;
}

typedef struct {
    ncmesh_voice_engine_t *eng;
    voice_jni_ctx_t *cb_ctx;
} engine_handle_t;

JNIEXPORT jlong JNICALL
Java_dev_normacore_ncmesh_voice_nativebridge_VoiceNativeBridge_nativeCreate(
    JNIEnv *env,
    jobject thiz,
    jstring j_state_dir,
    jstring j_seed_dir,
    jstring j_display_name,
    jstring j_listen_addr,
    jstring j_relays_csv,
    jboolean j_use_default_relays
) {
    const char *state_dir = j_state_dir ? (*env)->GetStringUTFChars(env, j_state_dir, NULL) : NULL;
    const char *seed_dir = j_seed_dir ? (*env)->GetStringUTFChars(env, j_seed_dir, NULL) : NULL;
    const char *display_name = j_display_name ? (*env)->GetStringUTFChars(env, j_display_name, NULL) : NULL;
    const char *listen_addr = j_listen_addr ? (*env)->GetStringUTFChars(env, j_listen_addr, NULL) : NULL;
    const char *relays_csv = j_relays_csv ? (*env)->GetStringUTFChars(env, j_relays_csv, NULL) : NULL;

    char err[512] = {0};
    ncmesh_voice_engine_t *eng = ncmesh_voice_engine_new(
        state_dir,
        seed_dir,
        display_name,
        listen_addr,
        relays_csv,
        j_use_default_relays == JNI_TRUE ? 1 : 0,
        err,
        sizeof(err)
    );

    if (state_dir) (*env)->ReleaseStringUTFChars(env, j_state_dir, state_dir);
    if (seed_dir) (*env)->ReleaseStringUTFChars(env, j_seed_dir, seed_dir);
    if (display_name) (*env)->ReleaseStringUTFChars(env, j_display_name, display_name);
    if (listen_addr) (*env)->ReleaseStringUTFChars(env, j_listen_addr, listen_addr);
    if (relays_csv) (*env)->ReleaseStringUTFChars(env, j_relays_csv, relays_csv);

    if (eng == NULL) {
        throw_runtime(env, err);
        return 0;
    }

    engine_handle_t *h = (engine_handle_t *)calloc(1, sizeof(engine_handle_t));
    if (h == NULL) {
        ncmesh_voice_engine_free(eng);
        throw_runtime(env, "out of memory allocating engine handle");
        return 0;
    }
    h->eng = eng;
    return (jlong)(intptr_t)h;
}

JNIEXPORT void JNICALL
Java_dev_normacore_ncmesh_voice_nativebridge_VoiceNativeBridge_nativeSetCallback(
    JNIEnv *env,
    jobject thiz,
    jlong handle_ptr,
    jobject j_callback
) {
    engine_handle_t *h = (engine_handle_t *)(intptr_t)handle_ptr;
    if (h == NULL || h->eng == NULL) return;

    ncmesh_voice_set_audio_callback(h->eng, NULL, NULL);
    ncmesh_voice_set_event_callback(h->eng, NULL, NULL);

    if (h->cb_ctx != NULL) {
        if (h->cb_ctx->callback_ref != NULL) {
            (*env)->DeleteGlobalRef(env, h->cb_ctx->callback_ref);
        }
        free(h->cb_ctx);
        h->cb_ctx = NULL;
    }

    if (j_callback == NULL) {
        return;
    }

    JavaVM *jvm = NULL;
    if ((*env)->GetJavaVM(env, &jvm) != JNI_OK || jvm == NULL) {
        LOGE("GetJavaVM failed");
        return;
    }
    jclass cls = (*env)->GetObjectClass(env, j_callback);
    jmethodID audio_mid = (*env)->GetMethodID(env, cls, "onNativeAudioFrame", "(Ljava/lang/String;IIII[B)V");
    jmethodID event_mid = (*env)->GetMethodID(env, cls, "onNativeEvent", "(Ljava/lang/String;)V");
    (*env)->DeleteLocalRef(env, cls);
    if (audio_mid == NULL || event_mid == NULL) {
        LOGE("VoiceNativeCallback method lookup failed");
        return;
    }

    voice_jni_ctx_t *ctx = (voice_jni_ctx_t *)calloc(1, sizeof(voice_jni_ctx_t));
    if (ctx == NULL) return;
    ctx->jvm = jvm;
    ctx->callback_ref = (*env)->NewGlobalRef(env, j_callback);
    ctx->on_audio_mid = audio_mid;
    ctx->on_event_mid = event_mid;
    h->cb_ctx = ctx;

    ncmesh_voice_set_audio_callback(h->eng, native_audio_trampoline, ctx);
    ncmesh_voice_set_event_callback(h->eng, native_event_trampoline, ctx);
}

JNIEXPORT void JNICALL
Java_dev_normacore_ncmesh_voice_nativebridge_VoiceNativeBridge_nativeStart(
    JNIEnv *env,
    jobject thiz,
    jlong handle_ptr
) {
    engine_handle_t *h = (engine_handle_t *)(intptr_t)handle_ptr;
    if (h == NULL || h->eng == NULL) {
        throw_runtime(env, "null voice handle");
        return;
    }
    char err[512] = {0};
    if (ncmesh_voice_engine_start(h->eng, err, sizeof(err)) != 0) {
        throw_runtime(env, err);
    }
}

JNIEXPORT void JNICALL
Java_dev_normacore_ncmesh_voice_nativebridge_VoiceNativeBridge_nativeStop(
    JNIEnv *env,
    jobject thiz,
    jlong handle_ptr
) {
    engine_handle_t *h = (engine_handle_t *)(intptr_t)handle_ptr;
    if (h == NULL || h->eng == NULL) return;
    ncmesh_voice_engine_stop(h->eng);
}

JNIEXPORT void JNICALL
Java_dev_normacore_ncmesh_voice_nativebridge_VoiceNativeBridge_nativeDestroy(
    JNIEnv *env,
    jobject thiz,
    jlong handle_ptr
) {
    engine_handle_t *h = (engine_handle_t *)(intptr_t)handle_ptr;
    if (h == NULL) return;
    if (h->eng != NULL) {
        ncmesh_voice_set_audio_callback(h->eng, NULL, NULL);
        ncmesh_voice_set_event_callback(h->eng, NULL, NULL);
        ncmesh_voice_engine_stop(h->eng);
        ncmesh_voice_engine_free(h->eng);
        h->eng = NULL;
    }
    if (h->cb_ctx != NULL) {
        if (h->cb_ctx->callback_ref != NULL) {
            (*env)->DeleteGlobalRef(env, h->cb_ctx->callback_ref);
        }
        free(h->cb_ctx);
        h->cb_ctx = NULL;
    }
    free(h);
}

JNIEXPORT jboolean JNICALL
Java_dev_normacore_ncmesh_voice_nativebridge_VoiceNativeBridge_nativeSendAudioFrame(
    JNIEnv *env,
    jobject thiz,
    jlong handle_ptr,
    jint codec,
    jboolean speaking,
    jboolean dtx,
    jint level,
    jbyteArray j_payload,
    jint payload_len
) {
    engine_handle_t *h = (engine_handle_t *)(intptr_t)handle_ptr;
    if (h == NULL || h->eng == NULL || j_payload == NULL || payload_len <= 0) {
        return JNI_FALSE;
    }
    uint8_t stack_buf[1024];
    if (payload_len > (jint)sizeof(stack_buf) ||
        payload_len > (*env)->GetArrayLength(env, j_payload)) {
        return JNI_FALSE;
    }
    (*env)->GetByteArrayRegion(env, j_payload, 0, payload_len, (jbyte *)stack_buf);
    if ((*env)->ExceptionCheck(env)) {
        return JNI_FALSE;
    }
    int rc = ncmesh_voice_send_audio_frame(
        h->eng,
        (uint8_t)(codec & 0xff),
        speaking == JNI_TRUE ? 1 : 0,
        dtx == JNI_TRUE ? 1 : 0,
        (uint8_t)(level & 0xff),
        stack_buf,
        (size_t)payload_len
    );
    return rc == 0 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL
Java_dev_normacore_ncmesh_voice_nativebridge_VoiceNativeBridge_nativeCreateRoom(
    JNIEnv *env,
    jobject thiz,
    jlong handle_ptr,
    jstring j_room_name
) {
    engine_handle_t *h = (engine_handle_t *)(intptr_t)handle_ptr;
    if (h == NULL || h->eng == NULL) {
        throw_runtime(env, "null voice handle");
        return NULL;
    }
    const char *room_name = j_room_name ? (*env)->GetStringUTFChars(env, j_room_name, NULL) : NULL;
    char err[512] = {0};
    char *invite = ncmesh_voice_create_room(h->eng, room_name, err, sizeof(err));
    if (room_name) (*env)->ReleaseStringUTFChars(env, j_room_name, room_name);
    if (invite == NULL) {
        throw_runtime(env, err);
        return NULL;
    }
    jstring out = (*env)->NewStringUTF(env, invite);
    ncmesh_voice_free_str(invite);
    return out;
}

JNIEXPORT void JNICALL
Java_dev_normacore_ncmesh_voice_nativebridge_VoiceNativeBridge_nativeJoinRoom(
    JNIEnv *env,
    jobject thiz,
    jlong handle_ptr,
    jstring j_invite
) {
    engine_handle_t *h = (engine_handle_t *)(intptr_t)handle_ptr;
    if (h == NULL || h->eng == NULL) {
        throw_runtime(env, "null voice handle");
        return;
    }
    const char *inv = j_invite ? (*env)->GetStringUTFChars(env, j_invite, NULL) : NULL;
    char err[512] = {0};
    int rc = ncmesh_voice_join_room(h->eng, inv, err, sizeof(err));
    if (inv) (*env)->ReleaseStringUTFChars(env, j_invite, inv);
    if (rc != 0) {
        throw_runtime(env, err);
    }
}

JNIEXPORT jstring JNICALL
Java_dev_normacore_ncmesh_voice_nativebridge_VoiceNativeBridge_nativePlaceCall(
    JNIEnv *env,
    jobject thiz,
    jlong handle_ptr,
    jstring j_call_addr,
    jstring j_room_name
) {
    engine_handle_t *h = (engine_handle_t *)(intptr_t)handle_ptr;
    if (h == NULL || h->eng == NULL) {
        throw_runtime(env, "null voice handle");
        return NULL;
    }
    const char *addr = j_call_addr ? (*env)->GetStringUTFChars(env, j_call_addr, NULL) : NULL;
    const char *rname = j_room_name ? (*env)->GetStringUTFChars(env, j_room_name, NULL) : NULL;
    char err[512] = {0};
    char *call_id = ncmesh_voice_place_call(h->eng, addr, rname, err, sizeof(err));
    if (addr) (*env)->ReleaseStringUTFChars(env, j_call_addr, addr);
    if (rname) (*env)->ReleaseStringUTFChars(env, j_room_name, rname);
    if (call_id == NULL) {
        throw_runtime(env, err);
        return NULL;
    }
    jstring out = (*env)->NewStringUTF(env, call_id);
    ncmesh_voice_free_str(call_id);
    return out;
}

JNIEXPORT void JNICALL
Java_dev_normacore_ncmesh_voice_nativebridge_VoiceNativeBridge_nativeCancelOutgoingRing(
    JNIEnv *env,
    jobject thiz,
    jlong handle_ptr
) {
    engine_handle_t *h = (engine_handle_t *)(intptr_t)handle_ptr;
    if (h == NULL || h->eng == NULL) return;
    ncmesh_voice_cancel_outgoing_ring(h->eng);
}

JNIEXPORT void JNICALL
Java_dev_normacore_ncmesh_voice_nativebridge_VoiceNativeBridge_nativeAcceptIncomingCall(
    JNIEnv *env,
    jobject thiz,
    jlong handle_ptr,
    jstring j_call_id
) {
    engine_handle_t *h = (engine_handle_t *)(intptr_t)handle_ptr;
    if (h == NULL || h->eng == NULL) {
        throw_runtime(env, "null voice handle");
        return;
    }
    const char *cid = j_call_id ? (*env)->GetStringUTFChars(env, j_call_id, NULL) : NULL;
    char err[512] = {0};
    int rc = ncmesh_voice_accept_incoming_call(h->eng, cid, err, sizeof(err));
    if (cid) (*env)->ReleaseStringUTFChars(env, j_call_id, cid);
    if (rc != 0) {
        throw_runtime(env, err);
    }
}

JNIEXPORT void JNICALL
Java_dev_normacore_ncmesh_voice_nativebridge_VoiceNativeBridge_nativeDeclineIncomingCall(
    JNIEnv *env,
    jobject thiz,
    jlong handle_ptr,
    jstring j_call_id,
    jstring j_reason
) {
    engine_handle_t *h = (engine_handle_t *)(intptr_t)handle_ptr;
    if (h == NULL || h->eng == NULL) return;
    const char *cid = j_call_id ? (*env)->GetStringUTFChars(env, j_call_id, NULL) : NULL;
    const char *why = j_reason ? (*env)->GetStringUTFChars(env, j_reason, NULL) : NULL;
    ncmesh_voice_decline_incoming_call(h->eng, cid, why);
    if (cid) (*env)->ReleaseStringUTFChars(env, j_call_id, cid);
    if (why) (*env)->ReleaseStringUTFChars(env, j_reason, why);
}

JNIEXPORT void JNICALL
Java_dev_normacore_ncmesh_voice_nativebridge_VoiceNativeBridge_nativeLeaveCall(
    JNIEnv *env,
    jobject thiz,
    jlong handle_ptr
) {
    engine_handle_t *h = (engine_handle_t *)(intptr_t)handle_ptr;
    if (h == NULL || h->eng == NULL) return;
    ncmesh_voice_leave_call(h->eng);
}

JNIEXPORT void JNICALL
Java_dev_normacore_ncmesh_voice_nativebridge_VoiceNativeBridge_nativeSetMuted(
    JNIEnv *env,
    jobject thiz,
    jlong handle_ptr,
    jboolean muted
) {
    engine_handle_t *h = (engine_handle_t *)(intptr_t)handle_ptr;
    if (h == NULL || h->eng == NULL) return;
    ncmesh_voice_set_muted(h->eng, muted == JNI_TRUE ? 1 : 0);
}

JNIEXPORT void JNICALL
Java_dev_normacore_ncmesh_voice_nativebridge_VoiceNativeBridge_nativeSetRoomLocked(
    JNIEnv *env,
    jobject thiz,
    jlong handle_ptr,
    jboolean locked
) {
    engine_handle_t *h = (engine_handle_t *)(intptr_t)handle_ptr;
    if (h == NULL || h->eng == NULL) {
        throw_runtime(env, "null voice handle");
        return;
    }
    char err[512] = {0};
    int rc = ncmesh_voice_set_room_locked(h->eng, locked == JNI_TRUE ? 1 : 0, err, sizeof(err));
    if (rc != 0) {
        throw_runtime(env, err);
    }
}

JNIEXPORT void JNICALL
Java_dev_normacore_ncmesh_voice_nativebridge_VoiceNativeBridge_nativeSetDisplayName(
    JNIEnv *env,
    jobject thiz,
    jlong handle_ptr,
    jstring j_name
) {
    engine_handle_t *h = (engine_handle_t *)(intptr_t)handle_ptr;
    if (h == NULL || h->eng == NULL) return;
    const char *name = j_name ? (*env)->GetStringUTFChars(env, j_name, NULL) : NULL;
    ncmesh_voice_set_display_name(h->eng, name);
    if (name) (*env)->ReleaseStringUTFChars(env, j_name, name);
}

JNIEXPORT jstring JNICALL
Java_dev_normacore_ncmesh_voice_nativebridge_VoiceNativeBridge_nativeGetStatusJson(
    JNIEnv *env,
    jobject thiz,
    jlong handle_ptr
) {
    engine_handle_t *h = (engine_handle_t *)(intptr_t)handle_ptr;
    if (h == NULL || h->eng == NULL) {
        return (*env)->NewStringUTF(env, "{}");
    }
    char *json = ncmesh_voice_get_status_json(h->eng);
    if (json == NULL) {
        return (*env)->NewStringUTF(env, "{}");
    }
    jstring out = (*env)->NewStringUTF(env, json);
    ncmesh_voice_free_str(json);
    return out;
}
