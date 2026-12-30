/* Host regression test. Set NDK_INCLUDE to the NDK sysroot/usr/include.
 * From the repo root, on Linux:
 * clang -std=c11 -ffunction-sections -Wl,--gc-sections -idirafter "$NDK_INCLUDE" \
 *   -Iexamples/android-voice/rust/include \
 *   examples/android-voice/android/app/src/test/cpp/audio_frame.c -o /tmp/audio-frame
 * /tmp/audio-frame
 */
#include <assert.h>
#include "../../main/cpp/ncmesh_voice_jni.c"

static int copies, sends;
static jboolean copy_failed;

static jsize array_length(JNIEnv *env, jarray array) {
    return 3;
}

static void copy_region(JNIEnv *env, jbyteArray array, jsize start, jsize len, jbyte *dst) {
    ++copies;
    assert(start == 0 && len <= array_length(env, array));
    if (!copy_failed) memcpy(dst, "abc", (size_t)len);
}

static jboolean exception_check(JNIEnv *env) {
    return copy_failed;
}

int ncmesh_voice_send_audio_frame(ncmesh_voice_engine_t *eng, uint8_t codec,
        int speaking, int dtx, uint8_t level, const uint8_t *payload, size_t len) {
    ++sends;
    assert(!copy_failed && len == 2 && memcmp(payload, "ab", len) == 0);
    return 0;
}

static jboolean send_frame(jint length) {
    const struct JNINativeInterface functions = {
        .GetArrayLength = array_length,
        .GetByteArrayRegion = copy_region,
        .ExceptionCheck = exception_check,
    };
    JNIEnv env = &functions;
    engine_handle_t handle = {.eng = (ncmesh_voice_engine_t *)&handle};
    return Java_dev_normacore_ncmesh_voice_nativebridge_VoiceNativeBridge_nativeSendAudioFrame(
        &env, NULL, (jlong)(intptr_t)&handle, 1, JNI_TRUE, JNI_FALSE, 0,
        (jbyteArray)&handle, length);
}

int main(void) {
    assert(!send_frame(0));
    assert(!send_frame(4));
    assert(copies == 0 && sends == 0);
    copy_failed = JNI_TRUE;
    assert(!send_frame(3));
    assert(copies == 1 && sends == 0);
    copy_failed = JNI_FALSE;
    assert(send_frame(2));
    assert(copies == 2 && sends == 1);
    return 0;
}
