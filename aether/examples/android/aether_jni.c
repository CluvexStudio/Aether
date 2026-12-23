/*
 * Minimal JNI bridge connecting Android Kotlin VpnService to libaether.so (SDK v2).
 * Link against libaether.so and liblog.so (Android NDK).
 */
#include <android/log.h>
#include <jni.h>
#include <stdint.h>
#include <stdlib.h>

#include "aether.h"

#define LOG_TAG "AetherCore"

static JavaVM *g_jvm = NULL;

typedef struct {
    jobject service_global;
    jmethodID protect_mid;
    jmethodID on_event_mid;
} AndroidBridge;

static JNIEnv *attach_env(int *did_attach) {
    *did_attach = 0;
    if (!g_jvm) return NULL;
    JNIEnv *env = NULL;
    jint rc = (*g_jvm)->GetEnv(g_jvm, (void **)&env, JNI_VERSION_1_6);
    if (rc == JNI_EDETACHED) {
        if ((*g_jvm)->AttachCurrentThread(g_jvm, &env, NULL) != JNI_OK) return NULL;
        *did_attach = 1;
    }
    return env;
}

static void detach_if_needed(int did_attach) {
    if (did_attach && g_jvm) (*g_jvm)->DetachCurrentThread(g_jvm);
}

static int32_t jni_protect_fd(void *user_data, int32_t fd) {
    AndroidBridge *b = (AndroidBridge *)user_data;
    if (!b || !b->service_global) return -1;
    int did = 0;
    JNIEnv *env = attach_env(&did);
    if (!env) return -1;
    jboolean ok = (*env)->CallBooleanMethod(env, b->service_global, b->protect_mid, (jint)fd);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        ok = JNI_FALSE;
    }
    detach_if_needed(did);
    return ok == JNI_TRUE ? 0 : -1;
}

static void jni_on_event(void *user_data, const char *event_json) {
    AndroidBridge *b = (AndroidBridge *)user_data;
    if (!b || !b->service_global || !event_json) return;
    int did = 0;
    JNIEnv *env = attach_env(&did);
    if (!env) return;
    jstring jmsg = (*env)->NewStringUTF(env, event_json);
    if (jmsg) {
        (*env)->CallVoidMethod(env, b->service_global, b->on_event_mid, jmsg);
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        (*env)->DeleteLocalRef(env, jmsg);
    }
    detach_if_needed(did);
}

static void jni_log_sink(void *user_data, int32_t level, const char *target, const char *msg) {
    (void)user_data;
    int prio = ANDROID_LOG_INFO;
    if (level <= 1) prio = ANDROID_LOG_ERROR;
    else if (level == 2) prio = ANDROID_LOG_WARN;
    else if (level == 4) prio = ANDROID_LOG_DEBUG;
    else if (level >= 5) prio = ANDROID_LOG_VERBOSE;
    __android_log_print(prio, LOG_TAG, "[%s] %s", target ? target : "aether", msg ? msg : "");
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    g_jvm = vm;
    char *r = aether_set_log_cb(jni_log_sink, NULL, 3);
    aether_string_free(r);
    return JNI_VERSION_1_6;
}

static jstring take_json(JNIEnv *env, char *raw) {
    if (!raw) return (*env)->NewStringUTF(env, "{\"ok\":false,\"error\":\"null reply\"}");
    jstring out = (*env)->NewStringUTF(env, raw);
    aether_string_free(raw);
    return out;
}

JNIEXPORT jstring JNICALL
Java_dev_aether_AetherVpnService_nativeValidateConfig(JNIEnv *env, jclass cls, jstring jcfg) {
    (void)cls;
    const char *cfg = (*env)->GetStringUTFChars(env, jcfg, NULL);
    char *res = aether_config_validate(cfg);
    (*env)->ReleaseStringUTFChars(env, jcfg, cfg);
    return take_json(env, res);
}

JNIEXPORT jlong JNICALL
Java_dev_aether_AetherVpnService_nativeCreateBridge(JNIEnv *env, jobject thiz) {
    AndroidBridge *b = (AndroidBridge *)calloc(1, sizeof(AndroidBridge));
    if (!b) return 0;
    jclass cls = (*env)->GetObjectClass(env, thiz);
    b->service_global = (*env)->NewGlobalRef(env, thiz);
    b->protect_mid = (*env)->GetMethodID(env, cls, "protect", "(I)Z");
    b->on_event_mid = (*env)->GetMethodID(env, cls, "onCoreEvent", "(Ljava/lang/String;)V");
    return (jlong)(intptr_t)b;
}

JNIEXPORT jstring JNICALL
Java_dev_aether_AetherVpnService_nativeCreateInstance(JNIEnv *env, jobject thiz, jstring jcfg, jlong bridgePtr) {
    (void)thiz;
    const char *cfg = (*env)->GetStringUTFChars(env, jcfg, NULL);
    char *res = aether_instance_new(cfg);
    (*env)->ReleaseStringUTFChars(env, jcfg, cfg);
    /* Caller parses instance id and attaches callbacks via nativeAttachCallbacks(id, bridgePtr). */
    (void)bridgePtr;
    return take_json(env, res);
}

JNIEXPORT void JNICALL
Java_dev_aether_AetherVpnService_nativeAttachCallbacks(JNIEnv *env, jobject thiz, jlong id, jlong bridgePtr) {
    (void)env;
    (void)thiz;
    AndroidBridge *b = (AndroidBridge *)(intptr_t)bridgePtr;
    aether_string_free(aether_instance_set_protect_fd_cb((uint64_t)id, jni_protect_fd, b));
    aether_string_free(aether_instance_set_event_cb((uint64_t)id, jni_on_event, b));
}

JNIEXPORT jstring JNICALL
Java_dev_aether_AetherVpnService_nativeStart(JNIEnv *env, jobject thiz, jlong id) {
    (void)thiz;
    return take_json(env, aether_instance_start((uint64_t)id));
}

JNIEXPORT jstring JNICALL
Java_dev_aether_AetherVpnService_nativeStopAndFree(JNIEnv *env, jobject thiz, jlong id, jlong bridgePtr) {
    (void)thiz;
    char *res = aether_instance_free((uint64_t)id);
    AndroidBridge *b = (AndroidBridge *)(intptr_t)bridgePtr;
    if (b) {
        if (b->service_global) (*env)->DeleteGlobalRef(env, b->service_global);
        free(b);
    }
    return take_json(env, res);
}

JNIEXPORT jstring JNICALL
Java_dev_aether_AetherVpnService_nativeStats(JNIEnv *env, jobject thiz, jlong id) {
    (void)thiz;
    return take_json(env, aether_instance_stats((uint64_t)id));
}

JNIEXPORT void JNICALL
Java_dev_aether_AetherVpnService_nativeNotifyNetworkChanged(JNIEnv *env, jobject thiz, jlong id, jstring jdns) {
    (void)thiz;
    const char *dns = jdns ? (*env)->GetStringUTFChars(env, jdns, NULL) : NULL;
    aether_string_free(aether_instance_notify_network_changed((uint64_t)id, dns));
    if (dns) (*env)->ReleaseStringUTFChars(env, jdns, dns);
}

JNIEXPORT void JNICALL
Java_dev_aether_AetherVpnService_nativeNotifyPowerState(JNIEnv *env, jobject thiz, jlong id, jboolean idle) {
    (void)env;
    (void)thiz;
    aether_string_free(aether_instance_notify_power_state((uint64_t)id, idle == JNI_TRUE ? 1 : 0));
}
