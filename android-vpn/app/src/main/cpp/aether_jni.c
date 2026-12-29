#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/stat.h>
extern char *aether_core_start(const char *);
extern char *aether_job_poll(uint64_t);
extern char *aether_job_cancel(uint64_t);
extern char *aether_job_free(uint64_t);
extern void aether_string_free(char *);
static jstring copy_reply(JNIEnv *env, char *reply) {
    if (!reply) return (*env)->NewStringUTF(env, "{\"ok\":false,\"error\":\"Aether returned a null reply\"}");
    jstring result = (*env)->NewStringUTF(env, reply);
    aether_string_free(reply);
    return result;
}
JNIEXPORT jstring JNICALL Java_com_aether_vpn_AetherNative_startCore(JNIEnv *env, jclass type, jstring args, jstring directory) {
    (void) type;
    const char *args_utf = (*env)->GetStringUTFChars(env, args, NULL);
    const char *dir_utf = (*env)->GetStringUTFChars(env, directory, NULL);
    if (!args_utf || !dir_utf) {
        if (args_utf) (*env)->ReleaseStringUTFChars(env, args, args_utf);
        if (dir_utf) (*env)->ReleaseStringUTFChars(env, directory, dir_utf);
        return (*env)->NewStringUTF(env, "{\"ok\":false,\"error\":\"JNI string conversion failed\"}");
    }
    char config_path[4096];
    int written = snprintf(config_path, sizeof(config_path), "%s/aether.toml", dir_utf);
    if (written < 0 || (size_t) written >= sizeof(config_path)) {
        (*env)->ReleaseStringUTFChars(env, args, args_utf);
        (*env)->ReleaseStringUTFChars(env, directory, dir_utf);
        return (*env)->NewStringUTF(env, "{\"ok\":false,\"error\":\"Configuration path is too long\"}");
    }
    setenv("AETHER_CONFIG", config_path, 1);
    setenv("AETHER_SOCKS", "127.0.0.1:1819", 1);
    setenv("AETHER_LOG_LEVEL", "info", 1);
    char *reply = aether_core_start(args_utf);
    (*env)->ReleaseStringUTFChars(env, args, args_utf);
    (*env)->ReleaseStringUTFChars(env, directory, dir_utf);
    return copy_reply(env, reply);
}
JNIEXPORT jstring JNICALL Java_com_aether_vpn_AetherNative_pollJob(JNIEnv *env, jclass type, jlong id) {
    (void) type; return copy_reply(env, aether_job_poll((uint64_t) id));
}
JNIEXPORT jstring JNICALL Java_com_aether_vpn_AetherNative_cancelJob(JNIEnv *env, jclass type, jlong id) {
    (void) type; return copy_reply(env, aether_job_cancel((uint64_t) id));
}
JNIEXPORT jstring JNICALL Java_com_aether_vpn_AetherNative_freeJob(JNIEnv *env, jclass type, jlong id) {
    (void) type; return copy_reply(env, aether_job_free((uint64_t) id));
}
