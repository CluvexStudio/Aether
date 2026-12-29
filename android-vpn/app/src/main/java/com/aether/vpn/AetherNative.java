package com.aether.vpn;
/** JNI bridge to the Aether Rust FFI. */
public final class AetherNative {
    private AetherNative() {}
    static { System.loadLibrary("aether_jni"); }
    public static native String startCore(String argumentsJson, String configDirectory);
    public static native String pollJob(long jobId);
    public static native String cancelJob(long jobId);
    public static native String freeJob(long jobId);
}
