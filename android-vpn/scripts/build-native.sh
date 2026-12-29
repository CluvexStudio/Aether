#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ANDROID_DIR="$ROOT/android-vpn"
JNI_LIBS="$ANDROID_DIR/app/src/main/jniLibs"
NDK="${ANDROID_NDK_HOME:-${ANDROID_HOME:?ANDROID_HOME is required}/ndk/27.2.12479018}"
ABI="arm64-v8a"
HEV_DIR="$ROOT/.build/hev-socks5-tunnel"
mkdir -p "$JNI_LIBS/$ABI" "$ROOT/.build"
export ANDROID_NDK_HOME="$NDK"
export NDK_HOME="$NDK"
export RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-Wl,-z,max-page-size=16384"
cargo ndk -t "$ABI" -o "$JNI_LIBS" build --manifest-path "$ROOT/aether/Cargo.toml" --release --lib
if [[ ! -d "$HEV_DIR/.git" ]]; then git clone https://github.com/heiher/hev-socks5-tunnel.git "$HEV_DIR"; fi
git -C "$HEV_DIR" fetch --depth 1 origin 7e0a318bb157b25f660fdf5477b8e89a13097065
git -C "$HEV_DIR" checkout --detach 7e0a318bb157b25f660fdf5477b8e89a13097065
git -C "$HEV_DIR" submodule update --init --recursive
"$NDK/ndk-build" NDK_PROJECT_PATH="$HEV_DIR" APP_BUILD_SCRIPT="$HEV_DIR/Android.mk" NDK_APPLICATION_MK="$HEV_DIR/Application.mk" NDK_LIBS_OUT="$JNI_LIBS" NDK_OUT="$ROOT/.build/hev-obj" APP_ABI="$ABI" APP_PLATFORM=android-29
