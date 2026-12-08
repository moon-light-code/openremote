#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
JNI_OUT="$ROOT_DIR/apps/android/app/src/main/jniLibs"
KOTLIN_OUT="$ROOT_DIR/apps/android/app/src/main/java"

mkdir -p "$JNI_OUT" "$KOTLIN_OUT"

echo "Building OpenRemote Rust UniFFI shared libraries for Android..."
cargo ndk \
  -t arm64-v8a \
  -t armeabi-v7a \
  -t x86_64 \
  --platform 29 \
  -o "$JNI_OUT" \
  build --manifest-path "$ROOT_DIR/bindings/uniffi/Cargo.toml" --release

echo "Generating Kotlin UniFFI bindings..."
cargo run --manifest-path "$ROOT_DIR/bindings/uniffi/Cargo.toml" --bin uniffi-bindgen generate \
  --library "$JNI_OUT/arm64-v8a/libopenremote_core_ffi.so" \
  --language kotlin \
  --no-format \
  --out-dir "$KOTLIN_OUT"
