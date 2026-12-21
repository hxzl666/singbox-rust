#!/usr/bin/env bash
set -euo pipefail

ROOT="/home/hatch/workspace/singbox-rust"
PKG="$ROOT/package"
mkdir -p "$PKG"

export RUSTUP_HOME="/home/hatch/.rustup"
export CARGO_HOME="/home/hatch/.cargo"
export AWS_LC_SYS_NO_JITTER_ENTROPY=1
export CARGO_PROFILE_RELEASE_LTO=thin
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"

BASE_PATH="/home/hatch/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
X86_MUSL_BIN="$ROOT/.toolchains/x86_64-linux-musl/bin"
ARM64_MUSL_BIN="/home/hatch/workspace/concord-openclash/.toolchains/aarch64-linux-musl-cross/bin"

cd "$ROOT"

TARGET_FILTER="${1:-all}"

build_amd64_glibc() {
  echo "=== [1/4] Building x86_64-unknown-linux-gnu (amd64-glibc) ==="
  PATH="$BASE_PATH" \
  cargo build --offline --release --target x86_64-unknown-linux-gnu -p sing-box
  install -m 0755 target/x86_64-unknown-linux-gnu/release/sing-box "$PKG/sing-box-v0.2.2-linux-amd64-glibc"
  file "$PKG/sing-box-v0.2.2-linux-amd64-glibc"
}

build_amd64_musl() {
  echo "=== [2/4] Building x86_64-unknown-linux-musl (amd64-musl, static + jemalloc) ==="
  PATH="$X86_MUSL_BIN:$BASE_PATH" \
  CC_x86_64_unknown_linux_musl="x86_64-linux-musl-gcc" \
  CXX_x86_64_unknown_linux_musl="x86_64-linux-musl-g++" \
  AR_x86_64_unknown_linux_musl="x86_64-linux-musl-ar" \
  RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=no -C link-arg=-static" \
  cargo rustc --offline --release --target x86_64-unknown-linux-musl -p sing-box --bin sing-box --features jemalloc -- \
    -L native="$ROOT/target/musl-unwind-x86_64"
  install -m 0755 target/x86_64-unknown-linux-musl/release/sing-box "$PKG/sing-box-v0.2.2-linux-amd64-musl"
  file "$PKG/sing-box-v0.2.2-linux-amd64-musl"
}

build_arm64_glibc() {
  echo "=== [3/4] Building aarch64-unknown-linux-gnu (arm64-glibc) ==="
  PATH="$BASE_PATH" \
  CC_aarch64_unknown_linux_gnu="aarch64-linux-gnu-gcc" \
  CXX_aarch64_unknown_linux_gnu="aarch64-linux-gnu-g++" \
  AR_aarch64_unknown_linux_gnu="aarch64-linux-gnu-ar" \
  cargo build --offline --release --target aarch64-unknown-linux-gnu -p sing-box
  install -m 0755 target/aarch64-unknown-linux-gnu/release/sing-box "$PKG/sing-box-v0.2.2-linux-arm64-glibc"
  file "$PKG/sing-box-v0.2.2-linux-arm64-glibc"
}

build_arm64_musl() {
  echo "=== [4/4] Building aarch64-unknown-linux-musl (arm64-musl, static + jemalloc + LG_PAGE=12) ==="
  PATH="$ARM64_MUSL_BIN:$BASE_PATH" \
  CC_aarch64_unknown_linux_musl="aarch64-linux-musl-gcc" \
  CXX_aarch64_unknown_linux_musl="aarch64-linux-musl-g++" \
  AR_aarch64_unknown_linux_musl="aarch64-linux-musl-ar" \
  JEMALLOC_SYS_WITH_LG_PAGE=12 \
  BINDGEN_EXTRA_CLANG_ARGS_aarch64_unknown_linux_musl="--sysroot=/home/hatch/workspace/concord-openclash/.toolchains/aarch64-linux-musl-cross/aarch64-linux-musl" \
  RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=no -C link-arg=-static" \
  cargo rustc --offline --release --target aarch64-unknown-linux-musl -p sing-box --bin sing-box --features jemalloc -- \
    -L native="$ROOT/target/musl-unwind-aarch64"
  install -m 0755 target/aarch64-unknown-linux-musl/release/sing-box "$PKG/sing-box-v0.2.2-linux-arm64-musl"
  file "$PKG/sing-box-v0.2.2-linux-arm64-musl"
}

case "$TARGET_FILTER" in
  amd64-glibc) build_amd64_glibc ;;
  amd64-musl)  build_amd64_musl ;;
  arm64-glibc) build_arm64_glibc ;;
  arm64-musl)  build_arm64_musl ;;
  all)
    build_amd64_glibc
    build_amd64_musl
    build_arm64_glibc
    build_arm64_musl
    ;;
  *)
    echo "Unknown target filter: $TARGET_FILTER" >&2
    exit 1
    ;;
esac
