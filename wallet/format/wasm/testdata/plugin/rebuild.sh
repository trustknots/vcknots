#!/bin/sh
set -eu

source_dir=$(CDPATH="" cd -- "$(dirname -- "$0")" && pwd -P)
mkdir -p -- "$1"
target_dir=$(CDPATH="" cd -- "$1" && pwd -P)
cargo_home=$(CDPATH="" cd -- "${CARGO_HOME:-$HOME/.cargo}" && pwd -P)
CARGO_HOME=$cargo_home
export CARGO_HOME
cd "$source_dir"

# Normalize panic locations in both the fixture and its dependencies.
CARGO_ENCODED_RUSTFLAGS=$(printf '%s\037%s\037%s' \
  "--remap-path-prefix=$cargo_home=/cargo" \
  "--remap-path-prefix=$source_dir=/plugin" \
  "--remap-path-prefix=$target_dir=/target")
export CARGO_ENCODED_RUSTFLAGS
cargo +1.85.0 build --release --locked --manifest-path "$source_dir/Cargo.toml" \
  --target wasm32-unknown-unknown --target-dir "$target_dir"
