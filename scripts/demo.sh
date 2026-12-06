#!/usr/bin/env sh
set -eu
cargo run --quiet -- demo
cargo run --quiet -- loopback-demo
cargo run --quiet -- scenario examples/basic.scenario
snapshot="$(mktemp -t fiberslice-v1.XXXXXX)"
cargo run --quiet -- snapshot-demo "$snapshot"
cargo run --quiet -- migrate "$snapshot"
cargo run --quiet -- restore "$snapshot" 5
rm -f "$snapshot"

