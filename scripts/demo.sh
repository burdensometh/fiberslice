#!/usr/bin/env sh
set -eu
cargo run --quiet -- demo
cargo run --quiet -- loopback-demo
cargo run --quiet -- scenario examples/basic.scenario
cargo run --quiet -- scenario examples/mac-flap.scenario
cargo run --quiet -- flap-demo
