#!/usr/bin/env sh
set -eu
cargo run --quiet -- demo
cargo run --quiet -- loopback-demo
cargo run --quiet -- mcast-demo
cargo run --quiet -- scenario examples/basic.scenario
cargo run --quiet -- scenario examples/multicast.scenario
