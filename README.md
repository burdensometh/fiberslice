# FiberSlice

FiberSlice is a deterministic virtual Ethernet bridge for VLAN segmentation experiments. It accepts complete Ethernet frame bytes from memory or a loopback datagram, classifies them with access/trunk port profiles, learns source MAC addresses per VLAN, filters egress through a synthetic loop topology, rewrites tags for each output, and records byte-exact mirror observations. It never opens raw sockets and never changes host networking.

The production code is split by authority: `codec` owns Ethernet and 802.1Q bytes; `ports` owns immutable port revisions and ingress/egress tag rules; `fdb` owns per-VLAN learning and aging; `forward` owns the egress decision; `topology` owns forwarding/blocking generations; `capture` owns sampling and loss accounting; `bridge` binds one transaction and v1 recovery boundary.

## Quick start

```sh
cargo test --all-targets
cargo run -- demo
cargo run -- loopback-demo
cargo run -- scenario examples/basic.scenario
cargo run -- scenario examples/mac-flap.scenario
cargo run -- flap-demo
cargo run -- snapshot-demo /tmp/fiberslice-v1.txt
cargo run -- restore /tmp/fiberslice-v1.txt 5
cargo run --release -- workload 2000 200000 10000
```

`demo` shows an untagged VLAN 10 frame entering an access port, leaving another access port untagged and a trunk tagged. `loopback-demo` additionally sends each resulting wire image through a non-privileged localhost UDP socket and compares received bytes. The scenario format provides reproducible access/trunk configuration, frame injection, topology block/forward events, time advancement and mirror sampling. `examples/mac-flap.scenario` and the self-checking `flap-demo` command exercise MAC-flap suppression end to end (see below).

`workload` prepares the representative 2,000-port, 256-VLAN, 200,000-entry FDB workload and prints setup time, execution time, egress count and encoded bytes. Before reporting it also compares the planner against a separate linear reference on known-unicast, unknown-unicast and broadcast cases. Scale arguments make the run reproducible on smaller machines.

## Contract highlights

- VLAN IDs 1–4094 are forwarding domains. A VID 0 priority tag is accepted only on a trunk with a native VLAN. VID 4095 and stacked tags are rejected.
- Access ingress must be untagged. Trunk ingress must be allowed and tagged unless it uses the configured native VLAN. Access egress is untagged; trunk egress is tagged except on its native VLAN.
- Learning keys are `(VLAN, MAC)`. Broadcast, multicast and zero source addresses are never learned. Static entries do not age or move. Repeated dynamic moves within `move_window_ticks` count toward `move_limit`; reaching it enters suppression (`EntryState::HeldDown`) for `hold_down_ticks`.
- MAC-flap suppression is keyed per `(VLAN, MAC)`: suppressing `02:00:...:0a` in VLAN 10 never affects the same MAC in VLAN 20, which keeps learning and unicast forwarding.
- While a key is suppressed, destination unicast for that key uses the **unknown-unicast rule** (`DestinationClass::SuppressedUnicast` with `FloodReason::MacFlapSuppression`): every eligible VLAN port except the ingress receives a copy. Source frames from the flapping MAC are recorded as `LearnDisposition::Suppressed` but freeze the anchored port, the trigger sequence, the move counter and the suppression deadline — a source refresh can never silently lift suppression. Release happens only via the FDB timer sweep (`age`/`Bridge::advance`, reported in `AgeReceipt.released` and each `ForwardReceipt.sweep.released`) or the explicit `Bridge::clear_suppression(key)` management call.
- Every forwarding receipt explains the flood: `ForwardPlan.flood_reason` is one of `known-unicast`, `broadcast`, `multicast`, `unknown-unicast`, `mac-flap-suppression`; for suppression, `ForwardPlan.suppression` (and `LearnReceipt.suppression` on the threshold/refresh events) carries `trigger_ports` (the ordered port sequence, e.g. `[1, 2, 1, 2]`), `triggered_at`, `until` and `remaining_ticks`. `Bridge::suppressions()` / `Bridge::status_text()` expose the same state for operators; the `scenario` transcript prints one trace line per frame with the reason and, when suppressed, the sequence and remaining time.
- The v1 FDB snapshot persists the trigger sequence (`seq=`) and suppression age (`supp_age=`); older snapshots without those fields restore with a single-port baseline.
- A plan binds the port-table generation, topology generation and FDB revision. Materialization fails instead of emitting a stale mixture after any of those authorities changes.
- Blocking/down ports cannot learn or forward. Moving a port out of forwarding invalidates dynamic records that point at it.
- Capture records the actual ingress or egress bytes. Capacity and record-size loss are counted; capture backpressure does not roll back forwarding.
- The text v1 snapshot is produced and consumed by the same production entry. Known downtime is charged against dynamic FDB lifetime during restore.

All examples use locally generated MAC addresses and synthetic VLANs. The project contains no packet sniffer, privileged interface control, credential handling, or external network target.

## MAC flap suppression walkthrough

`examples/mac-flap.scenario` drives the exact contract:

1. MAC `02:00:00:00:00:0a` sources frames on ports `1 → 2 → 1 → 2` in VLAN 10 within the 30-tick window. The third move crosses `move_limit = 3`; suppression engages at tick 4 with trigger sequence `[1, 2, 1, 2]` and deadline tick 64 (`hold = 60`).
2. A unicast to that MAC entering port 1 floods to egress `[2, 3]` with `flood=mac-flap-suppression`, `trigger=[1, 2, 1, 2]`, `remaining=59` — the same candidate set as an unknown unicast.
3. Source refreshes from the MAC on ports 2 and 1 return `learn=suppressed-source-observed`; `until=64` and the sequence never change.
4. The identical MAC in VLAN 20 is learned on port 4 and a tagged VLAN-20 frame is forwarded unicast to `[4]` while the VLAN-10 suppression is still active.
5. `advance 55` reaches tick 65; the age sweep releases `vlan=10 mac=02:00:00:00:00:0a` (listed in the scenario report's `releases`). The final VLAN-10 destination is again known unicast to port 2.

```sh
cargo run --quiet -- scenario examples/mac-flap.scenario
cargo run --quiet -- flap-demo   # compact policy + built-in contract assertions + status block
```

Library users get the same data without the CLI:

```rust
let mut bridge = Bridge::new(BridgeConfig {
    learning: LearningPolicy { move_window_ticks: 20, move_limit: 3, hold_down_ticks: 10, ..Default::default() },
    ..Default::default()
})?;
// ...inject frames via bridge.process(ingress, &bytes)...
let receipt = bridge.process(port(1), &frame_bytes)?;
assert_eq!(receipt.plan.flood_reason, FloodReason::MacFlapSuppression);
let info = receipt.plan.suppression.as_ref().unwrap();
println!("trigger={} remaining={}", info.trigger_sequence_text(), info.remaining_ticks);
println!("{}", bridge.status_text());
```

Policy knobs live in `LearningPolicy` (`aging_ticks`, `move_window_ticks`, `move_limit`, `hold_down_ticks`); all must be positive and are validated by `ForwardingDatabase::new`.

