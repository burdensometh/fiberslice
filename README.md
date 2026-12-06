# FiberSlice

FiberSlice is a deterministic virtual Ethernet bridge for VLAN segmentation experiments. It accepts complete Ethernet frame bytes from memory or a loopback datagram, classifies them with access/trunk port profiles, learns source MAC addresses per VLAN, filters egress through a synthetic loop topology, rewrites tags for each output, and records byte-exact mirror observations. It never opens raw sockets and never changes host networking.

The production code is split by authority: `codec` owns Ethernet and 802.1Q bytes; `ports` owns immutable port revisions and ingress/egress tag rules; `fdb` owns per-VLAN learning and aging; `forward` owns the egress decision; `topology` owns forwarding/blocking generations; `capture` owns sampling and loss accounting; `bridge` binds one transaction and v1 recovery boundary.

## Quick start

```sh
cargo test --all-targets
cargo run -- demo
cargo run -- loopback-demo
cargo run -- scenario examples/basic.scenario
cargo run -- snapshot-demo /tmp/fiberslice-v1.txt
cargo run -- restore /tmp/fiberslice-v1.txt 5
cargo run --release -- workload 2000 200000 10000
```

`demo` shows an untagged VLAN 10 frame entering an access port, leaving another access port untagged and a trunk tagged. `loopback-demo` additionally sends each resulting wire image through a non-privileged localhost UDP socket and compares received bytes. The scenario format provides reproducible access/trunk configuration, frame injection, topology block/forward events, time advancement and mirror sampling.

`workload` prepares the representative 2,000-port, 256-VLAN, 200,000-entry FDB workload and prints setup time, execution time, egress count and encoded bytes. Before reporting it also compares the planner against a separate linear reference on known-unicast, unknown-unicast and broadcast cases. Scale arguments make the run reproducible on smaller machines.

## Contract highlights

- VLAN IDs 1–4094 are forwarding domains. A VID 0 priority tag is accepted only on a trunk with a native VLAN. VID 4095 and stacked tags are rejected.
- Access ingress must be untagged. Trunk ingress must be allowed and tagged unless it uses the configured native VLAN. Access egress is untagged; trunk egress is tagged except on its native VLAN.
- Learning keys are `(VLAN, MAC)`. Broadcast, multicast and zero source addresses are never learned. Static entries do not age or move. Repeated dynamic moves enter hold-down.
- A plan binds the port-table generation, topology generation and FDB revision. Materialization fails instead of emitting a stale mixture after any of those authorities changes.
- A group of access/trunk port modes activates as **one configuration generation**. `Bridge::begin_port_generation` opens a preparation (status reports `active_generation` and `preparing_generation`); `stage_access`/`stage_trunk`/`stage_port_config` stage into a private candidate table while the complete old generation keeps serving frames; `Bridge::commit_port_generation` swaps the candidate in atomically and advances the port-table generation exactly once, so the first frame after commit uses the new rules on every port. `abort_port_generation` discards the candidate. One-call forms (`apply_configuration_group`, `commit_generation_batch` with `ConfigGenerationBatch`) and the `gen-begin`/`gen-access`/`gen-trunk`/`gen-commit`/`gen-abort`/`gen-status` scenario events drive the same boundary.
- Plans generated under the old generation but not yet materialized/sent are explicitly invalidated by the commit: the commit receipt lists `invalidated_decisions`, `Bridge::is_plan_valid`/`invalidated_plan_decisions` expose the ledger, and `Bridge::send_prepared` rejects a retained `PendingForward` with `BridgeError::PlanInvalidated`. Already materialized plans are not listed as outstanding.
- Blocking/down ports cannot learn or forward. Moving a port out of forwarding invalidates dynamic records that point at it.
- Capture records the actual ingress or egress bytes. Capacity and record-size loss are counted; capture backpressure does not roll back forwarding.
- The text v1 snapshot is produced and consumed by the same production entry. Known downtime is charged against dynamic FDB lifetime during restore.

All examples use locally generated MAC addresses and synthetic VLANs. The project contains no packet sniffer, privileged interface control, credential handling, or external network target.

