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

`demo` shows an untagged VLAN 10 frame entering an access port, leaving another access port untagged and a trunk tagged. `loopback-demo` additionally sends each resulting wire image through a non-privileged localhost UDP socket and compares received bytes. The scenario format provides reproducible access/trunk configuration, frame injection, topology block/forward events, time advancement and mirror sampling. Ring waves use `ring-begin <epoch> <reason> <ports>`, `ring-event <port> <role> <state> <epoch> <reason>`, `ring-commit <epoch>` and `ring-abort <epoch>`; the single-port `block`/`forward` lines remain as auto-committing shorthand.

`workload` prepares the representative 2,000-port, 256-VLAN, 200,000-entry FDB workload and prints setup time, execution time, egress count and encoded bytes. Before reporting it also compares the planner against a separate linear reference on known-unicast, unknown-unicast and broadcast cases. Scale arguments make the run reproducible on smaller machines.

## Contract highlights

- VLAN IDs 1–4094 are forwarding domains. A VID 0 priority tag is accepted only on a trunk with a native VLAN. VID 4095 and stacked tags are rejected.
- Access ingress must be untagged. Trunk ingress must be allowed and tagged unless it uses the configured native VLAN. Access egress is untagged; trunk egress is tagged except on its native VLAN.
- Learning keys are `(VLAN, MAC)`. Broadcast, multicast and zero source addresses are never learned. Static entries do not age or move. Repeated dynamic moves enter hold-down.
- A plan binds the port-table generation, topology generation and FDB revision. Materialization fails instead of emitting a stale mixture after any of those authorities changes.
- Ring reconvergence is a **batch**: one `begin_ring_batch(epoch, reason, members)` groups every port role change of a wave. Individual `apply_ring_event` calls land in a control-plane trial view only; the data plane keeps forwarding with the previous stable generation until every member has its new role and `commit_ring_batch` promotes the whole wave atomically. A half-applied batch is never exposed.
- `abort_ring_batch` discards the trial view and restores the last stable generation. The aborted epoch is tombstoned, so its events are rejected forever and cannot be resurrected by redelivery or a restart; the next wave must use a fresh epoch.
- Dynamic FDB records pointing at ports the new generation blocks are invalidated at commit time, never while roles are still landing, and never on abort. Learning and plan records bind to the stable epoch.
- The v1 snapshot persists the open batch (members, reason and the events already applied) plus aborted epochs. After a restart the batch is restored and can be completed (`apply_ring_event` + `commit_ring_batch`) or aborted; replaying an already applied event is idempotent and aborted epochs stay dead.
- Blocking/down ports cannot learn or forward. Moving a port out of forwarding invalidates dynamic records that point at it.
- Capture records the actual ingress or egress bytes. Capacity and record-size loss are counted; capture backpressure does not roll back forwarding.
- The text v1 snapshot is produced and consumed by the same production entry. Known downtime is charged against dynamic FDB lifetime during restore.

All examples use locally generated MAC addresses and synthetic VLANs. The project contains no packet sniffer, privileged interface control, credential handling, or external network target.

