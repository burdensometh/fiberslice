# FiberSlice

FiberSlice is a deterministic virtual Ethernet bridge for VLAN segmentation experiments. It accepts complete Ethernet frame bytes from memory or a loopback datagram, classifies them with access/trunk port profiles, learns source MAC addresses per VLAN, filters egress through a synthetic loop topology, rewrites tags for each output, and records byte-exact mirror observations. It never opens raw sockets and never changes host networking.

The production code is split by authority: `codec` owns Ethernet and 802.1Q bytes; `ports` owns immutable port revisions and ingress/egress tag rules; `fdb` owns per-VLAN learning and aging; `mcast` owns time-limited multicast group membership registration; `forward` owns the egress decision; `topology` owns forwarding/blocking generations; `capture` owns sampling and loss accounting; `bridge` binds one transaction and v1 recovery boundary.

## Quick start

```sh
cargo test --all-targets
cargo run -- demo
cargo run -- loopback-demo
cargo run -- mcast-demo
cargo run -- scenario examples/basic.scenario
cargo run -- scenario examples/multicast.scenario
cargo run -- snapshot-demo /tmp/fiberslice-v1.txt
cargo run -- restore /tmp/fiberslice-v1.txt 5
cargo run --release -- workload 2000 200000 10000
```

`demo` shows an untagged VLAN 10 frame entering an access port, leaving another access port untagged and a trunk tagged. `loopback-demo` additionally sends each resulting wire image through a non-privileged localhost UDP socket and compares received bytes. `mcast-demo` exercises registered-group restriction, a blocked member reported with its filter reason, renewal surviving the old deadline, and expiry falling back to flooding. The scenario format provides reproducible access/trunk configuration, frame injection, topology block/forward events, time advancement, mirror sampling and multicast membership events (`mcast-join`/`mcast-renew`/`mcast-leave`, group MAC as `01:00:5e:00:00:01` or `01005e000001`).

`workload` prepares the representative 2,000-port, 256-VLAN, 200,000-entry FDB workload and prints setup time, execution time, egress count and encoded bytes. Before reporting it also compares the planner against a separate linear reference on known-unicast, unknown-unicast and broadcast cases. Scale arguments make the run reproducible on smaller machines.

## Contract highlights

- VLAN IDs 1–4094 are forwarding domains. A VID 0 priority tag is accepted only on a trunk with a native VLAN. VID 4095 and stacked tags are rejected.
- Access ingress must be untagged. Trunk ingress must be allowed and tagged unless it uses the configured native VLAN. Access egress is untagged; trunk egress is tagged except on its native VLAN.
- Learning keys are `(VLAN, MAC)`. Broadcast, multicast and zero source addresses are never learned. Static entries do not age or move. Repeated dynamic moves enter hold-down.
- Multicast membership keys are `(VLAN, group MAC, port)` with a finite TTL deadline. A multicast frame whose group has at least one live registration is delivered only to registered member ports in the same VLAN whose port profile is up and whose topology state allows forwarding (plus the usual ingress/isolation filters); every other port is excluded and the receipt lists each member with `used` or its exact filter reason (`topology-blocked`, `admin-down`, `wrong-domain`, `ingress-port`, `isolation`, …). A group without a live registration follows the original unknown-multicast flood rule; broadcast and known-unicast paths never consult the registry.
- Renewal upserts the same membership with a later deadline and bumps a generation token; expiry tokens from superseded deadlines are discarded without removing the renewed record, so an old deadline can never delete a renewed membership early. Removing a port or reconfiguring it out of a VLAN domain evicts all affected memberships synchronously. Topology blocking or administrative down keeps the registration but filters the member at forwarding time.
- The v1 snapshot includes a `[mcast]` section; restore charges the actual downtime against each remaining membership TTL (expired-during-downtime registrations are dropped), mirroring dynamic FDB lifetime handling.
- A plan binds the port-table generation, topology generation, FDB revision and multicast registry revision. Materialization fails instead of emitting a stale mixture after any of those authorities changes.
- Blocking/down ports cannot learn or forward. Moving a port out of forwarding invalidates dynamic records that point at it.
- Capture records the actual ingress or egress bytes. Capacity and record-size loss are counted; capture backpressure does not roll back forwarding.
- The text v1 snapshot is produced and consumed by the same production entry. Known downtime is charged against dynamic FDB lifetime during restore.

All examples use locally generated MAC addresses and synthetic VLANs. The project contains no packet sniffer, privileged interface control, credential handling, or external network target.

