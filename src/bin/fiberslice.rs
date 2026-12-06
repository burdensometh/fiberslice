use fiberslice::bridge::{deliver_over_loopback, run_scenario, run_workload, WorkloadConfig};
use fiberslice::capture::{CaptureRule, PointFilter};
use fiberslice::codec::{hex_encode, EthernetFrame, MacAddr, VlanId};
use fiberslice::ports::{PortConfig, PortId};
use fiberslice::topology::{PortRole, PortState, TopologyEvent};
use fiberslice::{Bridge, BridgeError};
use std::env;
use std::fs;
use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), BridgeError> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [command] if command == "demo" => demo(false),
        [command] if command == "loopback-demo" => demo(true),
        [command] if command == "mcast-demo" => mcast_demo(),
        [command, path] if command == "scenario" => {
            let input = fs::read_to_string(path).map_err(|e| BridgeError::Io(e.to_string()))?;
            let mut bridge = Bridge::new(Default::default())?;
            let report = run_scenario(&mut bridge, &input)?;
            let mcast_decisions = report.multicast.iter().filter(|m| m.is_some()).count();
            println!(
                "events={} frames={} decisions={:?} egress={:?} mcast={} errors={:?}",
                report.events,
                report.frames,
                report.decisions,
                report.egress_ports,
                mcast_decisions,
                report.errors
            );
            if report.errors.is_empty() {
                Ok(())
            } else {
                Err(BridgeError::Scenario(
                    "one or more frame events failed".into(),
                ))
            }
        }
        [command, path] if command == "snapshot-demo" => {
            let mut bridge = make_bridge()?;
            let _ = send_broadcast(&mut bridge)?;
            fs::write(path, bridge.snapshot_v1()).map_err(|e| BridgeError::Io(e.to_string()))?;
            println!("wrote v1 snapshot to {path}");
            Ok(())
        }
        [command, path, downtime] if command == "restore" => {
            let snapshot = fs::read_to_string(path).map_err(|e| BridgeError::Io(e.to_string()))?;
            let bridge = Bridge::restore_v1(
                Default::default(),
                &snapshot,
                1000,
                downtime
                    .parse()
                    .map_err(|_| BridgeError::Scenario("invalid downtime".into()))?,
            )?;
            println!(
                "restored tick={} ports={} fdb={} mcast={} topology_epoch={} capture_sequence={}",
                bridge.tick(),
                bridge.ports().len(),
                bridge.fdb().len(),
                bridge.mcast().len(),
                bridge.topology().applied_epoch(),
                bridge.capture().sequence()
            );
            Ok(())
        }
        [command] if command == "workload" => workload(WorkloadConfig::default()),
        [command, ports, entries, lookups] if command == "workload" => workload(WorkloadConfig {
            ports: ports
                .parse()
                .map_err(|_| BridgeError::Scenario("invalid ports".into()))?,
            vlans: 256,
            fdb_entries: entries
                .parse()
                .map_err(|_| BridgeError::Scenario("invalid entries".into()))?,
            lookups: lookups
                .parse()
                .map_err(|_| BridgeError::Scenario("invalid lookups".into()))?,
        }),
        _ => {
            println!("FiberSlice VLAN bridge lab\n\nusage:\n  fiberslice demo\n  fiberslice loopback-demo\n  fiberslice mcast-demo\n  fiberslice scenario <file>\n  fiberslice snapshot-demo <file>\n  fiberslice restore <file> <downtime_ticks>\n  fiberslice workload [ports fdb_entries lookups]");
            Ok(())
        }
    }
}

fn workload(config: WorkloadConfig) -> Result<(), BridgeError> {
    let report = run_workload(config)?;
    println!("ports={} vlans={} fdb={} lookups={} egress={} bytes={} setup_ms={} execution_ms={} reference_cases={}",report.configured_ports,report.configured_vlans,report.fdb_entries,report.lookups,report.egress_total,report.encoded_bytes,report.setup.as_millis(),report.execution.as_millis(),report.reference_cases);
    Ok(())
}

fn vlan(value: u16) -> VlanId {
    VlanId::new(value).expect("demo VLAN")
}
fn port(value: u16) -> PortId {
    PortId::new(value).expect("demo port")
}
fn make_bridge() -> Result<Bridge, BridgeError> {
    let mut bridge = Bridge::new(Default::default())?;
    bridge.apply_port(PortConfig::access(port(1), "tenant-a", vlan(10)))?;
    bridge.apply_port(PortConfig::access(port(2), "tenant-b", vlan(10)))?;
    bridge.apply_port(
        PortConfig::trunk(port(3), "uplink", [vlan(10), vlan(20)], None)
            .map_err(BridgeError::Port)?,
    )?;
    bridge.replace_capture_rules(vec![CaptureRule {
        id: 1,
        enabled: true,
        point: PointFilter::Both,
        port: None,
        vlan: None,
        sample_every: 1,
    }])?;
    Ok(bridge)
}
fn send_broadcast(bridge: &mut Bridge) -> Result<fiberslice::ForwardReceipt, BridgeError> {
    let frame = EthernetFrame::new(
        MacAddr::BROADCAST,
        MacAddr::new([2, 0, 0, 0, 0, 1]),
        None,
        0x88b5,
        b"fiberslice".to_vec(),
    )
    .map_err(BridgeError::Codec)?;
    bridge.process(port(1), &frame.encode(false).map_err(BridgeError::Codec)?)
}
fn demo(loopback: bool) -> Result<(), BridgeError> {
    let mut bridge = make_bridge()?;
    let receipt = send_broadcast(&mut bridge)?;
    println!(
        "decision={} vlan={} class={:?} egress={:?} learned={:?}",
        receipt.decision_id,
        receipt.vlan,
        receipt.plan.class,
        receipt.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        receipt.learn.disposition
    );
    for output in &receipt.outputs {
        println!(
            "port={} tagged={} bytes={}",
            output.port,
            output.frame.tag.is_some(),
            hex_encode(&output.bytes)
        );
    }
    if loopback {
        for delivery in deliver_over_loopback(&receipt)? {
            println!(
                "loopback port={} sent={} received={}",
                delivery.port,
                delivery.sent,
                delivery.received.len()
            );
        }
    }
    println!(
        "capture records={} dropped={}",
        bridge.capture().records().count(),
        bridge.capture().stats().dropped_capacity
    );
    Ok(())
}

fn make_mcast_bridge() -> Result<Bridge, BridgeError> {
    let mut bridge = Bridge::new(Default::default())?;
    bridge.apply_port(PortConfig::access(port(1), "ingress", vlan(10)))?;
    bridge.apply_port(PortConfig::access(port(2), "member-a", vlan(10)))?;
    bridge.apply_port(PortConfig::access(port(3), "member-b", vlan(10)))?;
    bridge.apply_port(PortConfig::access(port(4), "other-domain", vlan(20)))?;
    bridge.apply_port(
        PortConfig::trunk(port(5), "uplink", [vlan(10), vlan(20)], None)
            .map_err(BridgeError::Port)?,
    )?;
    Ok(bridge)
}

fn mcast_frame(group: MacAddr, payload: &[u8]) -> Vec<u8> {
    EthernetFrame::new(
        group,
        MacAddr::new([2, 0, 0, 0, 0, 1]),
        None,
        0x0800,
        payload.to_vec(),
    )
    .expect("valid multicast frame")
    .encode(false)
    .expect("encode frame")
}

fn print_mcast_receipt(receipt: &fiberslice::ForwardReceipt) {
    let egress = receipt
        .outputs
        .iter()
        .map(|o| o.port.get())
        .collect::<Vec<_>>();
    println!(
        "decision={} vlan={} class={:?} egress={:?}",
        receipt.decision_id, receipt.vlan, receipt.plan.class, egress
    );
    if let Some(decision) = &receipt.multicast {
        println!(
            "  mcast group={} mode={} registry_revision={} member_lines={}",
            decision.group,
            decision.mode,
            decision.revision,
            decision.members.len()
        );
        for member in &decision.members {
            match member.reason {
                None => println!(
                    "    member port={} gen={} deadline={} -> USED",
                    member.port, member.generation, member.expires_at
                ),
                Some(reason) => println!(
                    "    member port={} gen={} deadline={} -> FILTERED reason={} ({})",
                    member.port,
                    member.generation,
                    member.expires_at,
                    reason.code(),
                    reason
                ),
            }
        }
    }
}

fn mcast_demo() -> Result<(), BridgeError> {
    let mut bridge = make_mcast_bridge()?;
    let group = MacAddr::new([0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]);

    println!("== registered multicast reaches only live members in-domain ==");
    bridge.register_multicast(vlan(10), group, port(2), 100)?;
    bridge.register_multicast(vlan(10), group, port(3), 100)?;
    bridge.register_multicast(vlan(10), group, port(5), 100)?;
    let receipt = bridge.process(port(1), &mcast_frame(group, b"registered"))?;
    print_mcast_receipt(&receipt);

    println!("== a blocked member stays registered but is filtered by state ==");
    bridge.apply_topology(TopologyEvent {
        port: port(3),
        role: PortRole::Alternate,
        state: PortState::Blocking,
        epoch: 1,
        reason: "mcast-demo-block".into(),
    })?;
    let receipt = bridge.process(port(1), &mcast_frame(group, b"blocked-member"))?;
    print_mcast_receipt(&receipt);

    println!("== renewal: old deadline expires but must not delete the renewed membership ==");
    let renewal_group = MacAddr::new([0x01, 0x00, 0x5e, 0x00, 0x00, 0x02]);
    // tick is 2 after the two frames; first registration deadline = 12 (gen 1).
    bridge.register_multicast(vlan(10), renewal_group, port(2), 10)?;
    bridge.advance(3); // tick 5
                       // Renew at tick 5: new deadline 15 (gen 2); the gen-1 token still targets dl 12.
    let renewed = bridge.renew_multicast(vlan(10), renewal_group, port(2), 10)?;
    println!(
        "renewed port=2 gen={} deadline={}",
        renewed.generation, renewed.expires_at
    );
    bridge.advance(7); // tick 12: the OLD deadline (12) comes due
    let age = bridge.last_mcast_age().expect("advance aged multicast");
    println!(
        "age at tick={}: expired={} superseded_old_tokens={}",
        age.at,
        age.expired.len(),
        age.superseded_tokens
    );
    let receipt = bridge.process(port(1), &mcast_frame(renewal_group, b"renewed"))?;
    print_mcast_receipt(&receipt);

    println!("== after the new deadline lapses the group is unknown and floods ==");
    bridge.advance(3); // tick 16: current deadline 15 expires
    let receipt = bridge.process(port(1), &mcast_frame(renewal_group, b"flood-unknown"))?;
    print_mcast_receipt(&receipt);

    println!("== snapshot carries the mcast section and restore charges downtime ==");
    let snapshot = bridge.snapshot_v1();
    println!(
        "snapshot contains [mcast]: {}",
        snapshot.contains("[mcast]")
    );
    let restored = Bridge::restore_v1(Default::default(), &snapshot, 1_000, 25)?;
    println!(
        "restored tick={} mcast_members={}",
        restored.tick(),
        restored.mcast().len()
    );
    Ok(())
}
