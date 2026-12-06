use fiberslice::bridge::{
    deliver_over_loopback, run_scenario, run_workload, MigrationOutcome, WorkloadConfig,
};
use fiberslice::capture::{CaptureRule, PointFilter};
use fiberslice::codec::{hex_encode, EthernetFrame, MacAddr, VlanId};
use fiberslice::ports::{PortConfig, PortId};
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
        [command, path] if command == "scenario" => {
            let input = fs::read_to_string(path).map_err(|e| BridgeError::Io(e.to_string()))?;
            let mut bridge = Bridge::new(Default::default())?;
            let report = run_scenario(&mut bridge, &input)?;
            println!(
                "events={} frames={} decisions={:?} egress={:?} errors={:?}",
                report.events, report.frames, report.decisions, report.egress_ports, report.errors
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
        [command, path] if command == "snapshot-v2-demo" => {
            let mut bridge = make_bridge()?;
            let _ = send_broadcast(&mut bridge)?;
            fs::write(path, bridge.snapshot_v2()).map_err(|e| BridgeError::Io(e.to_string()))?;
            println!("wrote v2 snapshot to {path}");
            Ok(())
        }
        [command, path] if command == "migrate" => {
            // Crash-safe in-place v1 -> v2 migration. A v2 file is left alone.
            match Bridge::migrate_snapshot_file(path)? {
                MigrationOutcome::Migrated => {
                    println!("migrated {path} to a complete v2 snapshot");
                }
                MigrationOutcome::AlreadyV2 => {
                    println!("{path} is already a v2 snapshot; no change");
                }
            }
            Ok(())
        }
        [command, path, downtime] if command == "restore" => {
            let snapshot = fs::read_to_string(path).map_err(|e| BridgeError::Io(e.to_string()))?;
            let format = if snapshot.starts_with("fiberslice-bridge-v2") {
                "v2"
            } else {
                "v1"
            };
            // Restore auto-detects the snapshot generation from its header.
            let bridge = Bridge::restore(
                Default::default(),
                &snapshot,
                1000,
                downtime
                    .parse()
                    .map_err(|_| BridgeError::Scenario("invalid downtime".into()))?,
            )?;
            println!(
                "restored format={format} tick={} policy_revision={} ports={} fdb={} topology_epoch={} capture_sequence={}",
                bridge.tick(),
                bridge.fdb().policy_revision(),
                bridge.ports().len(),
                bridge.fdb().len(),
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
            println!("FiberSlice VLAN bridge lab\n\nusage:\n  fiberslice demo\n  fiberslice loopback-demo\n  fiberslice scenario <file>\n  fiberslice snapshot-demo <file>\n  fiberslice snapshot-v2-demo <file>\n  fiberslice migrate <file>\n  fiberslice restore <file> <downtime_ticks>\n  fiberslice workload [ports fdb_entries lookups]");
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
