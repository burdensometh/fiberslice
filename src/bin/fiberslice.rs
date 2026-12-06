use fiberslice::bridge::{
    deliver_over_loopback, run_scenario, run_workload, BridgeConfig, ScenarioReport, WorkloadConfig,
};
use fiberslice::capture::{CaptureRule, PointFilter};
use fiberslice::codec::{hex_encode, EthernetFrame, MacAddr, VlanId};
use fiberslice::fdb::LearningPolicy;
use fiberslice::ports::{PortConfig, PortId};
use fiberslice::{Bridge, BridgeError};
use std::env;
use std::fs;
use std::path::Path;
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
            print_scenario_report(&report);
            if report.errors.is_empty() {
                Ok(())
            } else {
                Err(BridgeError::Scenario(
                    "one or more frame events failed".into(),
                ))
            }
        }
        [command] if command == "flap-demo" => flap_demo(),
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
                "restored tick={} ports={} fdb={} topology_epoch={} capture_sequence={}",
                bridge.tick(),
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
            println!("FiberSlice VLAN bridge lab\n\nusage:\n  fiberslice demo\n  fiberslice loopback-demo\n  fiberslice flap-demo\n  fiberslice scenario <file>\n  fiberslice snapshot-demo <file>\n  fiberslice restore <file> <downtime_ticks>\n  fiberslice workload [ports fdb_entries lookups]");
            Ok(())
        }
    }
}

fn port_seq_text(ports: &[PortId]) -> String {
    format!(
        "[{}]",
        ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn print_scenario_report(report: &ScenarioReport) {
    println!(
        "events={} frames={} decisions={:?} egress={:?} errors={:?}",
        report.events, report.frames, report.decisions, report.egress_ports, report.errors
    );
    for trace in &report.traces {
        println!(
            "frame #{:02} line={} tick={} decision={} vlan={} ingress={} dst={} class={:?} flood={} egress={} learn={}",
            trace.frame_index + 1,
            trace.line,
            trace.tick,
            trace.decision_id,
            trace.vlan,
            trace.ingress,
            trace.destination,
            trace.class,
            trace.flood_reason,
            port_seq_text(&trace.egress),
            trace.learn_disposition,
        );
        if let Some(remaining) = trace.remaining_ticks {
            println!(
                "    suppression trigger={} until={} remaining={} (why this flooded: {})",
                port_seq_text(&trace.trigger_ports),
                trace.until.unwrap_or(0),
                remaining,
                trace.flood_reason
            );
        }
    }
    for key in &report.releases {
        println!("suppression/timer release: {key}");
    }
}

/// Scripted, self-checking MAC-flap suppression demonstration. It runs the
/// bundled `examples/mac-flap.scenario` under a compact policy and prints the
/// per-frame forwarding explanations plus the bridge status block. The
/// invariant checks double as a smoke test for the feature contract.
fn flap_demo() -> Result<(), BridgeError> {
    let policy = LearningPolicy {
        aging_ticks: 10_000,
        move_window_ticks: 20,
        move_limit: 3,
        hold_down_ticks: 12,
    };
    let mut bridge = Bridge::new(BridgeConfig {
        learning: policy,
        ..BridgeConfig::default()
    })?;
    // Port topology is declared by the scenario file itself (same topology as
    // the default-policy `scenario` run); only the timing policy is compacted.
    let scenario_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("mac-flap.scenario");
    let input = fs::read_to_string(&scenario_path)
        .or_else(|_| fs::read_to_string("examples/mac-flap.scenario"))
        .map_err(|e| BridgeError::Io(format!("cannot read mac-flap.scenario: {e}")))?;
    let report = run_scenario(&mut bridge, &input)?;
    print_scenario_report(&report);
    println!();
    println!("{}", bridge.status_text());

    // ---- Contract checks (fail the command if the demo diverges) ----
    if !report.errors.is_empty() {
        return Err(BridgeError::Scenario(format!(
            "flap-demo frame errors: {:?}",
            report.errors
        )));
    }
    let trace = |i: usize| &report.traces[i];
    // Frames 1..=4 are the [1,2,1,2] flap; frame 4 crosses move_limit.
    assert_eq!(
        trace(3).learn_disposition,
        fiberslice::LearnDisposition::HeldDown
    );
    assert_eq!(
        trace(3).trigger_ports,
        vec![port(1), port(2), port(1), port(2)]
    );
    assert_eq!(trace(3).remaining_ticks, Some(12));
    // Frame 5: destination to suppressed MAC floods as unknown unicast.
    assert_eq!(
        trace(4).class,
        fiberslice::DestinationClass::SuppressedUnicast
    );
    assert_eq!(
        trace(4).flood_reason,
        fiberslice::FloodReason::MacFlapSuppression
    );
    assert_eq!(trace(4).egress, vec![port(2), port(3)]);
    assert_eq!(
        trace(4).trigger_ports,
        vec![port(1), port(2), port(1), port(2)]
    );
    assert!(trace(4).remaining_ticks.is_some_and(|r| r > 0));
    // Frames 6/7: source refreshes during suppression are observed but do not
    // release or re-arm; the sequence stays frozen.
    assert_eq!(
        trace(5).learn_disposition,
        fiberslice::LearnDisposition::Suppressed
    );
    assert_eq!(
        trace(6).learn_disposition,
        fiberslice::LearnDisposition::Suppressed
    );
    assert_eq!(
        trace(5).trigger_ports,
        vec![port(1), port(2), port(1), port(2)]
    );
    // Frame 8: still flooded with shrinking remaining time.
    assert_eq!(
        trace(7).flood_reason,
        fiberslice::FloodReason::MacFlapSuppression
    );
    assert_eq!(trace(7).egress, vec![port(2), port(3)]);
    assert!(trace(7).remaining_ticks.unwrap() < trace(4).remaining_ticks.unwrap());
    // Frames 9/10: same MAC in VLAN 20 learns and forwards unicast to port 4.
    assert_eq!(trace(8).vlan, vlan(20));
    assert_eq!(
        trace(8).learn_disposition,
        fiberslice::LearnDisposition::Inserted
    );
    assert_eq!(trace(9).vlan, vlan(20));
    assert_eq!(trace(9).class, fiberslice::DestinationClass::KnownUnicast);
    assert_eq!(trace(9).flood_reason, fiberslice::FloodReason::KnownUnicast);
    assert_eq!(trace(9).egress, vec![port(4)]);
    // Advance released the VLAN-10 suppression key; final frame is known unicast.
    assert!(report
        .releases
        .iter()
        .any(|k| k.vlan == vlan(10) && k.mac == MacAddr::new([2, 0, 0, 0, 0, 0x0a])));
    assert_eq!(trace(10).class, fiberslice::DestinationClass::KnownUnicast);
    assert_eq!(trace(10).egress, vec![port(2)]);
    assert!(bridge.suppressions().is_empty());
    println!("flap-demo OK: per-VLAN suppression, unknown-unicast flood, no silent release, sequence/remaining/reason reported");
    Ok(())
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
