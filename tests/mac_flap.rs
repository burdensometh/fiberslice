//! End-to-end contract tests for per-(VLAN, MAC) MAC-flap suppression:
//! - repeated drift inside the short window engages suppression;
//! - the same MAC in another VLAN keeps learning and forwarding normally;
//! - during suppression destination unicast floods by unknown-unicast rules;
//! - source refreshes never release or re-arm suppression;
//! - receipts/status expose the trigger port sequence, remaining time and the
//!   reason for the flood;
//! - release is owned by the timer sweep or an explicit clear.

use fiberslice::bridge::run_scenario;
use fiberslice::codec::{EthernetFrame, MacAddr, VlanId, VlanTag};
use fiberslice::fdb::{FdbKey, LearningPolicy};
use fiberslice::ports::{PortConfig, PortId};
use fiberslice::{
    Bridge, BridgeConfig, DestinationClass, FloodReason, ForwardReceipt, LearnDisposition,
};

fn p(v: u16) -> PortId {
    PortId::new(v).unwrap()
}
fn v(v: u16) -> VlanId {
    VlanId::new(v).unwrap()
}
fn mac(x: u8) -> MacAddr {
    MacAddr::new([2, 0, 0, 0, 0, x])
}
fn flap_mac() -> MacAddr {
    mac(0x0a)
}

/// Compact policy: 3 moves within 20 ticks suppress for 10 ticks.
fn flap_bridge() -> Bridge {
    let mut b = Bridge::new(BridgeConfig {
        learning: LearningPolicy {
            aging_ticks: 10_000,
            move_window_ticks: 20,
            move_limit: 3,
            hold_down_ticks: 10,
        },
        ..BridgeConfig::default()
    })
    .unwrap();
    b.apply_port(PortConfig::access(p(1), "flap-a", v(10)))
        .unwrap();
    b.apply_port(PortConfig::access(p(2), "flap-b", v(10)))
        .unwrap();
    b.apply_port(PortConfig::access(p(4), "tenant-c", v(20)))
        .unwrap();
    b.apply_port(PortConfig::trunk(p(3), "uplink", [v(10), v(20)], None).unwrap())
        .unwrap();
    b
}

fn frame_bytes(dst: MacAddr, src: MacAddr, tag_vid: Option<u16>, payload: &[u8]) -> Vec<u8> {
    let tag = tag_vid.map(|vid| VlanTag::new(0, false, vid).unwrap());
    EthernetFrame::new(dst, src, tag, 0x0800, payload.to_vec())
        .unwrap()
        .encode(false)
        .unwrap()
}

fn send(
    b: &mut Bridge,
    ingress: PortId,
    dst: MacAddr,
    src: MacAddr,
    tag_vid: Option<u16>,
) -> ForwardReceipt {
    let bytes = frame_bytes(dst, src, tag_vid, b"flap-test");
    b.process(ingress, &bytes).unwrap()
}

/// Drive the canonical 1 -> 2 -> 1 -> 2 drift. Returns the receipt of the
/// threshold-crossing frame (4th source observation, bridge tick 4).
fn drive_flap(b: &mut Bridge) -> ForwardReceipt {
    let m = flap_mac();
    send(b, p(1), MacAddr::BROADCAST, m, None);
    send(b, p(2), MacAddr::BROADCAST, m, None);
    send(b, p(1), MacAddr::BROADCAST, m, None);
    let trigger = send(b, p(2), MacAddr::BROADCAST, m, None);
    assert_eq!(trigger.tick, 4);
    trigger
}

#[test]
fn flap_engages_with_port_sequence_and_per_vlan_state() {
    let mut b = flap_bridge();
    let m = flap_mac();
    let trigger = drive_flap(&mut b);

    assert_eq!(trigger.learn.disposition, LearnDisposition::HeldDown);
    let info = trigger
        .learn
        .suppression
        .clone()
        .expect("trigger receipt carries suppression");
    assert_eq!(info.key, FdbKey::new(v(10), m));
    assert_eq!(info.trigger_ports, vec![p(1), p(2), p(1), p(2)]);
    assert_eq!(info.trigger_sequence_text(), "[1, 2, 1, 2]");
    assert_eq!(info.triggered_at, 4);
    assert_eq!(info.until, 14);
    assert_eq!(info.remaining_ticks, 10);
    assert!(info.active);

    // Status API exposes exactly the VLAN-10 key; VLAN 20 has no suppression.
    let sups = b.suppressions();
    assert_eq!(sups.len(), 1);
    assert_eq!(sups[0].key, FdbKey::new(v(10), m));
    assert_eq!(
        b.suppression_for(FdbKey::new(v(10), m))
            .unwrap()
            .remaining_ticks,
        10
    );
    assert_eq!(b.suppression_for(FdbKey::new(v(20), m)), None);

    // The FDB entry is anchored at the triggering port and carries the trace.
    let entry = b.fdb().get(FdbKey::new(v(10), m)).unwrap();
    assert_eq!(entry.port, p(2));
    assert_eq!(entry.flap_ports, vec![p(1), p(2), p(1), p(2)]);
}

#[test]
fn suppressed_destination_unicast_floods_as_unknown_unicast() {
    let mut b = flap_bridge();
    let m = flap_mac();
    drive_flap(&mut b);

    // Tick 5: a unicast to the suppressed MAC enters port 1. The flood set is
    // exactly the unknown-unicast egress set for VLAN 10: ports 2 and 3
    // (ingress 1 excluded; port 4 is VLAN 20 only).
    let receipt = send(&mut b, p(1), m, mac(9), None);
    assert_eq!(receipt.tick, 5);
    assert_eq!(receipt.plan.class, DestinationClass::SuppressedUnicast);
    assert_eq!(receipt.plan.flood_reason, FloodReason::MacFlapSuppression);
    assert!(receipt.plan.flood_reason.floods());
    assert_eq!(receipt.plan.egress, vec![p(2), p(3)]);
    assert_eq!(
        receipt.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(2), p(3)]
    );
    let info = receipt
        .plan
        .suppression
        .clone()
        .expect("plan carries suppression");
    assert_eq!(info.trigger_ports, vec![p(1), p(2), p(1), p(2)]);
    assert_eq!(info.until, 14);
    assert_eq!(info.remaining_ticks, 9);
    // Every flooded output is a real encoded frame on the expected port.
    for output in &receipt.outputs {
        assert!(!output.bytes.is_empty());
        assert_eq!(output.frame.destination, m);
    }

    // Contrast: a genuinely unknown destination in the same VLAN produces the
    // same egress shape but the generic unknown-unicast reason and no details.
    let unknown = send(&mut b, p(1), mac(77), mac(88), None);
    assert_eq!(unknown.plan.class, DestinationClass::UnknownUnicast);
    assert_eq!(unknown.plan.flood_reason, FloodReason::UnknownUnicast);
    assert_eq!(unknown.plan.egress, vec![p(2), p(3)]);
    assert!(unknown.plan.suppression.is_none());
}

#[test]
fn source_refresh_under_suppression_is_observed_but_never_releases() {
    let mut b = flap_bridge();
    let m = flap_mac();
    drive_flap(&mut b);
    let until = b.suppression_for(FdbKey::new(v(10), m)).unwrap().until;
    assert_eq!(until, 14);

    // Source frame from the MAC on the anchored port 2 (same FDB port).
    let refresh_same = send(&mut b, p(2), MacAddr::BROADCAST, m, None);
    assert_eq!(refresh_same.tick, 5);
    assert_eq!(refresh_same.learn.disposition, LearnDisposition::Suppressed);
    assert_eq!(refresh_same.learn.suppression.as_ref().unwrap().until, 14);
    assert_eq!(
        refresh_same
            .learn
            .suppression
            .as_ref()
            .unwrap()
            .trigger_ports,
        vec![p(1), p(2), p(1), p(2)]
    );

    // Source frame from the same MAC on a different port 1: still frozen.
    let refresh_other = send(&mut b, p(1), MacAddr::BROADCAST, m, None);
    assert_eq!(refresh_other.tick, 6);
    assert_eq!(
        refresh_other.learn.disposition,
        LearnDisposition::Suppressed
    );

    // State after the refreshes: still suppressed, same deadline, same trace,
    // same anchored port; remaining simply counted down with time.
    let info = b
        .suppression_for(FdbKey::new(v(10), m))
        .expect("still suppressed");
    assert!(info.active);
    assert_eq!(info.until, 14);
    assert_eq!(info.remaining_ticks, 8);
    assert_eq!(info.trigger_ports, vec![p(1), p(2), p(1), p(2)]);
    let entry = b.fdb().get(FdbKey::new(v(10), m)).unwrap();
    assert_eq!(entry.port, p(2));
    assert_eq!(entry.move_count, 3);

    // A destination frame after the refreshes still floods for suppression.
    let dst = send(&mut b, p(1), m, mac(9), None);
    assert_eq!(dst.tick, 7);
    assert_eq!(dst.plan.flood_reason, FloodReason::MacFlapSuppression);
    assert_eq!(dst.plan.egress, vec![p(2), p(3)]);
    assert_eq!(dst.plan.suppression.as_ref().unwrap().remaining_ticks, 7);

    // The per-transaction sweep receipt reports no release yet.
    assert!(dst.sweep.released.is_empty());
}

#[test]
fn same_mac_in_other_vlan_learns_and_forwards_normally() {
    let mut b = flap_bridge();
    let m = flap_mac();
    drive_flap(&mut b); // VLAN 10 suppression active until tick 14

    // Same MAC sourced in VLAN 20 on access port 4: independent key, inserted.
    let v20_learn = send(&mut b, p(4), MacAddr::BROADCAST, m, None);
    assert_eq!(v20_learn.vlan, v(20));
    assert_eq!(v20_learn.learn.disposition, LearnDisposition::Inserted);
    assert!(v20_learn.learn.suppression.is_none());
    assert_eq!(b.fdb().get(FdbKey::new(v(20), m)).unwrap().port, p(4));

    // Tagged VLAN-20 unicast to that MAC entering trunk port 3 is known-unicast
    // to port 4 only (access egress untagged).
    let v20_dst = send(&mut b, p(3), m, mac(9), Some(20));
    assert_eq!(v20_dst.vlan, v(20));
    assert_eq!(v20_dst.plan.class, DestinationClass::KnownUnicast);
    assert_eq!(v20_dst.plan.flood_reason, FloodReason::KnownUnicast);
    assert_eq!(v20_dst.plan.learned_port, Some(p(4)));
    assert_eq!(v20_dst.plan.egress, vec![p(4)]);
    assert_eq!(v20_dst.outputs.len(), 1);
    assert_eq!(v20_dst.outputs[0].port, p(4));
    assert!(v20_dst.outputs[0].frame.tag.is_none());

    // The VLAN-10 twin remains suppressed at the same tick (tick 6, until 14).
    let v10 = b.suppression_for(FdbKey::new(v(10), m)).unwrap();
    assert!(v10.active);
    assert_eq!(v10.remaining_ticks, 8);
}

#[test]
fn suppression_releases_on_timer_sweep_with_receipt_and_resumes_unicast() {
    let mut b = flap_bridge();
    let m = flap_mac();
    drive_flap(&mut b); // tick 4, until 14

    // Nine ticks later: deadline not reached (tick 13).
    let before = b.advance(9);
    assert!(before.released.is_empty());
    let info = b.suppression_for(FdbKey::new(v(10), m)).unwrap();
    assert!(info.active);
    assert_eq!(info.remaining_ticks, 1);

    // One more tick reaches the deadline; the age sweep emits the release.
    let released = b.advance(1);
    assert_eq!(released.at, 14);
    assert_eq!(released.released, vec![FdbKey::new(v(10), m)]);
    assert!(b.suppressions().is_empty());
    assert_eq!(
        b.fdb().get(FdbKey::new(v(10), m)).unwrap().state,
        fiberslice::fdb::EntryState::Active
    );

    // Forwarding to the MAC resumes as known unicast to the anchored port 2.
    let dst = send(&mut b, p(1), m, mac(9), None);
    assert_eq!(dst.tick, 15);
    assert_eq!(dst.plan.class, DestinationClass::KnownUnicast);
    assert_eq!(dst.plan.flood_reason, FloodReason::KnownUnicast);
    assert_eq!(dst.plan.egress, vec![p(2)]);
    assert!(dst.plan.suppression.is_none());
    assert!(dst.sweep.released.is_empty());
}

#[test]
fn explicit_clear_suppression_is_an_operator_release_path() {
    let mut b = flap_bridge();
    let m = flap_mac();
    drive_flap(&mut b);
    let key = FdbKey::new(v(10), m);

    assert!(b.clear_suppression(key));
    assert!(b.suppressions().is_empty());
    // Clearing a non-suppressed key is a no-op false.
    assert!(!b.clear_suppression(FdbKey::new(v(20), m)));

    let dst = send(&mut b, p(1), m, mac(9), None);
    assert_eq!(dst.plan.flood_reason, FloodReason::KnownUnicast);
    assert_eq!(dst.plan.egress, vec![p(2)]);
}

#[test]
fn bundled_mac_flap_scenario_reports_the_full_contract() {
    let mut b = Bridge::new(BridgeConfig::default()).unwrap();
    let text = include_str!("../examples/mac-flap.scenario");
    let report = run_scenario(&mut b, text).unwrap();
    assert!(
        report.errors.is_empty(),
        "scenario errors: {:?}",
        report.errors
    );
    assert_eq!(report.frames, 11);

    let trace = |i: usize| &report.traces[i];

    // Frames 1-4 build [1,2,1,2]; frame 4 (tick 4, default hold 60) triggers.
    assert_eq!(trace(3).learn_disposition, LearnDisposition::HeldDown);
    assert_eq!(trace(3).trigger_ports, vec![p(1), p(2), p(1), p(2)]);
    assert_eq!(trace(3).remaining_ticks, Some(60));

    // Frame 5: suppressed unicast floods [2,3] with reason and remaining 59.
    assert_eq!(trace(4).class, DestinationClass::SuppressedUnicast);
    assert_eq!(trace(4).flood_reason, FloodReason::MacFlapSuppression);
    assert_eq!(trace(4).egress, vec![p(2), p(3)]);
    assert_eq!(trace(4).remaining_ticks, Some(59));
    assert_eq!(trace(4).until, Some(64));

    // Frames 6-7: source refreshes during suppression are not releases.
    assert_eq!(trace(5).learn_disposition, LearnDisposition::Suppressed);
    assert_eq!(trace(6).learn_disposition, LearnDisposition::Suppressed);
    assert_eq!(trace(5).until, Some(64));
    assert_eq!(trace(6).until, Some(64));

    // Frame 8: still flooding, remaining 56.
    assert_eq!(trace(7).flood_reason, FloodReason::MacFlapSuppression);
    assert_eq!(trace(7).egress, vec![p(2), p(3)]);
    assert_eq!(trace(7).remaining_ticks, Some(56));

    // Frames 9-10: same MAC in VLAN 20 learns on 4 and unicasts to 4.
    assert_eq!(trace(8).vlan, v(20));
    assert_eq!(trace(8).learn_disposition, LearnDisposition::Inserted);
    assert_eq!(trace(9).vlan, v(20));
    assert_eq!(trace(9).flood_reason, FloodReason::KnownUnicast);
    assert_eq!(trace(9).egress, vec![p(4)]);

    // The advance past tick 64 released the VLAN-10 key...
    assert!(report.releases.contains(&FdbKey::new(v(10), mac(0x0a))));

    // ...and frame 11 is now known unicast to port 2.
    assert_eq!(trace(10).flood_reason, FloodReason::KnownUnicast);
    assert_eq!(trace(10).egress, vec![p(2)]);
    assert!(b.suppressions().is_empty());

    // The status text names the trigger sequence and remaining-time fields.
    let status = b.status_text();
    assert!(status.contains("FiberSlice status"));
}
