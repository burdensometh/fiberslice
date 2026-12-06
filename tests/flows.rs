use fiberslice::bridge::{deliver_over_loopback, run_scenario};
use fiberslice::capture::{CaptureRule, PointFilter};
use fiberslice::codec::{decode, EthernetFrame, MacAddr, VlanId, VlanTag, TPID_8021Q};
use fiberslice::ports::{PortConfig, PortId};
use fiberslice::topology::{PortRole, PortState, TopologyEvent};
use std::collections::BTreeSet;
use fiberslice::Bridge;

fn p(v: u16) -> PortId {
    PortId::new(v).unwrap()
}
fn v(v: u16) -> VlanId {
    VlanId::new(v).unwrap()
}
fn mac(x: u8) -> MacAddr {
    MacAddr::new([2, 0, 0, 0, 0, x])
}
fn lab() -> Bridge {
    let mut b = Bridge::new(Default::default()).unwrap();
    b.apply_port(PortConfig::access(p(1), "a", v(10))).unwrap();
    b.apply_port(PortConfig::access(p(2), "b", v(10))).unwrap();
    b.apply_port(PortConfig::access(p(4), "other", v(20)))
        .unwrap();
    b.apply_port(PortConfig::trunk(p(3), "trunk", [v(10), v(20)], None).unwrap())
        .unwrap();
    b
}

#[test]
fn two_access_ports_and_trunk_preserve_vlan_and_wire_tags() {
    let mut b = lab();
    let raw = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x88b5, b"hello".to_vec())
        .unwrap()
        .encode(false)
        .unwrap();
    let first = b.process(p(1), &raw).unwrap();
    assert_eq!(
        first.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(2), p(3)]
    );
    let trunk = first.outputs.iter().find(|o| o.port == p(3)).unwrap();
    assert_eq!(
        u16::from_be_bytes([trunk.bytes[12], trunk.bytes[13]]),
        TPID_8021Q
    );
    assert_eq!(trunk.frame.tag.unwrap().vid, 10);
    let return_frame = EthernetFrame::new(
        mac(1),
        mac(2),
        Some(VlanTag::new(3, false, 10).unwrap()),
        0x88b5,
        b"reply".to_vec(),
    )
    .unwrap()
    .encode(false)
    .unwrap();
    let second = b.process(p(3), &return_frame).unwrap();
    assert_eq!(second.outputs.len(), 1);
    assert_eq!(second.outputs[0].port, p(1));
    assert!(decode(&second.outputs[0].bytes).unwrap().tag.is_none());
}

#[test]
fn same_mac_on_two_vlans_does_not_leak() {
    let mut b = lab();
    let ten = EthernetFrame::new(MacAddr::BROADCAST, mac(7), None, 0x800, vec![1])
        .unwrap()
        .encode(false)
        .unwrap();
    b.process(p(1), &ten).unwrap();
    let twenty = EthernetFrame::new(MacAddr::BROADCAST, mac(7), None, 0x800, vec![2])
        .unwrap()
        .encode(false)
        .unwrap();
    b.process(p(4), &twenty).unwrap();
    let to_seven = EthernetFrame::new(
        mac(7),
        mac(8),
        Some(VlanTag::new(0, false, 10).unwrap()),
        0x800,
        vec![3],
    )
    .unwrap()
    .encode(false)
    .unwrap();
    let r = b.process(p(3), &to_seven).unwrap();
    assert_eq!(
        r.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(1)]
    );
}

#[test]
fn topology_block_changes_egress_and_invalidates_learning() {
    let mut b = lab();
    let learn = EthernetFrame::new(MacAddr::BROADCAST, mac(2), None, 0x800, vec![1])
        .unwrap()
        .encode(false)
        .unwrap();
    b.process(p(2), &learn).unwrap();
    // One ring wave touches ports 2 and 3 together.
    b.begin_ring_batch(1, "redundant path", BTreeSet::from([p(2), p(3)]))
        .unwrap();
    b.apply_ring_event(TopologyEvent {
        port: p(2),
        role: PortRole::Alternate,
        state: PortState::Blocking,
        epoch: 1,
        reason: "redundant path".into(),
    })
    .unwrap();
    b.apply_ring_event(TopologyEvent {
        port: p(3),
        role: PortRole::Designated,
        state: PortState::Forwarding,
        epoch: 1,
        reason: "redundant path".into(),
    })
    .unwrap();
    b.commit_ring_batch(1).unwrap();
    let target = EthernetFrame::new(mac(2), mac(1), None, 0x800, vec![1])
        .unwrap()
        .encode(false)
        .unwrap();
    let r = b.process(p(1), &target).unwrap();
    assert_eq!(
        r.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(3)]
    );
}

#[test]
fn half_applied_ring_batch_is_not_visible_to_forwarding() {
    let mut b = lab();
    let learn = EthernetFrame::new(MacAddr::BROADCAST, mac(2), None, 0x800, vec![1])
        .unwrap()
        .encode(false)
        .unwrap();
    b.process(p(2), &learn).unwrap();
    b.begin_ring_batch(1, "reconverge", BTreeSet::from([p(2), p(3)]))
        .unwrap();
    // Only port 2 has landed; the data plane must keep the prior generation.
    b.apply_ring_event(TopologyEvent {
        port: p(2),
        role: PortRole::Alternate,
        state: PortState::Blocking,
        epoch: 1,
        reason: "reconverge".into(),
    })
    .unwrap();
    let target = EthernetFrame::new(mac(2), mac(1), None, 0x800, vec![1])
        .unwrap()
        .encode(false)
        .unwrap();
    let r = b.process(p(1), &target).unwrap();
    assert_eq!(
        r.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(2)],
        "blocked role must not be exposed before the batch commits"
    );
    // Completing and committing the wave flips the data plane atomically.
    b.apply_ring_event(TopologyEvent {
        port: p(3),
        role: PortRole::Designated,
        state: PortState::Forwarding,
        epoch: 1,
        reason: "reconverge".into(),
    })
    .unwrap();
    b.commit_ring_batch(1).unwrap();
    let r = b.process(p(1), &target).unwrap();
    assert_eq!(
        r.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(3)]
    );
}

#[test]
fn aborted_batch_keeps_old_generation_and_rejects_resurrected_epoch() {
    let mut b = lab();
    b.begin_ring_batch(1, "reconverge", BTreeSet::from([p(2)]))
        .unwrap();
    b.apply_ring_event(TopologyEvent {
        port: p(2),
        role: PortRole::Alternate,
        state: PortState::Blocking,
        epoch: 1,
        reason: "reconverge".into(),
    })
    .unwrap();
    b.abort_ring_batch(1).unwrap();
    let raw = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![1])
        .unwrap()
        .encode(false)
        .unwrap();
    let r = b.process(p(1), &raw).unwrap();
    assert_eq!(
        r.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(2), p(3)],
        "abort restores the previous stable generation"
    );
    // Epoch 1 is tombstoned: its events cannot be resurrected.
    assert!(b.begin_ring_batch(1, "again", BTreeSet::from([p(2)])).is_err());
}

#[test]
fn restart_resumes_pending_batch_and_completes_without_reviving_old_events() {
    let mut b = lab();
    b.begin_ring_batch(1, "reconverge", BTreeSet::from([p(2), p(3)]))
        .unwrap();
    b.apply_ring_event(TopologyEvent {
        port: p(2),
        role: PortRole::Alternate,
        state: PortState::Blocking,
        epoch: 1,
        reason: "reconverge".into(),
    })
    .unwrap();
    // Simulate a restart with the batch applied but not yet stable.
    let snapshot = b.snapshot_v1();
    let mut restored = Bridge::restore_v1(Default::default(), &snapshot, 50, 0).unwrap();
    assert!(restored.topology().pending_batch().is_some());
    // Redelivering an already applied event is idempotent, not a conflict.
    restored
        .apply_ring_event(TopologyEvent {
            port: p(2),
            role: PortRole::Alternate,
            state: PortState::Blocking,
            epoch: 1,
            reason: "reconverge".into(),
        })
        .unwrap();
    // Finish the wave after restart and promote it.
    restored
        .apply_ring_event(TopologyEvent {
            port: p(3),
            role: PortRole::Designated,
            state: PortState::Forwarding,
            epoch: 1,
            reason: "reconverge".into(),
        })
        .unwrap();
    restored.commit_ring_batch(1).unwrap();
    let target = EthernetFrame::new(mac(2), mac(1), None, 0x800, vec![1])
        .unwrap()
        .encode(false)
        .unwrap();
    let r = restored.process(p(1), &target).unwrap();
    assert_eq!(
        r.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(3)]
    );
}

#[test]
fn restart_can_abort_restored_pending_batch() {
    let mut b = lab();
    b.begin_ring_batch(1, "reconverge", BTreeSet::from([p(2)]))
        .unwrap();
    b.apply_ring_event(TopologyEvent {
        port: p(2),
        role: PortRole::Alternate,
        state: PortState::Blocking,
        epoch: 1,
        reason: "reconverge".into(),
    })
    .unwrap();
    let snapshot = b.snapshot_v1();
    let mut restored = Bridge::restore_v1(Default::default(), &snapshot, 50, 0).unwrap();
    restored.abort_ring_batch(1).unwrap();
    assert!(restored.topology().is_aborted_epoch(1));
    let raw = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![1])
        .unwrap()
        .encode(false)
        .unwrap();
    let r = restored.process(p(1), &raw).unwrap();
    assert!(r.outputs.iter().any(|o| o.port == p(2)));
}

#[test]
fn mirror_bytes_equal_real_egress_bytes() {
    let mut b = lab();
    b.replace_capture_rules(vec![CaptureRule {
        id: 1,
        enabled: true,
        point: PointFilter::Egress,
        port: Some(p(3)),
        vlan: Some(v(10)),
        sample_every: 1,
    }])
    .unwrap();
    let raw = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![9; 10])
        .unwrap()
        .encode(false)
        .unwrap();
    let r = b.process(p(1), &raw).unwrap();
    let output = r.outputs.iter().find(|o| o.port == p(3)).unwrap();
    let record = b.capture().records().next().unwrap();
    assert_eq!(record.bytes, output.bytes);
    assert!(record.tagged);
}

#[test]
fn loopback_delivery_returns_exact_wire_frames() {
    let mut b = lab();
    let raw = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![1; 20])
        .unwrap()
        .encode(false)
        .unwrap();
    let r = b.process(p(1), &raw).unwrap();
    let delivered = deliver_over_loopback(&r).unwrap();
    assert_eq!(delivered.len(), 2);
    for d in delivered {
        assert_eq!(
            d.received,
            r.outputs.iter().find(|o| o.port == d.port).unwrap().bytes
        );
    }
}

#[test]
fn scenario_exercises_block_and_failure_interleaving() {
    let mut b = Bridge::new(Default::default()).unwrap();
    let frame = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![1])
        .unwrap()
        .encode(false)
        .unwrap();
    let text = format!(
        "access 1 a 10\naccess 2 b 10\ntrunk 3 t 10 -\nframe 1 {}\nblock 2 1\nframe 1 {}\n",
        fiberslice::codec::hex_encode(&frame),
        fiberslice::codec::hex_encode(&frame)
    );
    let report = run_scenario(&mut b, &text).unwrap();
    assert!(report.errors.is_empty());
    assert_eq!(report.egress_ports[0], vec![p(2), p(3)]);
    assert_eq!(report.egress_ports[1], vec![p(3)]);
}
