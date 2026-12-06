//! End-to-end contract tests for link aggregation groups (logical egress).
//!
//! These cover the six required guarantees:
//! 1. several physical uplinks form one logical egress;
//! 2. ordinary unicast stably picks one healthy member;
//! 3. broadcast/unknown unicast emit one copy per group;
//! 4. source MAC movement between members is not a cross-logical-port drift;
//! 5. membership/health changes only take effect after a stable topology commit,
//!    and flows on a still-healthy member are not reselected;
//! 6. mirrors and forwarding receipts report both group and physical port.

use fiberslice::aggregation::{GroupId, LearnLocation};
use fiberslice::capture::{CaptureRule, PointFilter};
use fiberslice::codec::{EthernetFrame, MacAddr, VlanId};
use fiberslice::fdb::LookupDisposition;
use fiberslice::ports::{PortConfig, PortId};
use fiberslice::topology::{PortRole, PortState, TopologyEvent};
use fiberslice::Bridge;

fn p(v: u16) -> PortId {
    PortId::new(v).unwrap()
}
fn g(v: u16) -> GroupId {
    GroupId::new(v).unwrap()
}
fn v(v: u16) -> VlanId {
    VlanId::new(v).unwrap()
}
fn mac(x: u8) -> MacAddr {
    MacAddr::new([2, 0, 0, 0, 0, x])
}

/// One access port (1) plus a three-member uplink group (ports 2,3,4) on VLAN 10.
fn lab() -> Bridge {
    let mut b = Bridge::new(Default::default()).unwrap();
    b.apply_port(PortConfig::access(p(1), "edge", v(10))).unwrap();
    for id in 2..=4u16 {
        b.apply_port(PortConfig::access(p(id), format!("uplink-{id}"), v(10)))
            .unwrap();
    }
    // Drive each member through its own topology epoch, then commit stability.
    for (index, id) in (2..=4u16).enumerate() {
        b.apply_topology(TopologyEvent {
            port: p(id),
            role: PortRole::Designated,
            state: PortState::Forwarding,
            epoch: (index as u64) + 1,
            reason: "lab-uplink".into(),
        })
        .unwrap();
    }
    b.configure_aggregation(g(1), [p(2), p(3), p(4)]).unwrap();
    b.mark_topology_stable(3).unwrap();
    b
}

fn frame(dst: MacAddr, src: MacAddr) -> Vec<u8> {
    EthernetFrame::new(dst, src, None, 0x88b5, vec![1; 8])
        .unwrap()
        .encode(false)
        .unwrap()
}

#[test]
fn group_is_one_logical_egress_and_floods_one_copy() {
    let mut b = lab();
    // Unknown unicast: would otherwise flood to ports 2, 3 and 4 separately.
    let r = b.process(p(1), &frame(mac(99), mac(1))).unwrap();
    let group_outputs: Vec<_> = r
        .outputs
        .iter()
        .filter(|o| o.group == Some(g(1)))
        .collect();
    assert_eq!(group_outputs.len(), 1, "exactly one copy toward the group");
    let chosen = group_outputs[0].port;
    assert!([p(2), p(3), p(4)].contains(&chosen));

    // Broadcast behaves identically.
    let r = b.process(p(1), &frame(MacAddr::BROADCAST, mac(1))).unwrap();
    assert_eq!(
        r.outputs.iter().filter(|o| o.group == Some(g(1))).count(),
        1
    );
}

#[test]
fn known_unicast_through_group_uses_one_stable_member() {
    let mut b = lab();
    // Learn a remote host behind the group.
    b.process(p(2), &frame(mac(1), mac(50))).unwrap();
    let entry = match b.fdb().lookup(v(10), mac(50), b.tick()) {
        LookupDisposition::Hit(e) => e,
        other => panic!("expected learned entry, got {other:?}"),
    };
    assert_eq!(entry.location, LearnLocation::Group(g(1)));

    let mut chosen = None;
    for _ in 0..5 {
        let r = b.process(p(1), &frame(mac(50), mac(1))).unwrap();
        assert_eq!(r.outputs.len(), 1);
        let output = &r.outputs[0];
        assert_eq!(output.group, Some(g(1)));
        match chosen {
            None => chosen = Some(output.port),
            Some(previous) => assert_eq!(output.port, previous, "member must be stable"),
        }
    }
}

#[test]
fn source_moving_between_members_is_not_a_drift() {
    let mut b = lab();
    let first = b.process(p(2), &frame(mac(1), mac(77))).unwrap();
    assert_eq!(first.learn.disposition, fiberslice::fdb::LearnDisposition::Inserted);
    // Same source appears on a different physical member of the same group.
    let second = b.process(p(3), &frame(mac(1), mac(77))).unwrap();
    assert_eq!(
        second.learn.disposition,
        fiberslice::fdb::LearnDisposition::Refreshed,
        "intra-group source movement must refresh, never count as a move"
    );
    let entry = match b.fdb().lookup(v(10), mac(77), b.tick()) {
        LookupDisposition::Hit(e) => e,
        other => panic!("expected active hit, got {other:?}"),
    };
    assert_eq!(entry.move_count, 0);
    assert_eq!(entry.location, LearnLocation::Group(g(1)));
}

#[test]
fn uncommitted_member_block_does_not_change_forwarding() {
    let mut b = lab();
    let r = b.process(p(1), &frame(mac(99), mac(1))).unwrap();
    let chosen = r.outputs[0].port;
    assert_eq!(r.outputs[0].group, Some(g(1)));

    // Block the selected member at a new epoch, but do not mark it stable.
    b.apply_topology(TopologyEvent {
        port: chosen,
        role: PortRole::Alternate,
        state: PortState::Blocking,
        epoch: 4,
        reason: "probe-failure".into(),
    })
    .unwrap();
    let r = b.process(p(1), &frame(mac(99), mac(1))).unwrap();
    assert_eq!(
        r.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![chosen],
        "frozen health keeps forwarding unchanged before a stable commit"
    );

    // After the stable commit the dead member is excluded; the flow fails over
    // to another healthy member, still exactly one group copy.
    b.mark_topology_stable(4).unwrap();
    let r = b.process(p(1), &frame(mac(99), mac(1))).unwrap();
    assert_eq!(r.outputs.len(), 1);
    assert_eq!(r.outputs[0].group, Some(g(1)));
    assert_ne!(r.outputs[0].port, chosen);
}

#[test]
fn member_failure_only_moves_flows_bound_to_failed_member() {
    let mut b = lab();
    // Discover which member each of several flows picks.
    let flows: Vec<(MacAddr, PortId)> = (10..=16u8)
        .map(|seed| {
            let dst = mac(seed);
            let r = b.process(p(1), &frame(dst, mac(1))).unwrap();
            (dst, r.outputs[0].port)
        })
        .collect();
    // Pick a victim that at least one flow selected and fail it.
    let victim = flows[0].1;
    b.apply_topology(TopologyEvent {
        port: victim,
        role: PortRole::Alternate,
        state: PortState::Blocking,
        epoch: 5,
        reason: "link-down".into(),
    })
    .unwrap();
    b.mark_topology_stable(5).unwrap();
    for (dst, original) in &flows {
        let r = b.process(p(1), &frame(*dst, mac(1))).unwrap();
        let output = &r.outputs[0];
        if *original != victim {
            assert_eq!(
                output.port, *original,
                "a flow on a still-healthy member must not be reselected"
            );
        } else {
            assert_ne!(output.port, victim);
        }
        assert_eq!(output.group, Some(g(1)));
    }
}

#[test]
fn receipts_and_mirror_records_carry_group_and_physical_port() {
    let mut b = lab();
    b.replace_capture_rules(vec![CaptureRule {
        id: 1,
        enabled: true,
        point: PointFilter::Both,
        port: None,
        vlan: None,
        sample_every: 1,
    }])
    .unwrap();
    // Ingress on a physical member reports the group identity too.
    let ingress_receipt = b
        .process(p(2), &frame(MacAddr::BROADCAST, mac(41)))
        .unwrap();
    assert_eq!(ingress_receipt.ingress, p(2));
    assert_eq!(ingress_receipt.ingress_group, Some(g(1)));
    assert_eq!(ingress_receipt.plan.ingress_group, Some(g(1)));

    // Egress toward the group is observed by injecting on the edge port.
    let r = b.process(p(1), &frame(MacAddr::BROADCAST, mac(42))).unwrap();
    // Every group egress output carries the group identity with its member.
    for output in &r.outputs {
        if output.group == Some(g(1)) {
            assert!([p(2), p(3), p(4)].contains(&output.port));
        }
    }
    for (port, group, _) in &r.egress_captures {
        if group.is_some() {
            assert_eq!(*group, Some(g(1)));
            assert!([p(2), p(3), p(4)].contains(port));
        }
    }

    // Mirror records expose the same pair.
    let records: Vec<_> = b.capture().records().collect();
    let ingress_record = records
        .iter()
        .find(|rec| rec.point == fiberslice::capture::ObservationPoint::Ingress && rec.port == p(2))
        .unwrap();
    assert_eq!(ingress_record.port, p(2));
    assert_eq!(ingress_record.group, Some(g(1)));
    // The broadcast frame produced exactly one group egress record; it must
    // name the same physical member as the plan's group choice.
    let group_egress = records
        .iter()
        .filter(|rec| {
            rec.point == fiberslice::capture::ObservationPoint::Egress && rec.group == Some(g(1))
        })
        .last()
        .unwrap();
    assert!([p(2), p(3), p(4)].contains(&group_egress.port));

    // Group choice detail is available on the plan.
    let choice = &r.plan.group_choices[0];
    assert_eq!(choice.group, g(1));
    assert_eq!(choice.healthy.len(), 3);
    assert_eq!(choice.member, group_egress.port);
}

#[test]
fn staged_membership_does_not_forward_until_stable() {
    let mut b = lab();
    // Add a brand new member (port 5) but leave it staged.
    b.apply_port(PortConfig::access(p(5), "uplink-5", v(10))).unwrap();
    b.configure_aggregation(g(1), [p(2), p(3), p(4), p(5)]).unwrap();
    let r = b.process(p(1), &frame(mac(99), mac(1))).unwrap();
    assert_eq!(r.plan.group_choices[0].healthy.len(), 3, "staged member hidden");
    b.mark_topology_stable(3).unwrap();
    let r = b.process(p(1), &frame(mac(99), mac(1))).unwrap();
    assert_eq!(r.plan.group_choices[0].healthy.len(), 4, "committed member active");
}

#[test]
fn snapshot_round_trip_preserves_group_forwarding() {
    let mut b = lab();
    b.process(p(1), &frame(mac(99), mac(1))).unwrap();
    let snapshot = b.snapshot_v1();
    let mut restored = Bridge::restore_v1(Default::default(), &snapshot, 50, 2).unwrap();
    assert_eq!(restored.aggregation().get(g(1)), b.aggregation().get(g(1)));
    let r = restored
        .process(p(1), &frame(mac(99), mac(1)))
        .unwrap();
    assert_eq!(r.outputs.len(), 1);
    assert_eq!(r.outputs[0].group, Some(g(1)));
}

#[test]
fn group_without_healthy_member_emits_nothing() {
    let mut b = lab();
    for (index, id) in (2..=4u16).enumerate() {
        b.apply_topology(TopologyEvent {
            port: p(id),
            role: PortRole::Alternate,
            state: PortState::Blocking,
            epoch: 10 + index as u64,
            reason: "all-down".into(),
        })
        .unwrap();
    }
    b.mark_topology_stable(12).unwrap();
    let r = b.process(p(1), &frame(MacAddr::BROADCAST, mac(1))).unwrap();
    assert!(
        r.outputs.is_empty(),
        "no egress when the only uplink group has no healthy member"
    );
    assert_eq!(
        r.plan.candidates
            .iter()
            .filter(|c| c.reason
                == Some(fiberslice::forward::ExclusionReason::GroupUnhealthy))
            .count(),
        1
    );
}

#[test]
fn group_member_port_cannot_be_reconfigured_or_removed_independently() {
    let mut b = lab();
    let result = b.apply_port(PortConfig::access(p(2), "renamed", v(20)));
    assert!(result.is_err(), "reconfiguring a member port must be rejected");
    let removed = b.remove_port(p(2), 1);
    assert!(removed.is_err(), "removing a member port must be rejected");
    // After the group is removed and that commits, the port becomes free again.
    b.remove_aggregation(g(1)).unwrap();
    b.mark_topology_stable(3).unwrap();
    assert!(b.remove_port(p(2), 1).is_ok());
}
