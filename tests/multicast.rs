//! End-to-end contract tests for time-limited multicast membership
//! registration in bridge domains (FSL-22).

use fiberslice::bridge::run_scenario;
use fiberslice::codec::{EthernetFrame, MacAddr, VlanId};
use fiberslice::mcast::{McastFilterReason, McastKey, MulticastMode};
use fiberslice::ports::{PortConfig, PortId};
use fiberslice::topology::{PortRole, PortState, TopologyEvent};
use fiberslice::Bridge;

fn p(v: u16) -> PortId {
    PortId::new(v).unwrap()
}
fn v(v: u16) -> VlanId {
    VlanId::new(v).unwrap()
}
fn source(x: u8) -> MacAddr {
    MacAddr::new([2, 0, 0, 0, 0, x])
}
fn group(x: u8) -> MacAddr {
    MacAddr::new([0x01, 0x00, 0x5e, 0x00, 0x00, x])
}

/// Port map: 1 ingress access VLAN 10; 2/3 access VLAN 10; 4 access VLAN 20;
/// 5 trunk carrying VLANs 10 and 20.
fn lab() -> Bridge {
    let mut b = Bridge::new(Default::default()).unwrap();
    b.apply_port(PortConfig::access(p(1), "ingress", v(10)))
        .unwrap();
    b.apply_port(PortConfig::access(p(2), "member-a", v(10)))
        .unwrap();
    b.apply_port(PortConfig::access(p(3), "member-b", v(10)))
        .unwrap();
    b.apply_port(PortConfig::access(p(4), "other-domain", v(20)))
        .unwrap();
    b.apply_port(PortConfig::trunk(p(5), "uplink", [v(10), v(20)], None).unwrap())
        .unwrap();
    b
}

fn multicast_bytes(group: MacAddr, payload: u8) -> Vec<u8> {
    EthernetFrame::new(group, source(1), None, 0x0800, vec![payload; 6])
        .unwrap()
        .encode(false)
        .unwrap()
}

#[test]
fn registered_group_delivers_only_to_same_domain_members() {
    let mut b = lab();
    let g = group(1);
    b.register_multicast(v(10), g, p(2), 1_000).unwrap();
    b.register_multicast(v(10), g, p(5), 1_000).unwrap();

    let receipt = b.process(p(1), &multicast_bytes(g, 1)).unwrap();
    let outputs: Vec<PortId> = receipt.outputs.iter().map(|o| o.port).collect();
    assert_eq!(outputs, vec![p(2), p(5)]);

    let decision = receipt.multicast.as_ref().expect("multicast receipt");
    assert_eq!(decision.mode, MulticastMode::Restricted);
    assert_eq!(decision.vlan, v(10));
    assert_eq!(decision.group, g);
    let used: Vec<PortId> = decision.used_members().collect();
    assert_eq!(used, vec![p(2), p(5)]);
    // Receipt-used members exactly match the materialized outputs.
    assert_eq!(used, outputs);
    for member in &decision.members {
        assert!(member.delivered, "member {} should be used", member.port);
        assert!(member.reason.is_none());
    }
    // Non-member same-domain port 3 is excluded with the dedicated reason;
    // the VLAN-20 access port 4 fails the domain filter first.
    let cand3 = receipt
        .plan
        .candidates
        .iter()
        .find(|c| c.port == p(3))
        .unwrap();
    assert_eq!(
        cand3.reason,
        Some(fiberslice::forward::ExclusionReason::NotMulticastMember)
    );
    let cand4 = receipt
        .plan
        .candidates
        .iter()
        .find(|c| c.port == p(4))
        .unwrap();
    assert_eq!(
        cand4.reason,
        Some(fiberslice::forward::ExclusionReason::WrongVlan)
    );
}

#[test]
fn unknown_multicast_keeps_original_flooding() {
    let mut b = lab();
    // No registrations at all for group 9.
    let g = group(9);
    let receipt = b.process(p(1), &multicast_bytes(g, 2)).unwrap();
    let outputs: Vec<PortId> = receipt.outputs.iter().map(|o| o.port).collect();
    assert_eq!(outputs, vec![p(2), p(3), p(5)]);
    let decision = receipt.multicast.as_ref().unwrap();
    assert_eq!(decision.mode, MulticastMode::FloodUnknown);
    assert!(decision.members.is_empty());
}

#[test]
fn broadcast_stays_separate_from_multicast_registration() {
    let mut b = lab();
    b.register_multicast(v(10), group(1), p(2), 1_000).unwrap();
    let raw = EthernetFrame::new(
        MacAddr::BROADCAST,
        source(1),
        None,
        0x88b5,
        b"broadcast".to_vec(),
    )
    .unwrap()
    .encode(false)
    .unwrap();
    let receipt = b.process(p(1), &raw).unwrap();
    assert_eq!(
        receipt.plan.class,
        fiberslice::forward::DestinationClass::Broadcast
    );
    assert!(receipt.multicast.is_none());
    let outputs: Vec<PortId> = receipt.outputs.iter().map(|o| o.port).collect();
    assert_eq!(outputs, vec![p(2), p(3), p(5)]);
}

#[test]
fn blocked_member_is_listed_with_topology_filter_reason() {
    let mut b = lab();
    let g = group(1);
    b.register_multicast(v(10), g, p(2), 1_000).unwrap();
    b.register_multicast(v(10), g, p(3), 1_000).unwrap();
    b.register_multicast(v(10), g, p(5), 1_000).unwrap();
    b.apply_topology(TopologyEvent {
        port: p(3),
        role: PortRole::Alternate,
        state: PortState::Blocking,
        epoch: 1,
        reason: "redundant path".into(),
    })
    .unwrap();

    let receipt = b.process(p(1), &multicast_bytes(g, 3)).unwrap();
    let outputs: Vec<PortId> = receipt.outputs.iter().map(|o| o.port).collect();
    assert_eq!(outputs, vec![p(2), p(5)]);

    let decision = receipt.multicast.as_ref().unwrap();
    let blocked = decision
        .members
        .iter()
        .find(|m| m.port == p(3))
        .expect("blocked member listed");
    assert!(!blocked.delivered);
    assert_eq!(blocked.reason, Some(McastFilterReason::TopologyBlocked));
    let filtered: Vec<(PortId, McastFilterReason)> = decision
        .filtered_members()
        .map(|m| (m.port, m.reason.unwrap()))
        .collect();
    assert_eq!(filtered, vec![(p(3), McastFilterReason::TopologyBlocked)]);
    let cand3 = receipt
        .plan
        .candidates
        .iter()
        .find(|c| c.port == p(3))
        .unwrap();
    assert_eq!(
        cand3.reason,
        Some(fiberslice::forward::ExclusionReason::TopologyBlocked)
    );
}

#[test]
fn admin_down_member_is_filtered_and_reported() {
    let mut b = lab();
    let g = group(4);
    b.register_multicast(v(10), g, p(2), 1_000).unwrap();
    // Take port 2 administratively down with a newer revision.
    let mut down = PortConfig::access(p(2), "member-a", v(10));
    down.revision = 2;
    down.admin_up = false;
    b.apply_port(down).unwrap();

    let receipt = b.process(p(1), &multicast_bytes(g, 4)).unwrap();
    assert!(receipt.outputs.is_empty());
    let decision = receipt.multicast.as_ref().unwrap();
    let member = decision.members.iter().find(|m| m.port == p(2)).unwrap();
    assert!(!member.delivered);
    assert_eq!(member.reason, Some(McastFilterReason::AdminDown));
}

#[test]
fn renewal_survives_the_old_deadline_and_expires_on_new_one() {
    let mut b = lab();
    let g = group(5);
    let key = McastKey::new(v(10), g);
    // tick 0: deadline 10, generation 1.
    b.register_multicast(v(10), g, p(2), 10).unwrap();
    b.advance(5); // tick 5
                  // Renew at tick 5: deadline 15, generation 2; old token targets dl 10.
    let renewed = b.renew_multicast(v(10), g, p(2), 10).unwrap();
    assert_eq!(renewed.generation, 2);
    assert_eq!(renewed.expires_at, 15);
    b.advance(5); // tick 10: the OLD deadline comes due.

    let age = b.last_mcast_age().expect("advance aged multicast");
    assert!(age.expired.is_empty());
    assert_eq!(age.superseded_tokens, 1);
    assert!(b.mcast().get(key, p(2)).is_some());
    assert!(b.mcast().active_member_ports(key, 10).contains(&p(2)));

    // Frame at tick 11 (process bumps the clock): renewed membership still live.
    let receipt = b.process(p(1), &multicast_bytes(g, 5)).unwrap();
    assert_eq!(
        receipt.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(2)]
    );

    // Cross the NEW deadline: the membership is removed and the group floods.
    b.advance(5); // tick 16
    let age = b.last_mcast_age().unwrap();
    assert_eq!(age.expired.len(), 1);
    assert_eq!(age.expired[0].generation, 2);
    let receipt = b.process(p(1), &multicast_bytes(g, 5)).unwrap();
    assert_eq!(
        receipt.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(2), p(3), p(5)]
    );
    assert_eq!(
        receipt.multicast.as_ref().unwrap().mode,
        MulticastMode::FloodUnknown
    );
}

#[test]
fn port_removal_evicts_memberships_immediately() {
    let mut b = lab();
    let g = group(6);
    b.register_multicast(v(10), g, p(2), 1_000).unwrap();
    b.register_multicast(v(10), g, p(3), 1_000).unwrap();
    b.remove_port(p(2), 1).unwrap();

    assert!(b.mcast().get(McastKey::new(v(10), g), p(2)).is_none());
    assert!(b.mcast().port_memberships(p(2)).is_empty());

    let receipt = b.process(p(1), &multicast_bytes(g, 6)).unwrap();
    assert_eq!(
        receipt.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(3)]
    );
    // Removing with a stale revision is rejected and changes nothing.
    let err = b.remove_port(p(3), 99);
    assert!(err.is_err());
    assert!(b.mcast().get(McastKey::new(v(10), g), p(3)).is_some());
}

#[test]
fn domain_change_evicts_old_domain_registrations_immediately() {
    let mut b = lab();
    let g = group(7);
    b.register_multicast(v(10), g, p(2), 1_000).unwrap();
    assert!(b.mcast().get(McastKey::new(v(10), g), p(2)).is_some());

    // Move port 2 from access VLAN 10 to access VLAN 20 with a new revision.
    let moved = PortConfig::access(p(2), "member-a", v(20));
    let mut moved = moved;
    moved.revision = 2;
    b.apply_port(moved).unwrap();

    assert!(b.mcast().get(McastKey::new(v(10), g), p(2)).is_none());
    // The port is now a VLAN-20 member of the same group.
    b.register_multicast(v(20), g, p(2), 1_000).unwrap();
    assert!(b.mcast().get(McastKey::new(v(20), g), p(2)).is_some());

    // VLAN 10 frame for the group has no remaining VLAN-10 registration:
    // original flood applies; port 2 is now WrongVlan for VLAN 10.
    let receipt = b.process(p(1), &multicast_bytes(g, 7)).unwrap();
    assert_eq!(
        receipt.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(3), p(5)]
    );
    let cand2 = receipt
        .plan
        .candidates
        .iter()
        .find(|c| c.port == p(2))
        .unwrap();
    assert_eq!(
        cand2.reason,
        Some(fiberslice::forward::ExclusionReason::WrongVlan)
    );

    // A VLAN-20 frame enters via port 4 and reaches the relocated member p2
    // only (p5 carries VLAN 20 but is not registered for this VLAN-20 group).
    let v20_frame = EthernetFrame::new(g, source(4), None, 0x0800, vec![9; 4])
        .unwrap()
        .encode(false)
        .unwrap();
    let receipt = b.process(p(4), &v20_frame).unwrap();
    assert_eq!(
        receipt.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(2)]
    );
    assert_eq!(
        receipt.multicast.as_ref().unwrap().mode,
        MulticastMode::Restricted
    );
}

#[test]
fn explicit_leave_removes_one_member() {
    let mut b = lab();
    let g = group(8);
    b.register_multicast(v(10), g, p(2), 1_000).unwrap();
    b.register_multicast(v(10), g, p(3), 1_000).unwrap();
    assert!(b.leave_multicast(v(10), g, p(2)));
    assert!(!b.leave_multicast(v(10), g, p(2)));
    let receipt = b.process(p(1), &multicast_bytes(g, 8)).unwrap();
    assert_eq!(
        receipt.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(3)]
    );
}

#[test]
fn snapshot_restore_charges_downtime_to_membership_deadline() {
    let mut b = lab();
    b.advance(100); // bridge clock -> 100
    let g = group(10);
    b.register_multicast(v(10), g, p(2), 20).unwrap(); // deadline 120
    let snapshot = b.snapshot_v1();
    assert!(snapshot.contains("[mcast]"));

    let mut restored = Bridge::restore_v1(Default::default(), &snapshot, 1_000, 10).unwrap();
    let key = McastKey::new(v(10), g);
    // Recorded remaining TTL was 20; 10 downtime ticks leave 10; restored
    // clock is 1000, so the new deadline is 1010.
    assert!(restored
        .mcast()
        .active_member_ports(key, 1_009)
        .contains(&p(2)));
    assert!(!restored
        .mcast()
        .active_member_ports(key, 1_010)
        .contains(&p(2)));

    // Right after restore the first frame (tick 1000 -> 1001) is restricted.
    let receipt = restored.process(p(1), &multicast_bytes(g, 10)).unwrap();
    assert_eq!(
        receipt.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(2)]
    );

    // Restore with downtime consuming the whole TTL drops the membership and
    // the group floods immediately.
    let mut restored = Bridge::restore_v1(Default::default(), &snapshot, 1_000, 20).unwrap();
    assert!(restored.mcast().is_empty());
    let receipt = restored.process(p(1), &multicast_bytes(g, 10)).unwrap();
    assert_eq!(
        receipt.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(2), p(3), p(5)]
    );
}

#[test]
fn shipped_multicast_scenario_reproduces_contract_sequence() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/multicast.scenario");
    let input = std::fs::read_to_string(path).unwrap();
    let mut b = Bridge::new(Default::default()).unwrap();
    let report = run_scenario(&mut b, &input).unwrap();
    assert!(report.errors.is_empty(), "{}", report.errors.join("; "));
    assert_eq!(report.frames, 4);
    assert_eq!(
        report.egress_ports,
        vec![
            vec![p(2), p(3), p(5)],
            vec![p(2), p(5)],
            vec![p(2), p(5)],
            vec![p(2), p(3), p(5)],
        ]
    );
    assert_eq!(report.multicast.len(), 4);
    assert_eq!(
        report.multicast[0].as_ref().unwrap().mode,
        MulticastMode::Restricted
    );
    assert_eq!(
        report.multicast[1]
            .as_ref()
            .unwrap()
            .members
            .iter()
            .find(|m| m.port == p(3))
            .unwrap()
            .reason,
        Some(McastFilterReason::TopologyBlocked)
    );
    assert_eq!(
        report.multicast[2].as_ref().unwrap().mode,
        MulticastMode::FloodUnknown
    );
    assert_eq!(
        report.multicast[3].as_ref().unwrap().mode,
        MulticastMode::FloodUnknown
    );
}

#[test]
fn scenario_alias_keywords_and_leave_event_work() {
    let text = "\
access 1 a 10
access 2 b 10
access 3 c 10
trunk 4 t 10 -
multicast-join 2 10 01:00:5e:00:00:0a 100
mcast-renew 2 10 01005e00000a 100
frame 1 01005e00000a020000000001080001020304
mcast-leave 2 10 01:00:5e:00:00:0a
frame 1 01005e00000a020000000001080005060708
";
    let mut b = Bridge::new(Default::default()).unwrap();
    let report = run_scenario(&mut b, text).unwrap();
    assert!(report.errors.is_empty(), "{}", report.errors.join("; "));
    assert_eq!(report.egress_ports[0], vec![p(2)]);
    // After leave, no registration -> flood over 2, 3, trunk 4.
    assert_eq!(report.egress_ports[1], vec![p(2), p(3), p(4)]);
}

#[test]
fn ingress_member_is_not_hairpinned_and_is_reported() {
    let mut b = lab();
    let g = group(11);
    // The ingress port itself is a registered member.
    b.register_multicast(v(10), g, p(1), 1_000).unwrap();
    b.register_multicast(v(10), g, p(2), 1_000).unwrap();
    let receipt = b.process(p(1), &multicast_bytes(g, 11)).unwrap();
    assert_eq!(
        receipt.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(2)]
    );
    let decision = receipt.multicast.as_ref().unwrap();
    let ingress_member = decision.members.iter().find(|m| m.port == p(1)).unwrap();
    assert!(!ingress_member.delivered);
    assert_eq!(ingress_member.reason, Some(McastFilterReason::IngressPort));
    let used: Vec<PortId> = decision.used_members().collect();
    assert_eq!(used, vec![p(2)]);
}

#[test]
fn isolated_member_is_filtered_with_isolation_reason() {
    let mut b = Bridge::new(Default::default()).unwrap();
    let mut ingress = PortConfig::access(p(1), "edge-in", v(10));
    ingress.isolation_group = Some("tenant-edge".into());
    let mut isolated_member = PortConfig::access(p(2), "edge-out", v(10));
    isolated_member.isolation_group = Some("tenant-edge".into());
    b.apply_port(ingress).unwrap();
    b.apply_port(isolated_member).unwrap();
    b.apply_port(PortConfig::access(p(3), "open-member", v(10)))
        .unwrap();
    let g = group(12);
    b.register_multicast(v(10), g, p(2), 1_000).unwrap();
    b.register_multicast(v(10), g, p(3), 1_000).unwrap();

    let receipt = b.process(p(1), &multicast_bytes(g, 12)).unwrap();
    assert_eq!(
        receipt.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(3)]
    );
    let decision = receipt.multicast.as_ref().unwrap();
    let isolated = decision.members.iter().find(|m| m.port == p(2)).unwrap();
    assert!(!isolated.delivered);
    assert_eq!(isolated.reason, Some(McastFilterReason::Isolation));
    let open = decision.members.iter().find(|m| m.port == p(3)).unwrap();
    assert!(open.delivered);
}

#[test]
fn registry_alias_paths_and_crate_root_exports_are_usable() {
    // The alternative module path and crate-root re-exports must compile and
    // share the same authority semantics.
    use fiberslice::mcast::MulticastRegistry as Canonical;
    use fiberslice::multicast::MulticastRegistry as AliasPath;
    use fiberslice::MulticastRegistry as RootExport;
    let mut a = Canonical::default_registry();
    let mut b = AliasPath::default_registry();
    let mut c = RootExport::default_registry();
    let g = group(13);
    for reg in [&mut a, &mut b, &mut c] {
        reg.register(v(10), g, p(1), 10, 0).unwrap();
        assert_eq!(reg.len(), 1);
    }
    assert_eq!(a.revision(), b.revision());
    assert_eq!(b.revision(), c.revision());
}
