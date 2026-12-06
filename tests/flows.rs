use fiberslice::bridge::{deliver_over_loopback, run_scenario};
use fiberslice::capture::{CaptureRule, PointFilter};
use fiberslice::codec::{decode, EthernetFrame, MacAddr, VlanId, VlanTag, TPID_8021Q};
use fiberslice::ports::{PortConfig, PortId};
use fiberslice::topology::{PortRole, PortState, TopologyEvent};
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
    b.apply_topology(TopologyEvent {
        port: p(2),
        role: PortRole::Alternate,
        state: PortState::Blocking,
        epoch: 1,
        reason: "redundant path".into(),
    })
    .unwrap();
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

fn translated_lab() -> Bridge {
    let mut b = Bridge::new(Default::default()).unwrap();
    b.apply_port(PortConfig::translated(p(1), "site-a", [(v(100), v(10))]).unwrap())
        .unwrap();
    b.apply_port(PortConfig::translated(p(2), "site-b", [(v(200), v(10))]).unwrap())
        .unwrap();
    b.apply_port(PortConfig::translated(p(3), "site-c", [(v(100), v(20))]).unwrap())
        .unwrap();
    b
}

fn tagged_broadcast(vid: u16, source: u8) -> Vec<u8> {
    EthernetFrame::new(
        MacAddr::BROADCAST,
        mac(source),
        Some(VlanTag::new(0, false, vid).unwrap()),
        0x88b5,
        b"site".to_vec(),
    )
    .unwrap()
    .encode(false)
    .unwrap()
}

#[test]
fn translated_sites_share_domain_and_keep_wire_bytes_exact() {
    let mut b = translated_lab();
    let first = b.process(p(1), &tagged_broadcast(100, 1)).unwrap();
    assert_eq!(first.vlan, v(10));
    assert_eq!(
        first.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(2)]
    );
    let wire = &first.outputs[0].bytes;
    assert_eq!(u16::from_be_bytes([wire[12], wire[13]]), TPID_8021Q);
    assert_eq!(u16::from_be_bytes([wire[14], wire[15]]) & 0x0fff, 200);
    let delivered = deliver_over_loopback(&first).unwrap();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].received, *wire);
    let reply = b.process(p(2), &tagged_broadcast(200, 2)).unwrap();
    assert_eq!(
        reply.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(1)]
    );
    assert_eq!(reply.outputs[0].frame.tag.unwrap().vid, 100);
}

#[test]
fn same_external_number_in_another_domain_is_isolated_end_to_end() {
    let mut b = translated_lab();
    b.process(p(1), &tagged_broadcast(100, 7)).unwrap();
    b.process(p(3), &tagged_broadcast(100, 7)).unwrap();
    let flood = b.process(p(3), &tagged_broadcast(100, 8)).unwrap();
    assert!(flood.outputs.is_empty());
    let to_seven = EthernetFrame::new(
        mac(7),
        mac(9),
        Some(VlanTag::new(0, false, 200).unwrap()),
        0x88b5,
        vec![3],
    )
    .unwrap()
    .encode(false)
    .unwrap();
    let unicast = b.process(p(2), &to_seven).unwrap();
    assert_eq!(
        unicast.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(1)]
    );
}

#[test]
fn undeclared_tag_is_rejected_without_touching_learning() {
    let mut b = translated_lab();
    let undeclared = tagged_broadcast(555, 1);
    assert!(b.process(p(1), &undeclared).is_err());
    assert!(b.fdb().is_empty());
    let untagged = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x88b5, vec![1])
        .unwrap()
        .encode(false)
        .unwrap();
    assert!(b.process(p(1), &untagged).is_err());
    assert!(b.fdb().is_empty());
}

#[test]
fn scenario_supports_translation_events() {
    let mut b = Bridge::new(Default::default()).unwrap();
    let text = format!(
        "translate 1 site-a 100:10\ntranslate 2 site-b 200:10\ntranslate 3 site-c 100:20\nframe 1 {}\nframe 3 {}\n",
        fiberslice::codec::hex_encode(&tagged_broadcast(100, 1)),
        fiberslice::codec::hex_encode(&tagged_broadcast(100, 3))
    );
    let report = run_scenario(&mut b, &text).unwrap();
    assert!(report.errors.is_empty());
    assert_eq!(report.egress_ports[0], vec![p(2)]);
    assert!(report.egress_ports[1].is_empty());
}
