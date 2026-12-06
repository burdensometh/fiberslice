//! Contract tests for VID 0 priority-tagged ingress on access ports.
//!
//! A priority tag (TPID 0x8100 with VID 0) carries no VLAN of its own: an
//! access port must accept it, classify the frame into the port's access VLAN,
//! and preserve PCP/DEI on the forwarding chain toward non-native trunks.
//! Ordinary nonzero-VID tags on access ports stay rejected, the ingress mirror
//! keeps the exact original tag bytes, and access egress stays untagged.

use fiberslice::bridge::run_scenario;
use fiberslice::capture::{CaptureRule, ObservationPoint, PointFilter};
use fiberslice::codec::{
    decode, hex_decode, hex_encode, EthernetFrame, MacAddr, VlanId, VlanTag, TPID_8021Q,
};
use fiberslice::ports::{PortConfig, PortError, PortId, PortTable};
use fiberslice::{Bridge, BridgeError};

fn p(v: u16) -> PortId {
    PortId::new(v).unwrap()
}

fn v(v: u16) -> VlanId {
    VlanId::new(v).unwrap()
}

fn mac(x: u8) -> MacAddr {
    MacAddr::new([2, 0, 0, 0, 0, x])
}

fn priority_frame(pcp: u8, dei: bool, payload: &[u8]) -> EthernetFrame {
    EthernetFrame::new(
        MacAddr::BROADCAST,
        mac(1),
        Some(VlanTag::new(pcp, dei, 0).unwrap()),
        0x88b5,
        payload.to_vec(),
    )
    .unwrap()
}

fn tci_of(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[14], bytes[15]])
}

/// Access port 1 = VLAN 10 (ingress), access port 2 = VLAN 10,
/// trunk port 3 carries VLAN 10/20 with no native VLAN (so VLAN 10 egress is
/// always tagged), and trunk port 4 carries 10 with native 10 (so VLAN 10
/// egress there is untagged).
fn bridge_with_priority_topology() -> Bridge {
    let mut b = Bridge::new(Default::default()).unwrap();
    b.apply_port(PortConfig::access(p(1), "ingress-access", v(10)))
        .unwrap();
    b.apply_port(PortConfig::access(p(2), "peer-access", v(10)))
        .unwrap();
    b.apply_port(PortConfig::trunk(p(3), "non-native-trunk", [v(10), v(20)], None).unwrap())
        .unwrap();
    b.apply_port(PortConfig::trunk(p(4), "native-trunk", [v(10)], Some(v(10))).unwrap())
        .unwrap();
    b
}

#[test]
fn classify_maps_vid0_priority_tag_to_access_vlan_and_keeps_pcp_dei() {
    let mut table = PortTable::new();
    table.apply(PortConfig::access(p(1), "a", v(10))).unwrap();

    let classified = table
        .classify_ingress(p(1), priority_frame(6, true, b"priority"))
        .unwrap();

    assert_eq!(classified.vlan, v(10));
    assert_eq!(classified.priority, 6);
    assert!(classified.drop_eligible);
    assert!(classified.ingress_was_tagged);
    // The classified frame is normalized to untagged; priority lives in the
    // classified metadata and is reapplied by egress encoding.
    assert!(classified.frame.tag.is_none());

    let plain_priority = table
        .classify_ingress(
            p(1),
            EthernetFrame::new(
                MacAddr::BROADCAST,
                mac(2),
                Some(VlanTag::new(1, false, 0).unwrap()),
                0x0800,
                vec![9],
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(plain_priority.vlan, v(10));
    assert_eq!(plain_priority.priority, 1);
    assert!(!plain_priority.drop_eligible);
    assert!(plain_priority.ingress_was_tagged);
}

#[test]
fn ordinary_nonzero_vid_tag_on_access_is_still_rejected() {
    let mut table = PortTable::new();
    table.apply(PortConfig::access(p(1), "a", v(10))).unwrap();

    for vid in [1u16, 9, 10, 100, 4094] {
        let frame = EthernetFrame::new(
            MacAddr::BROADCAST,
            mac(1),
            Some(VlanTag::new(3, false, vid).unwrap()),
            0x0800,
            vec![1],
        )
        .unwrap();
        let err = table.classify_ingress(p(1), frame).unwrap_err();
        assert!(
            matches!(err, PortError::TaggedOnAccess(id) if id == p(1)),
            "VID {vid} on access must be TaggedOnAccess, got {err:?}"
        );
    }

    // VID 4095 cannot even be constructed/decoded as a tag.
    let raw = {
        let mut bytes = vec![0xff; 12];
        bytes.extend_from_slice(&TPID_8021Q.to_be_bytes());
        bytes.extend_from_slice(&4095u16.to_be_bytes());
        bytes.extend_from_slice(&0x0800u16.to_be_bytes());
        bytes
    };
    assert!(decode(&raw).is_err());
}

#[test]
fn priority_frame_floods_to_access_untagged_and_preserves_pcp_dei_on_non_native_trunk() {
    let mut b = bridge_with_priority_topology();
    let raw = priority_frame(5, true, &[0x11; 12]).encode(false).unwrap();

    let receipt = b.process(p(1), &raw).unwrap();
    assert_eq!(receipt.vlan, v(10));
    assert_eq!(
        receipt.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
        vec![p(2), p(3), p(4)]
    );

    // Access peer egress: no tag bytes, regardless of the ingress priority tag.
    let access_out = receipt.outputs.iter().find(|o| o.port == p(2)).unwrap();
    assert!(access_out.frame.tag.is_none());
    assert_eq!(
        u16::from_be_bytes([access_out.bytes[12], access_out.bytes[13]]),
        0x88b5
    );
    assert!(decode(&access_out.bytes).unwrap().tag.is_none());

    // Non-native trunk (no native VLAN): the access VLAN is written as a real
    // tag carrying the original PCP/DEI.
    let trunk_out = receipt.outputs.iter().find(|o| o.port == p(3)).unwrap();
    let tag = trunk_out.frame.tag.expect("non-native trunk must tag");
    assert_eq!(tag, VlanTag::new(5, true, 10).unwrap());
    assert_eq!(
        u16::from_be_bytes([trunk_out.bytes[12], trunk_out.bytes[13]]),
        TPID_8021Q
    );
    assert_eq!(tci_of(&trunk_out.bytes), (5u16 << 13) | (1 << 12) | 10);
    let decoded_trunk = decode(&trunk_out.bytes).unwrap();
    assert_eq!(decoded_trunk.tag.unwrap(), tag);

    // Native trunk for VLAN 10: egress is untagged (priority has no wire
    // representation on a native link); the guarantee only covers non-native.
    let native_out = receipt.outputs.iter().find(|o| o.port == p(4)).unwrap();
    assert!(native_out.frame.tag.is_none());
    assert!(decode(&native_out.bytes).unwrap().tag.is_none());
}

#[test]
fn ingress_mirror_records_original_priority_tag_bytes_verbatim() {
    let mut b = bridge_with_priority_topology();
    b.replace_capture_rules(vec![CaptureRule {
        id: 1,
        enabled: true,
        point: PointFilter::Ingress,
        port: Some(p(1)),
        vlan: None,
        sample_every: 1,
    }])
    .unwrap();

    let raw = priority_frame(7, false, b"mirror-me")
        .encode(false)
        .unwrap();
    let receipt = b.process(p(1), &raw).unwrap();
    assert_eq!(receipt.vlan, v(10));

    let records: Vec<_> = b.capture().records().collect();
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record.point, ObservationPoint::Ingress);
    assert_eq!(record.port, p(1));
    assert_eq!(record.vlan, v(10));
    assert!(
        record.tagged,
        "priority-tagged ingress must be marked tagged"
    );
    // Byte-exact original wire image, priority tag included.
    assert_eq!(record.bytes, raw);
    assert_eq!(
        u16::from_be_bytes([record.bytes[12], record.bytes[13]]),
        TPID_8021Q
    );
    assert_eq!(tci_of(&record.bytes), 7u16 << 13);
    let mirrored = decode(&record.bytes).unwrap();
    assert_eq!(mirrored.tag, Some(VlanTag::new(7, false, 0).unwrap()));
}

#[test]
fn both_point_mirror_keeps_ingress_priority_and_egress_rewrites() {
    let mut b = bridge_with_priority_topology();
    b.replace_capture_rules(vec![CaptureRule {
        id: 1,
        enabled: true,
        point: PointFilter::Both,
        port: None,
        vlan: Some(v(10)),
        sample_every: 1,
    }])
    .unwrap();

    let raw = priority_frame(2, true, &[0xab; 8]).encode(false).unwrap();
    let receipt = b.process(p(1), &raw).unwrap();

    let ingress_records: Vec<_> = b
        .capture()
        .records()
        .filter(|r| r.point == ObservationPoint::Ingress)
        .collect();
    assert_eq!(ingress_records.len(), 1);
    assert_eq!(ingress_records[0].bytes, raw);
    assert_eq!(tci_of(&ingress_records[0].bytes), (2u16 << 13) | (1 << 12));

    let trunk_record = b
        .capture()
        .records()
        .find(|r| r.point == ObservationPoint::Egress && r.port == p(3))
        .unwrap();
    let trunk_output = receipt.outputs.iter().find(|o| o.port == p(3)).unwrap();
    assert_eq!(trunk_record.bytes, trunk_output.bytes);
    assert_eq!(tci_of(&trunk_record.bytes), (2u16 << 13) | (1 << 12) | 10);
    assert!(trunk_record.tagged);

    let access_record = b
        .capture()
        .records()
        .find(|r| r.point == ObservationPoint::Egress && r.port == p(2))
        .unwrap();
    assert!(!access_record.tagged);
    assert_ne!(
        u16::from_be_bytes([access_record.bytes[12], access_record.bytes[13]]),
        TPID_8021Q
    );
}

#[test]
fn rejected_ordinary_tag_produces_no_forward_or_ingress_record() {
    let mut b = bridge_with_priority_topology();
    b.replace_capture_rules(vec![CaptureRule {
        id: 1,
        enabled: true,
        point: PointFilter::Both,
        port: None,
        vlan: None,
        sample_every: 1,
    }])
    .unwrap();

    // A normal VLAN 10 tag entering access port 1 must be rejected even though
    // VLAN 10 is the port's access VLAN.
    let raw = EthernetFrame::new(
        MacAddr::BROADCAST,
        mac(1),
        Some(VlanTag::new(4, false, 10).unwrap()),
        0x88b5,
        vec![1],
    )
    .unwrap()
    .encode(false)
    .unwrap();

    let err = b.process(p(1), &raw).unwrap_err();
    assert!(
        matches!(err, BridgeError::Port(PortError::TaggedOnAccess(id)) if id == p(1)),
        "expected TaggedOnAccess, got {err:?}"
    );
    assert!(b.capture().records().count() == 0);
    assert!(b.last_receipt().is_none());
}

#[test]
fn scenario_accepts_priority_frame_and_reports_clean_run() {
    let mut b = Bridge::new(Default::default()).unwrap();
    let priority_hex = hex_encode(&priority_frame(4, false, b"scenario").encode(false).unwrap());
    let ordinary_hex = hex_encode(
        &EthernetFrame::new(
            MacAddr::BROADCAST,
            mac(1),
            Some(VlanTag::new(4, false, 10).unwrap()),
            0x88b5,
            vec![1],
        )
        .unwrap()
        .encode(false)
        .unwrap(),
    );
    let text = format!(
        "access 1 edge 10\n\
         access 2 peer 10\n\
         trunk 3 uplink 10,20 -\n\
         capture-all 1 1\n\
         frame 1 {priority_hex}\n\
         frame 1 {ordinary_hex}\n"
    );
    let report = run_scenario(&mut b, &text).unwrap();
    // The priority frame is counted as a processed frame; the ordinary tag is
    // collected as a scenario error instead of aborting the run.
    assert_eq!(report.frames, 1);
    assert_eq!(report.egress_ports.len(), 1);
    assert_eq!(report.egress_ports[0], vec![p(2), p(3)]);
    assert_eq!(report.errors.len(), 1);
    assert!(
        report.errors[0].contains("ordinary VLAN tag"),
        "{}",
        report.errors[0]
    );

    let ingress = b
        .capture()
        .records()
        .find(|r| r.point == ObservationPoint::Ingress)
        .unwrap();
    assert_eq!(ingress.bytes, hex_decode(&priority_hex).unwrap());
    assert_eq!(tci_of(&ingress.bytes), 4u16 << 13);
}
