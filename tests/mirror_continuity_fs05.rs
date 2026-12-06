//! FS05 contract tests for the FiberSlice mirror continuity feature:
//!  1. a full mirror buffer reports contiguous loss intervals (not only counts)
//!     that identify the missing decisions;
//!  2. production forwarding always commits and every successful egress keeps
//!     an independent send receipt;
//!  3. reading the mirror returns retained records, loss intervals and rule
//!     revisions in one read;
//!  4. snapshot/restart preserves the sequence cursor and continuity state and
//!     sequence numbers never regress or are reused.

use fiberslice::capture::{CaptureRule, LossInterval, PointFilter};
use fiberslice::codec::{EthernetFrame, MacAddr, VlanId};
use fiberslice::ports::{PortConfig, PortId};
use fiberslice::{Bridge, BridgeConfig, MirrorView};
use std::process::Command;

fn p(v: u16) -> PortId {
    PortId::new(v).unwrap()
}
fn v(v: u16) -> VlanId {
    VlanId::new(v).unwrap()
}
fn mac(x: u8) -> MacAddr {
    MacAddr::new([2, 0, 0, 0, 0, x])
}

/// Two access ports on VLAN 10 plus a VLAN 10/20 trunk, matching `tests/flows.rs`.
fn lab_with_capacity(capacity: usize) -> Bridge {
    let mut b = Bridge::new(BridgeConfig {
        capture_capacity: capacity,
        ..BridgeConfig::default()
    })
    .unwrap();
    b.apply_port(PortConfig::access(p(1), "a", v(10))).unwrap();
    b.apply_port(PortConfig::access(p(2), "b", v(10))).unwrap();
    b.apply_port(PortConfig::access(p(4), "other", v(20)))
        .unwrap();
    b.apply_port(PortConfig::trunk(p(3), "trunk", [v(10), v(20)], None).unwrap())
        .unwrap();
    b
}

fn broadcast(src: u8, payload: u8) -> Vec<u8> {
    EthernetFrame::new(
        MacAddr::BROADCAST,
        mac(src),
        None,
        0x88b5,
        vec![payload; 12],
    )
    .unwrap()
    .encode(false)
    .unwrap()
}

fn egress_p3_v10_rule(id: u64, every: u64) -> CaptureRule {
    CaptureRule {
        id,
        enabled: true,
        point: PointFilter::Egress,
        port: Some(p(3)),
        vlan: Some(v(10)),
        sample_every: every,
    }
}

#[test]
fn full_buffer_reports_one_continuous_interval_per_missing_decision() {
    let mut b = lab_with_capacity(1);
    b.replace_capture_rules(vec![egress_p3_v10_rule(1, 1)])
        .unwrap();

    let frames = 6u64;
    let mut decision_ids = Vec::new();
    for i in 1..=frames as u8 {
        let receipt = b.process(p(1), &broadcast(i, i)).unwrap();
        decision_ids.push(receipt.decision_id);
        // Production forwarding is unaffected by the mirror capacity.
        assert_eq!(
            receipt.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
            vec![p(2), p(3)]
        );
    }
    assert_eq!(decision_ids, vec![1, 2, 3, 4, 5, 6]);

    let mirror = b.read_mirror();
    // Exactly one sampled mirror slot per decision (the p3 egress of VLAN 10).
    // Capacity 1 retains decision 1; decisions 2..=6 form one gap.
    assert_eq!(mirror.loss_intervals, vec![LossInterval::new(2, frames)]);
    assert_eq!(mirror.loss_intervals[0].count(), frames - 1);
    assert_eq!(b.capture().stats().dropped_capacity, (frames - 1) as u64);
    assert_eq!(
        mirror.lost_sample_count(),
        b.capture().stats().dropped_capacity
    );

    // The retained record names the only decision that survived; the interval
    // names precisely the sequence slots (and, one sample per decision, the
    // decision ordinals) that are missing.
    assert_eq!(mirror.records.len(), 1);
    assert_eq!(mirror.records[0].sequence, 1);
    assert_eq!(mirror.records[0].decision_id, decision_ids[0]);
    let missing_decisions: Vec<u64> = decision_ids[1..].to_vec();
    assert_eq!(missing_decisions, (2..=frames).collect::<Vec<_>>());
    assert!(mirror.loss_intervals[0].contains(mirror.records[0].sequence + 1));
}

#[test]
fn all_points_and_rules_merge_into_runs_that_match_cumulative_losses() {
    let mut b = lab_with_capacity(3);
    b.replace_capture_rules(vec![CaptureRule {
        id: 1,
        enabled: true,
        point: PointFilter::Both,
        port: None,
        vlan: None,
        sample_every: 1,
    }])
    .unwrap();

    let frames = 4u64;
    let mut receipts = Vec::new();
    for i in 1..=frames as u8 {
        receipts.push(b.process(p(1), &broadcast(i, i)).unwrap());
    }
    // Each broadcast creates three sampled slots: ingress, egress p2, egress p3.
    let total_slots = frames * 3;
    assert_eq!(b.capture().sequence(), total_slots);
    // Capacity 3 keeps sequences 1..=3 (decision 1's three observations); the
    // remaining 9 slots are one continuous loss run.
    assert_eq!(
        b.capture().loss_intervals(),
        &[LossInterval::new(4, total_slots)]
    );
    let mirror: MirrorView = b.mirror_view();
    assert_eq!(
        mirror
            .records
            .iter()
            .map(|r| r.sequence)
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert_eq!(
        mirror
            .records
            .iter()
            .map(|r| r.decision_id)
            .collect::<Vec<_>>(),
        vec![1, 1, 1]
    );
    assert_eq!(
        mirror.lost_sample_count(),
        b.capture().stats().dropped_capacity
    );

    // Every process still produced independent per-egress send receipts.
    let all_receipt_ids: Vec<u64> = receipts
        .iter()
        .flat_map(|r| r.egress_receipts.iter().map(|e| e.receipt_id))
        .collect();
    assert_eq!(all_receipt_ids, (1..=(frames * 2)).collect::<Vec<_>>());
    for receipt in &receipts {
        assert_eq!(receipt.egress_receipts.len(), receipt.outputs.len());
        for (egress, output) in receipt.egress_receipts.iter().zip(receipt.outputs.iter()) {
            assert_eq!(egress.port, output.port);
            assert_eq!(egress.decision_id, receipt.decision_id);
            assert_eq!(egress.wire_bytes, output.bytes.len());
            assert_eq!(egress.tagged, output.frame.tag.is_some());
            // The independent capture receipt is present for every egress,
            // including ones whose mirror sample was dropped.
            assert!(matches!(
                egress.capture,
                fiberslice::capture::ObserveResult::Recorded { .. }
                    | fiberslice::capture::ObserveResult::Dropped { .. }
                    | fiberslice::capture::ObserveResult::Ignored
            ));
        }
        // Back-compat surface still pairs each port with its capture result.
        assert_eq!(receipt.egress_captures.len(), receipt.outputs.len());
    }
    assert_eq!(b.egress_receipt_sequence(), frames * 2);
}

#[test]
fn mirror_read_returns_records_intervals_and_rule_revisions_together() {
    let mut b = lab_with_capacity(1);
    let rev1_rule = egress_p3_v10_rule(1, 1);
    b.replace_capture_rules(vec![rev1_rule.clone()]).unwrap();
    b.process(p(1), &broadcast(1, 1)).unwrap(); // seq 1 retained (buffer full)
    b.process(p(1), &broadcast(2, 2)).unwrap(); // seq 2 dropped (capacity)

    let mirror = b.read_mirror();
    // One call returns all three parts.
    assert_eq!(mirror.records.len(), 1);
    assert_eq!(mirror.loss_intervals, vec![LossInterval::new(2, 2)]);
    assert_eq!(mirror.rule_revisions.len(), 1);
    assert_eq!(mirror.rule_revisions[0].revision, 1);
    assert_eq!(mirror.rule_revisions[0].rules, vec![rev1_rule.clone()]);

    // A rule amendment creates a new revision without losing history. No
    // traffic is sent afterwards so the single-rule loss picture stays exact.
    let rev2_rules = vec![
        egress_p3_v10_rule(1, 2),
        CaptureRule {
            id: 2,
            enabled: true,
            point: PointFilter::Ingress,
            port: Some(p(1)),
            vlan: Some(v(10)),
            sample_every: 1,
        },
    ];
    b.replace_capture_rules(rev2_rules.clone()).unwrap();

    let mirror = b.read_mirror();
    assert_eq!(mirror.records.len(), 1);
    assert_eq!(mirror.loss_intervals, vec![LossInterval::new(2, 2)]);
    assert_eq!(mirror.rule_revisions.len(), 2);
    assert_eq!(mirror.rule_revisions[0].rules, vec![rev1_rule]);
    assert_eq!(mirror.rule_revisions[1].revision, 2);
    assert_eq!(mirror.rule_revisions[1].rules, rev2_rules);
    // The active rules are exactly the newest revision.
    assert_eq!(mirror.current_rules(), b.capture().rules());
    assert_eq!(b.capture().rule_revision(), 2);
    // Alias entry points return the same read model.
    assert_eq!(b.mirror_view(), mirror);
    assert_eq!(b.mirror_snapshot(), mirror);
    assert_eq!(b.mirror_report(), mirror);
    assert_eq!(b.mirror(), mirror);
}

#[test]
fn restart_restores_mirror_state_and_sequences_never_regress_or_reuse() {
    let mut b = lab_with_capacity(2);
    b.replace_capture_rules(vec![egress_p3_v10_rule(1, 1)])
        .unwrap();
    // One p3-egress slot per decision; capacity 2 retains seq 1..=2, then the
    // buffer is full and decisions 3..=5 become the continuous gap [3,5].
    for i in 1..=5u8 {
        b.process(p(1), &broadcast(i, i)).unwrap();
    }
    let before = b.read_mirror();
    let snapshot = b.snapshot_v1();
    let seq_before = b.capture().sequence();
    let receipt_seq_before = b.egress_receipt_sequence();
    assert_eq!(seq_before, 5);
    assert_eq!(before.loss_intervals, vec![LossInterval::new(3, 5)]);
    assert_eq!(receipt_seq_before, 10); // two egresses per decision

    // Restart with the same small capacity: the persisted records fill the
    // buffer again, so new losses must extend the existing interval across
    // the restart boundary instead of restarting numbering.
    let restored = Bridge::restore_v1(
        BridgeConfig {
            capture_capacity: 2,
            ..BridgeConfig::default()
        },
        &snapshot,
        1000,
        0,
    )
    .unwrap();
    assert_eq!(restored.capture().sequence(), seq_before);
    assert_eq!(restored.egress_receipt_sequence(), receipt_seq_before);
    assert_eq!(restored.read_mirror(), before);

    // Post-restart decision 6: its single p3 sample is seq 6 and is dropped
    // by the still-full buffer, extending [3,5] to [3,6].
    let mut restored = restored;
    let r6 = restored.process(p(1), &broadcast(6, 6)).unwrap();
    assert_eq!(restored.capture().sequence(), 6);
    assert_eq!(
        restored.read_mirror().loss_intervals,
        vec![LossInterval::new(3, 6)]
    );
    let new_receipt_ids: Vec<u64> = r6.egress_receipts.iter().map(|e| e.receipt_id).collect();
    assert_eq!(new_receipt_ids, vec![11, 12]);
    assert!(r6
        .egress_receipts
        .iter()
        .all(|e| e.receipt_id > receipt_seq_before));

    // Every sequence ever retained is unique and strictly ordered; restored
    // records keep their old sequences and the new slot uses 6.
    let seqs: Vec<u64> = restored.capture().records().map(|r| r.sequence).collect();
    assert_eq!(seqs, vec![1, 2]); // new seq 6 was a loss, not retained
    assert!(restored.read_mirror().sequence_high_water() == 6);

    // A second restart round trip must keep advancing the cursor and preserve
    // the extended interval and both rule revisions (here just one revision).
    let snapshot2 = restored.snapshot_v1();
    let mut restored2 = Bridge::restore_v1(
        BridgeConfig {
            capture_capacity: 16,
            ..BridgeConfig::default()
        },
        &snapshot2,
        2000,
        7,
    )
    .unwrap();
    assert_eq!(restored2.capture().sequence(), 6);
    assert_eq!(
        restored2.read_mirror().loss_intervals,
        vec![LossInterval::new(3, 6)]
    );
    assert_eq!(restored2.capture().rules(), b.capture().rules());
    let r7 = restored2.process(p(1), &broadcast(7, 7)).unwrap();
    // Headroom now: seq 7 is retained.
    let recorded: Vec<u64> = match &r7.egress_captures[1].1 {
        fiberslice::capture::ObserveResult::Recorded { sequences } => sequences.clone(),
        other => panic!("expected recorded p3 capture, got {other:?}"),
    };
    assert_eq!(recorded, vec![7]);
    assert_eq!(restored2.capture().sequence(), 7);
    assert!(r7.egress_receipts.iter().all(|e| e.receipt_id > 12));
}

#[test]
fn v2_snapshot_family_round_trips_the_same_mirror_state() {
    let mut b = lab_with_capacity(4);
    b.replace_capture_rules(vec![egress_p3_v10_rule(3, 1)])
        .unwrap();
    for i in 1..=3u8 {
        b.process(p(1), &broadcast(i, i)).unwrap();
    }
    let snapshot = b.snapshot_v2();
    assert!(snapshot.starts_with("fiberslice-bridge-v2 "));
    let restored = Bridge::restore_v2(BridgeConfig::default(), &snapshot, 100, 0).unwrap();
    assert_eq!(restored.capture().sequence(), b.capture().sequence());
    assert_eq!(restored.read_mirror(), b.read_mirror());
    // v1 restore also accepts a v2-tagged snapshot.
    let restored_v1 = Bridge::restore_v1(BridgeConfig::default(), &snapshot, 100, 0).unwrap();
    assert_eq!(restored_v1.read_mirror(), b.read_mirror());
}

#[test]
fn cli_mirror_command_reads_snapshot_produced_by_snapshot_demo() {
    let bin = env!("CARGO_BIN_EXE_fiberslice");
    let dir = std::env::temp_dir().join(format!("fs05-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("snap.txt");

    let out = Command::new(bin)
        .args(["snapshot-demo", path.to_str().unwrap()])
        .output()
        .expect("run snapshot-demo");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(bin)
        .args(["mirror", path.to_str().unwrap()])
        .output()
        .expect("run mirror");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(
            "mirror sequence=3 records=3 loss_intervals=0 lost_samples=0 rule_revisions=1"
        ),
        "{stdout}"
    );
    assert!(stdout.contains("rule revision=1 id=1 enabled=1 point=Both"));
    assert!(stdout.contains("record sequence=1 rule=1 decision=1 point=Ingress"));
    assert!(stdout.contains("record sequence=2 rule=1 decision=1 point=Egress port=2"));
    assert!(stdout.contains("record sequence=3 rule=1 decision=1 point=Egress port=3"));

    let out = Command::new(bin)
        .args(["restore", path.to_str().unwrap(), "5"])
        .output()
        .expect("run restore");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("capture_sequence=3"), "{stdout}");
    assert!(
        stdout.contains("mirror_records=3 loss_intervals=0 lost_samples=0 rule_revisions=1"),
        "{stdout}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn alias_vocabulary_and_root_exports_are_usable() {
    use fiberslice::capture::{
        DropInterval, LossRange, LostInterval, MirrorRead, MirrorReport, MirrorSnapshot,
        MissingRange, RuleRevision,
    };
    use fiberslice::{EgressReceipt, SendReceipt};

    // All interval aliases name the same struct and accept the same fields.
    let a = LossRange { start: 4, end: 9 };
    let b = DropInterval { start: 4, end: 9 };
    let c = LostInterval { start: 4, end: 9 };
    let d = MissingRange { start: 4, end: 9 };
    assert_eq!(a, b);
    assert_eq!(b, c);
    assert_eq!(c, d);
    assert_eq!(a.count(), 6);
    assert!(a.contains(7));

    let mut b = lab_with_capacity(1);
    b.replace_capture_rules(vec![egress_p3_v10_rule(1, 1)])
        .unwrap();
    b.process(p(1), &broadcast(1, 1)).unwrap();
    b.process(p(1), &broadcast(2, 2)).unwrap();

    // The mirror read aliases are the same type and every entry point returns it.
    let _snap: MirrorSnapshot = b.mirror_snapshot();
    let _read: MirrorRead = b.read_mirror();
    let _report: MirrorReport = b.mirror_report();
    let _view_alias: MirrorView = b.mirror_view();

    // Every getter vocabulary returns the same interval slice.
    let expected = vec![LossInterval::new(2, 2)];
    assert_eq!(b.capture().loss_intervals(), &expected);
    assert_eq!(b.capture().loss_ranges(), &expected);
    assert_eq!(b.capture().lost_intervals(), &expected);
    assert_eq!(b.capture().drop_intervals(), &expected);
    assert_eq!(b.capture().missing_ranges(), &expected);
    assert_eq!(b.capture().losses(), &expected);
    assert_eq!(b.capture().gaps(), &expected);
    assert_eq!(b.capture().gap_intervals(), &expected);
    assert_eq!(b.capture().sequence_gaps(), &expected);
    assert_eq!(b.capture().drop_ranges(), &expected);
    assert_eq!(b.capture().lost_ranges(), &expected);
    assert_eq!(b.loss_intervals(), &expected);
    assert_eq!(b.loss_ranges(), &expected);
    assert_eq!(b.rule_revisions().len(), 1);
    assert_eq!(b.capture().revisions().len(), 1);
    assert_eq!(b.capture().revision(), 1);
    assert_eq!(b.capture().current_rule_revision(), 1);

    let view: MirrorView = b.mirror_read();
    assert_eq!(view.loss_ranges(), &expected);
    assert_eq!(view.lost_intervals(), &expected);
    assert_eq!(view.revisions().len(), 1);
    assert_eq!(view.sequence_high_water(), 2);

    // Per-egress receipt aliases resolve to the same type and surface via the
    // receipt accessor vocabulary.
    let receipt = b.last_receipt().unwrap();
    let send: &[SendReceipt] = receipt.send_receipts();
    let egr: &[EgressReceipt] = &receipt.egress_receipts;
    assert_eq!(send.len(), egr.len());
    assert!(receipt.egress_receipt_for(p(3)).is_some());

    // RuleRevision is constructible and exposes its data.
    let rev = RuleRevision::new(9, vec![]);
    assert_eq!(rev.revision, 9);
    assert!(rev.rules.is_empty());
}
