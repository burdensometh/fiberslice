mod loopback;
mod scenario;
mod workload;

pub use loopback::{deliver_over_loopback, LoopbackDelivery};
pub use scenario::{run_scenario, ScenarioEvent, ScenarioReport};
pub use workload::{run_workload, WorkloadConfig, WorkloadReport};

use crate::capture::{
    CaptureError, CaptureRule, Observation, ObservationPoint, ObserveResult, Recorder,
};
use crate::codec::{decode, CodecError, VlanId};
use crate::fdb::{AgeReceipt, FdbError, ForwardingDatabase, LearnReceipt, LearningPolicy};
use crate::forward::{ForwardError, ForwardPlan, MaterializedPlan, Planner, WireEgress};
use crate::ports::{PortConfig, PortError, PortId, PortMode, PortTable};
use crate::topology::{
    BatchCommitReceipt, PortRole, PortState, RingBatch, Topology, TopologyError, TopologyEvent,
    TopologyReceipt,
};
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BridgeConfig {
    pub learning: LearningPolicy,
    pub capture_capacity: usize,
    pub capture_record_limit: usize,
    pub pad_to_minimum: bool,
}
impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            learning: LearningPolicy::default(),
            capture_capacity: 1024,
            capture_record_limit: 1518,
            pad_to_minimum: true,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForwardReceipt {
    pub tick: u64,
    pub decision_id: u64,
    pub ingress: PortId,
    pub vlan: VlanId,
    pub learn: LearnReceipt,
    pub plan: ForwardPlan,
    pub outputs: Vec<WireEgress>,
    pub ingress_capture: ObserveResult,
    pub egress_captures: Vec<(PortId, ObserveResult)>,
    pub encoded_bytes: usize,
}

#[derive(Clone, Debug)]
pub struct Bridge {
    config: BridgeConfig,
    tick: u64,
    ports: PortTable,
    fdb: ForwardingDatabase,
    topology: Topology,
    capture: Recorder,
    planner: Planner,
    last_receipt: Option<ForwardReceipt>,
}

impl Bridge {
    pub fn new(config: BridgeConfig) -> Result<Self, BridgeError> {
        let fdb = ForwardingDatabase::new(config.learning.clone()).map_err(BridgeError::Fdb)?;
        let capture = Recorder::new(config.capture_capacity, config.capture_record_limit)
            .map_err(BridgeError::Capture)?;
        Ok(Self {
            config,
            tick: 0,
            ports: PortTable::new(),
            fdb,
            topology: Topology::new(),
            capture,
            planner: Planner::new(),
            last_receipt: None,
        })
    }
    pub fn tick(&self) -> u64 {
        self.tick
    }
    pub fn ports(&self) -> &PortTable {
        &self.ports
    }
    pub fn fdb(&self) -> &ForwardingDatabase {
        &self.fdb
    }
    pub fn topology(&self) -> &Topology {
        &self.topology
    }
    pub fn capture(&self) -> &Recorder {
        &self.capture
    }
    pub fn last_receipt(&self) -> Option<&ForwardReceipt> {
        self.last_receipt.as_ref()
    }
    pub fn replace_capture_rules(&mut self, rules: Vec<CaptureRule>) -> Result<(), BridgeError> {
        self.capture
            .replace_rules(rules)
            .map_err(BridgeError::Capture)
    }
    pub fn advance(&mut self, delta: u64) -> AgeReceipt {
        self.tick = self.tick.saturating_add(delta);
        self.fdb.age(self.tick)
    }
    pub fn apply_port(&mut self, config: PortConfig) -> Result<u64, BridgeError> {
        let id = config.id;
        let changed = self
            .ports
            .get(id)
            .is_some_and(|old| old.mode != config.mode || old.admin_up != config.admin_up);
        let generation = self.ports.apply(config).map_err(BridgeError::Port)?;
        self.topology.ensure_forwarding(id);
        if changed {
            self.fdb.invalidate_port(id, true);
        }
        Ok(generation)
    }
    pub fn remove_port(
        &mut self,
        id: PortId,
        expected_revision: u64,
    ) -> Result<PortConfig, BridgeError> {
        if self.topology.pending_batch().is_some() {
            return Err(BridgeError::Topology(
                TopologyError::PortHasPendingBatch(id),
            ));
        }
        let removed = self
            .ports
            .remove(id, expected_revision)
            .map_err(BridgeError::Port)?;
        self.fdb.invalidate_port(id, false);
        // The disabled tombstone is recorded straight into the stable view; no
        // ring batch may be open at this point.
        let epoch = self.topology.stable_epoch().saturating_add(1).max(1);
        self.topology
            .begin_batch(
                epoch,
                "port-removed",
                std::iter::once(id).collect(),
            )
            .map_err(BridgeError::Topology)?;
        self.topology
            .apply_batch_event(TopologyEvent {
                port: id,
                role: PortRole::Disabled,
                state: PortState::Down,
                epoch,
                reason: "port-removed".into(),
            })
            .map_err(BridgeError::Topology)?;
        self.topology
            .commit_batch(epoch)
            .map_err(BridgeError::Topology)?;
        Ok(removed)
    }

    /// Open a ring-state batch. The batch groups every port role change of one
    /// reconvergence wave; the data plane keeps using the previous stable
    /// generation until all members are applied and the batch commits.
    pub fn begin_ring_batch(
        &mut self,
        epoch: u64,
        reason: impl Into<String>,
        members: std::collections::BTreeSet<PortId>,
    ) -> Result<RingBatch, BridgeError> {
        for port in &members {
            if self.ports.get(*port).is_none() {
                return Err(BridgeError::Port(PortError::UnknownPort(*port)));
            }
        }
        self.topology
            .begin_batch(epoch, &reason.into(), members)
            .map_err(BridgeError::Topology)
    }

    /// Apply one port's new role inside the open ring batch. Trial state never
    /// reaches forwarding until `commit_ring_batch` promotes the whole wave.
    pub fn apply_ring_event(
        &mut self,
        event: TopologyEvent,
    ) -> Result<TopologyReceipt, BridgeError> {
        self.topology
            .apply_batch_event(event)
            .map_err(BridgeError::Topology)
    }

    /// Atomically promote a fully applied batch as the new stable generation.
    /// Learning on ports that the new generation blocks is invalidated here,
    /// not while individual roles were landing.
    pub fn commit_ring_batch(&mut self, epoch: u64) -> Result<BatchCommitReceipt, BridgeError> {
        let receipt = self
            .topology
            .commit_batch(epoch)
            .map_err(BridgeError::Topology)?;
        for port in &receipt.newly_blocked {
            self.fdb.invalidate_port(*port, true);
        }
        Ok(receipt)
    }

    /// Abandon an open batch and restore the last stable generation. The batch
    /// epoch is tombstoned so its events cannot be resurrected by redelivery
    /// or a later restart.
    pub fn abort_ring_batch(&mut self, epoch: u64) -> Result<RingBatch, BridgeError> {
        self.topology.abort_batch(epoch).map_err(BridgeError::Topology)
    }

    pub fn process(
        &mut self,
        ingress: PortId,
        bytes: &[u8],
    ) -> Result<ForwardReceipt, BridgeError> {
        self.tick = self.tick.saturating_add(1);
        let decoded = decode(bytes).map_err(BridgeError::Codec)?;
        let ingress_tagged = decoded.tag.is_some();
        let classified = self
            .ports
            .classify_ingress(ingress, decoded)
            .map_err(BridgeError::Port)?;
        if !self.topology.allows_learning(ingress) {
            return Err(BridgeError::LearningBlocked(ingress));
        }
        let learn = self
            .fdb
            .learn(
                classified.vlan,
                classified.frame.source,
                ingress,
                self.tick,
                self.topology.stable_epoch(),
            )
            .map_err(BridgeError::Fdb)?;
        let plan = self
            .planner
            .plan(
                &classified,
                &self.ports,
                &self.fdb,
                &self.topology,
                self.tick,
            )
            .map_err(BridgeError::Forward)?;
        let ingress_capture = self.capture.observe(Observation {
            decision_id: plan.decision_id,
            point: ObservationPoint::Ingress,
            port: ingress,
            vlan: classified.vlan,
            tick: self.tick,
            tagged: ingress_tagged,
            bytes,
        });
        let MaterializedPlan {
            outputs,
            encoded_bytes,
            ..
        } = self
            .planner
            .materialize(
                &plan,
                &classified,
                &self.ports,
                &self.topology,
                &self.fdb,
                self.config.pad_to_minimum,
            )
            .map_err(BridgeError::Forward)?;
        let mut egress_captures = Vec::new();
        for output in &outputs {
            let result = self.capture.observe(Observation {
                decision_id: plan.decision_id,
                point: ObservationPoint::Egress,
                port: output.port,
                vlan: classified.vlan,
                tick: self.tick,
                tagged: output.frame.tag.is_some(),
                bytes: &output.bytes,
            });
            egress_captures.push((output.port, result));
        }
        let receipt = ForwardReceipt {
            tick: self.tick,
            decision_id: plan.decision_id,
            ingress,
            vlan: classified.vlan,
            learn,
            plan,
            outputs,
            ingress_capture,
            egress_captures,
            encoded_bytes,
        };
        self.last_receipt = Some(receipt.clone());
        Ok(receipt)
    }

    pub fn snapshot_v1(&self) -> String {
        let mut out = format!(
            "fiberslice-bridge-v1 tick={} decision={} pad={}\n",
            self.tick,
            self.planner.next_decision_id().saturating_sub(1),
            self.config.pad_to_minimum as u8
        );
        out.push_str("[ports]\n");
        out.push_str(&format!("generation={}\n", self.ports.generation()));
        for (_, p) in self.ports.iter() {
            let isolation = p
                .isolation_group
                .as_deref()
                .map(escape)
                .unwrap_or_else(|| "-".into());
            match &p.mode{PortMode::Access{vlan}=>out.push_str(&format!("port id={} name={} revision={} up={} mode=access vlan={} isolation={} mirror_in={} mirror_out={}\n",p.id,escape(&p.name),p.revision,p.admin_up as u8,vlan,isolation,p.mirror_ingress as u8,p.mirror_egress as u8)),PortMode::Trunk{allowed,native}=>{let allowed=allowed.iter().map(|v|v.to_string()).collect::<Vec<_>>().join(",");let native=native.map(|v|v.to_string()).unwrap_or_else(||"-".into());out.push_str(&format!("port id={} name={} revision={} up={} mode=trunk allowed={} native={} isolation={} mirror_in={} mirror_out={}\n",p.id,escape(&p.name),p.revision,p.admin_up as u8,allowed,native,isolation,p.mirror_ingress as u8,p.mirror_egress as u8));}}
        }
        out.push_str("[fdb]\n");
        out.push_str(&self.fdb.snapshot_v1(self.tick));
        out.push_str("[topology]\n");
        out.push_str(&self.topology.snapshot_v1());
        out.push_str("[capture]\n");
        out.push_str(&self.capture.snapshot_cursor_v1());
        out.push_str("[end]\n");
        out
    }

    pub fn restore_v1(
        config: BridgeConfig,
        snapshot: &str,
        restored_now: u64,
        downtime: u64,
    ) -> Result<Self, BridgeError> {
        let sections = split_sections(snapshot)?;
        let header = sections
            .get("header")
            .ok_or_else(|| BridgeError::InvalidSnapshot("missing header".into()))?;
        let fields = parse_header(header.trim(), "fiberslice-bridge-v1")?;
        let old_tick: num::U64 = num::U64::parse(req(&fields, "tick")?)?;
        let decision: num::U64 = num::U64::parse(req(&fields, "decision")?)?;
        let mut bridge = Self::new(config.clone())?;
        bridge.tick = restored_now.max(old_tick.0.saturating_add(downtime));
        bridge.planner.restore_cursor(decision.0);
        let ports = sections
            .get("ports")
            .ok_or_else(|| BridgeError::InvalidSnapshot("missing ports".into()))?;
        restore_ports(&mut bridge, ports)?;
        let fdb = sections
            .get("fdb")
            .ok_or_else(|| BridgeError::InvalidSnapshot("missing fdb".into()))?;
        bridge.fdb =
            ForwardingDatabase::restore_v1(fdb, bridge.tick, downtime).map_err(BridgeError::Fdb)?;
        let topology = sections
            .get("topology")
            .ok_or_else(|| BridgeError::InvalidSnapshot("missing topology".into()))?;
        bridge.topology = Topology::restore_v1(topology).map_err(BridgeError::Topology)?;
        let capture = sections
            .get("capture")
            .ok_or_else(|| BridgeError::InvalidSnapshot("missing capture".into()))?;
        bridge
            .capture
            .restore_cursor_v1(capture.trim())
            .map_err(BridgeError::Capture)?;
        Ok(bridge)
    }
}

fn restore_ports(bridge: &mut Bridge, value: &str) -> Result<(), BridgeError> {
    for line in value.lines() {
        if line.trim().is_empty() || line.starts_with("generation=") {
            continue;
        }
        let f = parse_header(line, "port")?;
        let id = PortId::new(parse(req(&f, "id")?, "id")?).map_err(BridgeError::Port)?;
        let name = unescape(req(&f, "name")?);
        let revision = parse(req(&f, "revision")?, "revision")?;
        let admin_up = parse_bool(req(&f, "up")?)?;
        let isolation = match req(&f, "isolation")? {
            "-" => None,
            v => Some(unescape(v)),
        };
        let mode = match req(&f, "mode")? {
            "access" => PortMode::access(
                VlanId::new(parse(req(&f, "vlan")?, "vlan")?).map_err(BridgeError::Codec)?,
            ),
            "trunk" => {
                let allowed = req(&f, "allowed")?
                    .split(',')
                    .map(|v| {
                        parse(v, "allowed").and_then(|n| VlanId::new(n).map_err(BridgeError::Codec))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let native = match req(&f, "native")? {
                    "-" => None,
                    v => Some(VlanId::new(parse(v, "native")?).map_err(BridgeError::Codec)?),
                };
                PortMode::trunk(allowed, native).map_err(BridgeError::Port)?
            }
            v => {
                return Err(BridgeError::InvalidSnapshot(format!(
                    "invalid port mode {v}"
                )))
            }
        };
        bridge.apply_port(PortConfig {
            id,
            name,
            revision,
            admin_up,
            mode,
            isolation_group: isolation,
            mirror_ingress: parse_bool(req(&f, "mirror_in")?)?,
            mirror_egress: parse_bool(req(&f, "mirror_out")?)?,
        })?;
    }
    Ok(())
}

fn split_sections(value: &str) -> Result<BTreeMap<String, String>, BridgeError> {
    let mut sections = BTreeMap::new();
    let mut current = "header".to_owned();
    for line in value.lines() {
        if line.starts_with('[') && line.ends_with(']') {
            current = line[1..line.len() - 1].to_owned();
            if current == "end" {
                break;
            }
            continue;
        }
        sections
            .entry(current.clone())
            .or_insert_with(String::new)
            .push_str(line);
        sections.get_mut(&current).unwrap().push('\n');
    }
    if !sections.contains_key("header") {
        return Err(BridgeError::InvalidSnapshot("empty snapshot".into()));
    }
    Ok(sections)
}
fn parse_header(line: &str, prefix: &str) -> Result<BTreeMap<String, String>, BridgeError> {
    let mut w = line.split_whitespace();
    if w.next() != Some(prefix) {
        return Err(BridgeError::InvalidSnapshot(format!("expected {prefix}")));
    }
    let mut f = BTreeMap::new();
    for item in w {
        let (k, v) = item
            .split_once('=')
            .ok_or_else(|| BridgeError::InvalidSnapshot(format!("invalid field {item}")))?;
        f.insert(k.into(), v.into());
    }
    Ok(f)
}
fn req<'a>(f: &'a BTreeMap<String, String>, k: &str) -> Result<&'a str, BridgeError> {
    f.get(k)
        .map(String::as_str)
        .ok_or_else(|| BridgeError::InvalidSnapshot(format!("missing {k}")))
}
fn parse<T: std::str::FromStr>(v: &str, k: &str) -> Result<T, BridgeError> {
    v.parse()
        .map_err(|_| BridgeError::InvalidSnapshot(format!("invalid {k}")))
}
fn parse_bool(v: &str) -> Result<bool, BridgeError> {
    match v {
        "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(BridgeError::InvalidSnapshot(format!("invalid bool {v}"))),
    }
}
fn escape(v: &str) -> String {
    v.replace('%', "%25").replace(' ', "%20")
}
fn unescape(v: &str) -> String {
    v.replace("%20", " ").replace("%25", "%")
}
mod num {
    use super::BridgeError;
    pub struct U64(pub u64);
    impl U64 {
        pub fn parse(v: &str) -> Result<Self, BridgeError> {
            v.parse()
                .map(Self)
                .map_err(|_| BridgeError::InvalidSnapshot(format!("invalid integer {v}")))
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BridgeError {
    Codec(CodecError),
    Port(PortError),
    Fdb(FdbError),
    Topology(TopologyError),
    Forward(ForwardError),
    Capture(CaptureError),
    LearningBlocked(PortId),
    InvalidSnapshot(String),
    Scenario(String),
    Io(String),
}
impl Display for BridgeError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Codec(e) => e.fmt(f),
            Self::Port(e) => e.fmt(f),
            Self::Fdb(e) => e.fmt(f),
            Self::Topology(e) => e.fmt(f),
            Self::Forward(e) => e.fmt(f),
            Self::Capture(e) => e.fmt(f),
            Self::LearningBlocked(p) => write!(f, "learning is blocked on ingress port {p}"),
            Self::InvalidSnapshot(m) => write!(f, "invalid bridge v1 snapshot: {m}"),
            Self::Scenario(m) => write!(f, "scenario failed: {m}"),
            Self::Io(m) => write!(f, "I/O failed: {m}"),
        }
    }
}
impl Error for BridgeError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::{CaptureRule, PointFilter};
    use crate::codec::{EthernetFrame, MacAddr, VlanTag};
    fn p(v: u16) -> PortId {
        PortId::new(v).unwrap()
    }
    fn v(v: u16) -> VlanId {
        VlanId::new(v).unwrap()
    }
    fn mac(x: u8) -> MacAddr {
        MacAddr::new([2, 0, 0, 0, 0, x])
    }
    fn bridge() -> Bridge {
        let mut b = Bridge::new(BridgeConfig::default()).unwrap();
        b.apply_port(PortConfig::access(p(1), "a", v(10))).unwrap();
        b.apply_port(PortConfig::access(p(2), "b", v(10))).unwrap();
        b.apply_port(PortConfig::trunk(p(3), "t", [v(10), v(20)], None).unwrap())
            .unwrap();
        b
    }
    #[test]
    fn access_frame_is_tagged_only_on_trunk() {
        let mut b = bridge();
        let bytes = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![1])
            .unwrap()
            .encode(false)
            .unwrap();
        let r = b.process(p(1), &bytes).unwrap();
        assert_eq!(r.outputs.len(), 2);
        assert!(r
            .outputs
            .iter()
            .find(|o| o.port == p(2))
            .unwrap()
            .frame
            .tag
            .is_none());
        assert_eq!(
            r.outputs
                .iter()
                .find(|o| o.port == p(3))
                .unwrap()
                .frame
                .tag
                .unwrap()
                .vid,
            10
        );
    }
    #[test]
    fn trunk_frame_reaches_access_without_tag() {
        let mut b = bridge();
        let bytes = EthernetFrame::new(
            mac(2),
            mac(9),
            Some(VlanTag::new(0, false, 10).unwrap()),
            0x800,
            vec![1],
        )
        .unwrap()
        .encode(false)
        .unwrap();
        b.fdb.learn(v(10), mac(2), p(2), 1, 0).unwrap();
        let r = b.process(p(3), &bytes).unwrap();
        assert_eq!(r.outputs.len(), 1);
        assert!(r.outputs[0].frame.tag.is_none());
    }
    #[test]
    fn capture_capacity_does_not_fail_forwarding() {
        let mut b = Bridge::new(BridgeConfig {
            capture_capacity: 1,
            ..BridgeConfig::default()
        })
        .unwrap();
        b.apply_port(PortConfig::access(p(1), "a", v(10))).unwrap();
        b.apply_port(PortConfig::access(p(2), "b", v(10))).unwrap();
        b.replace_capture_rules(vec![CaptureRule {
            id: 1,
            enabled: true,
            point: PointFilter::Both,
            port: None,
            vlan: None,
            sample_every: 1,
        }])
        .unwrap();
        let bytes = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![1])
            .unwrap()
            .encode(false)
            .unwrap();
        let r = b.process(p(1), &bytes).unwrap();
        assert_eq!(r.outputs.len(), 1);
        assert!(b.capture.stats().dropped_capacity >= 1);
    }
    #[test]
    fn snapshot_round_trip_preserves_forwarding_state() {
        let mut b = bridge();
        let bytes = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![1])
            .unwrap()
            .encode(false)
            .unwrap();
        b.process(p(1), &bytes).unwrap();
        let snapshot = b.snapshot_v1();
        let restored = Bridge::restore_v1(BridgeConfig::default(), &snapshot, 100, 5).unwrap();
        assert_eq!(restored.ports().len(), 3);
        assert_eq!(restored.fdb().len(), 1);
    }

    #[test]
    fn learning_is_invalidated_only_when_batch_commits() {
        use crate::topology::{PortRole, PortState, TopologyEvent};
        let mut b = bridge();
        let learn = EthernetFrame::new(MacAddr::BROADCAST, mac(2), None, 0x800, vec![1])
            .unwrap()
            .encode(false)
            .unwrap();
        b.process(p(2), &learn).unwrap();
        assert_eq!(b.fdb().len(), 1);
        b.begin_ring_batch(1, "wave", std::collections::BTreeSet::from([p(2)]))
            .unwrap();
        b.apply_ring_event(TopologyEvent {
            port: p(2),
            role: PortRole::Alternate,
            state: PortState::Blocking,
            epoch: 1,
            reason: "wave".into(),
        })
        .unwrap();
        // Trial state must not touch learning yet.
        assert_eq!(b.fdb().len(), 1);
        b.abort_ring_batch(1).unwrap();
        assert_eq!(b.fdb().len(), 1, "abort never invalidates learning");
        // A fresh, complete wave invalidates on commit.
        b.begin_ring_batch(2, "wave", std::collections::BTreeSet::from([p(2)]))
            .unwrap();
        b.apply_ring_event(TopologyEvent {
            port: p(2),
            role: PortRole::Alternate,
            state: PortState::Blocking,
            epoch: 2,
            reason: "wave".into(),
        })
        .unwrap();
        b.commit_ring_batch(2).unwrap();
        assert_eq!(b.fdb().len(), 0, "newly blocked port loses dynamic learning");
    }

    #[test]
    fn snapshot_carries_pending_batch_and_aborted_epochs() {
        use crate::topology::{PortRole, PortState, TopologyEvent};
        let mut b = bridge();
        b.begin_ring_batch(1, "first", std::collections::BTreeSet::from([p(2)]))
            .unwrap();
        b.apply_ring_event(TopologyEvent {
            port: p(2),
            role: PortRole::Alternate,
            state: PortState::Blocking,
            epoch: 1,
            reason: "first".into(),
        })
        .unwrap();
        b.abort_ring_batch(1).unwrap();
        b.begin_ring_batch(2, "second", std::collections::BTreeSet::from([p(2), p(3)]))
            .unwrap();
        b.apply_ring_event(TopologyEvent {
            port: p(2),
            role: PortRole::Alternate,
            state: PortState::Blocking,
            epoch: 2,
            reason: "second".into(),
        })
        .unwrap();
        let snapshot = b.snapshot_v1();
        assert!(snapshot.contains("aborted=1"));
        assert!(snapshot.contains("batch epoch=2"));
        let restored = Bridge::restore_v1(BridgeConfig::default(), &snapshot, 10, 0).unwrap();
        assert!(restored.topology().is_aborted_epoch(1));
        let batch = restored.topology().pending_batch().expect("pending restored");
        assert_eq!(batch.epoch, 2);
        assert_eq!(batch.applied.len(), 1);
        assert!(restored.topology().allows_forward(p(2)));
    }

    #[test]
    fn cannot_remove_port_while_batch_is_open() {
        let mut b = bridge();
        b.begin_ring_batch(1, "wave", std::collections::BTreeSet::from([p(2)]))
            .unwrap();
        let revision = b.ports().get(p(2)).unwrap().revision;
        assert!(matches!(
            b.remove_port(p(2), revision),
            Err(BridgeError::Topology(_))
        ));
    }
}
