mod loopback;
mod scenario;
mod workload;

pub use loopback::{deliver_over_loopback, LoopbackDelivery};
pub use scenario::{run_scenario, ScenarioEvent, ScenarioReport};
pub use workload::{run_workload, WorkloadConfig, WorkloadReport};

use crate::capture::{
    CaptureError, CaptureRule, Observation, ObservationPoint, ObserveResult, Recorder,
};
use crate::codec::{decode, CodecError, MacAddr, VlanId};
use crate::fdb::{AgeReceipt, FdbError, ForwardingDatabase, LearnReceipt, LearningPolicy};
use crate::forward::{ForwardError, ForwardPlan, MaterializedPlan, Planner, WireEgress};
use crate::mcast::{
    McastError, McastKey, MembershipPolicy, MembershipReceipt, MulticastAgeReceipt,
    MulticastDecision, MulticastRegistry,
};
use crate::ports::{PortConfig, PortError, PortId, PortMode, PortTable};
use crate::topology::{
    PortRole, PortState, Topology, TopologyError, TopologyEvent, TopologyReceipt,
};
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BridgeConfig {
    pub learning: LearningPolicy,
    pub membership: MembershipPolicy,
    pub capture_capacity: usize,
    pub capture_record_limit: usize,
    pub pad_to_minimum: bool,
}
impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            learning: LearningPolicy::default(),
            membership: MembershipPolicy::default(),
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
    /// Multicast membership receipt: used members and per-member filter reasons.
    /// `None` for non-multicast destinations.
    pub multicast: Option<MulticastDecision>,
}

#[derive(Clone, Debug)]
pub struct Bridge {
    config: BridgeConfig,
    tick: u64,
    ports: PortTable,
    fdb: ForwardingDatabase,
    mcast: MulticastRegistry,
    topology: Topology,
    capture: Recorder,
    planner: Planner,
    last_receipt: Option<ForwardReceipt>,
    last_mcast_age: Option<MulticastAgeReceipt>,
}

impl Bridge {
    pub fn new(config: BridgeConfig) -> Result<Self, BridgeError> {
        let fdb = ForwardingDatabase::new(config.learning.clone()).map_err(BridgeError::Fdb)?;
        let mcast =
            MulticastRegistry::new(config.membership.clone()).map_err(BridgeError::Mcast)?;
        let capture = Recorder::new(config.capture_capacity, config.capture_record_limit)
            .map_err(BridgeError::Capture)?;
        Ok(Self {
            config,
            tick: 0,
            ports: PortTable::new(),
            fdb,
            mcast,
            topology: Topology::new(),
            capture,
            planner: Planner::new(),
            last_receipt: None,
            last_mcast_age: None,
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
    /// The multicast membership authority (read-only view).
    pub fn mcast(&self) -> &MulticastRegistry {
        &self.mcast
    }
    /// Mutable multicast authority for explicit-tick registration/aging.
    pub fn mcast_mut(&mut self) -> &mut MulticastRegistry {
        &mut self.mcast
    }
    /// Alias for [`Bridge::mcast`] using the full "multicast" vocabulary.
    pub fn multicast(&self) -> &MulticastRegistry {
        &self.mcast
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
    pub fn last_mcast_age(&self) -> Option<&MulticastAgeReceipt> {
        self.last_mcast_age.as_ref()
    }
    pub fn replace_capture_rules(&mut self, rules: Vec<CaptureRule>) -> Result<(), BridgeError> {
        self.capture
            .replace_rules(rules)
            .map_err(BridgeError::Capture)
    }
    pub fn advance(&mut self, delta: u64) -> AgeReceipt {
        self.tick = self.tick.saturating_add(delta);
        let fdb_receipt = self.fdb.age(self.tick);
        let mcast_receipt = self.mcast.age(self.tick);
        self.last_mcast_age = Some(mcast_receipt);
        fdb_receipt
    }
    /// Age multicast memberships at the current bridge tick without moving
    /// the clock.
    pub fn age_multicast(&mut self) -> MulticastAgeReceipt {
        let receipt = self.mcast.age(self.tick);
        self.last_mcast_age = Some(receipt.clone());
        receipt
    }

    // --- Multicast membership registration ---------------------------------
    //
    // Registration is a control-plane operation stamped with the bridge
    // clock. The registry stays independent of the live port/topology state;
    // the planner applies domain and forwarding-state filters per frame and
    // reports them in the receipt. Structural port changes evict eagerly.

    /// Register (or renew) a finite-lifetime membership of `port` in the
    /// multicast group `group` inside bridge domain `vlan`. The TTL is in
    /// ticks; renewal extends the deadline and bumps the generation so the
    /// previous deadline token cannot remove the renewed record.
    pub fn register_multicast(
        &mut self,
        vlan: VlanId,
        group: MacAddr,
        port: PortId,
        ttl_ticks: u64,
    ) -> Result<MembershipReceipt, BridgeError> {
        self.mcast
            .register(vlan, group, port, ttl_ticks, self.tick)
            .map_err(BridgeError::Mcast)
    }
    /// Register at an explicit tick (deterministic tests and recovery flows).
    pub fn register_multicast_at(
        &mut self,
        vlan: VlanId,
        group: MacAddr,
        port: PortId,
        ttl_ticks: u64,
        now: u64,
    ) -> Result<MembershipReceipt, BridgeError> {
        self.mcast
            .register(vlan, group, port, ttl_ticks, now)
            .map_err(BridgeError::Mcast)
    }
    /// Renew an existing membership; semantics are identical to
    /// [`Bridge::register_multicast`] (upsert with a fresh deadline).
    pub fn renew_multicast(
        &mut self,
        vlan: VlanId,
        group: MacAddr,
        port: PortId,
        ttl_ticks: u64,
    ) -> Result<MembershipReceipt, BridgeError> {
        self.register_multicast(vlan, group, port, ttl_ticks)
    }
    /// Remove one membership immediately. Returns `true` if it existed.
    pub fn leave_multicast(&mut self, vlan: VlanId, group: MacAddr, port: PortId) -> bool {
        self.mcast.leave(McastKey::new(vlan, group), port)
    }
    /// Remove every member of a multicast group in a domain.
    pub fn leave_multicast_group(&mut self, vlan: VlanId, group: MacAddr) -> Vec<PortId> {
        self.mcast.leave_group(McastKey::new(vlan, group))
    }

    // Vocabulary aliases for callers that prefer join/register_mcast names.
    /// Alias for [`Bridge::register_multicast`].
    pub fn join_multicast(
        &mut self,
        vlan: VlanId,
        group: MacAddr,
        port: PortId,
        ttl_ticks: u64,
    ) -> Result<MembershipReceipt, BridgeError> {
        self.register_multicast(vlan, group, port, ttl_ticks)
    }
    /// Alias for [`Bridge::register_multicast`] using the `mcast` short name.
    pub fn register_mcast(
        &mut self,
        vlan: VlanId,
        group: MacAddr,
        port: PortId,
        ttl_ticks: u64,
    ) -> Result<MembershipReceipt, BridgeError> {
        self.register_multicast(vlan, group, port, ttl_ticks)
    }
    /// Alias for [`Bridge::renew_multicast`].
    pub fn renew_mcast(
        &mut self,
        vlan: VlanId,
        group: MacAddr,
        port: PortId,
        ttl_ticks: u64,
    ) -> Result<MembershipReceipt, BridgeError> {
        self.renew_multicast(vlan, group, port, ttl_ticks)
    }
    /// Alias for [`Bridge::leave_multicast`].
    pub fn unregister_multicast(&mut self, vlan: VlanId, group: MacAddr, port: PortId) -> bool {
        self.leave_multicast(vlan, group, port)
    }
    /// Alias for [`Bridge::leave_multicast`] using the `mcast` short name.
    pub fn leave_mcast(&mut self, vlan: VlanId, group: MacAddr, port: PortId) -> bool {
        self.leave_multicast(vlan, group, port)
    }
    /// Alias for [`Bridge::register_multicast`] with the "add member" vocabulary.
    pub fn add_multicast_member(
        &mut self,
        vlan: VlanId,
        group: MacAddr,
        port: PortId,
        ttl_ticks: u64,
    ) -> Result<MembershipReceipt, BridgeError> {
        self.register_multicast(vlan, group, port, ttl_ticks)
    }
    /// Alias for [`Bridge::register_multicast`] with the short `mcast` name.
    pub fn add_mcast_member(
        &mut self,
        vlan: VlanId,
        group: MacAddr,
        port: PortId,
        ttl_ticks: u64,
    ) -> Result<MembershipReceipt, BridgeError> {
        self.register_multicast(vlan, group, port, ttl_ticks)
    }
    /// Alias for [`Bridge::leave_multicast`] with the "remove member" vocabulary.
    pub fn remove_multicast_member(&mut self, vlan: VlanId, group: MacAddr, port: PortId) -> bool {
        self.leave_multicast(vlan, group, port)
    }
    /// Alias for [`Bridge::leave_multicast`] with the short `mcast` name.
    pub fn remove_mcast_member(&mut self, vlan: VlanId, group: MacAddr, port: PortId) -> bool {
        self.leave_multicast(vlan, group, port)
    }

    pub fn apply_port(&mut self, config: PortConfig) -> Result<u64, BridgeError> {
        let id = config.id;
        let old = self.ports.get(id).cloned();
        let changed = old
            .as_ref()
            .is_some_and(|old| old.mode != config.mode || old.admin_up != config.admin_up);
        // Domains carried by the new profile; memberships in any other domain
        // of this port are evicted immediately after the table update.
        let kept_vlans: std::collections::BTreeSet<VlanId> = match &config.mode {
            PortMode::Access { vlan } => std::collections::BTreeSet::from([*vlan]),
            PortMode::Trunk { allowed, .. } => allowed.iter().copied().collect(),
        };
        let generation = self.ports.apply(config).map_err(BridgeError::Port)?;
        self.topology.ensure_forwarding(id);
        if changed {
            self.fdb.invalidate_port(id, true);
        }
        self.mcast.prune_port_vlans(id, &kept_vlans);
        Ok(generation)
    }
    pub fn remove_port(
        &mut self,
        id: PortId,
        expected_revision: u64,
    ) -> Result<PortConfig, BridgeError> {
        let removed = self
            .ports
            .remove(id, expected_revision)
            .map_err(BridgeError::Port)?;
        self.fdb.invalidate_port(id, false);
        // Port withdrawal removes every multicast membership anchored at it.
        self.mcast.remove_port(id);
        let epoch = self.topology.applied_epoch().saturating_add(1).max(1);
        let _ = self.topology.apply(TopologyEvent {
            port: id,
            role: PortRole::Disabled,
            state: PortState::Down,
            epoch,
            reason: "port-removed".into(),
        });
        Ok(removed)
    }
    pub fn apply_topology(&mut self, event: TopologyEvent) -> Result<TopologyReceipt, BridgeError> {
        let port = event.port;
        let will_block = event.state != PortState::Forwarding
            || !matches!(event.role, PortRole::Root | PortRole::Designated);
        let receipt = self.topology.apply(event).map_err(BridgeError::Topology)?;
        if will_block {
            self.fdb.invalidate_port(port, true);
        }
        Ok(receipt)
    }
    pub fn mark_topology_stable(&mut self, epoch: u64) -> Result<u64, BridgeError> {
        self.topology
            .mark_stable(epoch)
            .map_err(BridgeError::Topology)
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
                self.topology.applied_epoch(),
            )
            .map_err(BridgeError::Fdb)?;
        let plan = self
            .planner
            .plan(
                &classified,
                &self.ports,
                &self.fdb,
                &self.mcast,
                &self.topology,
                self.tick,
            )
            .map_err(BridgeError::Forward)?;
        let multicast_report = plan.multicast.clone();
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
                &self.mcast,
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
            multicast: multicast_report,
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
        out.push_str("[mcast]\n");
        out.push_str(&self.mcast.snapshot_v1(self.tick));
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
        if let Some(mcast_section) = sections.get("mcast") {
            bridge.mcast = MulticastRegistry::restore_v1(mcast_section, bridge.tick, downtime)
                .map_err(BridgeError::Mcast)?;
        }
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
    Mcast(McastError),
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
            Self::Mcast(e) => e.fmt(f),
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
}
