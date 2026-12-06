use crate::codec::{EthernetFrame, MacAddr, VlanId};
use crate::fdb::{ForwardingDatabase, LookupDisposition};
use crate::mcast::{
    McastFilterReason, McastKey, MemberDisposition, MulticastDecision, MulticastMode,
    MulticastRegistry,
};
use crate::ports::{ClassifiedFrame, PortError, PortId, PortTable};
use crate::topology::Topology;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DestinationClass {
    Broadcast,
    Multicast,
    KnownUnicast,
    UnknownUnicast,
    SuppressedUnicast,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExclusionReason {
    IngressPort,
    AdminDown,
    WrongVlan,
    TopologyBlocked,
    Isolation,
    LearnedElsewhere,
    /// Multicast is restricted to registered members and this port is not one.
    NotMulticastMember,
}

impl From<ExclusionReason> for McastFilterReason {
    fn from(reason: ExclusionReason) -> Self {
        match reason {
            ExclusionReason::IngressPort => Self::IngressPort,
            ExclusionReason::AdminDown => Self::AdminDown,
            ExclusionReason::WrongVlan => Self::WrongDomain,
            ExclusionReason::TopologyBlocked => Self::TopologyBlocked,
            ExclusionReason::Isolation => Self::Isolation,
            // An active member can never hit the membership/unicast targets;
            // these conversions are defensive only.
            ExclusionReason::LearnedElsewhere | ExclusionReason::NotMulticastMember => {
                Self::NotEligible
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateDecision {
    pub port: PortId,
    pub accepted: bool,
    pub reason: Option<ExclusionReason>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForwardPlan {
    pub decision_id: u64,
    pub ingress: PortId,
    pub vlan: VlanId,
    pub destination: MacAddr,
    pub class: DestinationClass,
    pub egress: Vec<PortId>,
    pub candidates: Vec<CandidateDecision>,
    pub port_generation: u64,
    pub topology_generation: u64,
    pub topology_epoch: u64,
    pub fdb_revision: u64,
    pub mcast_revision: u64,
    pub learned_port: Option<PortId>,
    /// Present for every multicast destination: the registered-member receipt
    /// (or the explicit unknown-group flood decision).
    pub multicast: Option<MulticastDecision>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireEgress {
    pub port: PortId,
    pub port_revision: u64,
    pub bytes: Vec<u8>,
    pub frame: EthernetFrame,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaterializedPlan {
    pub plan: ForwardPlan,
    pub outputs: Vec<WireEgress>,
    pub encoded_bytes: usize,
}

#[derive(Clone, Debug, Default)]
pub struct Planner {
    next_decision_id: u64,
}

impl Planner {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn next_decision_id(&self) -> u64 {
        self.next_decision_id.saturating_add(1)
    }
    pub fn restore_cursor(&mut self, cursor: u64) {
        self.next_decision_id = cursor;
    }

    pub fn plan(
        &mut self,
        classified: &ClassifiedFrame,
        ports: &PortTable,
        fdb: &ForwardingDatabase,
        mcast: &MulticastRegistry,
        topology: &Topology,
        now: u64,
    ) -> Result<ForwardPlan, ForwardError> {
        if classified.table_generation != ports.generation() {
            return Err(ForwardError::IngressGenerationChanged {
                classified: classified.table_generation,
                current: ports.generation(),
            });
        }
        if !topology.allows_forward(classified.ingress_port) {
            return Err(ForwardError::IngressBlocked(classified.ingress_port));
        }
        self.next_decision_id = self
            .next_decision_id
            .checked_add(1)
            .ok_or(ForwardError::DecisionIdExhausted)?;
        let destination = classified.frame.destination;
        let (class, learned_port) = if destination.is_broadcast() {
            (DestinationClass::Broadcast, None)
        } else if destination.is_multicast() {
            (DestinationClass::Multicast, None)
        } else {
            match fdb.lookup(classified.vlan, destination, now) {
                LookupDisposition::Hit(entry) => (DestinationClass::KnownUnicast, Some(entry.port)),
                LookupDisposition::Missing | LookupDisposition::Expired(_) => {
                    (DestinationClass::UnknownUnicast, None)
                }
                LookupDisposition::HeldDown(_) => (DestinationClass::SuppressedUnicast, None),
            }
        };
        let target_only = if class == DestinationClass::KnownUnicast {
            learned_port
        } else {
            None
        };
        // Multicast membership is consulted only for multicast destinations.
        // A group with no live registration keeps the historical flood path;
        // broadcast and unicast classes never consult the registry.
        let mcast_key = McastKey::new(classified.vlan, destination);
        let active_members = if class == DestinationClass::Multicast {
            mcast
                .active_members(mcast_key, now)
                .into_iter()
                .cloned()
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let mcast_mode = if active_members.is_empty() {
            MulticastMode::FloodUnknown
        } else {
            MulticastMode::Restricted
        };
        let member_ports: BTreeSet<PortId> =
            active_members.iter().map(|member| member.port).collect();
        let member_restriction = if mcast_mode == MulticastMode::Restricted {
            Some(&member_ports)
        } else {
            None
        };
        let mut candidates = Vec::new();
        let mut egress = Vec::new();
        for (id, config) in ports.iter() {
            let reason = port_exclusion(
                classified.ingress_port,
                *id,
                config,
                classified.vlan,
                ports,
                topology,
                target_only,
                member_restriction,
            )?;
            let accepted = reason.is_none();
            if accepted {
                egress.push(*id);
            }
            candidates.push(CandidateDecision {
                port: *id,
                accepted,
                reason,
            });
        }
        egress.sort();
        let multicast = if class == DestinationClass::Multicast {
            let mut member_reports = Vec::with_capacity(active_members.len());
            for member in &active_members {
                let disposition = match ports.get(member.port) {
                    Some(config) => {
                        // Evaluate the same live filters as the candidate loop,
                        // without the membership constraint: the record itself
                        // proves membership.
                        let reason = port_exclusion(
                            classified.ingress_port,
                            member.port,
                            config,
                            classified.vlan,
                            ports,
                            topology,
                            None,
                            None,
                        )?
                        .map(McastFilterReason::from);
                        match reason {
                            None => MemberDisposition::delivered(
                                member.port,
                                member.generation,
                                member.expires_at,
                            ),
                            Some(reason) => MemberDisposition::filtered(
                                member.port,
                                member.generation,
                                member.expires_at,
                                reason,
                            ),
                        }
                    }
                    None => MemberDisposition::filtered(
                        member.port,
                        member.generation,
                        member.expires_at,
                        McastFilterReason::PortAbsent,
                    ),
                };
                member_reports.push(disposition);
            }
            member_reports.sort_by_key(|member| member.port);
            Some(MulticastDecision {
                vlan: classified.vlan,
                group: destination,
                mode: mcast_mode,
                revision: mcast.revision(),
                members: member_reports,
            })
        } else {
            None
        };
        Ok(ForwardPlan {
            decision_id: self.next_decision_id,
            ingress: classified.ingress_port,
            vlan: classified.vlan,
            destination,
            class,
            egress,
            candidates,
            port_generation: ports.generation(),
            topology_generation: topology.generation(),
            topology_epoch: topology.applied_epoch(),
            fdb_revision: fdb.revision(),
            mcast_revision: mcast.revision(),
            learned_port,
            multicast,
        })
    }

    pub fn validate(
        &self,
        plan: &ForwardPlan,
        ports: &PortTable,
        topology: &Topology,
        fdb: &ForwardingDatabase,
        mcast: &MulticastRegistry,
    ) -> Result<(), ForwardError> {
        if plan.port_generation != ports.generation() {
            return Err(ForwardError::PortGenerationChanged {
                planned: plan.port_generation,
                current: ports.generation(),
            });
        }
        if plan.topology_generation != topology.generation() {
            return Err(ForwardError::TopologyGenerationChanged {
                planned: plan.topology_generation,
                current: topology.generation(),
            });
        }
        if plan.fdb_revision != fdb.revision() {
            return Err(ForwardError::FdbRevisionChanged {
                planned: plan.fdb_revision,
                current: fdb.revision(),
            });
        }
        if plan.mcast_revision != mcast.revision() {
            return Err(ForwardError::McastRevisionChanged {
                planned: plan.mcast_revision,
                current: mcast.revision(),
            });
        }
        if !topology.allows_forward(plan.ingress) {
            return Err(ForwardError::IngressBlocked(plan.ingress));
        }
        for port in &plan.egress {
            if !topology.allows_forward(*port) {
                return Err(ForwardError::EgressBlocked(*port));
            }
        }
        Ok(())
    }

    pub fn materialize(
        &self,
        plan: &ForwardPlan,
        classified: &ClassifiedFrame,
        ports: &PortTable,
        topology: &Topology,
        fdb: &ForwardingDatabase,
        mcast: &MulticastRegistry,
        pad_to_minimum: bool,
    ) -> Result<MaterializedPlan, ForwardError> {
        self.validate(plan, ports, topology, fdb, mcast)?;
        let mut outputs = Vec::with_capacity(plan.egress.len());
        let mut encoded_bytes = 0usize;
        for id in &plan.egress {
            let e = ports
                .encode_egress(classified, *id, plan.port_generation)
                .map_err(ForwardError::Port)?;
            let bytes = e
                .frame
                .encode(pad_to_minimum)
                .map_err(|e| ForwardError::Codec(e.to_string()))?;
            encoded_bytes = encoded_bytes.saturating_add(bytes.len());
            outputs.push(WireEgress {
                port: *id,
                port_revision: e.port_revision,
                bytes,
                frame: e.frame,
            });
        }
        Ok(MaterializedPlan {
            plan: plan.clone(),
            outputs,
            encoded_bytes,
        })
    }
}

/// Evaluate the ordered egress filters for one candidate port.
///
/// The order mirrors the historical planner chain so existing decisions are
/// unchanged: ingress self, administrative state, VLAN domain, topology
/// forwarding state, isolation, then the class-specific target constraints
/// (learned unicast target or registered-multicast membership).
fn port_exclusion(
    ingress: PortId,
    id: PortId,
    config: &crate::ports::PortConfig,
    vlan: VlanId,
    ports: &PortTable,
    topology: &Topology,
    unicast_target: Option<PortId>,
    member_restriction: Option<&BTreeSet<PortId>>,
) -> Result<Option<ExclusionReason>, ForwardError> {
    if id == ingress {
        return Ok(Some(ExclusionReason::IngressPort));
    }
    if !config.admin_up {
        return Ok(Some(ExclusionReason::AdminDown));
    }
    if !config.mode.carries(vlan) {
        return Ok(Some(ExclusionReason::WrongVlan));
    }
    if !topology.allows_forward(id) {
        return Ok(Some(ExclusionReason::TopologyBlocked));
    }
    if !ports
        .may_communicate(ingress, id)
        .map_err(ForwardError::Port)?
    {
        return Ok(Some(ExclusionReason::Isolation));
    }
    if let Some(target) = unicast_target {
        if target != id {
            return Ok(Some(ExclusionReason::LearnedElsewhere));
        }
    }
    if let Some(members) = member_restriction {
        if !members.contains(&id) {
            return Ok(Some(ExclusionReason::NotMulticastMember));
        }
    }
    Ok(None)
}

pub fn reference_egress(
    classified: &ClassifiedFrame,
    ports: &PortTable,
    fdb: &ForwardingDatabase,
    topology: &Topology,
    now: u64,
) -> Result<BTreeSet<PortId>, ForwardError> {
    let learned = if classified.frame.destination.is_unicast() {
        match fdb.lookup(classified.vlan, classified.frame.destination, now) {
            LookupDisposition::Hit(entry) => Some(entry.port),
            _ => None,
        }
    } else {
        None
    };
    let mut out = BTreeSet::new();
    for (id, config) in ports.iter() {
        if *id == classified.ingress_port
            || !config.admin_up
            || !config.mode.carries(classified.vlan)
            || !topology.allows_forward(*id)
            || !ports
                .may_communicate(classified.ingress_port, *id)
                .map_err(ForwardError::Port)?
        {
            continue;
        }
        if learned.map_or(true, |port| port == *id) {
            out.insert(*id);
        }
    }
    Ok(out)
}

/// Independent linear reference for multicast egress: restrict to live
/// registered members when the group has any, otherwise apply the ordinary
/// flood filters. Used by the workload parity check against the planner.
pub fn reference_multicast_egress(
    classified: &ClassifiedFrame,
    ports: &PortTable,
    mcast: &MulticastRegistry,
    topology: &Topology,
    now: u64,
) -> Result<BTreeSet<PortId>, ForwardError> {
    let key = McastKey::new(classified.vlan, classified.frame.destination);
    let members = mcast.active_member_ports(key, now);
    let restricted = !members.is_empty();
    let mut out = BTreeSet::new();
    for (id, config) in ports.iter() {
        if *id == classified.ingress_port
            || !config.admin_up
            || !config.mode.carries(classified.vlan)
            || !topology.allows_forward(*id)
            || !ports
                .may_communicate(classified.ingress_port, *id)
                .map_err(ForwardError::Port)?
        {
            continue;
        }
        if restricted && !members.contains(id) {
            continue;
        }
        out.insert(*id);
    }
    Ok(out)
}

pub fn exclusion_counts(plan: &ForwardPlan) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for c in &plan.candidates {
        let name = match c.reason {
            None => "accepted",
            Some(ExclusionReason::IngressPort) => "ingress",
            Some(ExclusionReason::AdminDown) => "down",
            Some(ExclusionReason::WrongVlan) => "wrong-vlan",
            Some(ExclusionReason::TopologyBlocked) => "blocked",
            Some(ExclusionReason::Isolation) => "isolated",
            Some(ExclusionReason::LearnedElsewhere) => "other-unicast",
            Some(ExclusionReason::NotMulticastMember) => "not-multicast-member",
        };
        *counts.entry(name.into()).or_insert(0) += 1;
    }
    counts
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ForwardError {
    DecisionIdExhausted,
    IngressBlocked(PortId),
    EgressBlocked(PortId),
    IngressGenerationChanged { classified: u64, current: u64 },
    PortGenerationChanged { planned: u64, current: u64 },
    TopologyGenerationChanged { planned: u64, current: u64 },
    FdbRevisionChanged { planned: u64, current: u64 },
    McastRevisionChanged { planned: u64, current: u64 },
    Port(PortError),
    Codec(String),
}
impl Display for ForwardError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DecisionIdExhausted => write!(f, "decision identifier exhausted"),
            Self::IngressBlocked(p) => write!(f, "ingress port {p} is blocked by topology"),
            Self::EgressBlocked(p) => write!(f, "egress port {p} became blocked"),
            Self::IngressGenerationChanged {
                classified,
                current,
            } => write!(
                f,
                "classified port generation {classified} differs from current {current}"
            ),
            Self::PortGenerationChanged { planned, current } => {
                write!(f, "port generation changed from {planned} to {current}")
            }
            Self::TopologyGenerationChanged { planned, current } => {
                write!(f, "topology generation changed from {planned} to {current}")
            }
            Self::FdbRevisionChanged { planned, current } => {
                write!(f, "FDB revision changed from {planned} to {current}")
            }
            Self::McastRevisionChanged { planned, current } => {
                write!(
                    f,
                    "multicast registry revision changed from {planned} to {current}"
                )
            }
            Self::Port(e) => e.fmt(f),
            Self::Codec(e) => write!(f, "frame encoding failed: {e}"),
        }
    }
}
impl Error for ForwardError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{EthernetFrame, VlanId};
    use crate::fdb::LearningPolicy;
    use crate::mcast::MembershipPolicy;
    use crate::ports::{PortConfig, PortId};
    fn v(x: u16) -> VlanId {
        VlanId::new(x).unwrap()
    }
    fn p(x: u16) -> PortId {
        PortId::new(x).unwrap()
    }
    fn mac(x: u8) -> MacAddr {
        MacAddr::new([2, 0, 0, 0, 0, x])
    }
    fn mcast() -> MulticastRegistry {
        MulticastRegistry::new(MembershipPolicy::default()).unwrap()
    }
    fn setup() -> (PortTable, Topology, ForwardingDatabase) {
        let mut ports = PortTable::new();
        for id in 1..=3 {
            ports
                .apply(PortConfig::access(p(id), format!("p{id}"), v(10)))
                .unwrap();
        }
        let mut topology = Topology::new();
        for id in 1..=3 {
            topology.ensure_forwarding(p(id));
        }
        let fdb = ForwardingDatabase::new(LearningPolicy::default()).unwrap();
        (ports, topology, fdb)
    }
    #[test]
    fn unknown_unicast_floods_except_ingress() {
        let (ports, topology, fdb) = setup();
        let mcast = mcast();
        let frame = EthernetFrame::new(mac(9), mac(1), None, 0x800, vec![1]).unwrap();
        let c = ports.classify_ingress(p(1), frame).unwrap();
        let plan = Planner::new()
            .plan(&c, &ports, &fdb, &mcast, &topology, 1)
            .unwrap();
        assert_eq!(plan.egress, vec![p(2), p(3)]);
        assert_eq!(plan.class, DestinationClass::UnknownUnicast);
    }
    #[test]
    fn learned_unicast_has_one_target() {
        let (ports, topology, mut fdb) = setup();
        let mcast = mcast();
        fdb.learn(v(10), mac(9), p(3), 1, 0).unwrap();
        let c = ports
            .classify_ingress(
                p(1),
                EthernetFrame::new(mac(9), mac(1), None, 0x800, vec![1]).unwrap(),
            )
            .unwrap();
        let plan = Planner::new()
            .plan(&c, &ports, &fdb, &mcast, &topology, 2)
            .unwrap();
        assert_eq!(plan.egress, vec![p(3)]);
    }
    #[test]
    fn materialization_rejects_topology_change() {
        let (ports, mut topology, fdb) = setup();
        let mcast = mcast();
        let c = ports
            .classify_ingress(
                p(1),
                EthernetFrame::new(mac(9), mac(1), None, 0x800, vec![1]).unwrap(),
            )
            .unwrap();
        let mut planner = Planner::new();
        let plan = planner
            .plan(&c, &ports, &fdb, &mcast, &topology, 2)
            .unwrap();
        topology
            .apply(crate::topology::TopologyEvent {
                port: p(3),
                role: crate::topology::PortRole::Alternate,
                state: crate::topology::PortState::Blocking,
                epoch: 1,
                reason: "loop".into(),
            })
            .unwrap();
        assert!(matches!(
            planner.materialize(&plan, &c, &ports, &topology, &fdb, &mcast, false),
            Err(ForwardError::TopologyGenerationChanged { .. })
        ));
    }

    #[test]
    fn registered_multicast_is_restricted_to_live_members() {
        let (ports, topology, fdb) = setup();
        let mut mcast = mcast();
        let group = MacAddr::new([0x01, 0x00, 0x5e, 0, 0, 1]);
        mcast.register(v(10), group, p(2), 100, 1).unwrap();
        let c = ports
            .classify_ingress(
                p(1),
                EthernetFrame::new(group, mac(1), None, 0x800, vec![1]).unwrap(),
            )
            .unwrap();
        let plan = Planner::new()
            .plan(&c, &ports, &fdb, &mcast, &topology, 2)
            .unwrap();
        assert_eq!(plan.class, DestinationClass::Multicast);
        assert_eq!(plan.egress, vec![p(2)]);
        let decision = plan.multicast.as_ref().unwrap();
        assert_eq!(decision.mode, MulticastMode::Restricted);
        assert_eq!(decision.used_members().collect::<Vec<_>>(), vec![p(2)]);
        let non_member = plan.candidates.iter().find(|c| c.port == p(3)).unwrap();
        assert_eq!(non_member.reason, Some(ExclusionReason::NotMulticastMember));
    }

    #[test]
    fn unregistered_multicast_still_floods() {
        let (ports, topology, fdb) = setup();
        let mcast = mcast();
        let group = MacAddr::new([0x01, 0x00, 0x5e, 0, 0, 9]);
        let c = ports
            .classify_ingress(
                p(1),
                EthernetFrame::new(group, mac(1), None, 0x800, vec![1]).unwrap(),
            )
            .unwrap();
        let plan = Planner::new()
            .plan(&c, &ports, &fdb, &mcast, &topology, 2)
            .unwrap();
        assert_eq!(plan.egress, vec![p(2), p(3)]);
        assert_eq!(
            plan.multicast.as_ref().unwrap().mode,
            MulticastMode::FloodUnknown
        );
    }
}
