use crate::aggregation::{AggregationTable, FlowKey, GroupId, LearnLocation};
use crate::codec::{EthernetFrame, MacAddr, VlanId};
use crate::fdb::{ForwardingDatabase, LookupDisposition};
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
    /// The group had no healthy member that satisfied VLAN/isolation rules.
    GroupUnhealthy,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateDecision {
    pub port: PortId,
    /// Set when this candidate represents a whole aggregation group; `port`
    /// then names the member selected for the flow.
    pub group: Option<GroupId>,
    pub accepted: bool,
    pub reason: Option<ExclusionReason>,
}

/// Records how a logical group was resolved for one flow. Both the group
/// identity and the physical member are reported.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupChoice {
    pub group: GroupId,
    pub member: PortId,
    pub healthy: Vec<PortId>,
    pub eligible: Vec<PortId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForwardPlan {
    pub decision_id: u64,
    pub ingress: PortId,
    pub ingress_group: Option<GroupId>,
    pub vlan: VlanId,
    pub destination: MacAddr,
    pub class: DestinationClass,
    pub egress: Vec<PortId>,
    /// Group identity for each aligned entry in `egress`; `None` is a plain port.
    pub egress_groups: Vec<Option<GroupId>>,
    pub group_choices: Vec<GroupChoice>,
    pub candidates: Vec<CandidateDecision>,
    pub port_generation: u64,
    pub aggregation_generation: u64,
    pub topology_generation: u64,
    pub topology_epoch: u64,
    pub fdb_revision: u64,
    pub learned_location: Option<LearnLocation>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireEgress {
    pub port: PortId,
    /// `Some(group)` when the physical egress port is a member of that logical
    /// aggregation group; the wire frame itself is emitted once on the member.
    pub group: Option<GroupId>,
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

    #[allow(clippy::too_many_arguments)]
    pub fn plan(
        &mut self,
        classified: &ClassifiedFrame,
        ports: &PortTable,
        fdb: &ForwardingDatabase,
        topology: &Topology,
        aggregation: &AggregationTable,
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
        let (class, learned_location) = if destination.is_broadcast() {
            (DestinationClass::Broadcast, None)
        } else if destination.is_multicast() {
            (DestinationClass::Multicast, None)
        } else {
            match fdb.lookup(classified.vlan, destination, now) {
                LookupDisposition::Hit(entry) => {
                    (DestinationClass::KnownUnicast, Some(entry.location))
                }
                LookupDisposition::Missing | LookupDisposition::Expired(_) => {
                    (DestinationClass::UnknownUnicast, None)
                }
                LookupDisposition::HeldDown(_) => (DestinationClass::SuppressedUnicast, None),
            }
        };
        let flow = FlowKey::new(
            classified.vlan,
            classified.frame.source,
            destination,
            classified.frame.ether_type,
        );
        let ingress_group = aggregation.active_group_of(classified.ingress_port);
        let mut candidates = Vec::new();
        let mut chosen: Vec<(PortId, Option<GroupId>)> = Vec::new();
        let mut group_choices = Vec::new();

        // Standalone ports keep the original per-port eligibility semantics.
        for (id, config) in ports.iter() {
            if aggregation.active_group_of(*id).is_some() {
                continue;
            }
            let reason = self.standalone_reason(
                classified,
                *id,
                config.admin_up,
                config.mode.carries(classified.vlan),
                topology.allows_forward(*id),
                ports
                    .may_communicate(classified.ingress_port, *id)
                    .map_err(ForwardError::Port)?,
                learned_location,
            );
            let accepted = reason.is_none();
            if accepted {
                chosen.push((*id, None));
            }
            candidates.push(CandidateDecision {
                port: *id,
                group: None,
                accepted,
                reason,
            });
        }

        // Every active aggregation group is one logical candidate regardless of
        // its member count.
        for group in aggregation.active_groups() {
            if ingress_group == Some(group) {
                // Never reflect a frame back into the group it entered on.
                candidates.push(CandidateDecision {
                    port: classified.ingress_port,
                    group: Some(group),
                    accepted: false,
                    reason: Some(ExclusionReason::IngressPort),
                });
                continue;
            }
            if let Some(target) = learned_location {
                if target != LearnLocation::Group(group) {
                    candidates.push(CandidateDecision {
                        port: aggregation
                            .members(group)
                            .first()
                            .copied()
                            .unwrap_or(classified.ingress_port),
                        group: Some(group),
                        accepted: false,
                        reason: Some(ExclusionReason::LearnedElsewhere),
                    });
                    continue;
                }
            }
            let healthy = aggregation.healthy_members(group);
            let mut eligible = BTreeSet::new();
            for member in &healthy {
                let Some(config) = ports.get(*member) else {
                    continue;
                };
                if !config.admin_up
                    || !config.mode.carries(classified.vlan)
                    || !ports
                        .may_communicate(classified.ingress_port, *member)
                        .map_err(ForwardError::Port)?
                {
                    continue;
                }
                eligible.insert(*member);
            }
            let selected = aggregation.select_from(group, flow, &eligible);
            let representative = selected
                .or_else(|| eligible.first().copied())
                .or_else(|| healthy.first().copied())
                .unwrap_or_else(|| aggregation.members(group).first().copied().unwrap_or(classified.ingress_port));
            match selected {
                Some(member) => {
                    chosen.push((member, Some(group)));
                    group_choices.push(GroupChoice {
                        group,
                        member,
                        healthy: healthy.iter().copied().collect(),
                        eligible: eligible.iter().copied().collect(),
                    });
                    candidates.push(CandidateDecision {
                        port: member,
                        group: Some(group),
                        accepted: true,
                        reason: None,
                    });
                }
                None => candidates.push(CandidateDecision {
                    port: representative,
                    group: Some(group),
                    accepted: false,
                    reason: Some(ExclusionReason::GroupUnhealthy),
                }),
            }
        }

        chosen.sort_by_key(|(port, _)| *port);
        candidates.sort_by_key(|candidate| (candidate.port, candidate.group));
        let egress = chosen.iter().map(|(port, _)| *port).collect();
        let egress_groups = chosen.iter().map(|(_, group)| *group).collect();
        Ok(ForwardPlan {
            decision_id: self.next_decision_id,
            ingress: classified.ingress_port,
            ingress_group,
            vlan: classified.vlan,
            destination,
            class,
            egress,
            egress_groups,
            group_choices,
            candidates,
            port_generation: ports.generation(),
            aggregation_generation: aggregation.generation(),
            topology_generation: topology.generation(),
            topology_epoch: topology.applied_epoch(),
            fdb_revision: fdb.revision(),
            learned_location,
        })
    }

    fn standalone_reason(
        &self,
        classified: &ClassifiedFrame,
        id: PortId,
        admin_up: bool,
        carries_vlan: bool,
        forwardable: bool,
        may_communicate: bool,
        learned_location: Option<LearnLocation>,
    ) -> Option<ExclusionReason> {
        if id == classified.ingress_port {
            Some(ExclusionReason::IngressPort)
        } else if !admin_up {
            Some(ExclusionReason::AdminDown)
        } else if !carries_vlan {
            Some(ExclusionReason::WrongVlan)
        } else if !forwardable {
            Some(ExclusionReason::TopologyBlocked)
        } else if !may_communicate {
            Some(ExclusionReason::Isolation)
        } else if let Some(target) = learned_location {
            if target != LearnLocation::Port(id) {
                Some(ExclusionReason::LearnedElsewhere)
            } else {
                None
            }
        } else {
            None
        }
    }

    pub fn validate(
        &self,
        plan: &ForwardPlan,
        ports: &PortTable,
        topology: &Topology,
        fdb: &ForwardingDatabase,
        aggregation: &AggregationTable,
    ) -> Result<(), ForwardError> {
        if plan.port_generation != ports.generation() {
            return Err(ForwardError::PortGenerationChanged {
                planned: plan.port_generation,
                current: ports.generation(),
            });
        }
        if plan.aggregation_generation != aggregation.generation() {
            return Err(ForwardError::AggregationGenerationChanged {
                planned: plan.aggregation_generation,
                current: aggregation.generation(),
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
        if !topology.allows_forward(plan.ingress) {
            return Err(ForwardError::IngressBlocked(plan.ingress));
        }
        for (port, group) in plan.egress.iter().zip(plan.egress_groups.iter()) {
            // Group health is frozen at the last stable commit; the aggregation
            // generation check above is the authority for those egresses.
            if group.is_none() && !topology.allows_forward(*port) {
                return Err(ForwardError::EgressBlocked(*port));
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn materialize(
        &self,
        plan: &ForwardPlan,
        classified: &ClassifiedFrame,
        ports: &PortTable,
        topology: &Topology,
        fdb: &ForwardingDatabase,
        aggregation: &AggregationTable,
        pad_to_minimum: bool,
    ) -> Result<MaterializedPlan, ForwardError> {
        self.validate(plan, ports, topology, fdb, aggregation)?;
        let mut outputs = Vec::with_capacity(plan.egress.len());
        let mut encoded_bytes = 0usize;
        for (id, group) in plan.egress.iter().zip(plan.egress_groups.iter()) {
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
                group: *group,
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

/// Independent linear reference used by the workload verifier. It reproduces
/// the group collapse and HRW selection without sharing planner code paths.
pub fn reference_egress(
    classified: &ClassifiedFrame,
    ports: &PortTable,
    fdb: &ForwardingDatabase,
    topology: &Topology,
    aggregation: &AggregationTable,
    now: u64,
) -> Result<BTreeSet<PortId>, ForwardError> {
    let learned = if classified.frame.destination.is_unicast() {
        match fdb.lookup(classified.vlan, classified.frame.destination, now) {
            LookupDisposition::Hit(entry) => Some(entry.location),
            _ => None,
        }
    } else {
        None
    };
    let flow = FlowKey::new(
        classified.vlan,
        classified.frame.source,
        classified.frame.destination,
        classified.frame.ether_type,
    );
    let ingress_group = aggregation.active_group_of(classified.ingress_port);
    let mut out = BTreeSet::new();
    for (id, config) in ports.iter() {
        if aggregation.active_group_of(*id).is_some() {
            continue;
        }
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
        if learned.map_or(true, |location| location == LearnLocation::Port(*id)) {
            out.insert(*id);
        }
    }
    for group in aggregation.active_groups() {
        if ingress_group == Some(group) {
            continue;
        }
        if let Some(target) = learned {
            if target != LearnLocation::Group(group) {
                continue;
            }
        }
        let eligible: BTreeSet<PortId> = aggregation
            .healthy_members(group)
            .into_iter()
            .filter(|member| {
                ports.get(*member).is_some_and(|config| {
                    config.admin_up
                        && config.mode.carries(classified.vlan)
                        && ports
                            .may_communicate(classified.ingress_port, *member)
                            .unwrap_or(false)
                })
            })
            .collect();
        if let Some(member) = aggregation.select_from(group, flow, &eligible) {
            out.insert(member);
        }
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
            Some(ExclusionReason::GroupUnhealthy) => "group-unhealthy",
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
    AggregationGenerationChanged { planned: u64, current: u64 },
    TopologyGenerationChanged { planned: u64, current: u64 },
    FdbRevisionChanged { planned: u64, current: u64 },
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
            Self::AggregationGenerationChanged { planned, current } => {
                write!(f, "aggregation generation changed from {planned} to {current}")
            }
            Self::TopologyGenerationChanged { planned, current } => {
                write!(f, "topology generation changed from {planned} to {current}")
            }
            Self::FdbRevisionChanged { planned, current } => {
                write!(f, "FDB revision changed from {planned} to {current}")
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
    use crate::aggregation::AggregationTable;
    use crate::codec::{EthernetFrame, VlanId};
    use crate::fdb::LearningPolicy;
    use crate::ports::{PortConfig, PortId};
    fn v(x: u16) -> VlanId {
        VlanId::new(x).unwrap()
    }
    fn p(x: u16) -> PortId {
        PortId::new(x).unwrap()
    }
    fn g(x: u16) -> GroupId {
        GroupId::new(x).unwrap()
    }
    fn mac(x: u8) -> MacAddr {
        MacAddr::new([2, 0, 0, 0, 0, x])
    }
    fn setup() -> (PortTable, Topology, ForwardingDatabase, AggregationTable) {
        let mut ports = PortTable::new();
        for id in 1..=4 {
            ports
                .apply(PortConfig::access(p(id), format!("p{id}"), v(10)))
                .unwrap();
        }
        let mut topology = Topology::new();
        for id in 1..=4 {
            topology.ensure_forwarding(p(id));
        }
        let fdb = ForwardingDatabase::new(LearningPolicy::default()).unwrap();
        let aggregation = AggregationTable::new();
        (ports, topology, fdb, aggregation)
    }

    #[test]
    fn unknown_unicast_floods_except_ingress() {
        let (ports, topology, fdb, aggregation) = setup();
        let frame = EthernetFrame::new(mac(9), mac(1), None, 0x800, vec![1]).unwrap();
        let c = ports.classify_ingress(p(1), frame).unwrap();
        let plan = Planner::new()
            .plan(&c, &ports, &fdb, &topology, &aggregation, 1)
            .unwrap();
        assert_eq!(plan.egress, vec![p(2), p(3), p(4)]);
        assert_eq!(plan.class, DestinationClass::UnknownUnicast);
    }

    #[test]
    fn learned_unicast_has_one_target() {
        let (ports, topology, mut fdb, aggregation) = setup();
        fdb.learn(
            v(10),
            mac(9),
            LearnLocation::Port(p(3)),
            1,
            0,
        )
        .unwrap();
        let c = ports
            .classify_ingress(
                p(1),
                EthernetFrame::new(mac(9), mac(1), None, 0x800, vec![1]).unwrap(),
            )
            .unwrap();
        let plan = Planner::new()
            .plan(&c, &ports, &fdb, &topology, &aggregation, 2)
            .unwrap();
        assert_eq!(plan.egress, vec![p(3)]);
        assert_eq!(plan.egress_groups, vec![None]);
    }

    #[test]
    fn broadcast_emits_one_copy_per_group() {
        let (ports, topology, fdb, mut aggregation) = setup();
        aggregation
            .stage(g(1), [p(3), p(4)], topology.applied_epoch().max(1))
            .unwrap();
        aggregation.commit_stable(1, |port| topology.allows_forward(port));
        let frame = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![1]).unwrap();
        let c = ports.classify_ingress(p(1), frame).unwrap();
        let plan = Planner::new()
            .plan(&c, &ports, &fdb, &topology, &aggregation, 1)
            .unwrap();
        assert_eq!(plan.egress.len(), 2);
        assert!(plan.egress.contains(&p(2)));
        let group_egress: Vec<_> = plan
            .egress
            .iter()
            .zip(plan.egress_groups.iter())
            .filter(|(_, group)| group.is_some())
            .collect();
        assert_eq!(group_egress.len(), 1);
        assert_eq!(group_egress[0].1, &Some(g(1)));
        assert!(plan.group_choices[0].healthy.len() == 2);
    }

    #[test]
    fn group_member_selection_is_stable_across_repeated_decisions() {
        let (ports, topology, fdb, mut aggregation) = setup();
        aggregation.stage(g(1), [p(2), p(3), p(4)], 1).unwrap();
        aggregation.commit_stable(1, |port| topology.allows_forward(port));
        let frame = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![1]).unwrap();
        let c = ports.classify_ingress(p(1), frame).unwrap();
        let first = Planner::new()
            .plan(&c, &ports, &fdb, &topology, &aggregation, 1)
            .unwrap();
        let second = Planner::new()
            .plan(&c, &ports, &fdb, &topology, &aggregation, 2)
            .unwrap();
        assert_eq!(first.egress, second.egress);
    }

    #[test]
    fn materialization_rejects_topology_change() {
        let (ports, mut topology, fdb, aggregation) = setup();
        let c = ports
            .classify_ingress(
                p(1),
                EthernetFrame::new(mac(9), mac(1), None, 0x800, vec![1]).unwrap(),
            )
            .unwrap();
        let mut planner = Planner::new();
        let plan = planner
            .plan(&c, &ports, &fdb, &topology, &aggregation, 2)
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
            planner.materialize(&plan, &c, &ports, &topology, &fdb, &aggregation, false),
            Err(ForwardError::TopologyGenerationChanged { .. })
        ));
    }
}
