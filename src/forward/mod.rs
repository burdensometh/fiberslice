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
    pub learned_port: Option<PortId>,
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
    /// Every issued decision id mapped to the port generation it bound to.
    issued: BTreeMap<u64, u64>,
    /// Decisions whose plan was successfully materialized (generated and sent
    /// through the materialization step).
    materialized: BTreeSet<u64>,
    /// Decisions explicitly invalidated by a generation commit, mapped to the
    /// generation that superseded them.
    invalidated: BTreeMap<u64, u64>,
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

    /// Explicitly invalidate every plan that was issued against
    /// `planned_generation` and has not yet been materialized.
    ///
    /// Returns the decision ids that were invalidated, sorted. Already
    /// materialized plans and plans invalidated earlier are left untouched.
    pub fn invalidate_generation(
        &mut self,
        planned_generation: u64,
        committed_generation: u64,
    ) -> Vec<u64> {
        let mut invalidated = Vec::new();
        for (decision_id, generation) in &self.issued {
            if *generation == planned_generation
                && !self.materialized.contains(decision_id)
                && !self.invalidated.contains_key(decision_id)
            {
                self.invalidated.insert(*decision_id, committed_generation);
                invalidated.push(*decision_id);
            }
        }
        invalidated
    }

    /// Invalidate a single outstanding decision. Returns `true` if this call
    /// performed the invalidation.
    pub fn invalidate_decision(&mut self, decision_id: u64, committed_generation: u64) -> bool {
        if self.invalidated.contains_key(&decision_id) {
            return false;
        }
        self.invalidated.insert(decision_id, committed_generation);
        true
    }

    /// Whether a decision was explicitly invalidated by a generation commit.
    pub fn is_plan_invalidated(&self, decision_id: u64) -> bool {
        self.invalidated.contains_key(&decision_id)
    }

    /// The generation that invalidated a decision, if any.
    pub fn invalidated_by_generation(&self, decision_id: u64) -> Option<u64> {
        self.invalidated.get(&decision_id).copied()
    }

    /// All explicitly invalidated decision ids, sorted.
    pub fn invalidated_decisions(&self) -> Vec<u64> {
        self.invalidated.keys().copied().collect()
    }

    /// Remove and return all explicitly invalidated decision ids (consume the
    /// invalidation ledger).
    pub fn drain_invalidated(&mut self) -> Vec<u64> {
        let mut ids: Vec<u64> = self.invalidated.keys().copied().collect();
        ids.sort();
        self.invalidated.clear();
        ids
    }

    /// The port generation a decision was bound to when planned.
    pub fn plan_generation(&self, decision_id: u64) -> Option<u64> {
        self.issued.get(&decision_id).copied()
    }

    /// All decision ids issued against a given port generation, sorted.
    pub fn decisions_for_generation(&self, generation: u64) -> Vec<u64> {
        self.issued
            .iter()
            .filter_map(|(decision_id, bound)| (*bound == generation).then_some(*decision_id))
            .collect()
    }

    /// Mark a decision as materialized so a later generation commit does not
    /// treat it as an outstanding unsent plan.
    pub fn mark_materialized(&mut self, decision_id: u64) {
        self.materialized.insert(decision_id);
    }

    pub fn plan(
        &mut self,
        classified: &ClassifiedFrame,
        ports: &PortTable,
        fdb: &ForwardingDatabase,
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
        let decision_id = self.next_decision_id;
        self.issued.insert(decision_id, ports.generation());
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
        let mut candidates = Vec::new();
        let mut egress = Vec::new();
        for (id, config) in ports.iter() {
            let reason = if *id == classified.ingress_port {
                Some(ExclusionReason::IngressPort)
            } else if !config.admin_up {
                Some(ExclusionReason::AdminDown)
            } else if !config.mode.carries(classified.vlan) {
                Some(ExclusionReason::WrongVlan)
            } else if !topology.allows_forward(*id) {
                Some(ExclusionReason::TopologyBlocked)
            } else if !ports
                .may_communicate(classified.ingress_port, *id)
                .map_err(ForwardError::Port)?
            {
                Some(ExclusionReason::Isolation)
            } else if target_only.is_some_and(|target| target != *id) {
                Some(ExclusionReason::LearnedElsewhere)
            } else {
                None
            };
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
        Ok(ForwardPlan {
            decision_id,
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
            learned_port,
        })
    }

    pub fn validate(
        &self,
        plan: &ForwardPlan,
        ports: &PortTable,
        topology: &Topology,
        fdb: &ForwardingDatabase,
    ) -> Result<(), ForwardError> {
        if let Some(&committed_generation) = self.invalidated.get(&plan.decision_id) {
            return Err(ForwardError::PlanInvalidated {
                decision_id: plan.decision_id,
                planned_generation: plan.port_generation,
                committed_generation,
            });
        }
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
        &mut self,
        plan: &ForwardPlan,
        classified: &ClassifiedFrame,
        ports: &PortTable,
        topology: &Topology,
        fdb: &ForwardingDatabase,
        pad_to_minimum: bool,
    ) -> Result<MaterializedPlan, ForwardError> {
        self.validate(plan, ports, topology, fdb)?;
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
        self.materialized.insert(plan.decision_id);
        Ok(MaterializedPlan {
            plan: plan.clone(),
            outputs,
            encoded_bytes,
        })
    }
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
    IngressGenerationChanged {
        classified: u64,
        current: u64,
    },
    PortGenerationChanged {
        planned: u64,
        current: u64,
    },
    TopologyGenerationChanged {
        planned: u64,
        current: u64,
    },
    FdbRevisionChanged {
        planned: u64,
        current: u64,
    },
    PlanInvalidated {
        decision_id: u64,
        planned_generation: u64,
        committed_generation: u64,
    },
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
            Self::PlanInvalidated {
                decision_id,
                planned_generation,
                committed_generation,
            } => write!(
                f,
                "plan {decision_id} bound to configuration generation {planned_generation} was explicitly invalidated by commit to generation {committed_generation}"
            ),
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
        let frame = EthernetFrame::new(mac(9), mac(1), None, 0x800, vec![1]).unwrap();
        let c = ports.classify_ingress(p(1), frame).unwrap();
        let plan = Planner::new().plan(&c, &ports, &fdb, &topology, 1).unwrap();
        assert_eq!(plan.egress, vec![p(2), p(3)]);
        assert_eq!(plan.class, DestinationClass::UnknownUnicast);
    }
    #[test]
    fn learned_unicast_has_one_target() {
        let (ports, topology, mut fdb) = setup();
        fdb.learn(v(10), mac(9), p(3), 1, 0).unwrap();
        let c = ports
            .classify_ingress(
                p(1),
                EthernetFrame::new(mac(9), mac(1), None, 0x800, vec![1]).unwrap(),
            )
            .unwrap();
        let plan = Planner::new().plan(&c, &ports, &fdb, &topology, 2).unwrap();
        assert_eq!(plan.egress, vec![p(3)]);
    }
    #[test]
    fn materialization_rejects_topology_change() {
        let (ports, mut topology, fdb) = setup();
        let c = ports
            .classify_ingress(
                p(1),
                EthernetFrame::new(mac(9), mac(1), None, 0x800, vec![1]).unwrap(),
            )
            .unwrap();
        let mut planner = Planner::new();
        let plan = planner.plan(&c, &ports, &fdb, &topology, 2).unwrap();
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
            planner.materialize(&plan, &c, &ports, &topology, &fdb, false),
            Err(ForwardError::TopologyGenerationChanged { .. })
        ));
    }
}
