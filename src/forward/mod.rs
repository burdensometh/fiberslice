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
        // Fetch the ingress configuration once instead of resolving it for
        // every candidate port. The ingress was already validated by
        // classification, so this lookup cannot fail.
        let ingress_config = ports
            .get(classified.ingress_port)
            .ok_or(ForwardError::Port(PortError::UnknownPort(
                classified.ingress_port,
            )))?;
        let mut candidates = Vec::new();
        let mut egress = Vec::new();
        if let Some(target) = target_only {
            // Known unicast: every other port is excluded by
            // `LearnedElsewhere`, so only the learned target can be accepted.
            // Evaluating just that port avoids scanning the whole table and
            // allocating a candidate record per port on the dominant path.
            // The checks below keep the flooding path's precedence exactly.
            let entry = ports.get(target);
            let reason = if target == classified.ingress_port {
                Some(ExclusionReason::IngressPort)
            } else {
                match entry {
                    None => None,
                    Some(config) if !config.admin_up => Some(ExclusionReason::AdminDown),
                    Some(config) if !config.mode.carries(classified.vlan) => {
                        Some(ExclusionReason::WrongVlan)
                    }
                    Some(_) if !topology.allows_forward(target) => {
                        Some(ExclusionReason::TopologyBlocked)
                    }
                    Some(config) if !config.communicates_with(ingress_config) => {
                        Some(ExclusionReason::Isolation)
                    }
                    Some(_) => None,
                }
            };
            // A learned port that is no longer present contributes no egress
            // and no candidate record, matching the table walk.
            if entry.is_some() {
                let accepted = reason.is_none();
                if accepted {
                    egress.push(target);
                }
                candidates.push(CandidateDecision {
                    port: target,
                    accepted,
                    reason,
                });
            }
        } else {
            for (id, config) in ports.iter() {
                let reason = if *id == classified.ingress_port {
                    Some(ExclusionReason::IngressPort)
                } else if !config.admin_up {
                    Some(ExclusionReason::AdminDown)
                } else if !config.mode.carries(classified.vlan) {
                    Some(ExclusionReason::WrongVlan)
                } else if !topology.allows_forward(*id) {
                    Some(ExclusionReason::TopologyBlocked)
                } else if !config.communicates_with(ingress_config) {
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
        }
        egress.sort();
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
        &self,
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
    IngressGenerationChanged { classified: u64, current: u64 },
    PortGenerationChanged { planned: u64, current: u64 },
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
    use crate::codec::{EthernetFrame, VlanId};
    use crate::fdb::{EntryState, LearningPolicy};
    use crate::ports::{PortConfig, PortId};
    use crate::topology::{PortRole, PortState, TopologyEvent};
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

    /// Independent linear reference. It never calls `ForwardingDatabase::lookup`
    /// and never uses the planner's candidate short-circuit: it scans every FDB
    /// record and every port, deciding expiry and hold-down from the raw
    /// record fields. This is the oracle the planner must match port-for-port.
    fn linear_reference(
        classified: &ClassifiedFrame,
        ports: &PortTable,
        fdb: &ForwardingDatabase,
        topology: &Topology,
        now: u64,
    ) -> (DestinationClass, Vec<PortId>) {
        let destination = classified.frame.destination;
        let (class, learned) = if destination.is_broadcast() {
            (DestinationClass::Broadcast, None)
        } else if destination.is_multicast() {
            (DestinationClass::Multicast, None)
        } else {
            // Linear scan of the authoritative records, not a keyed lookup.
            let hit = fdb
                .iter()
                .find(|(key, _)| key.vlan == classified.vlan && key.mac == destination)
                .map(|(_, entry)| entry);
            match hit {
                None => (DestinationClass::UnknownUnicast, None),
                Some(entry) => {
                    let lifetime_ok = entry.expires_at.map_or(true, |end| now < end);
                    let state_ok = match entry.state {
                        EntryState::Active => true,
                        EntryState::HeldDown { until } => now >= until,
                    };
                    if !lifetime_ok {
                        (DestinationClass::UnknownUnicast, None)
                    } else if !state_ok {
                        // Held-down records forward like the baseline: the
                        // class is reported as suppressed but no unicast
                        // target constrains the flood.
                        (DestinationClass::SuppressedUnicast, None)
                    } else {
                        (DestinationClass::KnownUnicast, Some(entry.port))
                    }
                }
            }
        };
        let mut egress = Vec::new();
        for (id, config) in ports.iter() {
            if *id == classified.ingress_port
                || !config.admin_up
                || !config.mode.carries(classified.vlan)
                || !topology.allows_forward(*id)
                || !ports.may_communicate(classified.ingress_port, *id).unwrap()
            {
                continue;
            }
            if learned.map_or(true, |target| target == *id) {
                egress.push(*id);
            }
        }
        egress.sort();
        (class, egress)
    }

    fn check_agreement(
        ports: &PortTable,
        topology: &Topology,
        fdb: &ForwardingDatabase,
        ingress: PortId,
        destination: MacAddr,
        now: u64,
    ) -> (DestinationClass, usize) {
        // Use a unicast source unrelated to the destination so learning is
        // never confused with the lookup under test.
        let frame = EthernetFrame::new(destination, mac(200), None, 0x800, vec![1]).unwrap();
        let classified = ports.classify_ingress(ingress, frame).unwrap();
        let plan = Planner::new()
            .plan(&classified, ports, fdb, topology, now)
            .unwrap();
        let (class, egress) = linear_reference(&classified, ports, fdb, topology, now);
        assert_eq!(plan.class, class, "class mismatch for {destination}");
        assert_eq!(plan.egress, egress, "egress mismatch for {destination}");
        assert_eq!(
            plan.egress.iter().copied().collect::<BTreeSet<_>>(),
            egress.iter().copied().collect::<BTreeSet<_>>(),
            "set mismatch for {destination}"
        );
        (class, egress.len())
    }

    #[test]
    fn known_unicast_shortcut_matches_linear_reference_across_edge_cases() {
        // A richer table than `setup`: mixed VLANs, a trunk, an isolation
        // pair, and an administratively down port.
        let mut ports = PortTable::new();
        ports.apply(PortConfig::access(p(1), "a", v(10))).unwrap();
        ports.apply(PortConfig::access(p(2), "b", v(10))).unwrap();
        let mut iso = PortConfig::access(p(3), "iso-a", v(10));
        iso.isolation_group = Some("tenant".into());
        ports.apply(iso).unwrap();
        let mut iso2 = PortConfig::access(p(4), "iso-b", v(10));
        iso2.isolation_group = Some("tenant".into());
        ports.apply(iso2).unwrap();
        let mut down = PortConfig::access(p(5), "down", v(10));
        down.admin_up = false;
        ports.apply(down).unwrap();
        ports
            .apply(PortConfig::trunk(p(6), "t", [v(10), v(20)], None).unwrap())
            .unwrap();
        ports
            .apply(PortConfig::access(p(7), "other", v(20)))
            .unwrap();

        let mut topology = Topology::new();
        for id in 1..=7 {
            topology.ensure_forwarding(p(id));
        }
        // Block a known target and a flood candidate.
        for (id, state) in [(p(2), PortState::Blocking), (p(6), PortState::Blocking)] {
            topology
                .apply(TopologyEvent {
                    port: id,
                    role: PortRole::Alternate,
                    state,
                    epoch: 1,
                    reason: "test".into(),
                })
                .unwrap();
        }

        let mut fdb = ForwardingDatabase::new(LearningPolicy {
            aging_ticks: 100,
            move_window_ticks: 10,
            move_limit: 2,
            hold_down_ticks: 20,
        })
        .unwrap();
        // Learned targets on every class of port.
        fdb.learn(v(10), mac(1), p(1), 1, 0).unwrap(); // active
        fdb.learn(v(10), mac(2), p(2), 1, 0).unwrap(); // blocked target
        fdb.learn(v(10), mac(3), p(3), 1, 0).unwrap(); // isolated from p(1)? no (p1 ungrouped)
        fdb.learn(v(10), mac(4), p(4), 1, 0).unwrap(); // isolated from p(3)
        fdb.learn(v(10), mac(5), p(5), 1, 0).unwrap(); // down target
        fdb.learn(v(10), mac(6), p(6), 1, 0).unwrap(); // trunk, blocked
        fdb.learn(v(10), mac(7), p(7), 1, 0).unwrap(); // wrong VLAN target
        fdb.learn(v(20), mac(8), p(7), 1, 0).unwrap(); // vlan 20 target
                                                       // Expired entry.
        fdb.learn(v(10), mac(9), p(1), 1, 0).unwrap();
        // Held-down entry via repeated moves.
        fdb.learn(v(10), mac(10), p(1), 1, 0).unwrap();
        fdb.learn(v(10), mac(10), p(2), 2, 0).unwrap();
        fdb.learn(v(10), mac(10), p(1), 3, 0).unwrap();

        let destinations = [
            mac(1),
            mac(2),
            mac(3),
            mac(4),
            mac(5),
            mac(6),
            mac(7),
            mac(8),
            mac(9),
            mac(10),
            mac(99),                             // unknown unicast
            MacAddr::BROADCAST,                  // broadcast
            MacAddr::new([0x01, 0, 0, 0, 0, 1]), // multicast
        ];
        let ingress_ports: Vec<PortId> = ports.iter().map(|(id, _)| *id).collect();
        // Sweep expiry (aging=100) and hold-down (20) boundaries.
        let times = [2u64, 50, 100, 101, 102, 200];

        let mut cases = 0;
        let mut seen = BTreeMap::<String, usize>::new();
        for ingress in &ingress_ports {
            // The planner rejects blocked ingress ports before any lookup, so
            // those are not part of the forwarding decision under test.
            if !topology.allows_forward(*ingress) {
                continue;
            }
            // The classified VLAN is fixed by the ingress profile; probe with
            // an untagged frame to learn it, skipping ports that reject
            // untagged ingress (trunk without a native VLAN).
            let probe =
                EthernetFrame::new(MacAddr::BROADCAST, mac(200), None, 0x800, vec![1]).unwrap();
            let Ok(classified) = ports.classify_ingress(*ingress, probe) else {
                continue;
            };
            debug_assert!(ports.get(*ingress).unwrap().mode.carries(classified.vlan));
            for destination in destinations {
                for now in times {
                    let (class, n) =
                        check_agreement(&ports, &topology, &fdb, *ingress, destination, now);
                    let label = format!("{:?}/{}", class, n.min(2));
                    *seen.entry(label).or_insert(0) += 1;
                    cases += 1;
                }
            }
        }
        // Guard against a vacuous sweep: every outcome shape must have been
        // exercised, otherwise the agreement checks prove nothing.
        for required in [
            "KnownUnicast/1",      // active target forwards
            "KnownUnicast/0",      // target down/wrong-vlan/blocked/isolated
            "UnknownUnicast/0",    // no flood candidate on the ingress VLAN
            "UnknownUnicast/2",    // flood to multiple candidates
            "SuppressedUnicast/1", // held down still floods one candidate
            "SuppressedUnicast/2", // held down still floods several
            "Broadcast/0",         // no candidate
            "Broadcast/2",         // flood
            "Multicast/0",         // no candidate
            "Multicast/2",         // flood
        ] {
            assert!(
                seen.get(required).copied().unwrap_or(0) > 0,
                "sweep never produced {required}; saw {seen:?}"
            );
        }
        assert!(cases >= 100, "expected a broad sweep, ran {cases} cases");
    }
}
