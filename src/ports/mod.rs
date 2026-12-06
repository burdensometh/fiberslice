use crate::codec::{CodecError, EthernetFrame, VlanId, VlanTag};
use crate::generation::GenerationPreparation;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter};

/// Grouped configuration-generation types, re-exported for convenience so the
/// batch/status API is reachable from the port authority module.
pub use crate::generation::{
    ConfigGeneration, ConfigGenerationBatch, ConfigGenerationStatus, ConfigurationGeneration,
    GenerationBatch, GenerationCommitReceipt, GenerationError, GenerationStatus, PortGeneration,
    PortGenerationBatch, PortGenerationStatus,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PortId(u16);

impl PortId {
    pub fn new(value: u16) -> Result<Self, PortError> {
        if value == 0 {
            Err(PortError::ReservedPort(value))
        } else {
            Ok(Self(value))
        }
    }

    pub const fn get(self) -> u16 {
        self.0
    }
}

impl Display for PortId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PortMode {
    Access {
        vlan: VlanId,
    },
    Trunk {
        allowed: BTreeSet<VlanId>,
        native: Option<VlanId>,
    },
}

impl PortMode {
    pub fn access(vlan: VlanId) -> Self {
        Self::Access { vlan }
    }

    pub fn trunk<I>(allowed: I, native: Option<VlanId>) -> Result<Self, PortError>
    where
        I: IntoIterator<Item = VlanId>,
    {
        let allowed: BTreeSet<VlanId> = allowed.into_iter().collect();
        if allowed.is_empty() {
            return Err(PortError::EmptyAllowedSet);
        }
        if native.is_some_and(|vlan| !allowed.contains(&vlan)) {
            return Err(PortError::NativeNotAllowed(native.unwrap()));
        }
        Ok(Self::Trunk { allowed, native })
    }

    pub fn carries(&self, vlan: VlanId) -> bool {
        match self {
            Self::Access { vlan: access } => *access == vlan,
            Self::Trunk { allowed, .. } => allowed.contains(&vlan),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortConfig {
    pub id: PortId,
    pub name: String,
    pub revision: u64,
    pub admin_up: bool,
    pub mode: PortMode,
    pub isolation_group: Option<String>,
    pub mirror_ingress: bool,
    pub mirror_egress: bool,
}

/// One atomic mutation inside a grouped configuration generation.
///
/// A group of [`PortMutation`]s is staged off the active table and committed as
/// a single port-table generation, so forwarding never observes a mixture of
/// rules from a partially updated access/trunk group.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PortMutation {
    /// Insert or replace a complete port configuration.
    Put(PortConfig),
    /// Remove a port, guarded by its expected revision.
    Delete { id: PortId, expected_revision: u64 },
}

impl PortMutation {
    pub fn put(config: PortConfig) -> Self {
        Self::Put(config)
    }

    pub fn delete(id: PortId, expected_revision: u64) -> Self {
        Self::Delete {
            id,
            expected_revision,
        }
    }

    pub fn port_id(&self) -> PortId {
        match self {
            Self::Put(config) => config.id,
            Self::Delete { id, .. } => *id,
        }
    }

    pub fn is_put(&self) -> bool {
        matches!(self, Self::Put(_))
    }

    pub fn is_delete(&self) -> bool {
        matches!(self, Self::Delete { .. })
    }
}

impl PortConfig {
    pub fn access(id: PortId, name: impl Into<String>, vlan: VlanId) -> Self {
        Self {
            id,
            name: name.into(),
            revision: 1,
            admin_up: true,
            mode: PortMode::Access { vlan },
            isolation_group: None,
            mirror_ingress: false,
            mirror_egress: false,
        }
    }

    pub fn trunk(
        id: PortId,
        name: impl Into<String>,
        allowed: impl IntoIterator<Item = VlanId>,
        native: Option<VlanId>,
    ) -> Result<Self, PortError> {
        Ok(Self {
            id,
            name: name.into(),
            revision: 1,
            admin_up: true,
            mode: PortMode::trunk(allowed, native)?,
            isolation_group: None,
            mirror_ingress: false,
            mirror_egress: false,
        })
    }

    pub fn validate(&self) -> Result<(), PortError> {
        if self.name.trim().is_empty() {
            return Err(PortError::EmptyName(self.id));
        }
        if self.revision == 0 {
            return Err(PortError::InvalidRevision(self.id, 0));
        }
        if self
            .isolation_group
            .as_ref()
            .is_some_and(|group| group.trim().is_empty())
        {
            return Err(PortError::EmptyIsolation(self.id));
        }
        if let PortMode::Trunk { allowed, native } = &self.mode {
            if allowed.is_empty() {
                return Err(PortError::EmptyAllowedSet);
            }
            if native.is_some_and(|vlan| !allowed.contains(&vlan)) {
                return Err(PortError::NativeNotAllowed(native.unwrap()));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClassifiedFrame {
    pub frame: EthernetFrame,
    pub vlan: VlanId,
    pub priority: u8,
    pub drop_eligible: bool,
    pub ingress_was_tagged: bool,
    pub ingress_port: PortId,
    pub port_revision: u64,
    pub table_generation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EgressFrame {
    pub frame: EthernetFrame,
    pub port: PortId,
    pub port_revision: u64,
    pub table_generation: u64,
}

#[derive(Clone, Debug, Default)]
pub struct PortTable {
    generation: u64,
    ports: BTreeMap<PortId, PortConfig>,
    names: BTreeMap<String, PortId>,
}

impl PortTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Status view of this table's active generation (a preparation staged in
    /// a private candidate is reported by the owning [`crate::Bridge`]).
    pub fn generation_status(&self) -> GenerationStatus {
        GenerationStatus::new(self.generation, None)
    }

    pub fn len(&self) -> usize {
        self.ports.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ports.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&PortId, &PortConfig)> {
        self.ports.iter()
    }

    pub fn get(&self, id: PortId) -> Option<&PortConfig> {
        self.ports.get(&id)
    }

    pub fn by_name(&self, name: &str) -> Option<&PortConfig> {
        self.names.get(name).and_then(|id| self.ports.get(id))
    }

    pub fn apply(&mut self, config: PortConfig) -> Result<u64, PortError> {
        self.apply_one(config)?;
        self.generation = self.generation.saturating_add(1);
        Ok(self.generation)
    }

    /// Validate and insert one configuration without bumping the table
    /// generation. Used while staging a group into a candidate table so the
    /// whole group can share a single generation at commit.
    pub(crate) fn apply_one(&mut self, config: PortConfig) -> Result<(), PortError> {
        config.validate()?;
        if let Some(existing) = self.ports.get(&config.id) {
            if config.revision <= existing.revision {
                return Err(PortError::StaleRevision {
                    port: config.id,
                    current: existing.revision,
                    offered: config.revision,
                });
            }
        }
        if let Some(owner) = self.names.get(&config.name) {
            if *owner != config.id {
                return Err(PortError::DuplicateName(config.name));
            }
        }
        if let Some(previous) = self.ports.insert(config.id, config.clone()) {
            self.names.remove(&previous.name);
        }
        self.names.insert(config.name.clone(), config.id);
        Ok(())
    }

    pub fn remove(&mut self, id: PortId, expected_revision: u64) -> Result<PortConfig, PortError> {
        let removed = self.remove_one(id, expected_revision)?;
        self.generation = self.generation.saturating_add(1);
        Ok(removed)
    }

    pub(crate) fn remove_one(
        &mut self,
        id: PortId,
        expected_revision: u64,
    ) -> Result<PortConfig, PortError> {
        let current = self.ports.get(&id).ok_or(PortError::UnknownPort(id))?;
        if current.revision != expected_revision {
            return Err(PortError::RevisionMismatch {
                port: id,
                expected: expected_revision,
                actual: current.revision,
            });
        }
        let removed = self.ports.remove(&id).expect("checked port");
        self.names.remove(&removed.name);
        Ok(removed)
    }

    /// Apply a whole group of mutations as one configuration generation.
    ///
    /// All mutations are validated and applied to this table, but the generation
    /// counter advances exactly once. Callers building a staged generation
    /// should invoke this on a private clone and swap the clone in only after
    /// every mutation succeeds, so the active table never exposes a partial
    /// group. On error the receiver may be partially mutated; use a clone when
    /// atomicity of the active table matters.
    pub fn apply_mutations(&mut self, mutations: &[PortMutation]) -> Result<u64, PortError> {
        for mutation in mutations {
            match mutation {
                PortMutation::Put(config) => self.apply_one(config.clone())?,
                PortMutation::Delete {
                    id,
                    expected_revision,
                } => {
                    self.remove_one(*id, *expected_revision)?;
                }
            }
        }
        self.generation = self.generation.saturating_add(1);
        Ok(self.generation)
    }

    /// Apply a group of complete port configurations as one generation
    /// (single generation bump). Each config still obeys the revision contract;
    /// callers updating existing ports must supply a newer revision.
    pub fn apply_batch(&mut self, configs: Vec<PortConfig>) -> Result<u64, PortError> {
        let mutations = configs
            .into_iter()
            .map(PortMutation::Put)
            .collect::<Vec<_>>();
        self.apply_mutations(&mutations)
    }

    /// Build the committed table for a [`crate::generation::ConfigGenerationBatch`]
    /// against this table (a clone with exactly one generation bump).
    pub fn commit_generation_batch(
        &self,
        batch: &crate::generation::ConfigGenerationBatch,
    ) -> Result<PortTable, crate::generation::GenerationError> {
        batch.apply_to(self)
    }

    /// Set the table generation directly. Used by the generation transaction to
    /// reserve the single generation id a staged group will commit under.
    pub(crate) fn set_generation(&mut self, generation: u64) {
        self.generation = generation;
    }

    /// Open a grouped configuration generation against this table, reserving
    /// the next generation id for the whole group.
    pub fn open_generation(&self) -> GenerationPreparation {
        GenerationPreparation::open(self)
    }

    /// Commit a preparation by replacing this table with its candidate in one
    /// assignment. Returns the committed generation.
    pub fn commit_generation_preparation(&mut self, preparation: GenerationPreparation) -> u64 {
        let (candidate, _mutations) = preparation.into_parts();
        *self = candidate;
        self.generation
    }

    pub fn classify_ingress(
        &self,
        ingress: PortId,
        frame: EthernetFrame,
    ) -> Result<ClassifiedFrame, PortError> {
        let port = self
            .ports
            .get(&ingress)
            .ok_or(PortError::UnknownPort(ingress))?;
        if !port.admin_up {
            return Err(PortError::PortDown(ingress));
        }
        let (vlan, priority, drop_eligible, ingress_was_tagged) = match (&port.mode, frame.tag) {
            (PortMode::Access { vlan }, None) => (*vlan, 0, false, false),
            (PortMode::Access { .. }, Some(_)) => return Err(PortError::TaggedOnAccess(ingress)),
            (
                PortMode::Trunk {
                    native: Some(native),
                    ..
                },
                None,
            ) => (*native, 0, false, false),
            (PortMode::Trunk { native: None, .. }, None) => {
                return Err(PortError::MissingNativeVlan(ingress))
            }
            (PortMode::Trunk { native, allowed }, Some(tag)) if tag.vid == 0 => {
                let vlan = native.ok_or(PortError::PriorityTagWithoutNative(ingress))?;
                if !allowed.contains(&vlan) {
                    return Err(PortError::VlanNotAllowed(ingress, vlan));
                }
                (vlan, tag.pcp, tag.dei, true)
            }
            (PortMode::Trunk { allowed, .. }, Some(tag)) => {
                let vlan = VlanId::new(tag.vid).map_err(PortError::Codec)?;
                if !allowed.contains(&vlan) {
                    return Err(PortError::VlanNotAllowed(ingress, vlan));
                }
                (vlan, tag.pcp, tag.dei, true)
            }
        };
        Ok(ClassifiedFrame {
            frame: frame.with_tag(None),
            vlan,
            priority,
            drop_eligible,
            ingress_was_tagged,
            ingress_port: ingress,
            port_revision: port.revision,
            table_generation: self.generation,
        })
    }

    pub fn encode_egress(
        &self,
        classified: &ClassifiedFrame,
        egress: PortId,
        expected_generation: u64,
    ) -> Result<EgressFrame, PortError> {
        if expected_generation != self.generation {
            return Err(PortError::TableChanged {
                expected: expected_generation,
                actual: self.generation,
            });
        }
        let port = self
            .ports
            .get(&egress)
            .ok_or(PortError::UnknownPort(egress))?;
        if !port.admin_up {
            return Err(PortError::PortDown(egress));
        }
        let tag = match &port.mode {
            PortMode::Access { vlan } if *vlan == classified.vlan => None,
            PortMode::Access { .. } => {
                return Err(PortError::VlanNotAllowed(egress, classified.vlan))
            }
            PortMode::Trunk { allowed, native } => {
                if !allowed.contains(&classified.vlan) {
                    return Err(PortError::VlanNotAllowed(egress, classified.vlan));
                }
                if *native == Some(classified.vlan) {
                    None
                } else {
                    Some(
                        VlanTag::new(
                            classified.priority,
                            classified.drop_eligible,
                            classified.vlan.get(),
                        )
                        .map_err(PortError::Codec)?,
                    )
                }
            }
        };
        Ok(EgressFrame {
            frame: classified.frame.with_tag(tag),
            port: egress,
            port_revision: port.revision,
            table_generation: self.generation,
        })
    }

    pub fn may_communicate(&self, ingress: PortId, egress: PortId) -> Result<bool, PortError> {
        if ingress == egress {
            return Ok(false);
        }
        let source = self
            .ports
            .get(&ingress)
            .ok_or(PortError::UnknownPort(ingress))?;
        let target = self
            .ports
            .get(&egress)
            .ok_or(PortError::UnknownPort(egress))?;
        Ok(!matches!(
            (&source.isolation_group, &target.isolation_group),
            (Some(left), Some(right)) if left == right
        ))
    }

    pub fn vlan_members(&self, vlan: VlanId) -> impl Iterator<Item = PortId> + '_ {
        self.ports
            .values()
            .filter(move |port| port.admin_up && port.mode.carries(vlan))
            .map(|port| port.id)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PortError {
    ReservedPort(u16),
    UnknownPort(PortId),
    PortDown(PortId),
    EmptyName(PortId),
    DuplicateName(String),
    EmptyIsolation(PortId),
    EmptyAllowedSet,
    NativeNotAllowed(VlanId),
    InvalidRevision(PortId, u64),
    StaleRevision {
        port: PortId,
        current: u64,
        offered: u64,
    },
    RevisionMismatch {
        port: PortId,
        expected: u64,
        actual: u64,
    },
    TaggedOnAccess(PortId),
    MissingNativeVlan(PortId),
    PriorityTagWithoutNative(PortId),
    VlanNotAllowed(PortId, VlanId),
    TableChanged {
        expected: u64,
        actual: u64,
    },
    Codec(CodecError),
}

impl Display for PortError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReservedPort(port) => write!(f, "port {port} is reserved"),
            Self::UnknownPort(port) => write!(f, "unknown port {port}"),
            Self::PortDown(port) => write!(f, "port {port} is administratively down"),
            Self::EmptyName(port) => write!(f, "port {port} has an empty name"),
            Self::DuplicateName(name) => write!(f, "port name {name} already exists"),
            Self::EmptyIsolation(port) => write!(f, "port {port} has an empty isolation group"),
            Self::EmptyAllowedSet => write!(f, "trunk allowed VLAN set is empty"),
            Self::NativeNotAllowed(vlan) => write!(f, "native VLAN {vlan} is not allowed"),
            Self::InvalidRevision(port, revision) => {
                write!(f, "port {port} has invalid revision {revision}")
            }
            Self::StaleRevision {
                port,
                current,
                offered,
            } => write!(
                f,
                "port {port} revision {offered} is not newer than {current}"
            ),
            Self::RevisionMismatch {
                port,
                expected,
                actual,
            } => write!(
                f,
                "port {port} revision mismatch: expected {expected}, actual {actual}"
            ),
            Self::TaggedOnAccess(port) => {
                write!(f, "tagged ingress is not accepted on access port {port}")
            }
            Self::MissingNativeVlan(port) => {
                write!(f, "untagged ingress on trunk {port} has no native VLAN")
            }
            Self::PriorityTagWithoutNative(port) => {
                write!(f, "priority tag on trunk {port} has no native VLAN")
            }
            Self::VlanNotAllowed(port, vlan) => {
                write!(f, "VLAN {vlan} is not carried by port {port}")
            }
            Self::TableChanged { expected, actual } => write!(
                f,
                "port table changed from generation {expected} to {actual}"
            ),
            Self::Codec(error) => error.fmt(f),
        }
    }
}

impl Error for PortError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::MacAddr;

    fn vlan(value: u16) -> VlanId {
        VlanId::new(value).unwrap()
    }
    fn port(value: u16) -> PortId {
        PortId::new(value).unwrap()
    }
    fn frame(tag: Option<VlanTag>) -> EthernetFrame {
        EthernetFrame::new(
            MacAddr::BROADCAST,
            MacAddr::new([2, 0, 0, 0, 0, 1]),
            tag,
            0x0800,
            vec![1],
        )
        .unwrap()
    }

    #[test]
    fn access_and_trunk_apply_inverse_wire_rules() {
        let mut table = PortTable::new();
        table
            .apply(PortConfig::access(port(1), "a", vlan(10)))
            .unwrap();
        table
            .apply(PortConfig::trunk(port(2), "t", [vlan(10), vlan(20)], None).unwrap())
            .unwrap();
        let classified = table.classify_ingress(port(1), frame(None)).unwrap();
        let outgoing = table
            .encode_egress(&classified, port(2), table.generation())
            .unwrap();
        assert_eq!(outgoing.frame.tag.unwrap().vid, 10);
        let back = table.classify_ingress(port(2), outgoing.frame).unwrap();
        assert_eq!(
            table
                .encode_egress(&back, port(1), table.generation())
                .unwrap()
                .frame
                .tag,
            None
        );
    }

    #[test]
    fn native_and_priority_tags_are_distinguished() {
        let mut table = PortTable::new();
        table
            .apply(PortConfig::trunk(port(2), "t", [vlan(10)], Some(vlan(10))).unwrap())
            .unwrap();
        let untagged = table.classify_ingress(port(2), frame(None)).unwrap();
        let priority = table
            .classify_ingress(port(2), frame(Some(VlanTag::new(6, false, 0).unwrap())))
            .unwrap();
        assert!(!untagged.ingress_was_tagged);
        assert!(priority.ingress_was_tagged);
        assert_eq!(priority.priority, 6);
    }

    #[test]
    fn same_isolation_group_cannot_communicate() {
        let mut left = PortConfig::access(port(1), "a", vlan(10));
        left.isolation_group = Some("tenant-edge".into());
        let mut right = PortConfig::access(port(2), "b", vlan(10));
        right.isolation_group = Some("tenant-edge".into());
        let mut table = PortTable::new();
        table.apply(left).unwrap();
        table.apply(right).unwrap();
        assert!(!table.may_communicate(port(1), port(2)).unwrap());
    }
}
