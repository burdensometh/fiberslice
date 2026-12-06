use crate::codec::{CodecError, EthernetFrame, VlanId, VlanTag};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter};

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
    /// Per-port VLAN translation: each declared external wire tag maps to an
    /// internal bridge domain (itself expressed as a VLAN id). Two sites may
    /// carry the same domain on different external tags, and identical
    /// external numbers on different ports stay isolated because learning and
    /// flooding key on the internal domain. Each domain may be mapped by at
    /// most one external tag per port so egress rewriting is unambiguous.
    Translated {
        mappings: BTreeMap<VlanId, VlanId>,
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

    pub fn translated<I>(mappings: I) -> Result<Self, PortError>
    where
        I: IntoIterator<Item = (VlanId, VlanId)>,
    {
        let mappings: BTreeMap<VlanId, VlanId> = mappings.into_iter().collect();
        validate_mappings(&mappings)?;
        Ok(Self::Translated { mappings })
    }

    pub fn carries(&self, vlan: VlanId) -> bool {
        match self {
            Self::Access { vlan: access } => *access == vlan,
            Self::Trunk { allowed, .. } => allowed.contains(&vlan),
            Self::Translated { mappings } => mappings.values().any(|domain| *domain == vlan),
        }
    }
}

fn validate_mappings(mappings: &BTreeMap<VlanId, VlanId>) -> Result<(), PortError> {
    if mappings.is_empty() {
        return Err(PortError::EmptyMappingSet);
    }
    let mut domains = BTreeSet::new();
    for domain in mappings.values() {
        if !domains.insert(*domain) {
            return Err(PortError::DuplicateMappedDomain(*domain));
        }
    }
    Ok(())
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

    pub fn translated(
        id: PortId,
        name: impl Into<String>,
        mappings: impl IntoIterator<Item = (VlanId, VlanId)>,
    ) -> Result<Self, PortError> {
        Ok(Self {
            id,
            name: name.into(),
            revision: 1,
            admin_up: true,
            mode: PortMode::translated(mappings)?,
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
        if let PortMode::Translated { mappings } = &self.mode {
            validate_mappings(mappings)?;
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
        self.generation = self.generation.saturating_add(1);
        Ok(self.generation)
    }

    pub fn remove(&mut self, id: PortId, expected_revision: u64) -> Result<PortConfig, PortError> {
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
        self.generation = self.generation.saturating_add(1);
        Ok(removed)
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
            (PortMode::Translated { .. }, None) => {
                return Err(PortError::UntaggedOnMapped(ingress))
            }
            (PortMode::Translated { .. }, Some(tag)) if tag.vid == 0 => {
                return Err(PortError::UnmappedTag {
                    port: ingress,
                    vid: tag.vid,
                })
            }
            (PortMode::Translated { mappings }, Some(tag)) => {
                let external = VlanId::new(tag.vid).map_err(PortError::Codec)?;
                let domain = mappings
                    .get(&external)
                    .copied()
                    .ok_or(PortError::UnmappedTag {
                        port: ingress,
                        vid: tag.vid,
                    })?;
                (domain, tag.pcp, tag.dei, true)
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
            PortMode::Translated { mappings } => {
                let external = mappings
                    .iter()
                    .find(|(_, domain)| **domain == classified.vlan)
                    .map(|(external, _)| *external)
                    .ok_or(PortError::VlanNotAllowed(egress, classified.vlan))?;
                Some(
                    VlanTag::new(
                        classified.priority,
                        classified.drop_eligible,
                        external.get(),
                    )
                    .map_err(PortError::Codec)?,
                )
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
    EmptyMappingSet,
    DuplicateMappedDomain(VlanId),
    UntaggedOnMapped(PortId),
    UnmappedTag {
        port: PortId,
        vid: u16,
    },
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
            Self::EmptyMappingSet => write!(f, "translated port declares no tag mappings"),
            Self::DuplicateMappedDomain(vlan) => write!(
                f,
                "bridge domain {vlan} is mapped by multiple external tags on one port"
            ),
            Self::UntaggedOnMapped(port) => {
                write!(
                    f,
                    "untagged ingress on mapped port {port} has no declared bridge domain"
                )
            }
            Self::UnmappedTag { port, vid } => {
                write!(f, "tag {vid} is not declared on mapped port {port}")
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

    #[test]
    fn translated_ports_share_one_domain_on_different_external_tags() {
        let mut table = PortTable::new();
        table
            .apply(PortConfig::translated(port(1), "site-a", [(vlan(100), vlan(10))]).unwrap())
            .unwrap();
        table
            .apply(PortConfig::translated(port(2), "site-b", [(vlan(200), vlan(10))]).unwrap())
            .unwrap();
        let classified = table
            .classify_ingress(port(1), frame(Some(VlanTag::new(0, false, 100).unwrap())))
            .unwrap();
        assert_eq!(classified.vlan, vlan(10));
        assert!(classified.ingress_was_tagged);
        assert!(classified.frame.tag.is_none());
        let outgoing = table
            .encode_egress(&classified, port(2), table.generation())
            .unwrap();
        assert_eq!(outgoing.frame.tag.unwrap().vid, 200);
        let back = table.classify_ingress(port(2), outgoing.frame).unwrap();
        assert_eq!(back.vlan, vlan(10));
        assert_eq!(
            table
                .encode_egress(&back, port(1), table.generation())
                .unwrap()
                .frame
                .tag
                .unwrap()
                .vid,
            100
        );
    }

    #[test]
    fn translated_port_rejects_undeclared_untagged_and_priority_frames() {
        let mut table = PortTable::new();
        table
            .apply(PortConfig::translated(port(1), "site-a", [(vlan(100), vlan(10))]).unwrap())
            .unwrap();
        assert!(matches!(
            table.classify_ingress(port(1), frame(Some(VlanTag::new(0, false, 555).unwrap()))),
            Err(PortError::UnmappedTag { vid: 555, .. })
        ));
        assert!(matches!(
            table.classify_ingress(port(1), frame(None)),
            Err(PortError::UntaggedOnMapped(p)) if p == port(1)
        ));
        assert!(matches!(
            table.classify_ingress(port(1), frame(Some(VlanTag::new(7, false, 0).unwrap()))),
            Err(PortError::UnmappedTag { vid: 0, .. })
        ));
    }

    #[test]
    fn translated_mappings_need_unique_domains() {
        assert!(matches!(
            PortMode::translated(Vec::<(VlanId, VlanId)>::new()),
            Err(PortError::EmptyMappingSet)
        ));
        assert!(matches!(
            PortMode::translated([(vlan(100), vlan(10)), (vlan(200), vlan(10))]),
            Err(PortError::DuplicateMappedDomain(d)) if d == vlan(10)
        ));
        let mut config =
            PortConfig::translated(port(1), "site-a", [(vlan(100), vlan(10))]).unwrap();
        config.mode = PortMode::Translated {
            mappings: [(vlan(100), vlan(10)), (vlan(200), vlan(10))]
                .into_iter()
                .collect(),
        };
        let mut table = PortTable::new();
        assert!(matches!(
            table.apply(config),
            Err(PortError::DuplicateMappedDomain(d)) if d == vlan(10)
        ));
    }

    #[test]
    fn same_external_number_on_two_ports_stays_in_separate_domains() {
        let mut table = PortTable::new();
        table
            .apply(PortConfig::translated(port(1), "site-a", [(vlan(100), vlan(10))]).unwrap())
            .unwrap();
        table
            .apply(PortConfig::translated(port(2), "site-c", [(vlan(100), vlan(20))]).unwrap())
            .unwrap();
        let tagged = frame(Some(VlanTag::new(0, false, 100).unwrap()));
        let a = table.classify_ingress(port(1), tagged.clone()).unwrap();
        let c = table.classify_ingress(port(2), tagged).unwrap();
        assert_eq!(a.vlan, vlan(10));
        assert_eq!(c.vlan, vlan(20));
    }
}
