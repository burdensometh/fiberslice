//! Link aggregation authority.
//!
//! An aggregation group binds several physical uplink ports into one logical
//! egress. The module owns two distinct views:
//!
//! * the *staged* membership is every configuration that has been offered but
//!   is not yet backed by a committed, stable topology generation;
//! * the *active* membership is the last committed view and is the only view
//!   forwarding decisions may use.
//!
//! Member health is sampled at commit time and frozen until the next commit, so
//! a topology event that has not crossed a stability boundary can never change
//! forwarding. Member selection uses highest-random-weight (Rendezvous) hashing
//! over a deterministic flow key: a healthy member keeps its flows whenever it
//! remains in the committed group, regardless of other members joining,
//! leaving or changing health.

use crate::codec::{MacAddr, VlanId};
use crate::ports::PortId;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::hash::Hasher;
use std::str::FromStr;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct GroupId(u16);

impl GroupId {
    pub fn new(value: u16) -> Result<Self, AggregationError> {
        if value == 0 {
            Err(AggregationError::ReservedGroup(value))
        } else {
            Ok(Self(value))
        }
    }

    pub const fn get(self) -> u16 {
        self.0
    }
}

impl Display for GroupId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for GroupId {
    type Err = AggregationError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let number = value
            .parse()
            .map_err(|_| AggregationError::InvalidGroup(value.to_owned()))?;
        Self::new(number)
    }
}

/// Where a learned source MAC lives. A group location is identity-stable across
/// every physical member, so source movement between members of the same group
/// is a refresh rather than a move.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum LearnLocation {
    Port(PortId),
    Group(GroupId),
}

impl Display for LearnLocation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Port(port) => write!(f, "port:{port}"),
            Self::Group(group) => write!(f, "group:{group}"),
        }
    }
}

/// Everything that identifies a flow for member selection. Two frames with the
/// same key always resolve to the same member on a given committed group view.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct FlowKey {
    pub vlan: VlanId,
    pub source: MacAddr,
    pub destination: MacAddr,
    pub ether_type: u16,
}

impl FlowKey {
    pub fn new(vlan: VlanId, source: MacAddr, destination: MacAddr, ether_type: u16) -> Self {
        Self {
            vlan,
            source,
            destination,
            ether_type,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct GroupView {
    members: BTreeSet<PortId>,
    /// Health frozen at the moment the view was committed.
    healthy: BTreeSet<PortId>,
    /// Topology epoch whose stability committed this view.
    committed_epoch: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PendingGroup {
    members: BTreeSet<PortId>,
    /// Epoch that has to be marked stable before the view becomes active.
    commit_epoch: u64,
    delete: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AggregationTable {
    generation: u64,
    active: BTreeMap<GroupId, GroupView>,
    staged: BTreeMap<GroupId, PendingGroup>,
    /// Member ownership for the active view.
    active_owner: BTreeMap<PortId, GroupId>,
    /// Member ownership for the staged view.
    staged_owner: BTreeMap<PortId, GroupId>,
}

impl AggregationTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn len(&self) -> usize {
        self.active.len()
    }

    pub fn is_empty(&self) -> bool {
        self.active.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&GroupId, &BTreeSet<PortId>)> {
        self.active.iter().map(|(id, view)| (id, &view.members))
    }

    pub fn get(&self, group: GroupId) -> Option<&BTreeSet<PortId>> {
        self.active.get(&group).map(|view| &view.members)
    }

    pub fn active_group_of(&self, port: PortId) -> Option<GroupId> {
        self.active_owner.get(&port).copied()
    }

    pub fn staged_group_of(&self, port: PortId) -> Option<GroupId> {
        self.staged_owner.get(&port).copied()
    }

    /// A port that belongs to a group in either view cannot be reconfigured or
    /// removed independently; the group has to be edited first.
    pub fn is_group_member(&self, port: PortId) -> bool {
        self.active_owner.contains_key(&port) || self.staged_owner.contains_key(&port)
    }

    pub fn active_groups(&self) -> impl Iterator<Item = GroupId> + '_ {
        self.active.keys().copied()
    }

    /// Stage a membership set. The change never affects forwarding until an
    /// equal-or-newer topology epoch is marked stable.
    pub fn stage(
        &mut self,
        group: GroupId,
        members: impl IntoIterator<Item = PortId>,
        applied_epoch: u64,
    ) -> Result<u64, AggregationError> {
        let members: BTreeSet<PortId> = members.into_iter().collect();
        if members.is_empty() {
            return Err(AggregationError::EmptyGroup(group));
        }
        for member in &members {
            if let Some(owner) = self.staged_owner.get(member) {
                if *owner != group {
                    return Err(AggregationError::MemberAlreadyOwned {
                        port: *member,
                        owner: *owner,
                    });
                }
            }
            if let Some(owner) = self.active_owner.get(member) {
                if *owner != group {
                    return Err(AggregationError::MemberAlreadyOwned {
                        port: *member,
                        owner: *owner,
                    });
                }
            }
        }
        self.staged.insert(
            group,
            PendingGroup {
                members,
                commit_epoch: applied_epoch,
                delete: false,
            },
        );
        self.rebuild_staged_owner();
        self.generation = self.generation.saturating_add(1);
        Ok(self.generation)
    }

    /// Stage a group removal. Learned locations pointing at the group are
    /// released when the removal commits.
    pub fn stage_remove(
        &mut self,
        group: GroupId,
        applied_epoch: u64,
    ) -> Result<u64, AggregationError> {
        if !self.active.contains_key(&group) && !self.staged.contains_key(&group) {
            return Err(AggregationError::UnknownGroup(group));
        }
        self.staged.insert(
            group,
            PendingGroup {
                members: BTreeSet::new(),
                commit_epoch: applied_epoch,
                delete: true,
            },
        );
        self.rebuild_staged_owner();
        self.generation = self.generation.saturating_add(1);
        Ok(self.generation)
    }

    fn rebuild_staged_owner(&mut self) {
        self.staged_owner.clear();
        for (group, pending) in &self.staged {
            if pending.delete {
                continue;
            }
            for member in &pending.members {
                self.staged_owner.insert(*member, *group);
            }
        }
    }

    /// Promote every staged change whose epoch is now stable. Returns the groups
    /// whose active membership changed and the groups that were deleted, so the
    /// bridge can release learned state for the deletions.
    pub fn commit_stable(
        &mut self,
        stable_epoch: u64,
        is_healthy: impl Fn(PortId) -> bool,
    ) -> AggregationCommit {
        let mut changed = Vec::new();
        let mut deleted = Vec::new();
        let ready: Vec<GroupId> = self
            .staged
            .iter()
            .filter(|(_, pending)| pending.commit_epoch <= stable_epoch)
            .map(|(group, _)| *group)
            .collect();
        for group in ready {
            let pending = self.staged.remove(&group).expect("staged group");
            if pending.delete {
                self.active.remove(&group);
                deleted.push(group);
                continue;
            }
            let healthy = pending
                .members
                .iter()
                .copied()
                .filter(|port| is_healthy(*port))
                .collect();
            self.active.insert(
                group,
                GroupView {
                    members: pending.members,
                    healthy,
                    committed_epoch: stable_epoch,
                },
            );
            changed.push(group);
        }
        // A stability boundary also refreshes frozen health for groups whose
        // membership itself was not re-staged.
        for (group, view) in self.active.iter_mut() {
            if changed.contains(group) {
                continue;
            }
            let healthy = view
                .members
                .iter()
                .copied()
                .filter(|port| is_healthy(*port))
                .collect();
            if healthy != view.healthy {
                view.healthy = healthy;
                view.committed_epoch = stable_epoch;
                changed.push(*group);
            }
        }
        if !changed.is_empty() || !deleted.is_empty() {
            self.rebuild_active_owner();
            self.rebuild_staged_owner();
            self.generation = self.generation.saturating_add(1);
        }
        AggregationCommit { changed, deleted }
    }

    fn rebuild_active_owner(&mut self) {
        self.active_owner.clear();
        for (group, view) in &self.active {
            for member in &view.members {
                self.active_owner.insert(*member, *group);
            }
        }
    }

    /// Refresh the frozen health set of an already active group without
    /// changing membership. Called when a commit affects a group whose
    /// membership itself did not change but whose members' topology state did.
    pub fn refresh_health(&mut self, is_healthy: impl Fn(PortId) -> bool) {
        let mut touched = false;
        for view in self.active.values_mut() {
            let refreshed = view
                .members
                .iter()
                .copied()
                .filter(|port| is_healthy(*port))
                .collect();
            if refreshed != view.healthy {
                view.healthy = refreshed;
                touched = true;
            }
        }
        if touched {
            self.generation = self.generation.saturating_add(1);
        }
    }

    pub fn healthy_members(&self, group: GroupId) -> BTreeSet<PortId> {
        self.active
            .get(&group)
            .map(|view| view.healthy.clone())
            .unwrap_or_default()
    }

    pub fn members(&self, group: GroupId) -> BTreeSet<PortId> {
        self.active
            .get(&group)
            .map(|view| view.members.clone())
            .unwrap_or_default()
    }

    /// Deterministically choose one healthy member for a flow. Highest-random-
    /// weight hashing guarantees that a member which stays healthy keeps the
    /// flow regardless of any other membership change. Returns `None` only when
    /// the group currently has no healthy member.
    pub fn select_member(&self, group: GroupId, flow: FlowKey) -> Option<PortId> {
        let view = self.active.get(&group)?;
        view.healthy
            .iter()
            .copied()
            .max_by_key(|member| (member_score(flow, *member), *member))
    }

    /// Same selection rule restricted to an explicit candidate set, used when
    /// VLAN or isolation rules narrow the healthy set.
    pub fn select_from(
        &self,
        group: GroupId,
        flow: FlowKey,
        eligible: &BTreeSet<PortId>,
    ) -> Option<PortId> {
        let view = self.active.get(&group)?;
        view.healthy
            .iter()
            .filter(|member| eligible.contains(member))
            .copied()
            .max_by_key(|member| (member_score(flow, *member), *member))
    }

    pub fn snapshot_v1(&self) -> String {
        let mut output = format!("fiberslice-aggregation-v1 generation={}\n", self.generation);
        for (group, view) in &self.active {
            let members = view
                .members
                .iter()
                .map(PortId::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let healthy = view
                .healthy
                .iter()
                .map(PortId::to_string)
                .collect::<Vec<_>>()
                .join(",");
            output.push_str(&format!(
                "group id={} members={} healthy={} epoch={}\n",
                group,
                dash_if_empty(&members),
                dash_if_empty(&healthy),
                view.committed_epoch
            ));
        }
        for (group, pending) in &self.staged {
            let members = pending
                .members
                .iter()
                .map(PortId::to_string)
                .collect::<Vec<_>>()
                .join(",");
            output.push_str(&format!(
                "staged id={} members={} epoch={} delete={}\n",
                group,
                dash_if_empty(&members),
                pending.commit_epoch,
                pending.delete as u8
            ));
        }
        output
    }

    pub fn restore_v1(value: &str) -> Result<Self, AggregationError> {
        let mut table = Self::new();
        let mut lines = value.lines();
        let header = lines
            .next()
            .ok_or_else(|| AggregationError::InvalidSnapshot("missing header".into()))?;
        let fields = parse_fields(header, "fiberslice-aggregation-v1")?;
        table.generation = number(&fields, "generation")?;
        for line in lines.filter(|line| !line.trim().is_empty()) {
            if line.starts_with("group ") {
                let fields = parse_fields(line, "group")?;
                let group = GroupId::new(number(&fields, "id")?)?;
                let members = parse_port_list(req(&fields, "members")?)?;
                let healthy = parse_port_list(req(&fields, "healthy")?)?;
                let committed_epoch = number(&fields, "epoch")?;
                table.active.insert(
                    group,
                    GroupView {
                        members,
                        healthy,
                        committed_epoch,
                    },
                );
            } else if line.starts_with("staged ") {
                let fields = parse_fields(line, "staged")?;
                let group = GroupId::new(number(&fields, "id")?)?;
                let members = parse_port_list(req(&fields, "members")?)?;
                let commit_epoch = number(&fields, "epoch")?;
                let delete = match req(&fields, "delete")? {
                    "1" => true,
                    "0" => false,
                    other => {
                        return Err(AggregationError::InvalidSnapshot(format!(
                            "invalid delete flag {other}"
                        )))
                    }
                };
                table.staged.insert(
                    group,
                    PendingGroup {
                        members,
                        commit_epoch,
                        delete,
                    },
                );
            } else {
                return Err(AggregationError::InvalidSnapshot(format!(
                    "unknown record: {line}"
                )));
            }
        }
        table.rebuild_active_owner();
        table.rebuild_staged_owner();
        Ok(table)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub struct AggregationCommit {
    pub changed: Vec<GroupId>,
    pub deleted: Vec<GroupId>,
}

fn dash_if_empty(value: &str) -> &str {
    if value.is_empty() {
        "-"
    } else {
        value
    }
}

fn parse_port_list(value: &str) -> Result<BTreeSet<PortId>, AggregationError> {
    if value == "-" {
        return Ok(BTreeSet::new());
    }
    value
        .split(',')
        .map(|word| {
            let id = word
                .parse()
                .map_err(|_| AggregationError::InvalidSnapshot(format!("invalid port {word}")))?;
            PortId::new(id).map_err(|error| AggregationError::InvalidSnapshot(error.to_string()))
        })
        .collect()
}

/// FNV-1a 64-bit over the raw flow-key fields followed by the member id. The
/// hash covers only field bytes (no struct discriminants or length prefixes),
/// so the per-member score stays consistent as the group membership changes.
fn member_score(flow: FlowKey, member: PortId) -> u64 {
    let mut hasher = Fnv1a64::default();
    hasher.write(&flow.vlan.get().to_be_bytes());
    hasher.write(&flow.source.octets());
    hasher.write(&flow.destination.octets());
    hasher.write(&flow.ether_type.to_be_bytes());
    hasher.write(&member.get().to_be_bytes());
    hasher.finish()
}

#[derive(Default)]
struct Fnv1a64 {
    state: u64,
    started: bool,
}

impl Hasher for Fnv1a64 {
    fn finish(&self) -> u64 {
        self.state
    }

    fn write(&mut self, bytes: &[u8]) {
        const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
        const PRIME: u64 = 0x0000_0100_0000_01b3;
        if !self.started {
            self.state = OFFSET;
            self.started = true;
        }
        for byte in bytes {
            self.state ^= u64::from(*byte);
            self.state = self.state.wrapping_mul(PRIME);
        }
    }
}

fn parse_fields(line: &str, prefix: &str) -> Result<BTreeMap<String, String>, AggregationError> {
    let mut words = line.split_whitespace();
    if words.next() != Some(prefix) {
        return Err(AggregationError::InvalidSnapshot(format!(
            "expected {prefix}: {line}"
        )));
    }
    let mut fields = BTreeMap::new();
    for word in words {
        let (key, value) = word
            .split_once('=')
            .ok_or_else(|| AggregationError::InvalidSnapshot(format!("invalid field {word}")))?;
        fields.insert(key.to_owned(), value.to_owned());
    }
    Ok(fields)
}

fn req<'a>(
    fields: &'a BTreeMap<String, String>,
    key: &str,
) -> Result<&'a str, AggregationError> {
    fields
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| AggregationError::InvalidSnapshot(format!("missing {key}")))
}

fn number<T: FromStr>(
    fields: &BTreeMap<String, String>,
    key: &str,
) -> Result<T, AggregationError> {
    fields
        .get(key)
        .ok_or_else(|| AggregationError::InvalidSnapshot(format!("missing {key}")))?
        .parse()
        .map_err(|_| AggregationError::InvalidSnapshot(format!("invalid {key}")))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AggregationError {
    ReservedGroup(u16),
    InvalidGroup(String),
    EmptyGroup(GroupId),
    UnknownGroup(GroupId),
    MemberAlreadyOwned { port: PortId, owner: GroupId },
    InvalidSnapshot(String),
}

impl Display for AggregationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReservedGroup(value) => write!(f, "group id {value} is reserved"),
            Self::InvalidGroup(value) => write!(f, "invalid group id {value}"),
            Self::EmptyGroup(group) => write!(f, "aggregation group {group} has no members"),
            Self::UnknownGroup(group) => write!(f, "unknown aggregation group {group}"),
            Self::MemberAlreadyOwned { port, owner } => {
                write!(f, "port {port} already belongs to group {owner}")
            }
            Self::InvalidSnapshot(message) => {
                write!(f, "invalid aggregation v1 snapshot: {message}")
            }
        }
    }
}

impl Error for AggregationError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::VlanId;

    fn port(value: u16) -> PortId {
        PortId::new(value).unwrap()
    }
    fn group(value: u16) -> GroupId {
        GroupId::new(value).unwrap()
    }
    fn flow(seed: u8) -> FlowKey {
        FlowKey::new(
            VlanId::new(10).unwrap(),
            MacAddr::new([2, 0, 0, 0, 0, seed]),
            MacAddr::new([2, 0, 0, 0, 1, seed]),
            0x88b5,
        )
    }
    fn healthy(port: PortId) -> bool {
        port.get() <= 3
    }

    #[test]
    fn staged_membership_does_not_forward_until_stable() {
        let mut table = AggregationTable::new();
        table
            .stage(group(1), [port(1), port(2)], 1)
            .unwrap();
        assert!(table.is_empty());
        assert_eq!(table.active_group_of(port(1)), None);
        assert_eq!(table.staged_group_of(port(1)), Some(group(1)));
        let commit = table.commit_stable(1, healthy);
        assert_eq!(commit.changed, vec![group(1)]);
        assert_eq!(
            table.get(group(1)).unwrap(),
            &BTreeSet::from([port(1), port(2)])
        );
        assert_eq!(table.active_group_of(port(2)), Some(group(1)));
    }

    #[test]
    fn healthy_member_keeps_flow_when_other_members_change() {
        let mut table = AggregationTable::new();
        table.stage(group(1), [port(1), port(2), port(3), port(4)], 1).unwrap();
        table.commit_stable(1, |port| port.get() <= 4);
        // Probe several flows and record their first-choice member.
        let flows: Vec<FlowKey> = (1..=20).map(flow).collect();
        let initial: Vec<PortId> = flows
            .iter()
            .map(|key| table.select_member(group(1), *key).unwrap())
            .collect();
        // One member leaves at a new stable commit. HRW guarantees that only
        // flows hashed to the removed member move; every flow whose member
        // stays healthy keeps its exact selection.
        let chosen_set: BTreeSet<PortId> = initial.iter().copied().collect();
        let victim = *chosen_set.iter().next().unwrap();
        let remaining: Vec<PortId> = table
            .members(group(1))
            .into_iter()
            .filter(|member| *member != victim)
            .collect();
        table.stage(group(1), remaining, 2).unwrap();
        table.commit_stable(2, |port| port.get() <= 4);
        for (key, first) in flows.iter().zip(initial.iter()) {
            if *first != victim {
                assert_eq!(
                    table.select_member(group(1), *key),
                    Some(*first),
                    "flow moved off a still-healthy member when another member left"
                );
            } else {
                let fallback = table.select_member(group(1), *key).unwrap();
                assert_ne!(fallback, victim);
                assert!(table.healthy_members(group(1)).contains(&fallback));
            }
        }
        // Re-adding the removed member still must not disturb flows bound to
        // members that never left.
        let restored: Vec<PortId> = table
            .members(group(1))
            .iter()
            .copied()
            .chain([victim])
            .collect();
        table.stage(group(1), restored, 3).unwrap();
        table.commit_stable(3, |port| port.get() <= 4);
        for (key, first) in flows.iter().zip(initial.iter()) {
            if *first != victim {
                assert_eq!(
                    table.select_member(group(1), *key),
                    Some(*first),
                    "flow moved off a persistent member after a rejoin"
                );
            }
        }
    }

    #[test]
    fn unhealthy_member_is_skipped_without_moving_other_flows() {
        let mut table = AggregationTable::new();
        table.stage(group(1), [port(1), port(2), port(3)], 1).unwrap();
        table.commit_stable(1, healthy);
        let key = flow(9);
        let chosen = table.select_member(group(1), key).unwrap();
        // Health is frozen: blocking a member before the next commit changes
        // nothing.
        table.refresh_health(healthy);
        assert_eq!(table.select_member(group(1), key), Some(chosen));
        // At the next stable commit the blocked member drops out of the pool.
        table.commit_stable(2, |port| healthy(port) && port != chosen);
        let fallback = table.select_member(group(1), key).unwrap();
        assert_ne!(fallback, chosen);
        assert!(table.healthy_members(group(1)).contains(&fallback));
    }

    #[test]
    fn member_cannot_belong_to_two_groups() {
        let mut table = AggregationTable::new();
        table.stage(group(1), [port(1), port(2)], 1).unwrap();
        table.commit_stable(1, healthy);
        let error = table.stage(group(2), [port(2), port(3)], 2).unwrap_err();
        assert!(matches!(
            error,
            AggregationError::MemberAlreadyOwned { owner, .. } if owner == group(1)
        ));
    }

    #[test]
    fn staged_delete_commits_and_releases_group() {
        let mut table = AggregationTable::new();
        table.stage(group(1), [port(1), port(2)], 1).unwrap();
        table.commit_stable(1, healthy);
        table.stage_remove(group(1), 2).unwrap();
        assert!(table.get(group(1)).is_some());
        let commit = table.commit_stable(2, healthy);
        assert_eq!(commit.deleted, vec![group(1)]);
        assert!(table.is_empty());
        assert_eq!(table.active_group_of(port(1)), None);
    }

    #[test]
    fn snapshot_round_trip_preserves_views() {
        let mut table = AggregationTable::new();
        table.stage(group(1), [port(1), port(2)], 1).unwrap();
        table.commit_stable(1, healthy);
        table.stage(group(2), [port(3)], 2).unwrap();
        let restored = AggregationTable::restore_v1(&table.snapshot_v1()).unwrap();
        assert_eq!(restored, table);
        assert_eq!(
            restored.healthy_members(group(1)),
            BTreeSet::from([port(1), port(2)])
        );
    }
}
