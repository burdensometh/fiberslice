//! Time-limited multicast group membership registry for bridge domains.
//!
//! The registry is the control-plane authority for *who asked to receive a
//! multicast group*. It is keyed by `(VLAN, multicast group MAC, port)` and
//! every registration carries an absolute deadline plus a monotonically
//! increasing generation. Renewal upserts the same identity with a later
//! deadline and a fresh generation; expiry tokens from the previous deadline
//! are retained in a deterministic queue but can only remove a membership when
//! their generation still matches the current record. This makes
//! "renewal must not be undone by the old deadline" a structural guarantee.
//!
//! The registry never inspects the port table or topology: the forwarding
//! planner intersects active memberships with the live domain and forwarding
//! state, so a blocked or administratively down member stays registered but is
//! reported as filtered on each receipt. Structural changes (port removal or
//! VLAN-domain change) evict memberships eagerly through
//! [`MulticastRegistry::remove_port`] and
//! [`MulticastRegistry::prune_port_vlans`].

use crate::codec::{MacAddr, VlanId};
use crate::ports::PortId;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::str::FromStr;

/// Identity of a multicast group inside one bridge domain (VLAN).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct McastKey {
    pub vlan: VlanId,
    pub group: MacAddr,
}

impl McastKey {
    pub const fn new(vlan: VlanId, group: MacAddr) -> Self {
        Self { vlan, group }
    }
}

impl Display for McastKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "vlan={} group={}", self.vlan, self.group)
    }
}

/// Lifetime policy for membership registrations without an explicit TTL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MembershipPolicy {
    pub default_ttl_ticks: u64,
}

impl Default for MembershipPolicy {
    fn default() -> Self {
        Self {
            // Same order of magnitude as the FDB dynamic aging default.
            default_ttl_ticks: 300,
        }
    }
}

impl MembershipPolicy {
    pub fn validate(&self) -> Result<(), McastError> {
        if self.default_ttl_ticks == 0 {
            return Err(McastError::InvalidPolicy(
                "default_ttl_ticks must be positive".into(),
            ));
        }
        Ok(())
    }
}

/// One `(domain, group, port)` membership record with a finite deadline.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Membership {
    pub key: McastKey,
    pub port: PortId,
    /// Tick at which this identity was first registered.
    pub registered_at: u64,
    /// Tick of the most recent register/renew call.
    pub last_renewed_at: u64,
    /// Current absolute deadline; the membership is active while `now < expires_at`.
    pub expires_at: u64,
    /// TTL granted by the most recent registration (ticks).
    pub ttl_ticks: u64,
    /// Bumped on every renewal; expiry tokens carry the generation they belong to.
    pub generation: u64,
}

impl Membership {
    pub fn active_at(&self, now: u64) -> bool {
        now < self.expires_at
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MembershipDisposition {
    /// A new `(group, port)` membership was created.
    Inserted,
    /// An existing membership was extended with a fresh deadline/generation.
    Renewed,
}

impl Display for MembershipDisposition {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Inserted => "inserted",
            Self::Renewed => "renewed",
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MembershipReceipt {
    pub key: McastKey,
    pub port: PortId,
    pub disposition: MembershipDisposition,
    pub generation: u64,
    pub registered_at: u64,
    pub last_renewed_at: u64,
    pub expires_at: u64,
    pub ttl_ticks: u64,
    pub revision: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ExpiredMembership {
    pub key: McastKey,
    pub port: PortId,
    pub generation: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MulticastAgeReceipt {
    pub at: u64,
    pub expired: Vec<ExpiredMembership>,
    /// Deadline tokens from superseded (pre-renewal) generations that were
    /// discarded without removing the renewed membership.
    pub superseded_tokens: usize,
    pub revision: u64,
}

/// How a multicast frame was routed by the membership authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MulticastMode {
    /// At least one live registration exists: delivery is restricted to
    /// eligible member ports.
    Restricted,
    /// No live registration for the group: the frame follows the original
    /// unknown-multicast flooding rule.
    FloodUnknown,
}

impl Display for MulticastMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Restricted => "registered",
            Self::FloodUnknown => "unknown-flood",
        })
    }
}

/// Why a registered member port did not receive a restricted multicast frame.
///
/// These are the live domain/forwarding-state filters applied at forwarding
/// time; structural eviction (port removal / domain change) happens eagerly
/// and therefore does not appear here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum McastFilterReason {
    /// The member port is the ingress port.
    IngressPort,
    /// The port is administratively down.
    AdminDown,
    /// The port profile no longer carries the frame's VLAN/domain.
    WrongDomain,
    /// The topology generation does not allow forwarding on this port.
    TopologyBlocked,
    /// An isolation group forbids communication with the ingress port.
    Isolation,
    /// The registry references a port the port table no longer knows.
    PortAbsent,
    /// Defensive catch-all for a member that failed a membership-class check.
    NotEligible,
}

impl McastFilterReason {
    pub fn code(self) -> &'static str {
        match self {
            Self::IngressPort => "ingress-port",
            Self::AdminDown => "admin-down",
            Self::WrongDomain => "wrong-domain",
            Self::TopologyBlocked => "topology-blocked",
            Self::Isolation => "isolation",
            Self::PortAbsent => "port-absent",
            Self::NotEligible => "not-eligible",
        }
    }
}

impl Display for McastFilterReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

/// Per-member line of a multicast forwarding receipt: the member used for
/// delivery (`delivered == true`) or the exact filter reason that excluded it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberDisposition {
    pub port: PortId,
    pub generation: u64,
    pub expires_at: u64,
    pub delivered: bool,
    pub reason: Option<McastFilterReason>,
}

impl MemberDisposition {
    pub fn delivered(port: PortId, generation: u64, expires_at: u64) -> Self {
        Self {
            port,
            generation,
            expires_at,
            delivered: true,
            reason: None,
        }
    }

    pub fn filtered(
        port: PortId,
        generation: u64,
        expires_at: u64,
        reason: McastFilterReason,
    ) -> Self {
        Self {
            port,
            generation,
            expires_at,
            delivered: false,
            reason: Some(reason),
        }
    }
}

/// The multicast section of a [`crate::ForwardReceipt`]: which registered
/// members were used and why every other live member was filtered.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MulticastDecision {
    pub vlan: VlanId,
    pub group: MacAddr,
    pub mode: MulticastMode,
    pub revision: u64,
    pub members: Vec<MemberDisposition>,
}

impl MulticastDecision {
    /// Ports that actually received the frame as registered members.
    pub fn used_members(&self) -> impl Iterator<Item = PortId> + '_ {
        self.members.iter().filter(|m| m.delivered).map(|m| m.port)
    }

    /// Live registered members that were filtered out, with their reasons.
    pub fn filtered_members(&self) -> impl Iterator<Item = &MemberDisposition> + '_ {
        self.members.iter().filter(|m| !m.delivered)
    }

    pub fn is_restricted(&self) -> bool {
        self.mode == MulticastMode::Restricted
    }
}

/// A due expiry token. Unlike the record itself, a token carries the generation
/// it was minted with, so an old deadline cannot evict a renewed membership.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct ExpiryToken {
    deadline: u64,
    key: McastKey,
    port: PortId,
    generation: u64,
}

/// The multicast membership authority.
#[derive(Clone, Debug)]
pub struct MulticastRegistry {
    policy: MembershipPolicy,
    revision: u64,
    members: BTreeMap<(McastKey, PortId), Membership>,
    by_group: BTreeMap<McastKey, BTreeSet<PortId>>,
    by_port: BTreeMap<PortId, BTreeSet<McastKey>>,
    expirations: BTreeSet<ExpiryToken>,
}

impl MulticastRegistry {
    pub fn new(policy: MembershipPolicy) -> Result<Self, McastError> {
        policy.validate()?;
        Ok(Self {
            policy,
            revision: 0,
            members: BTreeMap::new(),
            by_group: BTreeMap::new(),
            by_port: BTreeMap::new(),
            expirations: BTreeSet::new(),
        })
    }

    pub fn default_registry() -> Self {
        Self::new(MembershipPolicy::default()).expect("default membership policy is valid")
    }

    pub fn policy(&self) -> &MembershipPolicy {
        &self.policy
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&(McastKey, PortId), &Membership)> {
        self.members.iter()
    }

    pub fn get(&self, key: McastKey, port: PortId) -> Option<&Membership> {
        self.members.get(&(key, port))
    }

    /// All live (non-expired) memberships for a group, ordered by port.
    pub fn active_members(&self, key: McastKey, now: u64) -> Vec<&Membership> {
        self.by_group
            .get(&key)
            .into_iter()
            .flatten()
            .filter_map(|port| self.members.get(&(key, *port)))
            .filter(|m| m.active_at(now))
            .collect()
    }

    /// Registered member ports with a live deadline for the group.
    pub fn active_member_ports(&self, key: McastKey, now: u64) -> BTreeSet<PortId> {
        self.active_members(key, now)
            .into_iter()
            .map(|m| m.port)
            .collect()
    }

    /// All memberships for a port (including expired ones not yet aged).
    pub fn port_memberships(&self, port: PortId) -> Vec<&Membership> {
        self.by_port
            .get(&port)
            .into_iter()
            .flatten()
            .filter_map(|key| self.members.get(&(*key, port)))
            .collect()
    }

    /// Register a member for `(vlan, group)` on `port` with an explicit TTL.
    /// Re-registering the same identity renews it: the deadline moves forward
    /// and the generation bumps so the previous deadline token is inert.
    pub fn register(
        &mut self,
        vlan: VlanId,
        group: MacAddr,
        port: PortId,
        ttl_ticks: u64,
        now: u64,
    ) -> Result<MembershipReceipt, McastError> {
        if group == MacAddr::BROADCAST {
            return Err(McastError::BroadcastGroup(group));
        }
        if !group.is_multicast() {
            return Err(McastError::NotMulticastGroup(group));
        }
        if ttl_ticks == 0 {
            return Err(McastError::InvalidTtl(ttl_ticks));
        }
        let key = McastKey::new(vlan, group);
        let identity = (key, port);
        let deadline = now.saturating_add(ttl_ticks);
        let disposition = match self.members.get(&identity) {
            Some(existing) => {
                let generation = existing.generation.saturating_add(1).max(1);
                let member = self.members.get_mut(&identity).expect("membership exists");
                member.last_renewed_at = now;
                member.expires_at = deadline;
                member.ttl_ticks = ttl_ticks;
                member.generation = generation;
                MembershipDisposition::Renewed
            }
            None => {
                self.members.insert(
                    identity,
                    Membership {
                        key,
                        port,
                        registered_at: now,
                        last_renewed_at: now,
                        expires_at: deadline,
                        ttl_ticks,
                        generation: 1,
                    },
                );
                self.by_group.entry(key).or_default().insert(port);
                self.by_port.entry(port).or_default().insert(key);
                MembershipDisposition::Inserted
            }
        };
        let generation = self.members[&identity].generation;
        self.expirations.insert(ExpiryToken {
            deadline,
            key,
            port,
            generation,
        });
        self.revision = self.revision.saturating_add(1);
        let member = &self.members[&identity];
        Ok(MembershipReceipt {
            key,
            port,
            disposition,
            generation,
            registered_at: member.registered_at,
            last_renewed_at: member.last_renewed_at,
            expires_at: member.expires_at,
            ttl_ticks,
            revision: self.revision,
        })
    }

    /// Renew using the policy default TTL.
    pub fn register_default(
        &mut self,
        vlan: VlanId,
        group: MacAddr,
        port: PortId,
        now: u64,
    ) -> Result<MembershipReceipt, McastError> {
        let ttl = self.policy.default_ttl_ticks;
        self.register(vlan, group, port, ttl, now)
    }

    // Vocabulary aliases for callers that prefer join/add/renew/remove names.
    /// Alias for [`MulticastRegistry::register`].
    pub fn add_member(
        &mut self,
        vlan: VlanId,
        group: MacAddr,
        port: PortId,
        ttl_ticks: u64,
        now: u64,
    ) -> Result<MembershipReceipt, McastError> {
        self.register(vlan, group, port, ttl_ticks, now)
    }
    /// Alias for [`MulticastRegistry::register`].
    pub fn join(
        &mut self,
        vlan: VlanId,
        group: MacAddr,
        port: PortId,
        ttl_ticks: u64,
        now: u64,
    ) -> Result<MembershipReceipt, McastError> {
        self.register(vlan, group, port, ttl_ticks, now)
    }
    /// Alias for [`MulticastRegistry::register`] (upsert/renew semantics).
    pub fn renew(
        &mut self,
        vlan: VlanId,
        group: MacAddr,
        port: PortId,
        ttl_ticks: u64,
        now: u64,
    ) -> Result<MembershipReceipt, McastError> {
        self.register(vlan, group, port, ttl_ticks, now)
    }
    /// Alias for [`MulticastRegistry::leave`].
    pub fn remove_member(&mut self, key: McastKey, port: PortId) -> bool {
        self.leave(key, port)
    }
    /// Alias for [`MulticastRegistry::age`].
    pub fn expire_due(&mut self, now: u64) -> MulticastAgeReceipt {
        self.age(now)
    }

    /// Remove one membership immediately. Returns `false` if it was absent.
    pub fn leave(&mut self, key: McastKey, port: PortId) -> bool {
        if self.members.remove(&(key, port)).is_none() {
            return false;
        }
        self.remove_group_index(key, port);
        self.remove_port_index(port, key);
        self.remove_expiry_tokens(key, port, None);
        self.revision = self.revision.saturating_add(1);
        true
    }

    /// Remove every member of a group; returns the removed ports sorted.
    pub fn leave_group(&mut self, key: McastKey) -> Vec<PortId> {
        let ports: Vec<PortId> = self
            .by_group
            .get(&key)
            .into_iter()
            .flatten()
            .copied()
            .collect();
        let mut removed = Vec::new();
        for port in ports {
            if self.leave(key, port) {
                removed.push(port);
            }
        }
        removed
    }

    /// Eagerly remove all memberships anchored at a removed port.
    pub fn remove_port(&mut self, port: PortId) -> Vec<McastKey> {
        let keys: Vec<McastKey> = self
            .by_port
            .get(&port)
            .into_iter()
            .flatten()
            .copied()
            .collect();
        let mut removed = Vec::new();
        for key in keys {
            if self.leave(key, port) {
                removed.push(key);
            }
        }
        removed
    }

    /// Remove memberships of `port` in domains (VLANs) no longer carried by
    /// its current port profile. Called synchronously when a port is
    /// reconfigured, so a domain change evicts old-domain registrations at once.
    pub fn prune_port_vlans(
        &mut self,
        port: PortId,
        kept_vlans: &BTreeSet<VlanId>,
    ) -> Vec<McastKey> {
        let keys: Vec<McastKey> = self
            .by_port
            .get(&port)
            .into_iter()
            .flatten()
            .copied()
            .collect();
        let mut removed = Vec::new();
        for key in keys {
            if !kept_vlans.contains(&key.vlan) && self.leave(key, port) {
                removed.push(key);
            }
        }
        removed
    }

    /// Advance the clock and expire due memberships. Stale generation tokens
    /// from pre-renewal deadlines are discarded without touching the current
    /// record.
    pub fn age(&mut self, now: u64) -> MulticastAgeReceipt {
        let due: Vec<ExpiryToken> = self
            .expirations
            .iter()
            .filter(|token| token.deadline <= now)
            .copied()
            .collect();
        let mut expired = Vec::new();
        let mut superseded_tokens = 0usize;
        let mut changed = false;
        for token in due {
            self.expirations.remove(&token);
            match self.members.get(&(token.key, token.port)) {
                None => {
                    // The identity was already removed by leave/remove/prune.
                    changed = true;
                }
                Some(member)
                    if member.generation != token.generation
                        || member.expires_at != token.deadline =>
                {
                    // This token belongs to an old deadline of a renewed
                    // membership: it must never delete the current record.
                    superseded_tokens = superseded_tokens.saturating_add(1);
                    changed = true;
                }
                Some(member) => {
                    let record = ExpiredMembership {
                        key: token.key,
                        port: token.port,
                        generation: member.generation,
                        expires_at: member.expires_at,
                    };
                    self.members.remove(&(token.key, token.port));
                    self.remove_group_index(token.key, token.port);
                    self.remove_port_index(token.port, token.key);
                    expired.push(record);
                    changed = true;
                }
            }
        }
        // Backstop for records whose deadline passed without a queue token.
        let overdue: Vec<(McastKey, PortId, u64, u64)> = self
            .members
            .iter()
            .filter(|(_, member)| member.expires_at <= now)
            .map(|((key, port), member)| (*key, *port, member.generation, member.expires_at))
            .collect();
        for (key, port, generation, expires_at) in overdue {
            if self.members.remove(&(key, port)).is_some() {
                self.remove_group_index(key, port);
                self.remove_port_index(port, key);
                self.remove_expiry_tokens(key, port, Some(generation));
                expired.push(ExpiredMembership {
                    key,
                    port,
                    generation,
                    expires_at,
                });
                changed = true;
            }
        }
        expired.sort_by(|a, b| a.key.cmp(&b.key).then(a.port.cmp(&b.port)));
        if changed {
            self.revision = self.revision.saturating_add(1);
        }
        MulticastAgeReceipt {
            at: now,
            expired,
            superseded_tokens,
            revision: self.revision,
        }
    }

    fn remove_group_index(&mut self, key: McastKey, port: PortId) {
        let empty = if let Some(ports) = self.by_group.get_mut(&key) {
            ports.remove(&port);
            ports.is_empty()
        } else {
            false
        };
        if empty {
            self.by_group.remove(&key);
        }
    }

    fn remove_port_index(&mut self, port: PortId, key: McastKey) {
        let empty = if let Some(keys) = self.by_port.get_mut(&port) {
            keys.remove(&key);
            keys.is_empty()
        } else {
            false
        };
        if empty {
            self.by_port.remove(&port);
        }
    }

    fn remove_expiry_tokens(&mut self, key: McastKey, port: PortId, generation: Option<u64>) {
        let stale: Vec<ExpiryToken> = self
            .expirations
            .iter()
            .filter(|token| {
                token.key == key
                    && token.port == port
                    && generation.is_none_or(|gen| token.generation == gen)
            })
            .copied()
            .collect();
        for token in stale {
            self.expirations.remove(&token);
        }
    }

    pub fn snapshot_v1(&self, now: u64) -> String {
        let mut out = format!(
            "fiberslice-mcast-v1 now={now} revision={} ttl={}\n",
            self.revision, self.policy.default_ttl_ticks
        );
        for member in self.members.values() {
            let ttl = member.expires_at.saturating_sub(now);
            out.push_str(&format!(
                "member vlan={} group={} port={} ttl={} gen={}\n",
                member.key.vlan, member.key.group, member.port, ttl, member.generation
            ));
        }
        out
    }

    /// Restore a v1 snapshot. The TTL recorded in the snapshot is the
    /// remaining lifetime at snapshot time; the known downtime is charged
    /// against it exactly like dynamic FDB lifetimes. Memberships whose
    /// remaining TTL is fully consumed by downtime are dropped.
    pub fn restore_v1(
        snapshot: &str,
        restored_now: u64,
        downtime: u64,
    ) -> Result<Self, McastError> {
        let mut lines = snapshot.lines();
        let header = lines
            .next()
            .ok_or_else(|| McastError::InvalidSnapshot("missing header".into()))?;
        let fields = parse_fields(header, "fiberslice-mcast-v1")?;
        let policy = MembershipPolicy {
            default_ttl_ticks: number(&fields, "ttl")?,
        };
        let mut registry = Self::new(policy)?;
        registry.revision = number(&fields, "revision")?;
        for line in lines.filter(|line| !line.trim().is_empty()) {
            let fields = parse_fields(line, "member")?;
            let vlan = VlanId::new(number(&fields, "vlan")?)
                .map_err(|error| McastError::InvalidSnapshot(error.to_string()))?;
            let group = fields
                .get("group")
                .ok_or_else(|| McastError::InvalidSnapshot("missing group".into()))?
                .parse::<MacAddr>()
                .map_err(|error: crate::codec::CodecError| {
                    McastError::InvalidSnapshot(error.to_string())
                })?;
            let port = PortId::new(number(&fields, "port")?)
                .map_err(|error| McastError::InvalidSnapshot(error.to_string()))?;
            let recorded_ttl: u64 = number(&fields, "ttl")?;
            let remaining = recorded_ttl.saturating_sub(downtime);
            if remaining == 0 {
                continue;
            }
            let generation = optional_number(&fields, "gen")?.unwrap_or(1).max(1);
            let key = McastKey::new(vlan, group);
            let expires_at = restored_now.saturating_add(remaining);
            registry.members.insert(
                (key, port),
                Membership {
                    key,
                    port,
                    registered_at: restored_now,
                    last_renewed_at: restored_now,
                    expires_at,
                    ttl_ticks: remaining,
                    generation,
                },
            );
            registry.by_group.entry(key).or_default().insert(port);
            registry.by_port.entry(port).or_default().insert(key);
            registry.expirations.insert(ExpiryToken {
                deadline: expires_at,
                key,
                port,
                generation,
            });
        }
        Ok(registry)
    }
}

fn parse_fields(line: &str, prefix: &str) -> Result<BTreeMap<String, String>, McastError> {
    let mut words = line.split_whitespace();
    if words.next() != Some(prefix) {
        return Err(McastError::InvalidSnapshot(format!(
            "expected {prefix}: {line}"
        )));
    }
    let mut fields = BTreeMap::new();
    for word in words {
        let (key, value) = word
            .split_once('=')
            .ok_or_else(|| McastError::InvalidSnapshot(format!("invalid field {word}")))?;
        fields.insert(key.to_owned(), value.to_owned());
    }
    Ok(fields)
}

fn number<T: FromStr>(fields: &BTreeMap<String, String>, key: &str) -> Result<T, McastError> {
    fields
        .get(key)
        .ok_or_else(|| McastError::InvalidSnapshot(format!("missing {key}")))?
        .parse()
        .map_err(|_| McastError::InvalidSnapshot(format!("invalid {key}")))
}

fn optional_number(
    fields: &BTreeMap<String, String>,
    key: &str,
) -> Result<Option<u64>, McastError> {
    match fields.get(key) {
        None => Ok(None),
        Some(value) => value
            .parse()
            .map(Some)
            .map_err(|_| McastError::InvalidSnapshot(format!("invalid {key}"))),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum McastError {
    InvalidPolicy(String),
    NotMulticastGroup(MacAddr),
    BroadcastGroup(MacAddr),
    InvalidTtl(u64),
    InvalidSnapshot(String),
}

impl Display for McastError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPolicy(message) => write!(f, "invalid multicast policy: {message}"),
            Self::NotMulticastGroup(mac) => {
                write!(f, "multicast group {mac} is not a multicast MAC")
            }
            Self::BroadcastGroup(mac) => write!(
                f,
                "broadcast destination {mac} remains a separate flooding class"
            ),
            Self::InvalidTtl(ttl) => {
                write!(f, "multicast membership TTL must be positive, got {ttl}")
            }
            Self::InvalidSnapshot(message) => write!(f, "invalid multicast v1 snapshot: {message}"),
        }
    }
}

impl Error for McastError {}

/// Convenience alias for callers that prefer the "table" vocabulary.
pub type MulticastTable = MulticastRegistry;
/// Convenience alias for callers that prefer the "membership table" vocabulary.
pub type MembershipTable = MulticastRegistry;
/// Short alias matching the `mcast` module name.
pub type McastTable = MulticastRegistry;

#[cfg(test)]
mod tests {
    use super::*;

    fn vlan(value: u16) -> VlanId {
        VlanId::new(value).unwrap()
    }
    fn port(value: u16) -> PortId {
        PortId::new(value).unwrap()
    }
    fn group(x: u8) -> MacAddr {
        MacAddr::new([0x01, 0x00, 0x5e, 0x00, 0x00, x])
    }

    #[test]
    fn registers_and_lists_active_members_per_domain() {
        let mut reg = MulticastRegistry::default_registry();
        let receipt = reg.register(vlan(10), group(1), port(2), 100, 0).unwrap();
        assert_eq!(receipt.disposition, MembershipDisposition::Inserted);
        assert_eq!(receipt.generation, 1);
        assert_eq!(receipt.expires_at, 100);
        reg.register(vlan(10), group(1), port(3), 100, 0).unwrap();
        reg.register(vlan(20), group(1), port(4), 100, 0).unwrap();
        let key10 = McastKey::new(vlan(10), group(1));
        let active = reg.active_member_ports(key10, 50);
        assert_eq!(active, [port(2), port(3)].into_iter().collect());
        assert_eq!(
            reg.active_member_ports(McastKey::new(vlan(20), group(1)), 50),
            [port(4)].into_iter().collect()
        );
        // Deadline is exclusive: at the deadline the membership is expired.
        assert!(reg.active_members(key10, 100).is_empty());
    }

    #[test]
    fn renewal_extends_deadline_and_old_deadline_cannot_remove_it() {
        let mut reg = MulticastRegistry::default_registry();
        let key = McastKey::new(vlan(10), group(1));
        let first = reg.register(vlan(10), group(1), port(2), 10, 0).unwrap();
        assert_eq!(first.expires_at, 10);
        assert_eq!(first.generation, 1);
        // Renew at tick 5 for another 10 ticks -> current deadline 15, gen 2.
        let renewed = reg.register(vlan(10), group(1), port(2), 10, 5).unwrap();
        assert_eq!(renewed.disposition, MembershipDisposition::Renewed);
        assert_eq!(renewed.generation, 2);
        assert_eq!(renewed.expires_at, 15);

        // The OLD deadline (10) comes due. Its generation-1 token must be
        // superseded, not delete the renewed generation-2 membership.
        let aged_at_old = reg.age(10);
        assert!(aged_at_old.expired.is_empty());
        assert_eq!(aged_at_old.superseded_tokens, 1);
        let current = reg.get(key, port(2)).expect("renewed membership survives");
        assert_eq!(current.generation, 2);
        assert_eq!(current.expires_at, 15);
        assert_eq!(
            reg.active_member_ports(key, 10),
            [port(2)].into_iter().collect()
        );

        // The new deadline removes it exactly once.
        let aged_at_new = reg.age(15);
        assert_eq!(aged_at_new.expired.len(), 1);
        assert_eq!(aged_at_new.expired[0].generation, 2);
        assert!(reg.get(key, port(2)).is_none());
        assert!(reg.active_members(key, 15).is_empty());
    }

    #[test]
    fn repeated_renewals_keep_each_old_token_inert() {
        let mut reg = MulticastRegistry::default_registry();
        let key = McastKey::new(vlan(10), group(2));
        reg.register(vlan(10), group(2), port(1), 10, 0).unwrap();
        reg.register(vlan(10), group(2), port(1), 10, 9).unwrap(); // dl 19 gen2
        reg.register(vlan(10), group(2), port(1), 10, 18).unwrap(); // dl 28 gen3
        let receipt = reg.age(19);
        assert!(receipt.expired.is_empty());
        assert_eq!(receipt.superseded_tokens, 2); // tokens for dl10 and dl19
        assert!(reg.get(key, port(1)).is_some());
        let receipt = reg.age(28);
        assert_eq!(receipt.expired.len(), 1);
        assert_eq!(receipt.expired[0].generation, 3);
    }

    #[test]
    fn leave_and_port_removal_evict_immediately() {
        let mut reg = MulticastRegistry::default_registry();
        let g1 = group(1);
        let g2 = group(2);
        reg.register(vlan(10), g1, port(2), 100, 0).unwrap();
        reg.register(vlan(10), g2, port(2), 100, 0).unwrap();
        reg.register(vlan(10), g1, port(3), 100, 0).unwrap();
        assert!(reg.leave(McastKey::new(vlan(10), g1), port(2)));
        assert!(!reg.leave(McastKey::new(vlan(10), g1), port(2)));
        assert!(reg.get(McastKey::new(vlan(10), g1), port(2)).is_none());
        // Other group on the same port is untouched by a targeted leave.
        assert!(reg.get(McastKey::new(vlan(10), g2), port(2)).is_some());
        let removed = reg.remove_port(port(2));
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].group, g2);
        assert!(reg.is_empty() == false); // port 3 / g1 remains
        let removed = reg.remove_port(port(3));
        assert_eq!(removed.len(), 1);
        assert!(reg.is_empty());
        // Aging after eviction reports nothing.
        assert!(reg.age(1_000_000).expired.is_empty());
    }

    #[test]
    fn prune_removes_only_memberships_in_lost_domains() {
        let mut reg = MulticastRegistry::default_registry();
        reg.register(vlan(10), group(1), port(2), 100, 0).unwrap();
        reg.register(vlan(20), group(1), port(2), 100, 0).unwrap();
        reg.register(vlan(10), group(1), port(3), 100, 0).unwrap();
        let kept: BTreeSet<VlanId> = [vlan(20)].into_iter().collect();
        let removed = reg.prune_port_vlans(port(2), &kept);
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].vlan, vlan(10));
        assert!(reg
            .get(McastKey::new(vlan(20), group(1)), port(2))
            .is_some());
        assert!(reg
            .get(McastKey::new(vlan(10), group(1)), port(2))
            .is_none());
        // Port 3 is unaffected.
        assert!(reg
            .get(McastKey::new(vlan(10), group(1)), port(3))
            .is_some());
    }

    #[test]
    fn broadcast_and_unicast_groups_are_rejected() {
        let mut reg = MulticastRegistry::default_registry();
        assert!(matches!(
            reg.register(vlan(10), MacAddr::BROADCAST, port(2), 10, 0),
            Err(McastError::BroadcastGroup(_))
        ));
        let unicast = MacAddr::new([2, 0, 0, 0, 0, 1]);
        assert!(matches!(
            reg.register(vlan(10), unicast, port(2), 10, 0),
            Err(McastError::NotMulticastGroup(_))
        ));
        assert!(matches!(
            reg.register(vlan(10), group(1), port(2), 0, 0),
            Err(McastError::InvalidTtl(0))
        ));
    }

    #[test]
    fn snapshot_restore_charges_actual_downtime() {
        let mut reg = MulticastRegistry::new(MembershipPolicy {
            default_ttl_ticks: 20,
        })
        .unwrap();
        reg.register(vlan(10), group(1), port(2), 20, 100).unwrap(); // dl 120
        let snapshot = reg.snapshot_v1(105); // remaining ttl 15
                                             // 10 ticks of real downtime are charged: 15 - 10 = 5 left.
        let restored = MulticastRegistry::restore_v1(&snapshot, 1_000, 10).unwrap();
        let key = McastKey::new(vlan(10), group(1));
        assert!(restored.active_members(key, 1_004).len() == 1);
        assert!(restored.active_members(key, 1_005).is_empty());
        let member = restored.get(key, port(2)).unwrap();
        assert_eq!(member.expires_at, 1_005);
        assert_eq!(member.generation, 1);
    }

    #[test]
    fn restore_drops_memberships_fully_consumed_by_downtime() {
        let mut reg = MulticastRegistry::default_registry();
        reg.register(vlan(10), group(1), port(2), 10, 0).unwrap(); // dl 10
        let snapshot = reg.snapshot_v1(2); // ttl 8
        let restored = MulticastRegistry::restore_v1(&snapshot, 500, 8).unwrap();
        assert!(restored.is_empty());
        // Downtime larger than the remaining TTL also drops.
        let restored = MulticastRegistry::restore_v1(&snapshot, 500, 100).unwrap();
        assert!(restored.is_empty());
    }

    #[test]
    fn snapshot_round_trip_preserves_renewal_generation() {
        let mut reg = MulticastRegistry::default_registry();
        reg.register(vlan(10), group(1), port(2), 100, 0).unwrap();
        reg.register(vlan(10), group(1), port(2), 100, 40).unwrap(); // gen 2 dl140
        let snapshot = reg.snapshot_v1(40);
        let mut restored = MulticastRegistry::restore_v1(&snapshot, 1_000, 0).unwrap();
        let member = restored
            .get(McastKey::new(vlan(10), group(1)), port(2))
            .unwrap();
        assert_eq!(member.generation, 2);
        assert_eq!(member.expires_at, 1_100); // ttl remaining 100
                                              // A renewal after restore bumps to generation 3 and its token works.
        let receipt = restored
            .register(vlan(10), group(1), port(2), 10, 1_099)
            .unwrap();
        assert_eq!(receipt.generation, 3);
        let aged = restored.age(1_100);
        assert!(aged.expired.is_empty()); // gen2 token (dl1100) superseded by gen3 dl1109
        assert_eq!(aged.superseded_tokens, 1);
        assert!(restored.age(1_109).expired.len() == 1);
    }
}
