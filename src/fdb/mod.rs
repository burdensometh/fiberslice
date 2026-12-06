use crate::aggregation::{GroupId, LearnLocation};
use crate::codec::{MacAddr, VlanId};
use crate::ports::PortId;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::str::FromStr;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct FdbKey {
    pub vlan: VlanId,
    pub mac: MacAddr,
}

impl FdbKey {
    pub const fn new(vlan: VlanId, mac: MacAddr) -> Self {
        Self { vlan, mac }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryKind {
    Dynamic,
    Static,
}

impl Display for EntryKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Dynamic => "dynamic",
            Self::Static => "static",
        })
    }
}

impl FromStr for EntryKind {
    type Err = FdbError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "dynamic" => Ok(Self::Dynamic),
            "static" => Ok(Self::Static),
            _ => Err(FdbError::InvalidSnapshot(format!("invalid kind {value}"))),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryState {
    Active,
    HeldDown { until: u64 },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FdbEntry {
    pub key: FdbKey,
    pub location: LearnLocation,
    pub kind: EntryKind,
    pub state: EntryState,
    pub first_seen: u64,
    pub last_seen: u64,
    pub expires_at: Option<u64>,
    pub move_count: u32,
    pub revision: u64,
    pub topology_epoch: u64,
}

impl FdbEntry {
    pub fn usable_at(&self, now: u64) -> bool {
        let state_ok = match self.state {
            EntryState::Active => true,
            EntryState::HeldDown { until } => now >= until,
        };
        let lifetime_ok = self.expires_at.map_or(true, |expires| now < expires);
        state_ok && lifetime_ok
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LearningPolicy {
    pub aging_ticks: u64,
    pub move_window_ticks: u64,
    pub move_limit: u32,
    pub hold_down_ticks: u64,
}

impl Default for LearningPolicy {
    fn default() -> Self {
        Self {
            aging_ticks: 300,
            move_window_ticks: 30,
            move_limit: 3,
            hold_down_ticks: 60,
        }
    }
}

impl LearningPolicy {
    pub fn validate(&self) -> Result<(), FdbError> {
        if self.aging_ticks == 0 {
            return Err(FdbError::InvalidPolicy(
                "aging_ticks must be positive".into(),
            ));
        }
        if self.move_window_ticks == 0 {
            return Err(FdbError::InvalidPolicy(
                "move_window_ticks must be positive".into(),
            ));
        }
        if self.move_limit == 0 {
            return Err(FdbError::InvalidPolicy(
                "move_limit must be positive".into(),
            ));
        }
        if self.hold_down_ticks == 0 {
            return Err(FdbError::InvalidPolicy(
                "hold_down_ticks must be positive".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LearnDisposition {
    Inserted,
    Refreshed,
    Moved,
    HeldDown,
    IgnoredSource,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LearnReceipt {
    pub key: Option<FdbKey>,
    pub disposition: LearnDisposition,
    pub previous_location: Option<LearnLocation>,
    pub current_location: Option<LearnLocation>,
    pub revision: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LookupDisposition {
    Hit(FdbEntry),
    Missing,
    Expired(FdbEntry),
    HeldDown(FdbEntry),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgeReceipt {
    pub at: u64,
    pub removed: Vec<FdbKey>,
    pub released: Vec<FdbKey>,
    pub revision: u64,
}

#[derive(Clone, Debug)]
pub struct ForwardingDatabase {
    policy: LearningPolicy,
    revision: u64,
    entries: BTreeMap<FdbKey, FdbEntry>,
    by_location: BTreeMap<LearnLocation, BTreeSet<FdbKey>>,
}

impl ForwardingDatabase {
    pub fn new(policy: LearningPolicy) -> Result<Self, FdbError> {
        policy.validate()?;
        Ok(Self {
            policy,
            revision: 0,
            entries: BTreeMap::new(),
            by_location: BTreeMap::new(),
        })
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn policy(&self) -> &LearningPolicy {
        &self.policy
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn iter(&self) -> impl Iterator<Item = (&FdbKey, &FdbEntry)> {
        self.entries.iter()
    }
    pub fn get(&self, key: FdbKey) -> Option<&FdbEntry> {
        self.entries.get(&key)
    }

    pub fn install_static(
        &mut self,
        key: FdbKey,
        location: LearnLocation,
        now: u64,
        topology_epoch: u64,
    ) -> Result<LearnReceipt, FdbError> {
        if !key.mac.is_unicast() {
            return Err(FdbError::InvalidSource(key.mac));
        }
        if let Some(existing) = self.entries.get(&key) {
            let existing_location = existing.location;
            if existing.kind == EntryKind::Static && existing_location != location {
                return Err(FdbError::StaticConflict {
                    key,
                    existing: existing_location,
                    offered: location,
                });
            }
            self.remove_index(existing_location, key);
        }
        self.revision = self.revision.saturating_add(1);
        let entry = FdbEntry {
            key,
            location,
            kind: EntryKind::Static,
            state: EntryState::Active,
            first_seen: now,
            last_seen: now,
            expires_at: None,
            move_count: 0,
            revision: self.revision,
            topology_epoch,
        };
        let previous = self.entries.insert(key, entry).map(|old| old.location);
        self.by_location.entry(location).or_default().insert(key);
        Ok(LearnReceipt {
            key: Some(key),
            disposition: if previous.is_some() {
                LearnDisposition::Moved
            } else {
                LearnDisposition::Inserted
            },
            previous_location: previous,
            current_location: Some(location),
            revision: self.revision,
        })
    }

    pub fn learn(
        &mut self,
        vlan: VlanId,
        source: MacAddr,
        location: LearnLocation,
        now: u64,
        topology_epoch: u64,
    ) -> Result<LearnReceipt, FdbError> {
        if !source.is_unicast() {
            return Ok(LearnReceipt {
                key: None,
                disposition: LearnDisposition::IgnoredSource,
                previous_location: None,
                current_location: None,
                revision: self.revision,
            });
        }
        let key = FdbKey::new(vlan, source);
        if let Some(existing) = self.entries.get(&key).cloned() {
            if existing.kind == EntryKind::Static {
                if existing.location == location {
                    return Ok(LearnReceipt {
                        key: Some(key),
                        disposition: LearnDisposition::Refreshed,
                        previous_location: Some(location),
                        current_location: Some(location),
                        revision: self.revision,
                    });
                }
                return Err(FdbError::StaticConflict {
                    key,
                    existing: existing.location,
                    offered: location,
                });
            }
            if existing.location == location {
                self.revision = self.revision.saturating_add(1);
                let entry = self.entries.get_mut(&key).expect("cloned existing");
                entry.last_seen = now;
                entry.expires_at = Some(now.saturating_add(self.policy.aging_ticks));
                entry.topology_epoch = topology_epoch;
                entry.revision = self.revision;
                if matches!(entry.state, EntryState::HeldDown { until } if now >= until) {
                    entry.state = EntryState::Active;
                    entry.move_count = 0;
                }
                return Ok(LearnReceipt {
                    key: Some(key),
                    disposition: if matches!(entry.state, EntryState::Active) {
                        LearnDisposition::Refreshed
                    } else {
                        LearnDisposition::HeldDown
                    },
                    previous_location: Some(location),
                    current_location: Some(location),
                    revision: self.revision,
                });
            }
            let within_window =
                now.saturating_sub(existing.last_seen) <= self.policy.move_window_ticks;
            let moves = if within_window {
                existing.move_count.saturating_add(1)
            } else {
                1
            };
            self.remove_index(existing.location, key);
            self.revision = self.revision.saturating_add(1);
            let state = if moves >= self.policy.move_limit {
                EntryState::HeldDown {
                    until: now.saturating_add(self.policy.hold_down_ticks),
                }
            } else {
                EntryState::Active
            };
            let entry = FdbEntry {
                key,
                location,
                kind: EntryKind::Dynamic,
                state,
                first_seen: existing.first_seen,
                last_seen: now,
                expires_at: Some(now.saturating_add(self.policy.aging_ticks)),
                move_count: moves,
                revision: self.revision,
                topology_epoch,
            };
            self.entries.insert(key, entry);
            self.by_location.entry(location).or_default().insert(key);
            return Ok(LearnReceipt {
                key: Some(key),
                disposition: if matches!(state, EntryState::Active) {
                    LearnDisposition::Moved
                } else {
                    LearnDisposition::HeldDown
                },
                previous_location: Some(existing.location),
                current_location: Some(location),
                revision: self.revision,
            });
        }
        self.revision = self.revision.saturating_add(1);
        let entry = FdbEntry {
            key,
            location,
            kind: EntryKind::Dynamic,
            state: EntryState::Active,
            first_seen: now,
            last_seen: now,
            expires_at: Some(now.saturating_add(self.policy.aging_ticks)),
            move_count: 0,
            revision: self.revision,
            topology_epoch,
        };
        self.entries.insert(key, entry);
        self.by_location.entry(location).or_default().insert(key);
        Ok(LearnReceipt {
            key: Some(key),
            disposition: LearnDisposition::Inserted,
            previous_location: None,
            current_location: Some(location),
            revision: self.revision,
        })
    }

    pub fn lookup(&self, vlan: VlanId, destination: MacAddr, now: u64) -> LookupDisposition {
        let Some(entry) = self.entries.get(&FdbKey::new(vlan, destination)).cloned() else {
            return LookupDisposition::Missing;
        };
        if entry.expires_at.is_some_and(|expires| now >= expires) {
            return LookupDisposition::Expired(entry);
        }
        if matches!(entry.state, EntryState::HeldDown { until } if now < until) {
            return LookupDisposition::HeldDown(entry);
        }
        LookupDisposition::Hit(entry)
    }

    pub fn age(&mut self, now: u64) -> AgeReceipt {
        let mut removed = Vec::new();
        let mut released = Vec::new();
        let keys: Vec<FdbKey> = self.entries.keys().copied().collect();
        for key in keys {
            let Some(entry) = self.entries.get(&key).cloned() else {
                continue;
            };
            if entry.kind == EntryKind::Dynamic
                && entry.expires_at.is_some_and(|expires| now >= expires)
            {
                self.entries.remove(&key);
                self.remove_index(entry.location, key);
                removed.push(key);
                continue;
            }
            if matches!(entry.state, EntryState::HeldDown { until } if now >= until) {
                let current = self.entries.get_mut(&key).expect("entry exists");
                current.state = EntryState::Active;
                current.move_count = 0;
                released.push(key);
            }
        }
        if !removed.is_empty() || !released.is_empty() {
            self.revision = self.revision.saturating_add(1);
        }
        AgeReceipt {
            at: now,
            removed,
            released,
            revision: self.revision,
        }
    }

    pub fn invalidate_location(
        &mut self,
        location: LearnLocation,
        dynamic_only: bool,
    ) -> Vec<FdbKey> {
        let keys: Vec<FdbKey> = self
            .by_location
            .get(&location)
            .into_iter()
            .flatten()
            .copied()
            .collect();
        let mut removed = Vec::new();
        for key in keys {
            let should_remove = self
                .entries
                .get(&key)
                .is_some_and(|entry| !dynamic_only || entry.kind == EntryKind::Dynamic);
            if should_remove {
                self.entries.remove(&key);
                self.remove_index(location, key);
                removed.push(key);
            }
        }
        if !removed.is_empty() {
            self.revision = self.revision.saturating_add(1);
        }
        removed
    }

    fn remove_index(&mut self, location: LearnLocation, key: FdbKey) {
        let empty = if let Some(keys) = self.by_location.get_mut(&location) {
            keys.remove(&key);
            keys.is_empty()
        } else {
            false
        };
        if empty {
            self.by_location.remove(&location);
        }
    }

    pub fn snapshot_v1(&self, now: u64) -> String {
        let mut output = format!("fiberslice-fdb-v1 now={now} revision={} aging={} move_window={} move_limit={} hold={}\n", self.revision, self.policy.aging_ticks, self.policy.move_window_ticks, self.policy.move_limit, self.policy.hold_down_ticks);
        for entry in self.entries.values() {
            let ttl = entry
                .expires_at
                .map(|end| end.saturating_sub(now))
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into());
            let hold = match entry.state {
                EntryState::Active => "-".into(),
                EntryState::HeldDown { until } => until.saturating_sub(now).to_string(),
            };
            output.push_str(&format!(
                "entry vlan={} mac={} location={} kind={} age={} ttl={} moves={} hold={} topo={}\n",
                entry.key.vlan,
                entry.key.mac,
                entry.location,
                entry.kind,
                now.saturating_sub(entry.first_seen),
                ttl,
                entry.move_count,
                hold,
                entry.topology_epoch
            ));
        }
        output
    }

    pub fn restore_v1(snapshot: &str, restored_now: u64, downtime: u64) -> Result<Self, FdbError> {
        let mut lines = snapshot.lines();
        let header = lines
            .next()
            .ok_or_else(|| FdbError::InvalidSnapshot("missing header".into()))?;
        let fields = parse_fields(header, "fiberslice-fdb-v1")?;
        let policy = LearningPolicy {
            aging_ticks: number(&fields, "aging")?,
            move_window_ticks: number(&fields, "move_window")?,
            move_limit: number(&fields, "move_limit")?,
            hold_down_ticks: number(&fields, "hold")?,
        };
        let mut db = Self::new(policy)?;
        db.revision = number(&fields, "revision")?;
        for line in lines.filter(|line| !line.trim().is_empty()) {
            let fields = parse_fields(line, "entry")?;
            let vlan = VlanId::new(number(&fields, "vlan")?)
                .map_err(|error| FdbError::InvalidSnapshot(error.to_string()))?;
            let mac = fields
                .get("mac")
                .ok_or_else(|| FdbError::InvalidSnapshot("missing mac".into()))?
                .parse()
                .map_err(|error: crate::codec::CodecError| {
                    FdbError::InvalidSnapshot(error.to_string())
                })?;
            let location = parse_location(&fields)?;
            let kind: EntryKind = fields
                .get("kind")
                .ok_or_else(|| FdbError::InvalidSnapshot("missing kind".into()))?
                .parse()?;
            let age: u64 = number(&fields, "age")?;
            let ttl = optional_number(&fields, "ttl")?.map(|left| left.saturating_sub(downtime));
            if kind == EntryKind::Dynamic && ttl == Some(0) {
                continue;
            }
            let hold = optional_number(&fields, "hold")?.map(|left| left.saturating_sub(downtime));
            let key = FdbKey::new(vlan, mac);
            let entry = FdbEntry {
                key,
                location,
                kind,
                state: hold
                    .filter(|left| *left > 0)
                    .map(|left| EntryState::HeldDown {
                        until: restored_now.saturating_add(left),
                    })
                    .unwrap_or(EntryState::Active),
                first_seen: restored_now.saturating_sub(age.saturating_add(downtime)),
                last_seen: restored_now,
                expires_at: ttl.map(|left| restored_now.saturating_add(left)),
                move_count: number(&fields, "moves")?,
                revision: db.revision,
                topology_epoch: number(&fields, "topo")?,
            };
            db.entries.insert(key, entry);
            db.by_location.entry(location).or_default().insert(key);
        }
        Ok(db)
    }
}

fn parse_location(
    fields: &BTreeMap<String, String>,
) -> Result<LearnLocation, FdbError> {
    if let Some(value) = fields.get("location") {
        let (kind, number) = value
            .split_once(':')
            .ok_or_else(|| FdbError::InvalidSnapshot(format!("invalid location {value}")))?;
        let id = number
            .parse()
            .map_err(|_| FdbError::InvalidSnapshot(format!("invalid location {value}")))?;
        match kind {
            "port" => Ok(LearnLocation::Port(
                PortId::new(id).map_err(|error| FdbError::InvalidSnapshot(error.to_string()))?,
            )),
            "group" => Ok(LearnLocation::Group(
                GroupId::new(id).map_err(|error| FdbError::InvalidSnapshot(error.to_string()))?,
            )),
            other => Err(FdbError::InvalidSnapshot(format!(
                "unknown location kind {other}"
            ))),
        }
    } else {
        // Backward compatibility with v1 snapshots that recorded `port=N`.
        let id = number(fields, "port")?;
        Ok(LearnLocation::Port(
            PortId::new(id).map_err(|error| FdbError::InvalidSnapshot(error.to_string()))?,
        ))
    }
}

fn parse_fields(line: &str, prefix: &str) -> Result<BTreeMap<String, String>, FdbError> {
    let mut words = line.split_whitespace();
    if words.next() != Some(prefix) {
        return Err(FdbError::InvalidSnapshot(format!(
            "expected {prefix}: {line}"
        )));
    }
    let mut fields = BTreeMap::new();
    for word in words {
        let (key, value) = word
            .split_once('=')
            .ok_or_else(|| FdbError::InvalidSnapshot(format!("invalid field {word}")))?;
        fields.insert(key.to_owned(), value.to_owned());
    }
    Ok(fields)
}
fn number<T: FromStr>(fields: &BTreeMap<String, String>, key: &str) -> Result<T, FdbError> {
    fields
        .get(key)
        .ok_or_else(|| FdbError::InvalidSnapshot(format!("missing {key}")))?
        .parse()
        .map_err(|_| FdbError::InvalidSnapshot(format!("invalid {key}")))
}
fn optional_number(fields: &BTreeMap<String, String>, key: &str) -> Result<Option<u64>, FdbError> {
    let value = fields
        .get(key)
        .ok_or_else(|| FdbError::InvalidSnapshot(format!("missing {key}")))?;
    if value == "-" {
        Ok(None)
    } else {
        value
            .parse()
            .map(Some)
            .map_err(|_| FdbError::InvalidSnapshot(format!("invalid {key}")))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FdbError {
    InvalidPolicy(String),
    InvalidSource(MacAddr),
    StaticConflict {
        key: FdbKey,
        existing: LearnLocation,
        offered: LearnLocation,
    },
    InvalidSnapshot(String),
}
impl Display for FdbError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPolicy(message) => write!(f, "invalid FDB policy: {message}"),
            Self::InvalidSource(mac) => write!(f, "MAC {mac} is not a learnable unicast source"),
            Self::StaticConflict {
                key,
                existing,
                offered,
            } => write!(
                f,
                "static {} on VLAN {} belongs to {}, not {}",
                key.mac, key.vlan, existing, offered
            ),
            Self::InvalidSnapshot(message) => write!(f, "invalid FDB v1 snapshot: {message}"),
        }
    }
}
impl Error for FdbError {}

#[cfg(test)]
mod tests {
    use super::*;
    fn vlan(v: u16) -> VlanId {
        VlanId::new(v).unwrap()
    }
    fn port(v: u16) -> PortId {
        PortId::new(v).unwrap()
    }
    fn mac(v: u8) -> MacAddr {
        MacAddr::new([2, 0, 0, 0, 0, v])
    }

    #[test]
    fn same_mac_is_independent_per_vlan() {
        let mut db = ForwardingDatabase::new(LearningPolicy::default()).unwrap();
        db.learn(
            vlan(10),
            mac(1),
            LearnLocation::Port(port(1)),
            1,
            1,
        )
        .unwrap();
        db.learn(
            vlan(20),
            mac(1),
            LearnLocation::Port(port(2)),
            1,
            1,
        )
        .unwrap();
        assert!(
            matches!(db.lookup(vlan(10), mac(1), 2), LookupDisposition::Hit(e) if e.location == LearnLocation::Port(port(1)))
        );
        assert!(
            matches!(db.lookup(vlan(20), mac(1), 2), LookupDisposition::Hit(e) if e.location == LearnLocation::Port(port(2)))
        );
    }

    #[test]
    fn movement_between_group_members_is_a_refresh_not_a_move() {
        let group = GroupId::new(7).unwrap();
        let mut db = ForwardingDatabase::new(LearningPolicy::default()).unwrap();
        let first = db
            .learn(
                vlan(10),
                mac(1),
                LearnLocation::Group(group),
                1,
                1,
            )
            .unwrap();
        assert_eq!(first.disposition, LearnDisposition::Inserted);
        let second = db
            .learn(
                vlan(10),
                mac(1),
                LearnLocation::Group(group),
                2,
                1,
            )
            .unwrap();
        assert_eq!(second.disposition, LearnDisposition::Refreshed);
        assert_eq!(
            second.current_location,
            Some(LearnLocation::Group(group))
        );
        let entry = match db.lookup(vlan(10), mac(1), 3) {
            LookupDisposition::Hit(entry) => entry,
            other => panic!("expected hit, got {other:?}"),
        };
        assert_eq!(entry.move_count, 0);
        assert_eq!(entry.location, LearnLocation::Group(group));
    }

    #[test]
    fn repeated_moves_enter_hold_down() {
        let policy = LearningPolicy {
            move_limit: 2,
            ..LearningPolicy::default()
        };
        let mut db = ForwardingDatabase::new(policy).unwrap();
        db.learn(
            vlan(10),
            mac(1),
            LearnLocation::Port(port(1)),
            1,
            1,
        )
        .unwrap();
        db.learn(
            vlan(10),
            mac(1),
            LearnLocation::Port(port(2)),
            2,
            1,
        )
        .unwrap();
        let receipt = db
            .learn(
                vlan(10),
                mac(1),
                LearnLocation::Port(port(1)),
                3,
                1,
            )
            .unwrap();
        assert_eq!(receipt.disposition, LearnDisposition::HeldDown);
        assert!(matches!(
            db.lookup(vlan(10), mac(1), 4),
            LookupDisposition::HeldDown(_)
        ));
    }

    #[test]
    fn snapshot_charges_known_downtime_against_dynamic_ttl() {
        let mut db = ForwardingDatabase::new(LearningPolicy {
            aging_ticks: 20,
            ..LearningPolicy::default()
        })
        .unwrap();
        db.learn(
            vlan(10),
            mac(1),
            LearnLocation::Group(GroupId::new(4).unwrap()),
            100,
            7,
        )
        .unwrap();
        let snapshot = db.snapshot_v1(105);
        let restored = ForwardingDatabase::restore_v1(&snapshot, 1_000, 10).unwrap();
        assert!(matches!(
            restored.lookup(vlan(10), mac(1), 1_004),
            LookupDisposition::Hit(_)
        ));
        assert!(matches!(
            restored.lookup(vlan(10), mac(1), 1_005),
            LookupDisposition::Expired(_)
        ));
        assert_eq!(
            restored.get(FdbKey::new(vlan(10), mac(1))).unwrap().location,
            LearnLocation::Group(GroupId::new(4).unwrap())
        );
    }
}
