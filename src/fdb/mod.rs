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
    pub port: PortId,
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
    pub revision: u64,
}

impl Default for LearningPolicy {
    fn default() -> Self {
        Self {
            aging_ticks: 300,
            move_window_ticks: 30,
            move_limit: 3,
            hold_down_ticks: 60,
            revision: 1,
        }
    }
}

impl LearningPolicy {
    /// Revision recorded by v1 snapshots, which predate policy revisions.
    pub const V1_REVISION: u64 = 1;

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
        if self.revision == 0 {
            return Err(FdbError::InvalidPolicy(
                "policy revision must be positive".into(),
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
    pub previous_port: Option<PortId>,
    pub current_port: Option<PortId>,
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
    by_port: BTreeMap<PortId, BTreeSet<FdbKey>>,
    /// Number of entry records carried by the snapshot the database was
    /// restored from; zero for databases built in-process. Used to verify the
    /// v2 integrity footer independently of downtime-driven aging.
    restored_entry_count: u64,
}

impl ForwardingDatabase {
    pub fn new(policy: LearningPolicy) -> Result<Self, FdbError> {
        policy.validate()?;
        Ok(Self {
            policy,
            revision: 0,
            entries: BTreeMap::new(),
            by_port: BTreeMap::new(),
            restored_entry_count: 0,
        })
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn policy(&self) -> &LearningPolicy {
        &self.policy
    }
    pub fn policy_revision(&self) -> u64 {
        self.policy.revision
    }

    /// Install a revised learning policy. The new policy must be valid and its
    /// revision must be strictly newer than the current one. The FDB head
    /// revision advances too, so any plan bound to the old revision fails to
    /// materialize instead of mixing generations.
    pub fn replace_policy(&mut self, policy: LearningPolicy) -> Result<u64, FdbError> {
        policy.validate()?;
        if policy.revision <= self.policy.revision {
            return Err(FdbError::StalePolicyRevision {
                current: self.policy.revision,
                offered: policy.revision,
            });
        }
        self.policy = policy;
        self.revision = self.revision.saturating_add(1);
        Ok(self.revision)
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
        port: PortId,
        now: u64,
        topology_epoch: u64,
    ) -> Result<LearnReceipt, FdbError> {
        if !key.mac.is_unicast() {
            return Err(FdbError::InvalidSource(key.mac));
        }
        if let Some(existing) = self.entries.get(&key) {
            let existing_port = existing.port;
            if existing.kind == EntryKind::Static && existing_port != port {
                return Err(FdbError::StaticConflict {
                    key,
                    existing: existing_port,
                    offered: port,
                });
            }
            self.remove_index(existing_port, key);
        }
        self.revision = self.revision.saturating_add(1);
        let entry = FdbEntry {
            key,
            port,
            kind: EntryKind::Static,
            state: EntryState::Active,
            first_seen: now,
            last_seen: now,
            expires_at: None,
            move_count: 0,
            revision: self.revision,
            topology_epoch,
        };
        let previous = self.entries.insert(key, entry).map(|old| old.port);
        self.by_port.entry(port).or_default().insert(key);
        Ok(LearnReceipt {
            key: Some(key),
            disposition: if previous.is_some() {
                LearnDisposition::Moved
            } else {
                LearnDisposition::Inserted
            },
            previous_port: previous,
            current_port: Some(port),
            revision: self.revision,
        })
    }

    pub fn learn(
        &mut self,
        vlan: VlanId,
        source: MacAddr,
        port: PortId,
        now: u64,
        topology_epoch: u64,
    ) -> Result<LearnReceipt, FdbError> {
        if !source.is_unicast() {
            return Ok(LearnReceipt {
                key: None,
                disposition: LearnDisposition::IgnoredSource,
                previous_port: None,
                current_port: None,
                revision: self.revision,
            });
        }
        let key = FdbKey::new(vlan, source);
        if let Some(existing) = self.entries.get(&key).cloned() {
            if existing.kind == EntryKind::Static {
                if existing.port == port {
                    return Ok(LearnReceipt {
                        key: Some(key),
                        disposition: LearnDisposition::Refreshed,
                        previous_port: Some(port),
                        current_port: Some(port),
                        revision: self.revision,
                    });
                }
                return Err(FdbError::StaticConflict {
                    key,
                    existing: existing.port,
                    offered: port,
                });
            }
            if existing.port == port {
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
                    previous_port: Some(port),
                    current_port: Some(port),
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
            self.remove_index(existing.port, key);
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
                port,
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
            self.by_port.entry(port).or_default().insert(key);
            return Ok(LearnReceipt {
                key: Some(key),
                disposition: if matches!(state, EntryState::Active) {
                    LearnDisposition::Moved
                } else {
                    LearnDisposition::HeldDown
                },
                previous_port: Some(existing.port),
                current_port: Some(port),
                revision: self.revision,
            });
        }
        self.revision = self.revision.saturating_add(1);
        let entry = FdbEntry {
            key,
            port,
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
        self.by_port.entry(port).or_default().insert(key);
        Ok(LearnReceipt {
            key: Some(key),
            disposition: LearnDisposition::Inserted,
            previous_port: None,
            current_port: Some(port),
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
                self.remove_index(entry.port, key);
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

    pub fn invalidate_port(&mut self, port: PortId, dynamic_only: bool) -> Vec<FdbKey> {
        let keys: Vec<FdbKey> = self
            .by_port
            .get(&port)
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
                self.remove_index(port, key);
                removed.push(key);
            }
        }
        if !removed.is_empty() {
            self.revision = self.revision.saturating_add(1);
        }
        removed
    }

    fn remove_index(&mut self, port: PortId, key: FdbKey) {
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
                "entry vlan={} mac={} port={} kind={} age={} ttl={} moves={} hold={} topo={}\n",
                entry.key.vlan,
                entry.key.mac,
                entry.port,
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

    /// v2 snapshot. Like v1 it stores remaining lifetime (`ttl`) and remaining
    /// hold-down time (`hold`) relative to `now`, and adds the policy revision
    /// and each entry's own revision. A footer with an entry count and CRC-32
    /// lets the reader reject truncated or half-written files outright.
    pub fn snapshot_v2(&self, now: u64) -> String {
        let mut output = format!(
            "fiberslice-fdb-v2 now={now} revision={} policy_revision={} aging={} move_window={} move_limit={} hold={}\n",
            self.revision,
            self.policy.revision,
            self.policy.aging_ticks,
            self.policy.move_window_ticks,
            self.policy.move_limit,
            self.policy.hold_down_ticks
        );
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
                "entry vlan={} mac={} port={} kind={} age={} ttl={} moves={} hold={} topo={} erev={}\n",
                entry.key.vlan,
                entry.key.mac,
                entry.port,
                entry.kind,
                now.saturating_sub(entry.first_seen),
                ttl,
                entry.move_count,
                hold,
                entry.topology_epoch,
                entry.revision
            ));
        }
        output.push_str(&format!(
            "fiberslice-fdb-v2-end entries={} crc32={:08x}\n",
            self.entries.len(),
            crc32(output.as_bytes())
        ));
        output
    }

    /// Read either a v1 or v2 FDB snapshot, dispatching on the header token.
    /// Known downtime is charged against dynamic entry lifetime and hold-down
    /// remaining time; static entries are unaffected.
    pub fn restore(snapshot: &str, restored_now: u64, downtime: u64) -> Result<Self, FdbError> {
        let header = snapshot
            .lines()
            .find(|line| !line.trim().is_empty())
            .ok_or_else(|| FdbError::InvalidSnapshot("missing header".into()))?;
        if header.starts_with("fiberslice-fdb-v2") {
            Self::restore_v2(snapshot, restored_now, downtime)
        } else {
            Self::restore_v1(snapshot, restored_now, downtime)
        }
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
            revision: LearningPolicy::V1_REVISION,
        };
        let head_revision: u64 = number(&fields, "revision")?;
        let records = lines
            .filter(|line| !line.trim().is_empty())
            .map(|line| parse_record(line, SnapshotVersion::V1));
        Self::build_from_records(policy, head_revision, records, restored_now, downtime)
    }

    pub fn restore_v2(snapshot: &str, restored_now: u64, downtime: u64) -> Result<Self, FdbError> {
        // The CRC covers every byte up to but excluding the footer line, so a
        // torn write (missing/short footer, altered body) fails verification.
        let footer_marker = "fiberslice-fdb-v2-end";
        let footer_start = snapshot
            .find(footer_marker)
            .ok_or_else(|| FdbError::InvalidSnapshot("missing v2 integrity footer".into()))?;
        let footer = snapshot[footer_start..].lines().next().unwrap_or_default();
        let footer_fields = parse_fields(footer, footer_marker)?;
        let expected_count: u64 = number(&footer_fields, "entries")?;
        let expected_crc: u32 = u32::from_str_radix(
            footer_fields
                .get("crc32")
                .ok_or_else(|| FdbError::InvalidSnapshot("missing crc32".into()))?,
            16,
        )
        .map_err(|_| FdbError::InvalidSnapshot("invalid crc32".into()))?;
        let body = &snapshot[..footer_start];
        if crc32(body.as_bytes()) != expected_crc {
            return Err(FdbError::InvalidSnapshot(
                "v2 checksum mismatch; snapshot is incomplete or corrupt".into(),
            ));
        }
        let mut lines = body.lines();
        let header = lines
            .next()
            .ok_or_else(|| FdbError::InvalidSnapshot("missing header".into()))?;
        let fields = parse_fields(header, "fiberslice-fdb-v2")?;
        let policy = LearningPolicy {
            aging_ticks: number(&fields, "aging")?,
            move_window_ticks: number(&fields, "move_window")?,
            move_limit: number(&fields, "move_limit")?,
            hold_down_ticks: number(&fields, "hold")?,
            revision: number(&fields, "policy_revision")?,
        };
        let head_revision: u64 = number(&fields, "revision")?;
        let records = lines
            .filter(|line| !line.trim().is_empty())
            .map(|line| parse_record(line, SnapshotVersion::V2));
        let db = Self::build_from_records(policy, head_revision, records, restored_now, downtime)?;
        // The footer describes the number of entry records physically carried
        // by the body (before downtime aging removes any). Downtime can legitimately
        // shrink the live set, so it must not be compared against this count.
        if db.restored_entry_count != expected_count {
            return Err(FdbError::InvalidSnapshot(format!(
                "v2 footer announces {expected_count} entries but {} were carried",
                db.restored_entry_count
            )));
        }
        Ok(db)
    }

    fn build_from_records<I>(
        policy: LearningPolicy,
        head_revision: u64,
        records: I,
        restored_now: u64,
        downtime: u64,
    ) -> Result<Self, FdbError>
    where
        I: Iterator<Item = Result<SnapshotRecord, FdbError>>,
    {
        let mut db = Self::new(policy)?;
        db.revision = head_revision;
        let mut carried = 0u64;
        for parsed in records {
            let record = parsed?;
            carried += 1;
            // Downtime burns dynamic lifetime. A record whose remaining TTL is
            // fully consumed during the outage has aged out and is dropped.
            let ttl = record.ttl.map(|left| left.saturating_sub(downtime));
            if record.kind == EntryKind::Dynamic && ttl == Some(0) {
                continue;
            }
            // Hold-down remaining time counts down through the outage too; a
            // hold that elapsed while offline restores as Active.
            let hold = record.hold.map(|left| left.saturating_sub(downtime));
            let key = FdbKey::new(record.vlan, record.mac);
            if db.entries.contains_key(&key) {
                return Err(FdbError::InvalidSnapshot(format!(
                    "duplicate entry for vlan={} mac={}",
                    record.vlan, record.mac
                )));
            }
            let entry = FdbEntry {
                key,
                port: record.port,
                kind: record.kind,
                state: hold
                    .filter(|left| *left > 0)
                    .map(|left| EntryState::HeldDown {
                        until: restored_now.saturating_add(left),
                    })
                    .unwrap_or(EntryState::Active),
                first_seen: restored_now.saturating_sub(record.age.saturating_add(downtime)),
                last_seen: restored_now,
                expires_at: ttl.map(|left| restored_now.saturating_add(left)),
                move_count: record.move_count,
                revision: record.entry_revision.unwrap_or(head_revision),
                topology_epoch: record.topology_epoch,
            };
            db.entries.insert(key, entry);
            db.by_port.entry(record.port).or_default().insert(key);
        }
        db.restored_entry_count = carried;
        Ok(db)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SnapshotVersion {
    V1,
    V2,
}

#[derive(Clone, Debug)]
struct SnapshotRecord {
    vlan: VlanId,
    mac: MacAddr,
    port: PortId,
    kind: EntryKind,
    age: u64,
    ttl: Option<u64>,
    move_count: u32,
    hold: Option<u64>,
    topology_epoch: u64,
    entry_revision: Option<u64>,
}

fn parse_record(line: &str, version: SnapshotVersion) -> Result<SnapshotRecord, FdbError> {
    let fields = parse_fields(line, "entry")?;
    let vlan = VlanId::new(number(&fields, "vlan")?)
        .map_err(|error| FdbError::InvalidSnapshot(error.to_string()))?;
    let mac = fields
        .get("mac")
        .ok_or_else(|| FdbError::InvalidSnapshot("missing mac".into()))?
        .parse()
        .map_err(|error: crate::codec::CodecError| FdbError::InvalidSnapshot(error.to_string()))?;
    let port = PortId::new(number(&fields, "port")?)
        .map_err(|error| FdbError::InvalidSnapshot(error.to_string()))?;
    let kind: EntryKind = fields
        .get("kind")
        .ok_or_else(|| FdbError::InvalidSnapshot("missing kind".into()))?
        .parse()?;
    let entry_revision = match version {
        SnapshotVersion::V2 => Some(number(&fields, "erev")?),
        SnapshotVersion::V1 => None,
    };
    Ok(SnapshotRecord {
        vlan,
        mac,
        port,
        kind,
        age: number(&fields, "age")?,
        ttl: optional_number(&fields, "ttl")?,
        move_count: number(&fields, "moves")?,
        hold: optional_number(&fields, "hold")?,
        topology_epoch: number(&fields, "topo")?,
        entry_revision,
    })
}

/// CRC-32 (IEEE 802.3 polynomial, reflected) used by the v2 integrity footer.
pub(crate) fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 0 {
                crc >> 1
            } else {
                (crc >> 1) ^ 0xedb8_8320
            };
        }
    }
    !crc
}

/// Structural v1 -> v2 text migration for an FDB snapshot section. v2 text is
/// returned unchanged so the operation is idempotent. Values are re-emitted
/// verbatim; the policy revision is set to the implicit v1 revision and each
/// entry revision to the FDB head revision, matching v1 restore semantics.
/// Downtime is deliberately not applied here — it is a restore-time input.
pub fn migrate_text_v1_to_v2(fdb: &str) -> Result<String, FdbError> {
    let header = fdb
        .lines()
        .find(|line| !line.trim().is_empty())
        .ok_or_else(|| FdbError::InvalidSnapshot("missing fdb header".into()))?;
    if header.starts_with("fiberslice-fdb-v2") {
        return Ok(fdb.to_owned());
    }
    let fields = parse_fields(header, "fiberslice-fdb-v1")?;
    let now: u64 = number(&fields, "now")?;
    let revision: u64 = number(&fields, "revision")?;
    let aging: u64 = number(&fields, "aging")?;
    let move_window: u64 = number(&fields, "move_window")?;
    let move_limit: u32 = number(&fields, "move_limit")?;
    let hold: u64 = number(&fields, "hold")?;
    let mut output = format!(
        "fiberslice-fdb-v2 now={now} revision={revision} policy_revision={} aging={aging} move_window={move_window} move_limit={move_limit} hold={hold}\n",
        LearningPolicy::V1_REVISION
    );
    let mut entries = 0u64;
    for line in fdb.lines().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let entry = parse_fields(line, "entry")?;
        output.push_str(&format!(
            "entry vlan={} mac={} port={} kind={} age={} ttl={} moves={} hold={} topo={} erev={revision}\n",
            req_field(&entry, "vlan")?,
            req_field(&entry, "mac")?,
            req_field(&entry, "port")?,
            req_field(&entry, "kind")?,
            req_field(&entry, "age")?,
            req_field(&entry, "ttl")?,
            req_field(&entry, "moves")?,
            req_field(&entry, "hold")?,
            req_field(&entry, "topo")?,
        ));
        entries += 1;
    }
    output.push_str(&format!(
        "fiberslice-fdb-v2-end entries={entries} crc32={:08x}\n",
        crc32(output.as_bytes())
    ));
    Ok(output)
}

fn req_field<'a>(fields: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str, FdbError> {
    fields
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| FdbError::InvalidSnapshot(format!("missing {key}")))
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
        existing: PortId,
        offered: PortId,
    },
    StalePolicyRevision {
        current: u64,
        offered: u64,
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
                "static {} on VLAN {} belongs to port {}, not {}",
                key.mac, key.vlan, existing, offered
            ),
            Self::StalePolicyRevision { current, offered } => write!(
                f,
                "policy revision {offered} is not newer than current revision {current}"
            ),
            Self::InvalidSnapshot(message) => write!(f, "invalid FDB snapshot: {message}"),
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
        db.learn(vlan(10), mac(1), port(1), 1, 1).unwrap();
        db.learn(vlan(20), mac(1), port(2), 1, 1).unwrap();
        assert!(
            matches!(db.lookup(vlan(10), mac(1), 2), LookupDisposition::Hit(e) if e.port == port(1))
        );
        assert!(
            matches!(db.lookup(vlan(20), mac(1), 2), LookupDisposition::Hit(e) if e.port == port(2))
        );
    }

    #[test]
    fn repeated_moves_enter_hold_down() {
        let policy = LearningPolicy {
            move_limit: 2,
            ..LearningPolicy::default()
        };
        let mut db = ForwardingDatabase::new(policy).unwrap();
        db.learn(vlan(10), mac(1), port(1), 1, 1).unwrap();
        db.learn(vlan(10), mac(1), port(2), 2, 1).unwrap();
        let receipt = db.learn(vlan(10), mac(1), port(1), 3, 1).unwrap();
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
        db.learn(vlan(10), mac(1), port(1), 100, 7).unwrap();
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
    }

    #[test]
    fn v2_round_trip_preserves_policy_and_entry_revisions() {
        let mut db = ForwardingDatabase::new(LearningPolicy {
            aging_ticks: 25,
            revision: 4,
            ..LearningPolicy::default()
        })
        .unwrap();
        db.learn(vlan(10), mac(1), port(1), 100, 7).unwrap();
        db.install_static(FdbKey::new(vlan(10), mac(2)), port(2), 101, 7)
            .unwrap();
        let snapshot = db.snapshot_v2(110);
        // Restore at the same clock position with zero downtime: absolute
        // timestamps must survive byte-for-byte.
        let restored = ForwardingDatabase::restore_v2(&snapshot, 110, 0).unwrap();
        assert_eq!(restored.policy_revision(), 4);
        assert_eq!(restored.revision(), db.revision());
        assert_eq!(restored.len(), 2);
        let key = FdbKey::new(vlan(10), mac(1));
        let dynamic = restored.get(key).unwrap();
        let original_dynamic = db.get(key).unwrap();
        assert_eq!(dynamic.revision, original_dynamic.revision);
        assert_eq!(dynamic.expires_at, original_dynamic.expires_at);
        assert_eq!(dynamic.first_seen, original_dynamic.first_seen);
        let static_entry = restored.get(FdbKey::new(vlan(10), mac(2))).unwrap();
        assert_eq!(static_entry.kind, EntryKind::Static);
        assert!(static_entry.expires_at.is_none());
        // The generic dispatcher picks v2 from the header.
        let dispatched = ForwardingDatabase::restore(&snapshot, 110, 0).unwrap();
        assert_eq!(dispatched.policy_revision(), 4);
    }

    #[test]
    fn v2_charges_downtime_against_dynamic_ttl_and_hold_but_not_static() {
        let policy = LearningPolicy {
            aging_ticks: 40,
            move_limit: 2,
            revision: 3,
            ..LearningPolicy::default()
        };
        let mut db = ForwardingDatabase::new(policy).unwrap();
        db.learn(vlan(10), mac(1), port(1), 100, 1).unwrap();
        db.learn(vlan(10), mac(1), port(2), 101, 1).unwrap();
        let receipt = db.learn(vlan(10), mac(1), port(1), 102, 1).unwrap();
        assert_eq!(receipt.disposition, LearnDisposition::HeldDown);
        db.install_static(FdbKey::new(vlan(10), mac(9)), port(9), 100, 1)
            .unwrap();
        let snapshot = db.snapshot_v2(105);
        // At snapshot time the entry was last refreshed at tick 102 (the move
        // that triggered hold-down): dynamic TTL = 40 - 3 = 37; hold remaining
        // = 60 - 3 = 57. Ten ticks of downtime leave 27 and 47.
        let restored = ForwardingDatabase::restore_v2(&snapshot, 1_000, 10).unwrap();
        let dynamic = restored.get(FdbKey::new(vlan(10), mac(1))).unwrap();
        assert_eq!(dynamic.expires_at, Some(1_027));
        assert_eq!(dynamic.state, EntryState::HeldDown { until: 1_047 });
        // Static entries ignore downtime entirely and never expire.
        let static_entry = restored.get(FdbKey::new(vlan(10), mac(9))).unwrap();
        assert_eq!(static_entry.kind, EntryKind::Static);
        assert!(static_entry.expires_at.is_none());
        assert_eq!(restored.policy_revision(), 3);
    }

    #[test]
    fn v2_drops_dynamic_records_whole_lifetime_is_consumed() {
        let mut db = ForwardingDatabase::new(LearningPolicy {
            aging_ticks: 10,
            ..LearningPolicy::default()
        })
        .unwrap();
        db.learn(vlan(10), mac(1), port(1), 100, 1).unwrap();
        let snapshot = db.snapshot_v2(105); // 5 ticks of TTL remain
        let restored = ForwardingDatabase::restore_v2(&snapshot, 1_000, 5).unwrap();
        assert!(restored.is_empty());
        // Downtime larger than the remaining TTL saturates instead of underflowing.
        let restored_more = ForwardingDatabase::restore_v2(&snapshot, 1_000, 99).unwrap();
        assert!(restored_more.is_empty());
    }

    #[test]
    fn v2_rejects_truncated_and_tampered_snapshots() {
        let mut db = ForwardingDatabase::new(LearningPolicy::default()).unwrap();
        db.learn(vlan(10), mac(1), port(1), 100, 1).unwrap();
        let snapshot = db.snapshot_v2(105);
        // A crash mid-write: footer missing entirely.
        let truncated = snapshot.split("fiberslice-fdb-v2-end").next().unwrap();
        assert!(ForwardingDatabase::restore_v2(truncated, 1_000, 0).is_err());
        // A crash after the body but before the full footer.
        let cut = snapshot.len() - 4;
        assert!(ForwardingDatabase::restore_v2(&snapshot[..cut], 1_000, 0).is_err());
        // Body tampering invalidates the checksum.
        let tampered = snapshot.replace("port=1", "port=2");
        assert!(ForwardingDatabase::restore_v2(&tampered, 1_000, 0).is_err());
        // Footer count lying about the body.
        let lying = snapshot.replace("entries=1", "entries=2");
        assert!(ForwardingDatabase::restore_v2(&lying, 1_000, 0).is_err());
    }

    #[test]
    fn v1_samples_still_restore_through_dispatcher_with_implicit_policy_revision() {
        let mut db = ForwardingDatabase::new(LearningPolicy {
            aging_ticks: 20,
            revision: 9,
            ..LearningPolicy::default()
        })
        .unwrap();
        db.learn(vlan(10), mac(1), port(1), 100, 7).unwrap();
        let snapshot = db.snapshot_v1(105);
        let restored = ForwardingDatabase::restore(&snapshot, 1_000, 10).unwrap();
        assert_eq!(restored.policy_revision(), LearningPolicy::V1_REVISION);
        assert!(matches!(
            restored.lookup(vlan(10), mac(1), 1_004),
            LookupDisposition::Hit(_)
        ));
        assert!(matches!(
            restored.lookup(vlan(10), mac(1), 1_005),
            LookupDisposition::Expired(_)
        ));
    }

    #[test]
    fn replace_policy_enforces_monotonic_revision_and_bumps_fdb_revision() {
        let mut db = ForwardingDatabase::new(LearningPolicy::default()).unwrap();
        db.learn(vlan(10), mac(1), port(1), 1, 1).unwrap();
        let before = db.revision();
        let newer = LearningPolicy {
            aging_ticks: 99,
            revision: 2,
            ..LearningPolicy::default()
        };
        let next_revision = db.replace_policy(newer).unwrap();
        assert_eq!(db.policy_revision(), 2);
        assert_eq!(db.policy().aging_ticks, 99);
        assert!(next_revision > before);
        let same = LearningPolicy {
            revision: 2,
            ..LearningPolicy::default()
        };
        assert!(matches!(
            db.replace_policy(same),
            Err(FdbError::StalePolicyRevision {
                current: 2,
                offered: 2
            })
        ));
        let zero = LearningPolicy {
            revision: 0,
            ..LearningPolicy::default()
        };
        assert!(matches!(
            db.replace_policy(zero),
            Err(FdbError::InvalidPolicy(_))
        ));
    }

    #[test]
    fn crc32_matches_known_check_vector() {
        // CRC-32/IEEE of "123456789" is the standard 0xCBF43926 check value.
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b""), 0x0000_0000);
    }

    #[test]
    fn static_entries_survive_any_downtime_and_empty_fdb_round_trips() {
        let mut db = ForwardingDatabase::new(LearningPolicy::default()).unwrap();
        db.install_static(FdbKey::new(vlan(10), mac(9)), port(9), 50, 2)
            .unwrap();
        let snapshot = db.snapshot_v2(60);
        let restored = ForwardingDatabase::restore_v2(&snapshot, 9_999, 9_000).unwrap();
        let entry = restored.get(FdbKey::new(vlan(10), mac(9))).unwrap();
        assert_eq!(entry.kind, EntryKind::Static);
        assert!(entry.expires_at.is_none());
        assert_eq!(entry.state, EntryState::Active);

        // An empty database still carries a valid header + footer.
        let empty = ForwardingDatabase::new(LearningPolicy::default()).unwrap();
        let empty_snapshot = empty.snapshot_v2(7);
        let restored_empty = ForwardingDatabase::restore_v2(&empty_snapshot, 100, 5).unwrap();
        assert!(restored_empty.is_empty());
        // And its v1 text migrates to an equally valid v2 text.
        let empty_v1 = empty.snapshot_v1(7);
        let migrated = migrate_text_v1_to_v2(&empty_v1).unwrap();
        let restored_migrated = ForwardingDatabase::restore_v2(&migrated, 100, 5).unwrap();
        assert!(restored_migrated.is_empty());
        assert_eq!(restored_migrated.policy_revision(), 1);
        // Migrating v2 text is an identity no-op.
        assert_eq!(
            migrate_text_v1_to_v2(&empty_snapshot).unwrap(),
            empty_snapshot
        );
    }
}
