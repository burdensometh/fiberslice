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

impl Display for FdbKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "vlan={} mac={}", self.vlan, self.mac)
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
    /// Ordered ingress-port sequence of the current flap episode. The sequence
    /// is recorded per `(VLAN, MAC)` key and frozen into the suppression record
    /// when the move limit is reached, so operators can see exactly which ports
    /// the MAC drifted across before suppression engaged.
    pub flap_ports: Vec<PortId>,
    /// Tick at which the current suppression (HeldDown) episode engaged.
    /// `None` for Active/Static entries. Not advanced by source refreshes.
    pub suppressed_at: Option<u64>,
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

    /// Time at which the current hold-down/suppression deadline expires.
    pub fn suppression_until(&self) -> Option<u64> {
        match self.state {
            EntryState::HeldDown { until } => Some(until),
            EntryState::Active => None,
        }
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
    /// The move that crossed the flap limit and entered suppression.
    HeldDown,
    /// A source frame arrived for a key that is already under active
    /// suppression. The observation is recorded for liveness but neither the
    /// suppression deadline, the trigger sequence nor the move counter are
    /// changed; a source refresh can never lift suppression.
    Suppressed,
    IgnoredSource,
}

impl Display for LearnDisposition {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Inserted => "inserted",
            Self::Refreshed => "refreshed",
            Self::Moved => "moved",
            Self::HeldDown => "suppressed-at-threshold",
            Self::Suppressed => "suppressed-source-observed",
            Self::IgnoredSource => "ignored-source",
        })
    }
}

/// Read-only view of an active (or recently expired) MAC-flap suppression for
/// one `(VLAN, MAC)` key. This is the data carried by status output and
/// forwarding receipts so the operator can see the triggering port sequence,
/// the suppression deadline and the remaining ticks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SuppressionInfo {
    pub key: FdbKey,
    /// Ordered port sequence that triggered suppression, e.g. `[1, 2, 1, 2]`.
    pub trigger_ports: Vec<PortId>,
    /// Tick at which suppression was engaged.
    pub triggered_at: u64,
    /// Tick at which suppression expires and the timer sweep may release it.
    pub until: u64,
    /// `until - now`, saturated at zero.
    pub remaining_ticks: u64,
    /// Number of windowed moves recorded when suppression engaged.
    pub move_count: u32,
    /// `true` while `now < until`; `false` once the deadline has elapsed but
    /// the release sweep has not run yet.
    pub active: bool,
}

impl SuppressionInfo {
    pub fn from_entry(entry: &FdbEntry, now: u64) -> Option<Self> {
        let until = entry.suppression_until()?;
        Some(Self {
            key: entry.key,
            trigger_ports: entry.flap_ports.clone(),
            triggered_at: entry.suppressed_at.unwrap_or(entry.last_seen),
            until,
            remaining_ticks: until.saturating_sub(now),
            move_count: entry.move_count,
            active: now < until,
        })
    }

    /// Format the trigger port sequence as `[1, 2, 1]`.
    pub fn trigger_sequence_text(&self) -> String {
        format!(
            "[{}]",
            self.trigger_ports
                .iter()
                .map(PortId::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

impl Display for SuppressionInfo {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} trigger={} triggered_at={} until={} remaining={} moves={} active={}",
            self.key,
            self.trigger_sequence_text(),
            self.triggered_at,
            self.until,
            self.remaining_ticks,
            self.move_count,
            self.active as u8
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LearnReceipt {
    pub key: Option<FdbKey>,
    pub disposition: LearnDisposition,
    pub previous_port: Option<PortId>,
    pub current_port: Option<PortId>,
    pub revision: u64,
    /// Suppression state after this learn event when the key is held down.
    /// Present for the threshold-crossing move and for source observations
    /// that arrived while suppression was active.
    pub suppression: Option<SuppressionInfo>,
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
}

impl ForwardingDatabase {
    pub fn new(policy: LearningPolicy) -> Result<Self, FdbError> {
        policy.validate()?;
        Ok(Self {
            policy,
            revision: 0,
            entries: BTreeMap::new(),
            by_port: BTreeMap::new(),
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
            flap_ports: vec![port],
            suppressed_at: None,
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
            suppression: None,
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
                suppression: None,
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
                        suppression: None,
                    });
                }
                return Err(FdbError::StaticConflict {
                    key,
                    existing: existing.port,
                    offered: port,
                });
            }
            let suppression_active =
                matches!(existing.state, EntryState::HeldDown { until } if now < until);

            // Suppression is authoritative for this `(VLAN, MAC)` key. A source
            // frame arriving while the suppression window is live only refreshes
            // liveness bookkeeping: the anchored port, the trigger sequence, the
            // move counter and the deadline stay frozen. In particular a source
            // refresh can never clear HeldDown — release belongs to the age sweep
            // (observable via AgeReceipt.released) or an explicit clear.
            if suppression_active {
                self.revision = self.revision.saturating_add(1);
                let entry = self.entries.get_mut(&key).expect("cloned existing");
                entry.last_seen = now;
                entry.expires_at = Some(now.saturating_add(self.policy.aging_ticks));
                entry.topology_epoch = topology_epoch;
                entry.revision = self.revision;
                let suppression = SuppressionInfo::from_entry(entry, now);
                return Ok(LearnReceipt {
                    key: Some(key),
                    disposition: LearnDisposition::Suppressed,
                    previous_port: Some(existing.port),
                    current_port: Some(existing.port),
                    revision: self.revision,
                    suppression,
                });
            }

            if existing.port == port {
                self.revision = self.revision.saturating_add(1);
                let entry = self.entries.get_mut(&key).expect("cloned existing");
                entry.last_seen = now;
                entry.expires_at = Some(now.saturating_add(self.policy.aging_ticks));
                entry.topology_epoch = topology_epoch;
                entry.revision = self.revision;
                // A HeldDown deadline that has elapsed but whose release sweep
                // has not run yet is left for age()/clear_suppression(); the
                // refresh itself never transitions the state.
                let suppression = SuppressionInfo::from_entry(entry, now);
                return Ok(LearnReceipt {
                    key: Some(key),
                    disposition: LearnDisposition::Refreshed,
                    previous_port: Some(port),
                    current_port: Some(port),
                    revision: self.revision,
                    suppression,
                });
            }

            // A genuine move to a different ingress port.
            let window_expired =
                now.saturating_sub(existing.last_seen) > self.policy.move_window_ticks;
            let moves = if window_expired {
                1
            } else {
                existing.move_count.saturating_add(1)
            };
            // Maintain the ordered trigger-port sequence of the current short
            // window episode. A window gap starts a fresh episode anchored at the
            // previously recorded port; otherwise the sequence carries forward and
            // only real port changes are appended (same-port refreshes are silent).
            let mut flap_ports = if window_expired {
                vec![existing.port]
            } else {
                existing.flap_ports.clone()
            };
            if flap_ports.is_empty() || flap_ports.last() != Some(&existing.port) {
                flap_ports.push(existing.port);
            }
            if flap_ports.last() != Some(&port) {
                flap_ports.push(port);
            }
            let engages_suppression = moves >= self.policy.move_limit;
            let state = if engages_suppression {
                EntryState::HeldDown {
                    until: now.saturating_add(self.policy.hold_down_ticks),
                }
            } else {
                EntryState::Active
            };
            self.remove_index(existing.port, key);
            self.revision = self.revision.saturating_add(1);
            let entry = FdbEntry {
                key,
                port,
                kind: EntryKind::Dynamic,
                state,
                first_seen: existing.first_seen,
                last_seen: now,
                expires_at: Some(now.saturating_add(self.policy.aging_ticks)),
                move_count: moves,
                flap_ports: flap_ports.clone(),
                suppressed_at: if engages_suppression { Some(now) } else { None },
                revision: self.revision,
                topology_epoch,
            };
            self.entries.insert(key, entry);
            self.by_port.entry(port).or_default().insert(key);
            let suppression = self
                .entries
                .get(&key)
                .and_then(|entry| SuppressionInfo::from_entry(entry, now));
            return Ok(LearnReceipt {
                key: Some(key),
                disposition: if engages_suppression {
                    LearnDisposition::HeldDown
                } else {
                    LearnDisposition::Moved
                },
                previous_port: Some(existing.port),
                current_port: Some(port),
                revision: self.revision,
                suppression,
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
            flap_ports: vec![port],
            suppressed_at: None,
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
            suppression: None,
        })
    }

    /// Suppression view for one key at `now`, or `None` when the entry is not
    /// in HeldDown. Includes the trigger port sequence and remaining ticks.
    pub fn suppression_info(&self, key: FdbKey, now: u64) -> Option<SuppressionInfo> {
        self.entries
            .get(&key)
            .and_then(|entry| SuppressionInfo::from_entry(entry, now))
    }

    /// All HeldDown keys with their suppression details, ordered by `FdbKey`
    /// (which sorts by VLAN then MAC). Expired-but-not-swept records are
    /// included with `active == false` and `remaining_ticks == 0`.
    pub fn suppressions(&self, now: u64) -> Vec<SuppressionInfo> {
        self.entries
            .values()
            .filter_map(|entry| SuppressionInfo::from_entry(entry, now))
            .collect()
    }

    /// Explicit operator release of a MAC-flap suppression. This is the
    /// management-plane counterpart of the timer sweep: unlike a source
    /// refresh it clears the HeldDown state, the flap counter and the trigger
    /// sequence baseline, and bumps the FDB revision. Returns the released key.
    pub fn clear_suppression(&mut self, key: FdbKey) -> Option<FdbKey> {
        let is_held = self
            .entries
            .get(&key)
            .is_some_and(|entry| matches!(entry.state, EntryState::HeldDown { .. }));
        if !is_held {
            return None;
        }
        self.revision = self.revision.saturating_add(1);
        let entry = self.entries.get_mut(&key).expect("held entry checked");
        entry.state = EntryState::Active;
        entry.move_count = 0;
        entry.suppressed_at = None;
        entry.flap_ports = vec![entry.port];
        entry.revision = self.revision;
        Some(key)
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
                current.suppressed_at = None;
                // Re-baseline the flap sequence at the anchored port so the next
                // drift episode starts with a clean trace.
                current.flap_ports = vec![current.port];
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
            let seq = if entry.flap_ports.is_empty() {
                "-".into()
            } else {
                entry
                    .flap_ports
                    .iter()
                    .map(PortId::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let supp_age = entry
                .suppressed_at
                .map(|at| now.saturating_sub(at))
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into());
            output.push_str(&format!(
                "entry vlan={} mac={} port={} kind={} age={} ttl={} moves={} hold={} topo={} seq={} supp_age={}\n",
                entry.key.vlan,
                entry.key.mac,
                entry.port,
                entry.kind,
                now.saturating_sub(entry.first_seen),
                ttl,
                entry.move_count,
                hold,
                entry.topology_epoch,
                seq,
                supp_age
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
            let port = PortId::new(number(&fields, "port")?)
                .map_err(|error| FdbError::InvalidSnapshot(error.to_string()))?;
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
            // Trigger port sequence is additive in v1: older snapshots without
            // `seq` restore to a single-port baseline.
            let flap_ports = match fields.get("seq").map(String::as_str) {
                None | Some("-") | Some("") => vec![port],
                Some(raw) => raw
                    .split(',')
                    .map(|token| {
                        PortId::new(token.parse::<u16>().map_err(|_| {
                            FdbError::InvalidSnapshot(format!("invalid seq port {token}"))
                        })?)
                        .map_err(|error| FdbError::InvalidSnapshot(error.to_string()))
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            };
            let supp_age = optional_number(&fields, "supp_age")
                .ok()
                .flatten()
                .map(|age| age.saturating_add(downtime));
            let key = FdbKey::new(vlan, mac);
            let held = hold.filter(|left| *left > 0);
            let entry = FdbEntry {
                key,
                port,
                kind,
                state: held
                    .map(|left| EntryState::HeldDown {
                        until: restored_now.saturating_add(left),
                    })
                    .unwrap_or(EntryState::Active),
                first_seen: restored_now.saturating_sub(age.saturating_add(downtime)),
                last_seen: restored_now,
                expires_at: ttl.map(|left| restored_now.saturating_add(left)),
                move_count: number(&fields, "moves")?,
                flap_ports: if held.is_some() {
                    flap_ports
                } else {
                    vec![port]
                },
                suppressed_at: held.map(|_| restored_now.saturating_sub(supp_age.unwrap_or(0))),
                revision: db.revision,
                topology_epoch: number(&fields, "topo")?,
            };
            db.entries.insert(key, entry);
            db.by_port.entry(port).or_default().insert(key);
        }
        Ok(db)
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
        existing: PortId,
        offered: PortId,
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
    fn suppression_record_carries_trigger_sequence_and_remaining() {
        let policy = LearningPolicy {
            move_window_ticks: 30,
            move_limit: 2,
            hold_down_ticks: 10,
            ..LearningPolicy::default()
        };
        let mut db = ForwardingDatabase::new(policy).unwrap();
        let key = FdbKey::new(vlan(10), mac(1));
        db.learn(vlan(10), mac(1), port(1), 1, 0).unwrap();
        db.learn(vlan(10), mac(1), port(2), 2, 0).unwrap();
        let trigger = db.learn(vlan(10), mac(1), port(1), 3, 0).unwrap();
        assert_eq!(trigger.disposition, LearnDisposition::HeldDown);
        let info = trigger.suppression.unwrap();
        assert_eq!(info.key, key);
        assert_eq!(info.trigger_ports, vec![port(1), port(2), port(1)]);
        assert_eq!(info.triggered_at, 3);
        assert_eq!(info.until, 13);
        assert_eq!(info.remaining_ticks, 10);
        assert!(info.active);
        assert_eq!(info.trigger_sequence_text(), "[1, 2, 1]");
        // A later read counts down without mutating the record.
        let later = db.suppression_info(key, 7).unwrap();
        assert_eq!(later.remaining_ticks, 6);
        assert_eq!(later.until, 13);
        assert_eq!(later.trigger_ports, vec![port(1), port(2), port(1)]);
    }

    #[test]
    fn same_mac_suppression_is_independent_per_vlan_key() {
        let policy = LearningPolicy {
            move_limit: 2,
            hold_down_ticks: 10,
            ..LearningPolicy::default()
        };
        let mut db = ForwardingDatabase::new(policy).unwrap();
        // VLAN 10: [1,2,1] triggers suppression.
        db.learn(vlan(10), mac(1), port(1), 1, 0).unwrap();
        db.learn(vlan(10), mac(1), port(2), 2, 0).unwrap();
        db.learn(vlan(10), mac(1), port(1), 3, 0).unwrap();
        // Same MAC in VLAN 20 on port 9 is a fresh, healthy entry.
        let other = db.learn(vlan(20), mac(1), port(9), 3, 0).unwrap();
        assert_eq!(other.disposition, LearnDisposition::Inserted);
        assert!(other.suppression.is_none());
        assert!(db
            .suppression_info(FdbKey::new(vlan(10), mac(1)), 4)
            .is_some());
        assert!(db
            .suppression_info(FdbKey::new(vlan(20), mac(1)), 4)
            .is_none());
        assert!(matches!(
            db.lookup(vlan(20), mac(1), 4),
            LookupDisposition::Hit(e) if e.port == port(9)
        ));
        assert!(matches!(
            db.lookup(vlan(10), mac(1), 4),
            LookupDisposition::HeldDown(_)
        ));
    }

    #[test]
    fn source_refresh_under_suppression_freezes_state() {
        let policy = LearningPolicy {
            move_limit: 2,
            hold_down_ticks: 10,
            ..LearningPolicy::default()
        };
        let mut db = ForwardingDatabase::new(policy).unwrap();
        let key = FdbKey::new(vlan(10), mac(1));
        db.learn(vlan(10), mac(1), port(1), 1, 0).unwrap();
        db.learn(vlan(10), mac(1), port(2), 2, 0).unwrap();
        db.learn(vlan(10), mac(1), port(1), 3, 0).unwrap(); // suppressed until 13
                                                            // Refresh on the anchored port and on a stranger port.
        let r_same = db.learn(vlan(10), mac(1), port(1), 4, 0).unwrap();
        let r_other = db.learn(vlan(10), mac(1), port(2), 5, 0).unwrap();
        assert_eq!(r_same.disposition, LearnDisposition::Suppressed);
        assert_eq!(r_other.disposition, LearnDisposition::Suppressed);
        // Deadline, sequence, anchor port and move counter are frozen.
        let entry = db.get(key).unwrap();
        assert_eq!(entry.state, EntryState::HeldDown { until: 13 });
        assert_eq!(entry.suppressed_at, Some(3));
        assert_eq!(entry.flap_ports, vec![port(1), port(2), port(1)]);
        assert_eq!(entry.port, port(1));
        assert_eq!(entry.move_count, 2);
        let info = db.suppression_info(key, 6).unwrap();
        assert_eq!(info.until, 13);
        assert_eq!(info.remaining_ticks, 7);
        // Lookup still reports HeldDown and the planner-facing disposition.
        assert!(matches!(
            db.lookup(vlan(10), mac(1), 6),
            LookupDisposition::HeldDown(_)
        ));
    }

    #[test]
    fn learn_never_silently_releases_expired_suppression() {
        let policy = LearningPolicy {
            move_limit: 2,
            hold_down_ticks: 5,
            aging_ticks: 1000,
            ..LearningPolicy::default()
        };
        let mut db = ForwardingDatabase::new(policy).unwrap();
        let key = FdbKey::new(vlan(10), mac(1));
        db.learn(vlan(10), mac(1), port(1), 1, 0).unwrap();
        db.learn(vlan(10), mac(1), port(2), 2, 0).unwrap();
        db.learn(vlan(10), mac(1), port(1), 3, 0).unwrap(); // until 8
                                                            // A source refresh after the deadline but before any age() sweep must
                                                            // not transition the stored state itself.
        let receipt = db.learn(vlan(10), mac(1), port(1), 10, 0).unwrap();
        assert_eq!(receipt.disposition, LearnDisposition::Refreshed);
        assert_eq!(
            db.get(key).unwrap().state,
            EntryState::HeldDown { until: 8 }
        );
        let info = db.suppression_info(key, 10).unwrap();
        assert!(!info.active);
        assert_eq!(info.remaining_ticks, 0);
        // The timer sweep performs the visible release.
        let age = db.age(10);
        assert_eq!(age.released, vec![key]);
        assert_eq!(db.get(key).unwrap().state, EntryState::Active);
        assert_eq!(db.get(key).unwrap().move_count, 0);
        assert!(matches!(
            db.lookup(vlan(10), mac(1), 10),
            LookupDisposition::Hit(_)
        ));
    }

    #[test]
    fn clear_suppression_releases_and_is_idempotent() {
        let policy = LearningPolicy {
            move_limit: 2,
            hold_down_ticks: 10,
            ..LearningPolicy::default()
        };
        let mut db = ForwardingDatabase::new(policy).unwrap();
        let key = FdbKey::new(vlan(10), mac(1));
        db.learn(vlan(10), mac(1), port(1), 1, 0).unwrap();
        db.learn(vlan(10), mac(1), port(2), 2, 0).unwrap();
        db.learn(vlan(10), mac(1), port(1), 3, 0).unwrap();
        assert_eq!(db.clear_suppression(key), Some(key));
        assert_eq!(db.clear_suppression(key), None);
        assert!(db.suppressions(4).is_empty());
        assert!(matches!(
            db.lookup(vlan(10), mac(1), 4),
            LookupDisposition::Hit(_)
        ));
    }

    #[test]
    fn flap_window_expiry_starts_a_fresh_episode() {
        let policy = LearningPolicy {
            move_window_ticks: 10,
            move_limit: 3,
            hold_down_ticks: 5,
            aging_ticks: 1_000,
            ..LearningPolicy::default()
        };
        let mut db = ForwardingDatabase::new(policy).unwrap();
        // Old episode: two moves within the window, then a long gap.
        db.learn(vlan(10), mac(1), port(1), 1, 0).unwrap();
        db.learn(vlan(10), mac(1), port(2), 2, 0).unwrap();
        db.learn(vlan(10), mac(1), port(1), 20, 0).unwrap(); // gap 18 > 10 -> fresh count 1
        let entry = db.get(FdbKey::new(vlan(10), mac(1))).unwrap();
        assert_eq!(entry.move_count, 1);
        assert_eq!(entry.state, EntryState::Active);
        // New episode needs three moves again before suppression.
        db.learn(vlan(10), mac(1), port(2), 21, 0).unwrap(); // move 2
        let receipt = db.learn(vlan(10), mac(1), port(1), 22, 0).unwrap(); // move 3 -> suppress
        assert_eq!(receipt.disposition, LearnDisposition::HeldDown);
        let info = receipt.suppression.unwrap();
        assert_eq!(info.until, 27);
        // Fresh episode anchored at the stale entry's port 2: transitions
        // 2 -> 1 (@20) -> 2 (@21) -> 1 (@22).
        assert_eq!(info.trigger_ports, vec![port(2), port(1), port(2), port(1)]);
    }

    #[test]
    fn snapshot_preserves_trigger_sequence_and_charges_hold_downtime() {
        let policy = LearningPolicy {
            move_limit: 2,
            move_window_ticks: 30,
            hold_down_ticks: 60,
            aging_ticks: 300,
            ..LearningPolicy::default()
        };
        let mut db = ForwardingDatabase::new(policy).unwrap();
        db.learn(vlan(10), mac(1), port(1), 100, 7).unwrap();
        db.learn(vlan(10), mac(1), port(2), 101, 7).unwrap();
        db.learn(vlan(10), mac(1), port(1), 102, 7).unwrap(); // suppressed until 162
        let snapshot = db.snapshot_v1(105);
        assert!(snapshot.contains("seq=1,2,1"));
        let restored = ForwardingDatabase::restore_v1(&snapshot, 1_000, 10).unwrap();
        let key = FdbKey::new(vlan(10), mac(1));
        let info = restored.suppression_info(key, 1_000).unwrap();
        assert_eq!(info.trigger_ports, vec![port(1), port(2), port(1)]);
        // Hold had 57 ticks left at snapshot (162-105); downtime charges 10 -> 47.
        assert_eq!(info.until, 1_047);
        assert_eq!(info.remaining_ticks, 47);
        assert!(matches!(
            restored.lookup(vlan(10), mac(1), 1_004),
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
}
