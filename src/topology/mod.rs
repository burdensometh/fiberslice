use crate::ports::PortId;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortRole {
    Root,
    Designated,
    Alternate,
    Disabled,
}
impl Display for PortRole {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Root => "root",
            Self::Designated => "designated",
            Self::Alternate => "alternate",
            Self::Disabled => "disabled",
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortState {
    Forwarding,
    Blocking,
    Down,
}
impl Display for PortState {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Forwarding => "forwarding",
            Self::Blocking => "blocking",
            Self::Down => "down",
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TopologyPort {
    pub port: PortId,
    pub role: PortRole,
    pub state: PortState,
    pub epoch: u64,
    pub reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TopologyEvent {
    pub port: PortId,
    pub role: PortRole,
    pub state: PortState,
    pub epoch: u64,
    pub reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TopologyReceipt {
    pub port: PortId,
    pub previous: Option<TopologyPort>,
    pub current: TopologyPort,
    pub generation: u64,
    pub stable_epoch: u64,
}

/// One ring-control adjustment wave. Every member port must receive its event
/// before the batch can be committed as a new stable generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RingBatch {
    pub epoch: u64,
    pub reason: String,
    pub members: BTreeSet<PortId>,
    pub applied: BTreeMap<PortId, TopologyEvent>,
}

impl RingBatch {
    pub fn is_complete(&self) -> bool {
        self.applied.len() == self.members.len()
            && self.members.iter().all(|port| self.applied.contains_key(port))
    }

    pub fn pending_ports(&self) -> Vec<PortId> {
        self.members
            .iter()
            .copied()
            .filter(|port| !self.applied.contains_key(port))
            .collect()
    }
}

/// Result of promoting a fully applied batch to the stable generation. The
/// bridge uses `newly_blocked` to invalidate learning that pointed at ports
/// the new ring generation no longer forwards through.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchCommitReceipt {
    pub epoch: u64,
    pub generation: u64,
    pub applied_events: Vec<TopologyEvent>,
    pub newly_blocked: Vec<PortId>,
}

#[derive(Clone, Debug, Default)]
pub struct Topology {
    generation: u64,
    applied_epoch: u64,
    stable_epoch: u64,
    /// Last committed generation. This is the only view the data plane uses.
    stable_ports: BTreeMap<PortId, TopologyPort>,
    /// Control-plane trial view, including events of the open batch.
    applied_ports: BTreeMap<PortId, TopologyPort>,
    /// At most one open batch; keyed by its epoch.
    pending: Option<RingBatch>,
    /// Epochs whose batches were aborted. Events carrying these epochs must
    /// never come back to life after a restart or a redelivery.
    aborted_epochs: BTreeSet<u64>,
}

impl Topology {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    /// Epoch of the newest event the control plane has accepted.
    pub fn applied_epoch(&self) -> u64 {
        self.applied_epoch
    }
    /// Epoch of the generation currently visible to the data plane.
    pub fn stable_epoch(&self) -> u64 {
        self.stable_epoch
    }
    pub fn pending_batch(&self) -> Option<&RingBatch> {
        self.pending.as_ref()
    }
    pub fn aborted_epochs(&self) -> impl Iterator<Item = u64> + '_ {
        self.aborted_epochs.iter().copied()
    }
    pub fn is_aborted_epoch(&self, epoch: u64) -> bool {
        self.aborted_epochs.contains(&epoch)
    }

    /// Iterate the stable (data-plane) view.
    pub fn iter(&self) -> impl Iterator<Item = (&PortId, &TopologyPort)> {
        self.stable_ports.iter()
    }
    /// Read a port as seen by the data plane (stable generation).
    pub fn get(&self, port: PortId) -> Option<&TopologyPort> {
        self.stable_ports.get(&port)
    }
    /// Read a port including trial state from the open batch.
    pub fn applied_get(&self, port: PortId) -> Option<&TopologyPort> {
        self.applied_ports.get(&port)
    }

    pub fn ensure_forwarding(&mut self, port: PortId) {
        if self.stable_ports.contains_key(&port) {
            return;
        }
        let current = TopologyPort {
            port,
            role: PortRole::Designated,
            state: PortState::Forwarding,
            epoch: self.stable_epoch,
            reason: "initial-port".into(),
        };
        self.stable_ports.insert(port, current.clone());
        self.applied_ports.insert(port, current);
        self.generation = self.generation.saturating_add(1);
    }

    /// Open a ring batch. All listed member ports must exist and no other
    /// batch may be open. Re-beginning the identical batch is idempotent so a
    /// controller (or a restarted process) can resume safely.
    pub fn begin_batch(
        &mut self,
        epoch: u64,
        reason: &str,
        members: BTreeSet<PortId>,
    ) -> Result<RingBatch, TopologyError> {
        if epoch == 0 {
            return Err(TopologyError::ZeroEpoch);
        }
        if reason.trim().is_empty() {
            return Err(TopologyError::EmptyReasonEpoch(epoch));
        }
        if members.is_empty() {
            return Err(TopologyError::EmptyBatch(epoch));
        }
        if self.aborted_epochs.contains(&epoch) {
            return Err(TopologyError::AbortedEpochReused(epoch));
        }
        if epoch <= self.stable_epoch {
            return Err(TopologyError::OlderThanStable {
                offered: epoch,
                stable: self.stable_epoch,
            });
        }
        if let Some(existing) = &self.pending {
            if existing.epoch == epoch {
                if existing.reason != reason || existing.members != members {
                    return Err(TopologyError::BatchConflict(epoch));
                }
                return Ok(existing.clone());
            }
            return Err(TopologyError::BatchAlreadyOpen {
                open: existing.epoch,
                offered: epoch,
            });
        }
        for port in &members {
            if !self.stable_ports.contains_key(port) {
                return Err(TopologyError::UnknownBatchPort(*port));
            }
        }
        let batch = RingBatch {
            epoch,
            reason: reason.to_owned(),
            members,
            applied: BTreeMap::new(),
        };
        self.pending = Some(batch.clone());
        Ok(batch)
    }

    /// Apply one port event inside the open batch. The data plane keeps using
    /// the previous stable generation until the whole batch commits.
    pub fn apply_batch_event(
        &mut self,
        event: TopologyEvent,
    ) -> Result<TopologyReceipt, TopologyError> {
        if event.epoch == 0 {
            return Err(TopologyError::ZeroEpoch);
        }
        if event.reason.trim().is_empty() {
            return Err(TopologyError::EmptyReason(event.port));
        }
        if self.aborted_epochs.contains(&event.epoch) {
            return Err(TopologyError::AbortedEpochReused(event.epoch));
        }
        let batch = self
            .pending
            .as_mut()
            .ok_or(TopologyError::NoOpenBatch(event.epoch))?;
        if batch.epoch != event.epoch {
            return Err(TopologyError::BatchMismatch {
                open: batch.epoch,
                offered: event.epoch,
            });
        }
        if !batch.members.contains(&event.port) {
            return Err(TopologyError::PortNotInBatch {
                port: event.port,
                epoch: event.epoch,
            });
        }
        // Idempotent redelivery of the same event after a restart/retry.
        if let Some(already) = batch.applied.get(&event.port) {
            if already != &event {
                return Err(TopologyError::ConflictingEvent {
                    port: event.port,
                    epoch: event.epoch,
                });
            }
            let current = self.applied_ports.get(&event.port).cloned();
            return Ok(TopologyReceipt {
                port: event.port,
                previous: self.stable_ports.get(&event.port).cloned(),
                current: current.ok_or(TopologyError::UnknownBatchPort(event.port))?,
                generation: self.generation,
                stable_epoch: self.stable_epoch,
            });
        }
        if let Some(existing) = self.applied_ports.get(&event.port) {
            if event.epoch < existing.epoch {
                return Err(TopologyError::StalePortEpoch {
                    port: event.port,
                    current: existing.epoch,
                    offered: event.epoch,
                });
            }
            if event.epoch == existing.epoch
                && (event.role != existing.role
                    || event.state != existing.state
                    || event.reason != existing.reason)
            {
                return Err(TopologyError::ConflictingEvent {
                    port: event.port,
                    epoch: event.epoch,
                });
            }
        }
        let current = TopologyPort {
            port: event.port,
            role: event.role,
            state: event.state,
            epoch: event.epoch,
            reason: event.reason.clone(),
        };
        let previous = self.applied_ports.insert(event.port, current.clone());
        batch.applied.insert(event.port, event.clone());
        self.applied_epoch = self.applied_epoch.max(event.epoch);
        self.generation = self.generation.saturating_add(1);
        Ok(TopologyReceipt {
            port: event.port,
            previous,
            current,
            generation: self.generation,
            stable_epoch: self.stable_epoch,
        })
    }

    /// Promote the batch once every member has its new role. Only then does a
    /// new stable generation exist and the data plane switch atomically.
    pub fn commit_batch(&mut self, epoch: u64) -> Result<BatchCommitReceipt, TopologyError> {
        let batch = self
            .pending
            .as_ref()
            .ok_or(TopologyError::NoOpenBatch(epoch))?;
        if batch.epoch != epoch {
            return Err(TopologyError::BatchMismatch {
                open: batch.epoch,
                offered: epoch,
            });
        }
        if self.aborted_epochs.contains(&epoch) {
            return Err(TopologyError::AbortedEpochReused(epoch));
        }
        if !batch.is_complete() {
            return Err(TopologyError::IncompleteBatch {
                epoch,
                pending: batch.pending_ports(),
            });
        }
        let mut newly_blocked = Vec::new();
        let events: Vec<TopologyEvent> = batch.applied.values().cloned().collect();
        for event in &events {
            let was_forwarding = self
                .stable_ports
                .get(&event.port)
                .is_some_and(Topology::record_allows_forward);
            let now_forwarding = event.state == PortState::Forwarding
                && matches!(event.role, PortRole::Root | PortRole::Designated);
            if was_forwarding && !now_forwarding {
                newly_blocked.push(event.port);
            }
        }
        // Promote the trial view wholesale so no half-applied mixture can ever
        // be visible: every member port moves at the same instant.
        self.stable_ports = self.applied_ports.clone();
        self.stable_epoch = epoch;
        self.pending = None;
        self.generation = self.generation.saturating_add(1);
        Ok(BatchCommitReceipt {
            epoch,
            generation: self.generation,
            applied_events: events,
            newly_blocked,
        })
    }

    /// Discard an open batch and return the control-plane view to the last
    /// stable generation. Aborted epochs are tombstoned so their events can
    /// never be resurrected.
    pub fn abort_batch(&mut self, epoch: u64) -> Result<RingBatch, TopologyError> {
        let batch = self
            .pending
            .as_ref()
            .ok_or(TopologyError::NoOpenBatch(epoch))?;
        if batch.epoch != epoch {
            return Err(TopologyError::BatchMismatch {
                open: batch.epoch,
                offered: epoch,
            });
        }
        let batch = self.pending.take().expect("checked pending batch");
        self.applied_ports = self.stable_ports.clone();
        self.aborted_epochs.insert(epoch);
        self.generation = self.generation.saturating_add(1);
        Ok(batch)
    }

    fn record_allows_forward(record: &TopologyPort) -> bool {
        record.state == PortState::Forwarding
            && matches!(record.role, PortRole::Root | PortRole::Designated)
    }

    /// Data-plane permission: reflects only the last committed generation.
    pub fn allows_forward(&self, port: PortId) -> bool {
        self.stable_ports
            .get(&port)
            .is_some_and(Self::record_allows_forward)
    }
    pub fn allows_learning(&self, port: PortId) -> bool {
        self.allows_forward(port)
    }
    pub fn blocked_ports(&self) -> Vec<PortId> {
        self.stable_ports
            .values()
            .filter(|p| !Self::record_allows_forward(p))
            .map(|p| p.port)
            .collect()
    }

    pub fn snapshot_v1(&self) -> String {
        let aborted = self
            .aborted_epochs
            .iter()
            .map(|epoch| epoch.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let aborted = if aborted.is_empty() {
            "-".to_owned()
        } else {
            aborted
        };
        let mut output = format!(
            "fiberslice-topology-v1 generation={} applied={} stable={} aborted={}\n",
            self.generation, self.applied_epoch, self.stable_epoch, aborted
        );
        for p in self.stable_ports.values() {
            output.push_str(&format!(
                "port id={} role={} state={} epoch={} reason={}\n",
                p.port,
                p.role,
                p.state,
                p.epoch,
                escape(&p.reason)
            ));
        }
        if let Some(batch) = &self.pending {
            output.push_str(&format!(
                "batch epoch={} reason={} members={}\n",
                batch.epoch,
                escape(&batch.reason),
                batch
                    .members
                    .iter()
                    .map(|port| port.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            ));
            for event in batch.applied.values() {
                output.push_str(&format!(
                    "event port={} role={} state={} epoch={} reason={}\n",
                    event.port,
                    event.role,
                    event.state,
                    event.epoch,
                    escape(&event.reason)
                ));
            }
        }
        output
    }

    pub fn restore_v1(value: &str) -> Result<Self, TopologyError> {
        let mut lines = value.lines();
        let header = lines
            .next()
            .ok_or_else(|| TopologyError::InvalidSnapshot("missing header".into()))?;
        let fields = parse(header, "fiberslice-topology-v1")?;
        let mut topology = Self {
            generation: num(&fields, "generation")?,
            applied_epoch: num(&fields, "applied")?,
            stable_epoch: num(&fields, "stable")?,
            stable_ports: BTreeMap::new(),
            applied_ports: BTreeMap::new(),
            pending: None,
            aborted_epochs: match fields.get("aborted").map(String::as_str) {
                None | Some("-") => BTreeSet::new(),
                Some(text) => text
                    .split(',')
                    .filter(|item| !item.is_empty())
                    .map(|item| {
                        item.parse::<u64>()
                            .map_err(|_| TopologyError::InvalidSnapshot("invalid aborted".into()))
                    })
                    .collect::<Result<BTreeSet<_>, _>>()?,
            },
        };
        if topology.stable_epoch > topology.applied_epoch {
            return Err(TopologyError::InvalidSnapshot(
                "stable exceeds applied".into(),
            ));
        }
        let mut restored_batch: Option<(u64, String, BTreeSet<PortId>)> = None;
        let mut restored_events: Vec<TopologyEvent> = Vec::new();
        for line in lines.filter(|l| !l.trim().is_empty()) {
            let f = parse(line, &line_prefix(line))?;
            match line_prefix(line).as_str() {
                "port" => {
                    let id = PortId::new(num(&f, "id")?)
                        .map_err(|e| TopologyError::InvalidSnapshot(e.to_string()))?;
                    let role = role(&f)?;
                    let state = state(&f)?;
                    let epoch = num(&f, "epoch")?;
                    if epoch > topology.applied_epoch {
                        return Err(TopologyError::InvalidSnapshot(
                            "port epoch exceeds applied".into(),
                        ));
                    }
                    let record = TopologyPort {
                        port: id,
                        role,
                        state,
                        epoch,
                        reason: unescape(req(&f, "reason")?),
                    };
                    topology.stable_ports.insert(id, record.clone());
                    topology.applied_ports.insert(id, record);
                }
                "batch" => {
                    let epoch: u64 = num(&f, "epoch")?;
                    let members = req(&f, "members")?
                        .split(',')
                        .filter(|item| !item.is_empty())
                        .map(|item| {
                            PortId::new(
                                item.parse()
                                    .map_err(|_| TopologyError::InvalidSnapshot("invalid member".into()))?,
                            )
                            .map_err(|e| TopologyError::InvalidSnapshot(e.to_string()))
                        })
                        .collect::<Result<BTreeSet<_>, _>>()?;
                    restored_batch = Some((epoch, unescape(req(&f, "reason")?), members));
                }
                "event" => {
                    let id = PortId::new(num(&f, "port")?)
                        .map_err(|e| TopologyError::InvalidSnapshot(e.to_string()))?;
                    restored_events.push(TopologyEvent {
                        port: id,
                        role: role(&f)?,
                        state: state(&f)?,
                        epoch: num(&f, "epoch")?,
                        reason: unescape(req(&f, "reason")?),
                    });
                }
                other => {
                    return Err(TopologyError::InvalidSnapshot(format!(
                        "unknown record {other}"
                    )))
                }
            }
        }
        if let Some((epoch, reason, members)) = restored_batch {
            if epoch <= topology.stable_epoch {
                return Err(TopologyError::InvalidSnapshot(
                    "pending batch epoch must exceed stable".into(),
                ));
            }
            if topology.aborted_epochs.contains(&epoch) {
                return Err(TopologyError::InvalidSnapshot(
                    "pending batch epoch is also aborted".into(),
                ));
            }
            for port in &members {
                if !topology.stable_ports.contains_key(port) {
                    return Err(TopologyError::InvalidSnapshot(
                        "batch member missing from stable ports".into(),
                    ));
                }
            }
            topology.pending = Some(RingBatch {
                epoch,
                reason,
                members,
                applied: BTreeMap::new(),
            });
            for event in restored_events {
                // Rebuild the trial view through the production path so all
                // the same invariants hold after a restart.
                topology.apply_batch_event(event)?;
            }
            let batch = topology.pending.as_ref().expect("batch restored");
            if batch.applied.len() > batch.members.len() {
                return Err(TopologyError::InvalidSnapshot(
                    "more batch events than members".into(),
                ));
            }
        } else if !restored_events.is_empty() {
            return Err(TopologyError::InvalidSnapshot(
                "batch events without batch header".into(),
            ));
        }
        Ok(topology)
    }
}

fn line_prefix(line: &str) -> String {
    line.split_whitespace().next().unwrap_or("").to_owned()
}
fn escape(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b == b' ' {
            out.push_str("%20");
        } else if b == b'%' {
            out.push_str("%25");
        } else {
            out.push(b as char);
        }
    }
    out
}
fn unescape(value: &str) -> String {
    value.replace("%20", " ").replace("%25", "%")
}
fn parse(line: &str, prefix: &str) -> Result<BTreeMap<String, String>, TopologyError> {
    let mut words = line.split_whitespace();
    if words.next() != Some(prefix) {
        return Err(TopologyError::InvalidSnapshot(format!("expected {prefix}")));
    }
    let mut out = BTreeMap::new();
    for word in words {
        let (k, v) = word
            .split_once('=')
            .ok_or_else(|| TopologyError::InvalidSnapshot(format!("invalid field {word}")))?;
        out.insert(k.into(), v.into());
    }
    Ok(out)
}
fn req<'a>(f: &'a BTreeMap<String, String>, k: &str) -> Result<&'a str, TopologyError> {
    f.get(k)
        .map(String::as_str)
        .ok_or_else(|| TopologyError::InvalidSnapshot(format!("missing {k}")))
}
fn num<T: std::str::FromStr>(f: &BTreeMap<String, String>, k: &str) -> Result<T, TopologyError> {
    req(f, k)?
        .parse()
        .map_err(|_| TopologyError::InvalidSnapshot(format!("invalid {k}")))
}
fn role(f: &BTreeMap<String, String>) -> Result<PortRole, TopologyError> {
    match req(f, "role")? {
        "root" => Ok(PortRole::Root),
        "designated" => Ok(PortRole::Designated),
        "alternate" => Ok(PortRole::Alternate),
        "disabled" => Ok(PortRole::Disabled),
        v => Err(TopologyError::InvalidSnapshot(format!("invalid role {v}"))),
    }
}
fn state(f: &BTreeMap<String, String>) -> Result<PortState, TopologyError> {
    match req(f, "state")? {
        "forwarding" => Ok(PortState::Forwarding),
        "blocking" => Ok(PortState::Blocking),
        "down" => Ok(PortState::Down),
        v => Err(TopologyError::InvalidSnapshot(format!("invalid state {v}"))),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TopologyError {
    ZeroEpoch,
    EmptyReason(PortId),
    EmptyReasonEpoch(u64),
    EmptyBatch(u64),
    StalePortEpoch {
        port: PortId,
        current: u64,
        offered: u64,
    },
    ConflictingEvent {
        port: PortId,
        epoch: u64,
    },
    OlderThanStable {
        offered: u64,
        stable: u64,
    },
    NoOpenBatch(u64),
    BatchAlreadyOpen {
        open: u64,
        offered: u64,
    },
    BatchMismatch {
        open: u64,
        offered: u64,
    },
    BatchConflict(u64),
    PortNotInBatch {
        port: PortId,
        epoch: u64,
    },
    UnknownBatchPort(PortId),
    IncompleteBatch {
        epoch: u64,
        pending: Vec<PortId>,
    },
    AbortedEpochReused(u64),
    PortHasPendingBatch(PortId),
    InvalidSnapshot(String),
}
impl Display for TopologyError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroEpoch => write!(f, "topology epoch zero is reserved"),
            Self::EmptyReason(p) => write!(f, "topology event for port {p} has empty reason"),
            Self::EmptyReasonEpoch(e) => {
                write!(f, "topology batch at epoch {e} has empty reason")
            }
            Self::EmptyBatch(e) => write!(f, "topology batch at epoch {e} has no member ports"),
            Self::StalePortEpoch {
                port,
                current,
                offered,
            } => write!(
                f,
                "port {port} topology epoch {offered} is older than {current}"
            ),
            Self::ConflictingEvent { port, epoch } => {
                write!(f, "port {port} has conflicting events at epoch {epoch}")
            }
            Self::OlderThanStable { offered, stable } => write!(
                f,
                "topology epoch {offered} is older than stable epoch {stable}"
            ),
            Self::NoOpenBatch(e) => write!(f, "no open topology batch for epoch {e}"),
            Self::BatchAlreadyOpen { open, offered } => write!(
                f,
                "topology batch epoch {open} is still open; cannot begin {offered}"
            ),
            Self::BatchMismatch { open, offered } => write!(
                f,
                "event epoch {offered} does not belong to open batch epoch {open}"
            ),
            Self::BatchConflict(e) => {
                write!(f, "re-beginning batch epoch {e} with different members or reason")
            }
            Self::PortNotInBatch { port, epoch } => {
                write!(f, "port {port} is not a member of batch epoch {epoch}")
            }
            Self::UnknownBatchPort(p) => {
                write!(f, "port {p} has no topology record to batch")
            }
            Self::IncompleteBatch { epoch, pending } => {
                write!(
                    f,
                    "batch epoch {epoch} cannot commit; ports still pending: {pending:?}"
                )
            }
            Self::AbortedEpochReused(e) => {
                write!(f, "topology epoch {e} was aborted and cannot be reused")
            }
            Self::PortHasPendingBatch(p) => {
                write!(f, "port {p} cannot be removed while a topology batch is open")
            }
            Self::InvalidSnapshot(m) => write!(f, "invalid topology v1 snapshot: {m}"),
        }
    }
}
impl Error for TopologyError {}

#[cfg(test)]
mod tests {
    use super::*;
    fn p(v: u16) -> PortId {
        PortId::new(v).unwrap()
    }
    fn event(port: u16, role: PortRole, state: PortState, epoch: u64) -> TopologyEvent {
        TopologyEvent {
            port: p(port),
            role,
            state,
            epoch,
            reason: "ring-wave".into(),
        }
    }
    fn forwarding_ring(ports: &[u16]) -> Topology {
        let mut t = Topology::new();
        for id in ports {
            t.ensure_forwarding(p(*id));
        }
        t
    }

    #[test]
    fn half_applied_batch_is_invisible_to_data_plane() {
        let mut t = forwarding_ring(&[1, 2]);
        t.begin_batch(1, "reconverge", [p(1), p(2)].into()).unwrap();
        t.apply_batch_event(event(1, PortRole::Alternate, PortState::Blocking, 1))
            .unwrap();
        // Only port 1 of the two has the new role: the stable view must not move.
        assert!(t.allows_forward(p(1)));
        assert!(t.allows_forward(p(2)));
        assert!(t.pending_batch().unwrap().pending_ports() == vec![p(2)]);
        t.apply_batch_event(event(2, PortRole::Root, PortState::Forwarding, 1))
            .unwrap();
        assert!(t.allows_forward(p(1)), "still stable until commit");
        let receipt = t.commit_batch(1).unwrap();
        assert_eq!(receipt.newly_blocked, vec![p(1)]);
        assert!(!t.allows_forward(p(1)));
        assert!(t.allows_forward(p(2)));
        assert_eq!(t.stable_epoch(), 1);
        assert!(t.pending_batch().is_none());
    }

    #[test]
    fn incomplete_batch_cannot_commit() {
        let mut t = forwarding_ring(&[1, 2]);
        t.begin_batch(2, "reconverge", [p(1), p(2)].into()).unwrap();
        t.apply_batch_event(event(1, PortRole::Alternate, PortState::Blocking, 2))
            .unwrap();
        assert!(matches!(
            t.commit_batch(2),
            Err(TopologyError::IncompleteBatch { .. })
        ));
    }

    #[test]
    fn abort_restores_stable_view_and_tombstones_epoch() {
        let mut t = forwarding_ring(&[1, 2]);
        t.begin_batch(3, "reconverge", [p(1)].into()).unwrap();
        t.apply_batch_event(event(1, PortRole::Alternate, PortState::Blocking, 3))
            .unwrap();
        assert!(!t
            .applied_get(p(1))
            .unwrap()
            .state
            .eq(&PortState::Forwarding));
        let aborted = t.abort_batch(3).unwrap();
        assert_eq!(aborted.epoch, 3);
        assert!(t.allows_forward(p(1)));
        assert!(t.is_aborted_epoch(3));
        // The old event must not come back to life after the abort.
        assert!(matches!(
            t.begin_batch(3, "again", [p(1)].into()),
            Err(TopologyError::AbortedEpochReused(3))
        ));
        assert!(matches!(
            t.apply_batch_event(event(1, PortRole::Alternate, PortState::Blocking, 3)),
            Err(TopologyError::AbortedEpochReused(3))
        ));
        // A later epoch is still accepted.
        t.begin_batch(4, "reconverge", [p(1)].into()).unwrap();
        t.apply_batch_event(event(1, PortRole::Alternate, PortState::Blocking, 4))
            .unwrap();
        t.commit_batch(4).unwrap();
        assert!(!t.allows_forward(p(1)));
    }

    #[test]
    fn conflicting_same_epoch_is_rejected() {
        let mut t = forwarding_ring(&[1]);
        t.begin_batch(1, "reconverge", [p(1)].into()).unwrap();
        t.apply_batch_event(event(1, PortRole::Designated, PortState::Forwarding, 1))
            .unwrap();
        assert!(matches!(
            t.apply_batch_event(TopologyEvent {
                port: p(1),
                role: PortRole::Alternate,
                state: PortState::Blocking,
                epoch: 1,
                reason: "different".into(),
            }),
            Err(TopologyError::ConflictingEvent { .. })
        ));
    }

    #[test]
    fn redelivered_event_is_idempotent() {
        let mut t = forwarding_ring(&[1]);
        t.begin_batch(1, "reconverge", [p(1)].into()).unwrap();
        let e = event(1, PortRole::Alternate, PortState::Blocking, 1);
        let first = t.apply_batch_event(e.clone()).unwrap();
        let second = t.apply_batch_event(e).unwrap();
        assert_eq!(first, second);
        assert_eq!(t.pending_batch().unwrap().applied.len(), 1);
    }

    #[test]
    fn only_one_batch_open_at_a_time() {
        let mut t = forwarding_ring(&[1, 2]);
        t.begin_batch(1, "reconverge", [p(1)].into()).unwrap();
        assert!(matches!(
            t.begin_batch(2, "reconverge", [p(2)].into()),
            Err(TopologyError::BatchAlreadyOpen { .. })
        ));
    }

    #[test]
    fn snapshot_round_trip_restores_pending_batch() {
        let mut t = forwarding_ring(&[1, 2]);
        t.begin_batch(5, "reconverge", [p(1), p(2)].into())
            .unwrap();
        t.apply_batch_event(event(1, PortRole::Alternate, PortState::Blocking, 5))
            .unwrap();
        let restored = Topology::restore_v1(&t.snapshot_v1()).unwrap();
        let batch = restored.pending_batch().expect("batch restored");
        assert_eq!(batch.epoch, 5);
        assert_eq!(batch.members.len(), 2);
        assert_eq!(batch.applied.len(), 1);
        assert!(restored.allows_forward(p(1)), "data plane stays stable");
        // Resume: apply the remaining role, then commit.
        let mut restored = restored;
        restored
            .apply_batch_event(event(2, PortRole::Root, PortState::Forwarding, 5))
            .unwrap();
        restored.commit_batch(5).unwrap();
        assert!(!restored.allows_forward(p(1)));
        assert_eq!(restored.stable_epoch(), 5);
    }

    #[test]
    fn restored_pending_batch_can_still_be_aborted() {
        let mut t = forwarding_ring(&[1, 2]);
        t.begin_batch(7, "reconverge", [p(1), p(2)].into())
            .unwrap();
        t.apply_batch_event(event(1, PortRole::Alternate, PortState::Blocking, 7))
            .unwrap();
        let restored = Topology::restore_v1(&t.snapshot_v1()).unwrap();
        let mut restored = restored;
        restored.abort_batch(7).unwrap();
        assert!(restored.allows_forward(p(1)));
        assert!(restored.is_aborted_epoch(7));
    }

    #[test]
    fn legacy_snapshot_without_aborted_field_still_restores() {
        let legacy = "fiberslice-topology-v1 generation=2 applied=2 stable=2\n"
            .to_owned()
            + "port id=1 role=designated state=forwarding epoch=2 reason=initial-port\n";
        let restored = Topology::restore_v1(&legacy).unwrap();
        assert!(restored.allows_forward(p(1)));
        assert_eq!(restored.stable_epoch(), 2);
    }
}
