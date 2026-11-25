use crate::ports::PortId;
use std::collections::BTreeMap;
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

#[derive(Clone, Debug, Default)]
pub struct Topology {
    generation: u64,
    applied_epoch: u64,
    stable_epoch: u64,
    ports: BTreeMap<PortId, TopologyPort>,
}

impl Topology {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn applied_epoch(&self) -> u64 {
        self.applied_epoch
    }
    pub fn stable_epoch(&self) -> u64 {
        self.stable_epoch
    }
    pub fn iter(&self) -> impl Iterator<Item = (&PortId, &TopologyPort)> {
        self.ports.iter()
    }
    pub fn get(&self, port: PortId) -> Option<&TopologyPort> {
        self.ports.get(&port)
    }

    pub fn ensure_forwarding(&mut self, port: PortId) {
        if self.ports.contains_key(&port) {
            return;
        }
        let current = TopologyPort {
            port,
            role: PortRole::Designated,
            state: PortState::Forwarding,
            epoch: self.applied_epoch,
            reason: "initial-port".into(),
        };
        self.ports.insert(port, current);
        self.generation = self.generation.saturating_add(1);
    }

    pub fn apply(&mut self, event: TopologyEvent) -> Result<TopologyReceipt, TopologyError> {
        if event.epoch == 0 {
            return Err(TopologyError::ZeroEpoch);
        }
        if event.reason.trim().is_empty() {
            return Err(TopologyError::EmptyReason(event.port));
        }
        if let Some(existing) = self.ports.get(&event.port) {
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
            if event.epoch == existing.epoch {
                return Ok(TopologyReceipt {
                    port: event.port,
                    previous: Some(existing.clone()),
                    current: existing.clone(),
                    generation: self.generation,
                    stable_epoch: self.stable_epoch,
                });
            }
        }
        if event.epoch < self.stable_epoch {
            return Err(TopologyError::OlderThanStable {
                offered: event.epoch,
                stable: self.stable_epoch,
            });
        }
        let current = TopologyPort {
            port: event.port,
            role: event.role,
            state: event.state,
            epoch: event.epoch,
            reason: event.reason,
        };
        let previous = self.ports.insert(event.port, current.clone());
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

    pub fn mark_stable(&mut self, epoch: u64) -> Result<u64, TopologyError> {
        if epoch < self.stable_epoch {
            return Err(TopologyError::StableRegression {
                current: self.stable_epoch,
                offered: epoch,
            });
        }
        if epoch > self.applied_epoch {
            return Err(TopologyError::UnappliedStable {
                applied: self.applied_epoch,
                offered: epoch,
            });
        }
        if self.ports.values().any(|port| port.epoch > epoch) {
            return Err(TopologyError::PartialStable(epoch));
        }
        self.stable_epoch = epoch;
        Ok(epoch)
    }

    pub fn allows_forward(&self, port: PortId) -> bool {
        self.ports.get(&port).is_some_and(|record| {
            record.state == PortState::Forwarding
                && matches!(record.role, PortRole::Root | PortRole::Designated)
        })
    }
    pub fn allows_learning(&self, port: PortId) -> bool {
        self.allows_forward(port)
    }
    pub fn blocked_ports(&self) -> Vec<PortId> {
        self.ports
            .values()
            .filter(|p| !self.allows_forward(p.port))
            .map(|p| p.port)
            .collect()
    }

    pub fn snapshot_v1(&self) -> String {
        let mut output = format!(
            "fiberslice-topology-v1 generation={} applied={} stable={}\n",
            self.generation, self.applied_epoch, self.stable_epoch
        );
        for p in self.ports.values() {
            output.push_str(&format!(
                "port id={} role={} state={} epoch={} reason={}\n",
                p.port,
                p.role,
                p.state,
                p.epoch,
                escape(&p.reason)
            ));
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
            ports: BTreeMap::new(),
        };
        if topology.stable_epoch > topology.applied_epoch {
            return Err(TopologyError::InvalidSnapshot(
                "stable exceeds applied".into(),
            ));
        }
        for line in lines.filter(|l| !l.trim().is_empty()) {
            let f = parse(line, "port")?;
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
            topology.ports.insert(
                id,
                TopologyPort {
                    port: id,
                    role,
                    state,
                    epoch,
                    reason: unescape(req(&f, "reason")?),
                },
            );
        }
        Ok(topology)
    }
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
    StableRegression {
        current: u64,
        offered: u64,
    },
    UnappliedStable {
        applied: u64,
        offered: u64,
    },
    PartialStable(u64),
    InvalidSnapshot(String),
}
impl Display for TopologyError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroEpoch => write!(f, "topology epoch zero is reserved"),
            Self::EmptyReason(p) => write!(f, "topology event for port {p} has empty reason"),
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
            Self::StableRegression { current, offered } => {
                write!(f, "stable epoch cannot regress from {current} to {offered}")
            }
            Self::UnappliedStable { applied, offered } => write!(
                f,
                "cannot mark unapplied epoch {offered} stable; applied is {applied}"
            ),
            Self::PartialStable(e) => write!(
                f,
                "epoch {e} cannot be stable while newer port events exist"
            ),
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
    #[test]
    fn block_changes_forward_permission() {
        let mut t = Topology::new();
        t.ensure_forwarding(p(1));
        assert!(t.allows_forward(p(1)));
        t.apply(TopologyEvent {
            port: p(1),
            role: PortRole::Alternate,
            state: PortState::Blocking,
            epoch: 1,
            reason: "redundant".into(),
        })
        .unwrap();
        assert!(!t.allows_forward(p(1)));
    }
    #[test]
    fn conflicting_same_epoch_is_rejected() {
        let mut t = Topology::new();
        t.apply(TopologyEvent {
            port: p(1),
            role: PortRole::Designated,
            state: PortState::Forwarding,
            epoch: 1,
            reason: "a".into(),
        })
        .unwrap();
        assert!(matches!(
            t.apply(TopologyEvent {
                port: p(1),
                role: PortRole::Alternate,
                state: PortState::Blocking,
                epoch: 1,
                reason: "b".into()
            }),
            Err(TopologyError::ConflictingEvent { .. })
        ));
    }
    #[test]
    fn snapshot_round_trip() {
        let mut t = Topology::new();
        t.apply(TopologyEvent {
            port: p(1),
            role: PortRole::Designated,
            state: PortState::Forwarding,
            epoch: 2,
            reason: "chosen path".into(),
        })
        .unwrap();
        t.mark_stable(2).unwrap();
        let restored = Topology::restore_v1(&t.snapshot_v1()).unwrap();
        assert!(restored.allows_forward(p(1)));
        assert_eq!(restored.stable_epoch(), 2);
    }
}
