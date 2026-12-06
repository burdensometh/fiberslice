use super::{Bridge, BridgeError};
use crate::capture::{CaptureRule, PointFilter};
use crate::codec::{hex_decode, VlanId};
use crate::ports::{PortConfig, PortId};
use crate::topology::{PortRole, PortState, TopologyEvent};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScenarioEvent {
    Access {
        port: PortId,
        name: String,
        vlan: VlanId,
    },
    Trunk {
        port: PortId,
        name: String,
        allowed: Vec<VlanId>,
        native: Option<VlanId>,
    },
    CaptureAll {
        rule: u64,
        sample_every: u64,
    },
    Frame {
        ingress: PortId,
        bytes: Vec<u8>,
    },
    Block {
        port: PortId,
        epoch: u64,
    },
    Forward {
        port: PortId,
        epoch: u64,
    },
    Advance {
        ticks: u64,
    },
    Stable {
        epoch: u64,
    },
    /// `ring-begin <epoch> <reason> <port,port,...>`
    RingBegin {
        epoch: u64,
        reason: String,
        members: BTreeSet<PortId>,
    },
    /// `ring-event <port> <role> <state> <epoch> <reason>`
    RingEvent {
        event: TopologyEvent,
    },
    /// `ring-commit <epoch>`
    RingCommit {
        epoch: u64,
    },
    /// `ring-abort <epoch>`
    RingAbort {
        epoch: u64,
    },
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScenarioReport {
    pub events: usize,
    pub frames: usize,
    pub decisions: Vec<u64>,
    pub egress_ports: Vec<Vec<PortId>>,
    pub errors: Vec<String>,
}

pub fn run_scenario(bridge: &mut Bridge, input: &str) -> Result<ScenarioReport, BridgeError> {
    let mut report = ScenarioReport::default();
    for (line_no, raw) in input.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let event = parse_event(line)
            .map_err(|m| BridgeError::Scenario(format!("line {}: {m}", line_no + 1)))?;
        report.events += 1;
        match event {
            ScenarioEvent::Access { port, name, vlan } => {
                bridge.apply_port(PortConfig::access(port, name, vlan))?;
            }
            ScenarioEvent::Trunk {
                port,
                name,
                allowed,
                native,
            } => {
                bridge.apply_port(
                    PortConfig::trunk(port, name, allowed, native).map_err(BridgeError::Port)?,
                )?;
            }
            ScenarioEvent::CaptureAll { rule, sample_every } => {
                bridge.replace_capture_rules(vec![CaptureRule {
                    id: rule,
                    enabled: true,
                    point: PointFilter::Both,
                    port: None,
                    vlan: None,
                    sample_every,
                }])?;
            }
            ScenarioEvent::Frame { ingress, bytes } => match bridge.process(ingress, &bytes) {
                Ok(r) => {
                    report.frames += 1;
                    report.decisions.push(r.decision_id);
                    report
                        .egress_ports
                        .push(r.outputs.iter().map(|o| o.port).collect());
                }
                Err(e) => report.errors.push(format!("line {}: {e}", line_no + 1)),
            },
            ScenarioEvent::Block { port, epoch } => {
                // Legacy single-event shorthand: a one-port ring wave that is
                // applied and promoted as a complete, stable generation.
                bridge.begin_ring_batch(
                    epoch,
                    "scenario-block",
                    std::iter::once(port).collect(),
                )?;
                bridge.apply_ring_event(TopologyEvent {
                    port,
                    role: PortRole::Alternate,
                    state: PortState::Blocking,
                    epoch,
                    reason: "scenario-block".into(),
                })?;
                bridge.commit_ring_batch(epoch)?;
            }
            ScenarioEvent::Forward { port, epoch } => {
                bridge.begin_ring_batch(
                    epoch,
                    "scenario-forward",
                    std::iter::once(port).collect(),
                )?;
                bridge.apply_ring_event(TopologyEvent {
                    port,
                    role: PortRole::Designated,
                    state: PortState::Forwarding,
                    epoch,
                    reason: "scenario-forward".into(),
                })?;
                bridge.commit_ring_batch(epoch)?;
            }
            ScenarioEvent::Advance { ticks } => {
                bridge.advance(ticks);
            }
            ScenarioEvent::Stable { epoch } => {
                // Legacy shorthand: commit whatever single-port waves the
                // block/forward shorthand opened. Explicit ring batches use
                // ring-commit instead.
                bridge.commit_ring_batch(epoch)?;
            }
            ScenarioEvent::RingBegin {
                epoch,
                reason,
                members,
            } => {
                bridge.begin_ring_batch(epoch, reason, members)?;
            }
            ScenarioEvent::RingEvent { event } => {
                bridge.apply_ring_event(event)?;
            }
            ScenarioEvent::RingCommit { epoch } => {
                bridge.commit_ring_batch(epoch)?;
            }
            ScenarioEvent::RingAbort { epoch } => {
                bridge.abort_ring_batch(epoch)?;
            }
        }
    }
    Ok(report)
}

fn parse_event(line: &str) -> Result<ScenarioEvent, String> {
    let p: Vec<&str> = line.split_whitespace().collect();
    match p.as_slice() {
        ["access", id, name, vlan_text] => Ok(ScenarioEvent::Access {
            port: port(id)?,
            name: (*name).into(),
            vlan: vlan(vlan_text)?,
        }),
        ["trunk", id, name, allowed, native] => {
            let allowed = allowed
                .split(',')
                .map(vlan)
                .collect::<Result<Vec<_>, _>>()?;
            let native = if *native == "-" {
                None
            } else {
                Some(vlan(native)?)
            };
            Ok(ScenarioEvent::Trunk {
                port: port(id)?,
                name: (*name).into(),
                allowed,
                native,
            })
        }
        ["capture-all", id, every] => Ok(ScenarioEvent::CaptureAll {
            rule: number(id, "rule")?,
            sample_every: number(every, "sample")?,
        }),
        ["frame", ingress, hex] => Ok(ScenarioEvent::Frame {
            ingress: port(ingress)?,
            bytes: hex_decode(hex).map_err(|e| e.to_string())?,
        }),
        ["block", id, epoch] => Ok(ScenarioEvent::Block {
            port: port(id)?,
            epoch: number(epoch, "epoch")?,
        }),
        ["forward", id, epoch] => Ok(ScenarioEvent::Forward {
            port: port(id)?,
            epoch: number(epoch, "epoch")?,
        }),
        ["advance", ticks] => Ok(ScenarioEvent::Advance {
            ticks: number(ticks, "ticks")?,
        }),
        ["stable", epoch] => Ok(ScenarioEvent::Stable {
            epoch: number(epoch, "epoch")?,
        }),
        ["ring-begin", epoch, reason, members] => {
            let members = members
                .split(',')
                .filter(|item| !item.is_empty())
                .map(port)
                .collect::<Result<BTreeSet<_>, _>>()?;
            Ok(ScenarioEvent::RingBegin {
                epoch: number(epoch, "epoch")?,
                reason: (*reason).into(),
                members,
            })
        }
        ["ring-event", id, role_text, state_text, epoch, reason] => {
            let role = match *role_text {
                "root" => PortRole::Root,
                "designated" => PortRole::Designated,
                "alternate" => PortRole::Alternate,
                "disabled" => PortRole::Disabled,
                other => return Err(format!("invalid role {other}")),
            };
            let state = match *state_text {
                "forwarding" => PortState::Forwarding,
                "blocking" => PortState::Blocking,
                "down" => PortState::Down,
                other => return Err(format!("invalid state {other}")),
            };
            Ok(ScenarioEvent::RingEvent {
                event: TopologyEvent {
                    port: port(id)?,
                    role,
                    state,
                    epoch: number(epoch, "epoch")?,
                    reason: (*reason).into(),
                },
            })
        }
        ["ring-commit", epoch] => Ok(ScenarioEvent::RingCommit {
            epoch: number(epoch, "epoch")?,
        }),
        ["ring-abort", epoch] => Ok(ScenarioEvent::RingAbort {
            epoch: number(epoch, "epoch")?,
        }),
        _ => Err(format!("unknown event: {line}")),
    }
}
fn number<T: std::str::FromStr>(v: &str, name: &str) -> Result<T, String> {
    v.parse().map_err(|_| format!("invalid {name} {v}"))
}
fn port(v: &str) -> Result<PortId, String> {
    PortId::new(number(v, "port")?).map_err(|e| e.to_string())
}
fn vlan(v: &str) -> Result<VlanId, String> {
    VlanId::new(number(v, "vlan")?).map_err(|e| e.to_string())
}
