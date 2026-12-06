use super::{Bridge, BridgeError};
use crate::capture::{CaptureRule, PointFilter};
use crate::codec::{hex_decode, VlanId};
use crate::generation::GenerationStatus;
use crate::ports::{PortConfig, PortId};
use crate::topology::{PortRole, PortState, TopologyEvent};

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
    /// Begin staging a grouped configuration generation.
    GenBegin,
    /// Stage an access port into the open generation.
    GenAccess {
        port: PortId,
        name: String,
        vlan: VlanId,
    },
    /// Stage a trunk port into the open generation.
    GenTrunk {
        port: PortId,
        name: String,
        allowed: Vec<VlanId>,
        native: Option<VlanId>,
    },
    /// Commit the open generation atomically.
    GenCommit,
    /// Abort the open generation.
    GenAbort,
    /// Record the preparing/active generation status.
    GenStatus,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScenarioReport {
    pub events: usize,
    pub frames: usize,
    pub decisions: Vec<u64>,
    pub egress_ports: Vec<Vec<PortId>>,
    pub errors: Vec<String>,
    /// Text lines emitted by `gen-status` and `gen-commit` events.
    pub generation_log: Vec<String>,
    /// Structured status snapshots recorded by `gen-status` events.
    pub generation_statuses: Vec<GenerationStatus>,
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
                bridge.apply_topology(TopologyEvent {
                    port,
                    role: PortRole::Alternate,
                    state: PortState::Blocking,
                    epoch,
                    reason: "scenario-block".into(),
                })?;
            }
            ScenarioEvent::Forward { port, epoch } => {
                bridge.apply_topology(TopologyEvent {
                    port,
                    role: PortRole::Designated,
                    state: PortState::Forwarding,
                    epoch,
                    reason: "scenario-forward".into(),
                })?;
            }
            ScenarioEvent::Advance { ticks } => {
                bridge.advance(ticks);
            }
            ScenarioEvent::Stable { epoch } => {
                bridge.mark_topology_stable(epoch)?;
            }
            ScenarioEvent::GenBegin => {
                let target = bridge.begin_port_generation()?;
                report
                    .generation_log
                    .push(format!("generation begin preparing={target}"));
            }
            ScenarioEvent::GenAccess { port, name, vlan } => {
                bridge.stage_access(port, name, vlan)?;
            }
            ScenarioEvent::GenTrunk {
                port,
                name,
                allowed,
                native,
            } => {
                bridge.stage_trunk(port, name, allowed, native)?;
            }
            ScenarioEvent::GenCommit => {
                let receipt = bridge.commit_port_generation()?;
                report.generation_log.push(format!(
                    "generation commit active={} previous={} changed={:?} invalidated={:?}",
                    receipt.generation,
                    receipt.previous_generation,
                    receipt.changed_ports,
                    receipt.invalidated_decisions
                ));
                report.generation_statuses.push(receipt.status.clone());
            }
            ScenarioEvent::GenAbort => {
                bridge.abort_port_generation()?;
                report.generation_log.push("generation abort".into());
            }
            ScenarioEvent::GenStatus => {
                let status = bridge.generation_status();
                report.generation_log.push(status.to_string());
                report.generation_statuses.push(status);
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
        ["gen-begin"]
        | ["generation-begin"]
        | ["begin-generation"]
        | ["begin-batch"]
        | ["batch-begin"] => Ok(ScenarioEvent::GenBegin),
        ["gen-access", id, name, vlan_text]
        | ["stage-access", id, name, vlan_text]
        | ["prepare-access", id, name, vlan_text] => Ok(ScenarioEvent::GenAccess {
            port: port(id)?,
            name: (*name).into(),
            vlan: vlan(vlan_text)?,
        }),
        ["gen-trunk", id, name, allowed, native]
        | ["stage-trunk", id, name, allowed, native]
        | ["prepare-trunk", id, name, allowed, native] => {
            let allowed = allowed
                .split(',')
                .map(vlan)
                .collect::<Result<Vec<_>, _>>()?;
            let native = if *native == "-" {
                None
            } else {
                Some(vlan(native)?)
            };
            Ok(ScenarioEvent::GenTrunk {
                port: port(id)?,
                name: (*name).into(),
                allowed,
                native,
            })
        }
        ["gen-commit"] | ["generation-commit"] | ["commit-generation"] | ["commit-batch"] => {
            Ok(ScenarioEvent::GenCommit)
        }
        ["gen-abort"] | ["generation-abort"] | ["abort-generation"] | ["cancel-generation"] => {
            Ok(ScenarioEvent::GenAbort)
        }
        ["gen-status"] | ["generation-status"] | ["status"] => Ok(ScenarioEvent::GenStatus),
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
