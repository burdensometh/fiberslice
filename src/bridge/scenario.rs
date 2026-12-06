use super::{Bridge, BridgeError};
use crate::capture::{CaptureRule, PointFilter};
use crate::codec::{hex_decode, MacAddr, VlanId};
use crate::fdb::{FdbKey, LearnDisposition};
use crate::forward::{DestinationClass, FloodReason};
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
}

/// One processed frame's observable forwarding explanation, suitable for the
/// scenario transcript and for tests asserting flap-suppression behavior.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FrameTrace {
    /// Index of the frame event (0-based among `Frame` events).
    pub frame_index: usize,
    /// 1-based line number in the scenario file.
    pub line: usize,
    pub decision_id: u64,
    pub tick: u64,
    pub ingress: PortId,
    pub vlan: VlanId,
    pub destination: MacAddr,
    pub class: DestinationClass,
    pub flood_reason: FloodReason,
    pub egress: Vec<PortId>,
    pub learn_disposition: LearnDisposition,
    /// Trigger port sequence of the suppression attached to this event, if any
    /// (either the threshold-crossing learn or the destination lookup).
    pub trigger_ports: Vec<PortId>,
    /// Remaining suppression ticks at this frame's tick, when suppressed.
    pub remaining_ticks: Option<u64>,
    /// Suppression deadline, when suppressed.
    pub until: Option<u64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScenarioReport {
    pub events: usize,
    pub frames: usize,
    pub decisions: Vec<u64>,
    pub egress_ports: Vec<Vec<PortId>>,
    /// Per-frame forwarding/learning explanations in event order.
    pub traces: Vec<FrameTrace>,
    /// Keys whose suppression (or FDB entry) was released by `advance` sweeps.
    pub releases: Vec<FdbKey>,
    pub errors: Vec<String>,
}

pub fn run_scenario(bridge: &mut Bridge, input: &str) -> Result<ScenarioReport, BridgeError> {
    let mut report = ScenarioReport::default();
    let mut frame_index = 0usize;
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
                    let suppression = r
                        .plan
                        .suppression
                        .clone()
                        .or_else(|| r.learn.suppression.clone());
                    report.traces.push(FrameTrace {
                        frame_index,
                        line: line_no + 1,
                        decision_id: r.decision_id,
                        tick: r.tick,
                        ingress: r.ingress,
                        vlan: r.vlan,
                        destination: r.plan.destination,
                        class: r.plan.class,
                        flood_reason: r.plan.flood_reason,
                        egress: r.plan.egress.clone(),
                        learn_disposition: r.learn.disposition,
                        trigger_ports: suppression
                            .as_ref()
                            .map(|info| info.trigger_ports.clone())
                            .unwrap_or_default(),
                        remaining_ticks: suppression.as_ref().map(|info| info.remaining_ticks),
                        until: suppression.as_ref().map(|info| info.until),
                    });
                    frame_index += 1;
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
                let age = bridge.advance(ticks);
                report.releases.extend(age.released);
            }
            ScenarioEvent::Stable { epoch } => {
                bridge.mark_topology_stable(epoch)?;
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
