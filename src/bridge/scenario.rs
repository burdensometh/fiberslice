use super::{Bridge, BridgeError};
use crate::capture::{CaptureRule, PointFilter};
use crate::codec::{hex_decode, MacAddr, VlanId};
use crate::mcast::MulticastDecision;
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
    /// Register or renew a time-limited multicast membership.
    McastJoin {
        port: PortId,
        vlan: VlanId,
        group: MacAddr,
        ttl: u64,
        renew: bool,
    },
    /// Withdraw one multicast membership immediately.
    McastLeave {
        port: PortId,
        vlan: VlanId,
        group: MacAddr,
    },
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScenarioReport {
    pub events: usize,
    pub frames: usize,
    pub decisions: Vec<u64>,
    pub egress_ports: Vec<Vec<PortId>>,
    /// One multicast receipt per frame whose destination was multicast.
    pub multicast: Vec<Option<MulticastDecision>>,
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
                    report.multicast.push(r.multicast.clone());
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
            ScenarioEvent::McastJoin {
                port,
                vlan,
                group,
                ttl,
                renew,
            } => {
                if renew {
                    bridge.renew_multicast(vlan, group, port, ttl)?;
                } else {
                    bridge.register_multicast(vlan, group, port, ttl)?;
                }
            }
            ScenarioEvent::McastLeave { port, vlan, group } => {
                bridge.leave_multicast(vlan, group, port);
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
        ["mcast-join", port_id, vlan_text, group_text, ttl]
        | ["multicast-join", port_id, vlan_text, group_text, ttl]
        | ["mcast-register", port_id, vlan_text, group_text, ttl]
        | ["multicast-register", port_id, vlan_text, group_text, ttl]
        | ["mcast-add", port_id, vlan_text, group_text, ttl]
        | ["multicast-add", port_id, vlan_text, group_text, ttl]
        | ["mcast", "join", port_id, vlan_text, group_text, ttl]
        | ["multicast", "join", port_id, vlan_text, group_text, ttl]
        | ["mcast", "register", port_id, vlan_text, group_text, ttl]
        | ["multicast", "register", port_id, vlan_text, group_text, ttl] => {
            Ok(ScenarioEvent::McastJoin {
                port: port(port_id)?,
                vlan: vlan(vlan_text)?,
                group: group_mac(group_text)?,
                ttl: number(ttl, "ttl")?,
                renew: false,
            })
        }
        ["mcast-renew", port_id, vlan_text, group_text, ttl]
        | ["multicast-renew", port_id, vlan_text, group_text, ttl]
        | ["mcast", "renew", port_id, vlan_text, group_text, ttl]
        | ["multicast", "renew", port_id, vlan_text, group_text, ttl] => {
            Ok(ScenarioEvent::McastJoin {
                port: port(port_id)?,
                vlan: vlan(vlan_text)?,
                group: group_mac(group_text)?,
                ttl: number(ttl, "ttl")?,
                renew: true,
            })
        }
        ["mcast-leave", port_id, vlan_text, group_text]
        | ["multicast-leave", port_id, vlan_text, group_text]
        | ["mcast-remove", port_id, vlan_text, group_text]
        | ["multicast-remove", port_id, vlan_text, group_text]
        | ["mcast", "leave", port_id, vlan_text, group_text]
        | ["multicast", "leave", port_id, vlan_text, group_text]
        | ["mcast", "remove", port_id, vlan_text, group_text]
        | ["multicast", "remove", port_id, vlan_text, group_text] => {
            Ok(ScenarioEvent::McastLeave {
                port: port(port_id)?,
                vlan: vlan(vlan_text)?,
                group: group_mac(group_text)?,
            })
        }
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
/// Accepts either colon-form MAC (`01:00:5e:00:00:01`) or bare 12-hex
/// (`01005e000001`), matching the two notations already used by the DSL.
fn group_mac(value: &str) -> Result<MacAddr, String> {
    if value.contains(':') {
        value
            .parse::<MacAddr>()
            .map_err(|e| format!("invalid multicast group {value}: {e}"))
    } else {
        let bytes =
            hex_decode(value).map_err(|e| format!("invalid multicast group {value}: {e}"))?;
        let array: [u8; 6] = bytes
            .try_into()
            .map_err(|_| format!("multicast group {value} must be 6 bytes"))?;
        Ok(MacAddr::new(array))
    }
}
