mod loopback;
mod scenario;
mod workload;

pub use loopback::{deliver_over_loopback, LoopbackDelivery};
pub use scenario::{run_scenario, ScenarioEvent, ScenarioReport};
pub use workload::{run_workload, WorkloadConfig, WorkloadReport};

use crate::capture::{
    CaptureError, CaptureRule, Observation, ObservationPoint, ObserveResult, Recorder,
};
use crate::codec::{decode, CodecError, VlanId};
use crate::fdb::{AgeReceipt, FdbError, ForwardingDatabase, LearnReceipt, LearningPolicy};
use crate::forward::{ForwardError, ForwardPlan, MaterializedPlan, Planner, WireEgress};
use crate::ports::{PortConfig, PortError, PortId, PortMode, PortTable};
use crate::topology::{
    PortRole, PortState, Topology, TopologyError, TopologyEvent, TopologyReceipt,
};
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BridgeConfig {
    pub learning: LearningPolicy,
    pub capture_capacity: usize,
    pub capture_record_limit: usize,
    pub pad_to_minimum: bool,
}
impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            learning: LearningPolicy::default(),
            capture_capacity: 1024,
            capture_record_limit: 1518,
            pad_to_minimum: true,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForwardReceipt {
    pub tick: u64,
    pub decision_id: u64,
    pub ingress: PortId,
    pub vlan: VlanId,
    pub learn: LearnReceipt,
    pub plan: ForwardPlan,
    pub outputs: Vec<WireEgress>,
    pub ingress_capture: ObserveResult,
    pub egress_captures: Vec<(PortId, ObserveResult)>,
    pub encoded_bytes: usize,
}

#[derive(Clone, Debug)]
pub struct Bridge {
    config: BridgeConfig,
    tick: u64,
    ports: PortTable,
    fdb: ForwardingDatabase,
    topology: Topology,
    capture: Recorder,
    planner: Planner,
    last_receipt: Option<ForwardReceipt>,
}

impl Bridge {
    pub fn new(config: BridgeConfig) -> Result<Self, BridgeError> {
        let fdb = ForwardingDatabase::new(config.learning.clone()).map_err(BridgeError::Fdb)?;
        let capture = Recorder::new(config.capture_capacity, config.capture_record_limit)
            .map_err(BridgeError::Capture)?;
        Ok(Self {
            config,
            tick: 0,
            ports: PortTable::new(),
            fdb,
            topology: Topology::new(),
            capture,
            planner: Planner::new(),
            last_receipt: None,
        })
    }
    pub fn tick(&self) -> u64 {
        self.tick
    }
    pub fn ports(&self) -> &PortTable {
        &self.ports
    }
    pub fn fdb(&self) -> &ForwardingDatabase {
        &self.fdb
    }
    pub fn topology(&self) -> &Topology {
        &self.topology
    }
    pub fn capture(&self) -> &Recorder {
        &self.capture
    }
    pub fn last_receipt(&self) -> Option<&ForwardReceipt> {
        self.last_receipt.as_ref()
    }
    pub fn replace_capture_rules(&mut self, rules: Vec<CaptureRule>) -> Result<(), BridgeError> {
        self.capture
            .replace_rules(rules)
            .map_err(BridgeError::Capture)
    }
    pub fn advance(&mut self, delta: u64) -> AgeReceipt {
        self.tick = self.tick.saturating_add(delta);
        self.fdb.age(self.tick)
    }
    pub fn apply_port(&mut self, config: PortConfig) -> Result<u64, BridgeError> {
        let id = config.id;
        let changed = self
            .ports
            .get(id)
            .is_some_and(|old| old.mode != config.mode || old.admin_up != config.admin_up);
        let generation = self.ports.apply(config).map_err(BridgeError::Port)?;
        self.topology.ensure_forwarding(id);
        if changed {
            self.fdb.invalidate_port(id, true);
        }
        Ok(generation)
    }
    pub fn remove_port(
        &mut self,
        id: PortId,
        expected_revision: u64,
    ) -> Result<PortConfig, BridgeError> {
        let removed = self
            .ports
            .remove(id, expected_revision)
            .map_err(BridgeError::Port)?;
        self.fdb.invalidate_port(id, false);
        let epoch = self.topology.applied_epoch().saturating_add(1).max(1);
        let _ = self.topology.apply(TopologyEvent {
            port: id,
            role: PortRole::Disabled,
            state: PortState::Down,
            epoch,
            reason: "port-removed".into(),
        });
        Ok(removed)
    }
    pub fn apply_topology(&mut self, event: TopologyEvent) -> Result<TopologyReceipt, BridgeError> {
        let port = event.port;
        let will_block = event.state != PortState::Forwarding
            || !matches!(event.role, PortRole::Root | PortRole::Designated);
        let receipt = self.topology.apply(event).map_err(BridgeError::Topology)?;
        if will_block {
            self.fdb.invalidate_port(port, true);
        }
        Ok(receipt)
    }
    pub fn mark_topology_stable(&mut self, epoch: u64) -> Result<u64, BridgeError> {
        self.topology
            .mark_stable(epoch)
            .map_err(BridgeError::Topology)
    }

    pub fn process(
        &mut self,
        ingress: PortId,
        bytes: &[u8],
    ) -> Result<ForwardReceipt, BridgeError> {
        self.tick = self.tick.saturating_add(1);
        let decoded = decode(bytes).map_err(BridgeError::Codec)?;
        let ingress_tagged = decoded.tag.is_some();
        let classified = self
            .ports
            .classify_ingress(ingress, decoded)
            .map_err(BridgeError::Port)?;
        if !self.topology.allows_learning(ingress) {
            return Err(BridgeError::LearningBlocked(ingress));
        }
        let learn = self
            .fdb
            .learn(
                classified.vlan,
                classified.frame.source,
                ingress,
                self.tick,
                self.topology.applied_epoch(),
            )
            .map_err(BridgeError::Fdb)?;
        let plan = self
            .planner
            .plan(
                &classified,
                &self.ports,
                &self.fdb,
                &self.topology,
                self.tick,
            )
            .map_err(BridgeError::Forward)?;
        let ingress_capture = self.capture.observe(Observation {
            decision_id: plan.decision_id,
            point: ObservationPoint::Ingress,
            port: ingress,
            vlan: classified.vlan,
            tick: self.tick,
            tagged: ingress_tagged,
            bytes,
        });
        let MaterializedPlan {
            outputs,
            encoded_bytes,
            ..
        } = self
            .planner
            .materialize(
                &plan,
                &classified,
                &self.ports,
                &self.topology,
                &self.fdb,
                self.config.pad_to_minimum,
            )
            .map_err(BridgeError::Forward)?;
        let mut egress_captures = Vec::new();
        for output in &outputs {
            let result = self.capture.observe(Observation {
                decision_id: plan.decision_id,
                point: ObservationPoint::Egress,
                port: output.port,
                vlan: classified.vlan,
                tick: self.tick,
                tagged: output.frame.tag.is_some(),
                bytes: &output.bytes,
            });
            egress_captures.push((output.port, result));
        }
        let receipt = ForwardReceipt {
            tick: self.tick,
            decision_id: plan.decision_id,
            ingress,
            vlan: classified.vlan,
            learn,
            plan,
            outputs,
            ingress_capture,
            egress_captures,
            encoded_bytes,
        };
        self.last_receipt = Some(receipt.clone());
        Ok(receipt)
    }

    pub fn snapshot_v1(&self) -> String {
        let mut out = format!(
            "fiberslice-bridge-v1 tick={} decision={} pad={}\n",
            self.tick,
            self.planner.next_decision_id().saturating_sub(1),
            self.config.pad_to_minimum as u8
        );
        self.write_ports_section(&mut out);
        out.push_str("[fdb]\n");
        out.push_str(&self.fdb.snapshot_v1(self.tick));
        out.push_str("[topology]\n");
        out.push_str(&self.topology.snapshot_v1());
        out.push_str("[capture]\n");
        out.push_str(&self.capture.snapshot_cursor_v1());
        out.push_str("[end]\n");
        out
    }

    /// v2 bridge snapshot. The outer wrapper carries the v2 token; the FDB
    /// section is the v2 format (policy revision, per-entry revision,
    /// integrity footer). Port, topology and capture sections keep their v1
    /// field language because those authorities already persist every
    /// revision they own.
    pub fn snapshot_v2(&self) -> String {
        let mut out = format!(
            "fiberslice-bridge-v2 tick={} decision={} pad={}\n",
            self.tick,
            self.planner.next_decision_id().saturating_sub(1),
            self.config.pad_to_minimum as u8
        );
        self.write_ports_section(&mut out);
        out.push_str("[fdb]\n");
        out.push_str(&self.fdb.snapshot_v2(self.tick));
        out.push_str("[topology]\n");
        out.push_str(&self.topology.snapshot_v1());
        out.push_str("[capture]\n");
        out.push_str(&self.capture.snapshot_cursor_v1());
        out.push_str("[end]\n");
        out
    }

    fn write_ports_section(&self, out: &mut String) {
        out.push_str("[ports]\n");
        out.push_str(&format!("generation={}\n", self.ports.generation()));
        for (_, p) in self.ports.iter() {
            let isolation = p
                .isolation_group
                .as_deref()
                .map(escape)
                .unwrap_or_else(|| "-".into());
            match &p.mode{PortMode::Access{vlan}=>out.push_str(&format!("port id={} name={} revision={} up={} mode=access vlan={} isolation={} mirror_in={} mirror_out={}\n",p.id,escape(&p.name),p.revision,p.admin_up as u8,vlan,isolation,p.mirror_ingress as u8,p.mirror_egress as u8)),PortMode::Trunk{allowed,native}=>{let allowed=allowed.iter().map(|v|v.to_string()).collect::<Vec<_>>().join(",");let native=native.map(|v|v.to_string()).unwrap_or_else(||"-".into());out.push_str(&format!("port id={} name={} revision={} up={} mode=trunk allowed={} native={} isolation={} mirror_in={} mirror_out={}\n",p.id,escape(&p.name),p.revision,p.admin_up as u8,allowed,native,isolation,p.mirror_ingress as u8,p.mirror_egress as u8));}}
        }
    }

    /// Read either snapshot generation, dispatching on the header token.
    /// Known downtime is charged against dynamic FDB lifetime and hold-down
    /// remaining time; static entries are unaffected.
    pub fn restore(
        config: BridgeConfig,
        snapshot: &str,
        restored_now: u64,
        downtime: u64,
    ) -> Result<Self, BridgeError> {
        let header = snapshot
            .lines()
            .find(|line| !line.trim().is_empty())
            .ok_or_else(|| BridgeError::InvalidSnapshot("empty snapshot".into()))?;
        if header.starts_with("fiberslice-bridge-v2") {
            Self::restore_v2(config, snapshot, restored_now, downtime)
        } else {
            Self::restore_v1(config, snapshot, restored_now, downtime)
        }
    }

    pub fn restore_v1(
        config: BridgeConfig,
        snapshot: &str,
        restored_now: u64,
        downtime: u64,
    ) -> Result<Self, BridgeError> {
        Self::restore_inner(
            config,
            snapshot,
            restored_now,
            downtime,
            "fiberslice-bridge-v1",
        )
    }

    pub fn restore_v2(
        config: BridgeConfig,
        snapshot: &str,
        restored_now: u64,
        downtime: u64,
    ) -> Result<Self, BridgeError> {
        Self::restore_inner(
            config,
            snapshot,
            restored_now,
            downtime,
            "fiberslice-bridge-v2",
        )
    }

    fn restore_inner(
        config: BridgeConfig,
        snapshot: &str,
        restored_now: u64,
        downtime: u64,
        header_token: &str,
    ) -> Result<Self, BridgeError> {
        let sections = split_sections(snapshot)?;
        let header = sections
            .get("header")
            .ok_or_else(|| BridgeError::InvalidSnapshot("missing header".into()))?;
        let fields = parse_header(header.trim(), header_token)?;
        let old_tick: num::U64 = num::U64::parse(req(&fields, "tick")?)?;
        let decision: num::U64 = num::U64::parse(req(&fields, "decision")?)?;
        let mut bridge = Self::new(config.clone())?;
        bridge.tick = restored_now.max(old_tick.0.saturating_add(downtime));
        bridge.planner.restore_cursor(decision.0);
        let ports = sections
            .get("ports")
            .ok_or_else(|| BridgeError::InvalidSnapshot("missing ports".into()))?;
        restore_ports(&mut bridge, ports)?;
        let fdb = sections
            .get("fdb")
            .ok_or_else(|| BridgeError::InvalidSnapshot("missing fdb".into()))?;
        // The FDB reader chooses v1 or v2 from its own header, and enforces
        // the v2 integrity footer (rejecting half-written snapshots).
        bridge.fdb =
            ForwardingDatabase::restore(fdb, bridge.tick, downtime).map_err(BridgeError::Fdb)?;
        let topology = sections
            .get("topology")
            .ok_or_else(|| BridgeError::InvalidSnapshot("missing topology".into()))?;
        bridge.topology = Topology::restore_v1(topology).map_err(BridgeError::Topology)?;
        let capture = sections
            .get("capture")
            .ok_or_else(|| BridgeError::InvalidSnapshot("missing capture".into()))?;
        bridge
            .capture
            .restore_cursor_v1(capture.trim())
            .map_err(BridgeError::Capture)?;
        Ok(bridge)
    }

    /// Convert a v1 bridge snapshot's text into v2 without materializing it.
    /// A v2 snapshot passes through unchanged, so re-running a migration after
    /// a crash is a safe no-op. Downtime is a restore-time concern and is not
    /// baked into the file.
    pub fn migrate_snapshot_text(snapshot: &str) -> Result<String, BridgeError> {
        let header = snapshot
            .lines()
            .find(|line| !line.trim().is_empty())
            .ok_or_else(|| BridgeError::InvalidSnapshot("empty snapshot".into()))?;
        if header.starts_with("fiberslice-bridge-v2") {
            return Ok(snapshot.to_owned());
        }
        if !header.starts_with("fiberslice-bridge-v1") {
            return Err(BridgeError::InvalidSnapshot(format!(
                "unrecognized snapshot header: {}",
                header.split_whitespace().next().unwrap_or("")
            )));
        }
        let fdb_start = snapshot
            .find("[fdb]")
            .ok_or_else(|| BridgeError::InvalidSnapshot("missing [fdb] section".into()))?;
        let topology_start = snapshot
            .find("[topology]")
            .ok_or_else(|| BridgeError::InvalidSnapshot("missing [topology] section".into()))?;
        // Everything before the FDB section, with only the wrapper token bumped.
        let prefix =
            snapshot[..fdb_start].replacen("fiberslice-bridge-v1", "fiberslice-bridge-v2", 1);
        let fdb_body =
            snapshot[fdb_start + "[fdb]\n".len()..topology_start].trim_start_matches('\n');
        let migrated_fdb = crate::fdb::migrate_text_v1_to_v2(fdb_body).map_err(BridgeError::Fdb)?;
        // Everything from [topology] onward (topology, capture, [end]) is unchanged.
        let suffix = &snapshot[topology_start..];
        Ok(format!("{prefix}[fdb]\n{migrated_fdb}{suffix}"))
    }

    /// Convert the file at `path` to v2 atomically. The complete v2 text is
    /// written to a temporary file in the same directory, flushed and synced,
    /// then renamed over the original. An interruption therefore leaves only
    /// a still-readable v1 original (rename never ran) or a complete v2
    /// (rename ran); a partial temp file is never visible at `path`.
    pub fn migrate_snapshot_file(path: impl AsRef<Path>) -> Result<MigrationOutcome, BridgeError> {
        let path = path.as_ref();
        let original = fs::read_to_string(path).map_err(|e| BridgeError::Io(e.to_string()))?;
        let header = original
            .lines()
            .find(|line| !line.trim().is_empty())
            .ok_or_else(|| BridgeError::InvalidSnapshot("empty snapshot".into()))?;
        if header.starts_with("fiberslice-bridge-v2") {
            return Ok(MigrationOutcome::AlreadyV2);
        }
        let migrated = Self::migrate_snapshot_text(&original)?;
        atomic_write(path, &migrated)?;
        Ok(MigrationOutcome::Migrated)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MigrationOutcome {
    Migrated,
    AlreadyV2,
}

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Write `contents` to `path` via a same-directory temp file and an atomic
/// rename, syncing both the file and its directory first. On any error the
/// original path is left untouched and the temp file is removed.
fn atomic_write(path: &Path, contents: &str) -> Result<(), BridgeError> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let file_name = path
        .file_name()
        .ok_or_else(|| BridgeError::Io(format!("path has no file name: {}", path.display())))?;
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temp_name = format!(
        ".{}.migrate-v2.{}.{}",
        file_name.to_string_lossy(),
        std::process::id(),
        sequence
    );
    let temp_path = directory.join(temp_name);
    let outcome = (|| -> Result<(), BridgeError> {
        let mut file = File::create(&temp_path).map_err(|e| BridgeError::Io(e.to_string()))?;
        file.write_all(contents.as_bytes())
            .map_err(|e| BridgeError::Io(e.to_string()))?;
        file.sync_all()
            .map_err(|e| BridgeError::Io(e.to_string()))?;
        drop(file);
        fs::rename(&temp_path, path).map_err(|e| BridgeError::Io(e.to_string()))?;
        // Sync the directory so the rename itself survives a power loss.
        if let Ok(dir) = File::open(&directory) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if outcome.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    outcome
}

fn restore_ports(bridge: &mut Bridge, value: &str) -> Result<(), BridgeError> {
    for line in value.lines() {
        if line.trim().is_empty() || line.starts_with("generation=") {
            continue;
        }
        let f = parse_header(line, "port")?;
        let id = PortId::new(parse(req(&f, "id")?, "id")?).map_err(BridgeError::Port)?;
        let name = unescape(req(&f, "name")?);
        let revision = parse(req(&f, "revision")?, "revision")?;
        let admin_up = parse_bool(req(&f, "up")?)?;
        let isolation = match req(&f, "isolation")? {
            "-" => None,
            v => Some(unescape(v)),
        };
        let mode = match req(&f, "mode")? {
            "access" => PortMode::access(
                VlanId::new(parse(req(&f, "vlan")?, "vlan")?).map_err(BridgeError::Codec)?,
            ),
            "trunk" => {
                let allowed = req(&f, "allowed")?
                    .split(',')
                    .map(|v| {
                        parse(v, "allowed").and_then(|n| VlanId::new(n).map_err(BridgeError::Codec))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let native = match req(&f, "native")? {
                    "-" => None,
                    v => Some(VlanId::new(parse(v, "native")?).map_err(BridgeError::Codec)?),
                };
                PortMode::trunk(allowed, native).map_err(BridgeError::Port)?
            }
            v => {
                return Err(BridgeError::InvalidSnapshot(format!(
                    "invalid port mode {v}"
                )))
            }
        };
        bridge.apply_port(PortConfig {
            id,
            name,
            revision,
            admin_up,
            mode,
            isolation_group: isolation,
            mirror_ingress: parse_bool(req(&f, "mirror_in")?)?,
            mirror_egress: parse_bool(req(&f, "mirror_out")?)?,
        })?;
    }
    Ok(())
}

fn split_sections(value: &str) -> Result<BTreeMap<String, String>, BridgeError> {
    let mut sections = BTreeMap::new();
    let mut current = "header".to_owned();
    for line in value.lines() {
        if line.starts_with('[') && line.ends_with(']') {
            current = line[1..line.len() - 1].to_owned();
            if current == "end" {
                break;
            }
            continue;
        }
        sections
            .entry(current.clone())
            .or_insert_with(String::new)
            .push_str(line);
        sections.get_mut(&current).unwrap().push('\n');
    }
    if !sections.contains_key("header") {
        return Err(BridgeError::InvalidSnapshot("empty snapshot".into()));
    }
    Ok(sections)
}
fn parse_header(line: &str, prefix: &str) -> Result<BTreeMap<String, String>, BridgeError> {
    let mut w = line.split_whitespace();
    if w.next() != Some(prefix) {
        return Err(BridgeError::InvalidSnapshot(format!("expected {prefix}")));
    }
    let mut f = BTreeMap::new();
    for item in w {
        let (k, v) = item
            .split_once('=')
            .ok_or_else(|| BridgeError::InvalidSnapshot(format!("invalid field {item}")))?;
        f.insert(k.into(), v.into());
    }
    Ok(f)
}
fn req<'a>(f: &'a BTreeMap<String, String>, k: &str) -> Result<&'a str, BridgeError> {
    f.get(k)
        .map(String::as_str)
        .ok_or_else(|| BridgeError::InvalidSnapshot(format!("missing {k}")))
}
fn parse<T: std::str::FromStr>(v: &str, k: &str) -> Result<T, BridgeError> {
    v.parse()
        .map_err(|_| BridgeError::InvalidSnapshot(format!("invalid {k}")))
}
fn parse_bool(v: &str) -> Result<bool, BridgeError> {
    match v {
        "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(BridgeError::InvalidSnapshot(format!("invalid bool {v}"))),
    }
}
fn escape(v: &str) -> String {
    v.replace('%', "%25").replace(' ', "%20")
}
fn unescape(v: &str) -> String {
    v.replace("%20", " ").replace("%25", "%")
}
mod num {
    use super::BridgeError;
    pub struct U64(pub u64);
    impl U64 {
        pub fn parse(v: &str) -> Result<Self, BridgeError> {
            v.parse()
                .map(Self)
                .map_err(|_| BridgeError::InvalidSnapshot(format!("invalid integer {v}")))
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BridgeError {
    Codec(CodecError),
    Port(PortError),
    Fdb(FdbError),
    Topology(TopologyError),
    Forward(ForwardError),
    Capture(CaptureError),
    LearningBlocked(PortId),
    InvalidSnapshot(String),
    Scenario(String),
    Io(String),
}
impl Display for BridgeError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Codec(e) => e.fmt(f),
            Self::Port(e) => e.fmt(f),
            Self::Fdb(e) => e.fmt(f),
            Self::Topology(e) => e.fmt(f),
            Self::Forward(e) => e.fmt(f),
            Self::Capture(e) => e.fmt(f),
            Self::LearningBlocked(p) => write!(f, "learning is blocked on ingress port {p}"),
            Self::InvalidSnapshot(m) => write!(f, "invalid bridge snapshot: {m}"),
            Self::Scenario(m) => write!(f, "scenario failed: {m}"),
            Self::Io(m) => write!(f, "I/O failed: {m}"),
        }
    }
}
impl Error for BridgeError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::{CaptureRule, PointFilter};
    use crate::codec::{EthernetFrame, MacAddr, VlanTag};
    fn p(v: u16) -> PortId {
        PortId::new(v).unwrap()
    }
    fn v(v: u16) -> VlanId {
        VlanId::new(v).unwrap()
    }
    fn mac(x: u8) -> MacAddr {
        MacAddr::new([2, 0, 0, 0, 0, x])
    }
    fn bridge() -> Bridge {
        let mut b = Bridge::new(BridgeConfig::default()).unwrap();
        b.apply_port(PortConfig::access(p(1), "a", v(10))).unwrap();
        b.apply_port(PortConfig::access(p(2), "b", v(10))).unwrap();
        b.apply_port(PortConfig::trunk(p(3), "t", [v(10), v(20)], None).unwrap())
            .unwrap();
        b
    }
    #[test]
    fn access_frame_is_tagged_only_on_trunk() {
        let mut b = bridge();
        let bytes = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![1])
            .unwrap()
            .encode(false)
            .unwrap();
        let r = b.process(p(1), &bytes).unwrap();
        assert_eq!(r.outputs.len(), 2);
        assert!(r
            .outputs
            .iter()
            .find(|o| o.port == p(2))
            .unwrap()
            .frame
            .tag
            .is_none());
        assert_eq!(
            r.outputs
                .iter()
                .find(|o| o.port == p(3))
                .unwrap()
                .frame
                .tag
                .unwrap()
                .vid,
            10
        );
    }
    #[test]
    fn trunk_frame_reaches_access_without_tag() {
        let mut b = bridge();
        let bytes = EthernetFrame::new(
            mac(2),
            mac(9),
            Some(VlanTag::new(0, false, 10).unwrap()),
            0x800,
            vec![1],
        )
        .unwrap()
        .encode(false)
        .unwrap();
        b.fdb.learn(v(10), mac(2), p(2), 1, 0).unwrap();
        let r = b.process(p(3), &bytes).unwrap();
        assert_eq!(r.outputs.len(), 1);
        assert!(r.outputs[0].frame.tag.is_none());
    }
    #[test]
    fn capture_capacity_does_not_fail_forwarding() {
        let mut b = Bridge::new(BridgeConfig {
            capture_capacity: 1,
            ..BridgeConfig::default()
        })
        .unwrap();
        b.apply_port(PortConfig::access(p(1), "a", v(10))).unwrap();
        b.apply_port(PortConfig::access(p(2), "b", v(10))).unwrap();
        b.replace_capture_rules(vec![CaptureRule {
            id: 1,
            enabled: true,
            point: PointFilter::Both,
            port: None,
            vlan: None,
            sample_every: 1,
        }])
        .unwrap();
        let bytes = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![1])
            .unwrap()
            .encode(false)
            .unwrap();
        let r = b.process(p(1), &bytes).unwrap();
        assert_eq!(r.outputs.len(), 1);
        assert!(b.capture.stats().dropped_capacity >= 1);
    }
    #[test]
    fn snapshot_round_trip_preserves_forwarding_state() {
        let mut b = bridge();
        let bytes = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![1])
            .unwrap()
            .encode(false)
            .unwrap();
        b.process(p(1), &bytes).unwrap();
        let snapshot = b.snapshot_v1();
        let restored = Bridge::restore_v1(BridgeConfig::default(), &snapshot, 100, 5).unwrap();
        assert_eq!(restored.ports().len(), 3);
        assert_eq!(restored.fdb().len(), 1);
    }

    #[test]
    fn v1_snapshot_keeps_v1_fdb_section_and_v2_uses_v2_section() {
        let mut b = bridge();
        let bytes = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![1])
            .unwrap()
            .encode(false)
            .unwrap();
        b.process(p(1), &bytes).unwrap();
        let v1 = b.snapshot_v1();
        assert!(v1.starts_with("fiberslice-bridge-v1 "));
        assert!(v1.contains("\nfiberslice-fdb-v1 "));
        assert!(!v1.contains("fiberslice-fdb-v2"));
        assert!(!v1.contains("policy_revision"));
        let v2 = b.snapshot_v2();
        assert!(v2.starts_with("fiberslice-bridge-v2 "));
        assert!(v2.contains("\nfiberslice-fdb-v2 "));
        assert!(v2.contains("fiberslice-fdb-v2-end "));
    }

    #[test]
    fn v2_snapshot_round_trips_through_dispatching_restore() {
        let mut b = bridge();
        let bytes = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![1])
            .unwrap()
            .encode(false)
            .unwrap();
        b.process(p(1), &bytes).unwrap();
        let snapshot = b.snapshot_v2();
        assert!(snapshot.starts_with("fiberslice-bridge-v2 "));
        assert!(snapshot.contains("fiberslice-fdb-v2 "));
        assert!(snapshot.contains("fiberslice-fdb-v2-end "));
        let restored = Bridge::restore(BridgeConfig::default(), &snapshot, 100, 0).unwrap();
        assert_eq!(restored.ports().len(), 3);
        assert_eq!(restored.fdb().len(), 1);
        assert_eq!(restored.fdb().policy_revision(), 1);
        assert_eq!(restored.tick(), 100);
    }

    #[test]
    fn migrated_v1_file_restores_identically_to_direct_v1_restore() {
        let mut b = bridge();
        let bytes = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![1])
            .unwrap()
            .encode(false)
            .unwrap();
        b.process(p(1), &bytes).unwrap();
        let v1 = b.snapshot_v1();
        let v2 = Bridge::migrate_snapshot_text(&v1).unwrap();
        assert!(v2.starts_with("fiberslice-bridge-v2 "));
        // Migrating twice is a stable no-op.
        assert_eq!(Bridge::migrate_snapshot_text(&v2).unwrap(), v2);
        let from_v1 = Bridge::restore_v1(BridgeConfig::default(), &v1, 1_000, 7).unwrap();
        let from_v2 = Bridge::restore(BridgeConfig::default(), &v2, 1_000, 7).unwrap();
        assert_eq!(from_v1.tick(), from_v2.tick());
        assert_eq!(from_v1.fdb().len(), from_v2.fdb().len());
        let key = crate::fdb::FdbKey::new(v(10), mac(1));
        let a = from_v1.fdb().get(key).unwrap();
        let c = from_v2.fdb().get(key).unwrap();
        assert_eq!(a.expires_at, c.expires_at);
        assert_eq!(a.state, c.state);
        assert_eq!(a.port, c.port);
        assert_eq!(a.kind, c.kind);
        assert_eq!(a.topology_epoch, c.topology_epoch);
        assert_eq!(from_v1.ports().generation(), from_v2.ports().generation());
        assert_eq!(
            from_v1.topology().applied_epoch(),
            from_v2.topology().applied_epoch()
        );
        assert_eq!(from_v1.capture().sequence(), from_v2.capture().sequence());
    }

    #[test]
    fn migration_preserves_static_entries_while_dynamic_absorbs_downtime() {
        let mut b = bridge();
        b.fdb
            .install_static(crate::fdb::FdbKey::new(v(10), mac(8)), p(2), 1, 1)
            .unwrap();
        let bytes = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![1])
            .unwrap()
            .encode(false)
            .unwrap();
        b.process(p(1), &bytes).unwrap();
        let v2 = Bridge::migrate_snapshot_text(&b.snapshot_v1()).unwrap();
        let restored = Bridge::restore(BridgeConfig::default(), &v2, 500, 30).unwrap();
        let static_entry = restored
            .fdb()
            .get(crate::fdb::FdbKey::new(v(10), mac(8)))
            .unwrap();
        assert_eq!(static_entry.kind, crate::fdb::EntryKind::Static);
        assert!(static_entry.expires_at.is_none());
        let dynamic = restored
            .fdb()
            .get(crate::fdb::FdbKey::new(v(10), mac(1)))
            .unwrap();
        assert_eq!(dynamic.kind, crate::fdb::EntryKind::Dynamic);
        assert!(dynamic.expires_at.is_some());
    }

    #[test]
    fn file_migration_is_atomic_and_leaves_no_half_state() {
        let dir =
            std::env::temp_dir().join(format!("fiberslice-migrate-{}-file", std::process::id(),));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("snapshot.txt");
        let mut b = bridge();
        let bytes = EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![1])
            .unwrap()
            .encode(false)
            .unwrap();
        b.process(p(1), &bytes).unwrap();
        let v1 = b.snapshot_v1();
        fs::write(&path, &v1).unwrap();

        let outcome = Bridge::migrate_snapshot_file(&path).unwrap();
        assert_eq!(outcome, MigrationOutcome::Migrated);
        let migrated = fs::read_to_string(&path).unwrap();
        assert!(migrated.starts_with("fiberslice-bridge-v2 "));
        // The migrated file restores cleanly, including downtime handling.
        let restored = Bridge::restore(BridgeConfig::default(), &migrated, 700, 4).unwrap();
        assert_eq!(restored.fdb().len(), 1);
        // No temp files are left behind after a successful migration.
        let leftovers = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains("migrate-v2"))
            .count();
        assert_eq!(leftovers, 0);

        // Re-running on v2 is an idempotent no-op and leaves the file intact.
        let again = Bridge::migrate_snapshot_file(&path).unwrap();
        assert_eq!(again, MigrationOutcome::AlreadyV2);
        assert_eq!(fs::read_to_string(&path).unwrap(), migrated);

        // A simulated crash: a truncated temp file beside an untouched v1
        // original must not be mistaken for a successful migration.
        let v1_path = dir.join("redo.txt");
        fs::write(&v1_path, &v1).unwrap();
        let temp = dir.join(".redo.txt.migrate-v2.simulated");
        fs::write(&temp, &migrated[..migrated.len() / 2]).unwrap();
        assert!(Bridge::restore(
            BridgeConfig::default(),
            &fs::read_to_string(&temp).unwrap(),
            1,
            0
        )
        .is_err());
        // The original v1 remains fully readable.
        let still_v1 = Bridge::restore_v1(
            BridgeConfig::default(),
            &fs::read_to_string(&v1_path).unwrap(),
            1,
            0,
        )
        .unwrap();
        assert_eq!(still_v1.fdb().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_write_failure_keeps_original_and_cleans_temp() {
        let dir =
            std::env::temp_dir().join(format!("fiberslice-atomic-{}-write", std::process::id(),));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("snapshot.txt");
        fs::write(&target, "fiberslice-bridge-v1 original").unwrap();
        // Renaming onto a path inside a non-existent directory fails; the
        // original must survive and no temp file may remain.
        let bad = dir.join("missing-dir").join("snapshot.txt");
        let result = atomic_write(&bad, "fiberslice-bridge-v2 replacement");
        assert!(result.is_err());
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "fiberslice-bridge-v1 original"
        );
        let leftovers = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains("migrate-v2"))
            .count();
        assert_eq!(leftovers, 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
