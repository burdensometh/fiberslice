use crate::aggregation::GroupId;
use crate::codec::{hex_encode, VlanId};
use crate::ports::PortId;
use std::collections::VecDeque;
use std::error::Error;
use std::fmt::{Display, Formatter};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservationPoint {
    Ingress,
    Egress,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PointFilter {
    Ingress,
    Egress,
    Both,
}
impl PointFilter {
    fn accepts(self, p: ObservationPoint) -> bool {
        matches!(
            (self, p),
            (Self::Both, _)
                | (Self::Ingress, ObservationPoint::Ingress)
                | (Self::Egress, ObservationPoint::Egress)
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaptureRule {
    pub id: u64,
    pub enabled: bool,
    pub point: PointFilter,
    pub port: Option<PortId>,
    pub vlan: Option<VlanId>,
    pub sample_every: u64,
}
impl CaptureRule {
    pub fn validate(&self) -> Result<(), CaptureError> {
        if self.id == 0 {
            return Err(CaptureError::ReservedRuleId);
        }
        if self.sample_every == 0 {
            return Err(CaptureError::ZeroSampleRate(self.id));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Observation<'a> {
    pub decision_id: u64,
    pub point: ObservationPoint,
    pub port: PortId,
    /// Logical aggregation group the observed port belongs to, if any. The
    /// physical port is always recorded alongside the group identity.
    pub group: Option<GroupId>,
    pub vlan: VlanId,
    pub tick: u64,
    pub tagged: bool,
    pub bytes: &'a [u8],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaptureRecord {
    pub sequence: u64,
    pub rule_id: u64,
    pub decision_id: u64,
    pub point: ObservationPoint,
    pub port: PortId,
    pub group: Option<GroupId>,
    pub vlan: VlanId,
    pub tick: u64,
    pub tagged: bool,
    pub bytes: Vec<u8>,
}
impl CaptureRecord {
    pub fn hex(&self) -> String {
        hex_encode(&self.bytes)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CaptureStats {
    pub observed: u64,
    pub matched: u64,
    pub sampled: u64,
    pub dropped_capacity: u64,
    pub dropped_oversize: u64,
    pub bytes_recorded: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObserveResult {
    Ignored,
    Recorded { sequences: Vec<u64> },
    Dropped { matching_rules: usize },
}

#[derive(Clone, Debug)]
pub struct Recorder {
    capacity: usize,
    max_record_bytes: usize,
    sequence: u64,
    rules: Vec<CaptureRule>,
    records: VecDeque<CaptureRecord>,
    stats: CaptureStats,
}
impl Recorder {
    pub fn new(capacity: usize, max_record_bytes: usize) -> Result<Self, CaptureError> {
        if capacity == 0 {
            return Err(CaptureError::ZeroCapacity);
        }
        if max_record_bytes < 14 {
            return Err(CaptureError::RecordLimitTooSmall(max_record_bytes));
        }
        Ok(Self {
            capacity,
            max_record_bytes,
            sequence: 0,
            rules: Vec::new(),
            records: VecDeque::new(),
            stats: CaptureStats::default(),
        })
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn stats(&self) -> &CaptureStats {
        &self.stats
    }
    pub fn records(&self) -> impl Iterator<Item = &CaptureRecord> {
        self.records.iter()
    }
    pub fn rules(&self) -> &[CaptureRule] {
        &self.rules
    }
    pub fn replace_rules(&mut self, mut rules: Vec<CaptureRule>) -> Result<(), CaptureError> {
        for r in &rules {
            r.validate()?;
        }
        rules.sort_by_key(|r| r.id);
        for pair in rules.windows(2) {
            if pair[0].id == pair[1].id {
                return Err(CaptureError::DuplicateRule(pair[0].id));
            }
        }
        self.rules = rules;
        Ok(())
    }
    pub fn clear(&mut self) {
        self.records.clear();
    }
    pub fn restore_cursor(&mut self, cursor: u64) {
        self.sequence = cursor;
    }
    pub fn observe(&mut self, observation: Observation<'_>) -> ObserveResult {
        self.stats.observed = self.stats.observed.saturating_add(1);
        let matching: Vec<u64> = self
            .rules
            .iter()
            .filter(|r| {
                r.enabled
                    && r.point.accepts(observation.point)
                    && r.port.map_or(true, |p| p == observation.port)
                    && r.vlan.map_or(true, |v| v == observation.vlan)
            })
            .map(|r| r.id)
            .collect();
        if matching.is_empty() {
            return ObserveResult::Ignored;
        }
        self.stats.matched = self.stats.matched.saturating_add(matching.len() as u64);
        let mut sequences = Vec::new();
        let mut drops = 0usize;
        for id in matching {
            let rule = self
                .rules
                .iter()
                .find(|r| r.id == id)
                .expect("matching rule");
            let candidate = self.sequence.saturating_add(1);
            if candidate % rule.sample_every != 0 {
                continue;
            }
            self.sequence = candidate;
            self.stats.sampled = self.stats.sampled.saturating_add(1);
            if observation.bytes.len() > self.max_record_bytes {
                self.stats.dropped_oversize = self.stats.dropped_oversize.saturating_add(1);
                drops += 1;
                continue;
            }
            if self.records.len() >= self.capacity {
                self.stats.dropped_capacity = self.stats.dropped_capacity.saturating_add(1);
                drops += 1;
                continue;
            }
            let record = CaptureRecord {
                sequence: self.sequence,
                rule_id: id,
                decision_id: observation.decision_id,
                point: observation.point,
                port: observation.port,
                group: observation.group,
                vlan: observation.vlan,
                tick: observation.tick,
                tagged: observation.tagged,
                bytes: observation.bytes.to_vec(),
            };
            self.stats.bytes_recorded = self
                .stats
                .bytes_recorded
                .saturating_add(record.bytes.len() as u64);
            sequences.push(record.sequence);
            self.records.push_back(record);
        }
        if !sequences.is_empty() {
            ObserveResult::Recorded { sequences }
        } else if drops > 0 {
            ObserveResult::Dropped {
                matching_rules: drops,
            }
        } else {
            ObserveResult::Ignored
        }
    }
    pub fn snapshot_cursor_v1(&self) -> String {
        format!("fiberslice-capture-v1 sequence={} observed={} matched={} sampled={} dropped_capacity={} dropped_oversize={} bytes={}\n",self.sequence,self.stats.observed,self.stats.matched,self.stats.sampled,self.stats.dropped_capacity,self.stats.dropped_oversize,self.stats.bytes_recorded)
    }
    pub fn restore_cursor_v1(&mut self, value: &str) -> Result<(), CaptureError> {
        let mut words = value.split_whitespace();
        if words.next() != Some("fiberslice-capture-v1") {
            return Err(CaptureError::InvalidSnapshot("wrong header".into()));
        }
        for word in words {
            let (k, v) = word
                .split_once('=')
                .ok_or_else(|| CaptureError::InvalidSnapshot(format!("invalid {word}")))?;
            let n = v
                .parse::<u64>()
                .map_err(|_| CaptureError::InvalidSnapshot(format!("invalid {k}")))?;
            match k {
                "sequence" => self.sequence = n,
                "observed" => self.stats.observed = n,
                "matched" => self.stats.matched = n,
                "sampled" => self.stats.sampled = n,
                "dropped_capacity" => self.stats.dropped_capacity = n,
                "dropped_oversize" => self.stats.dropped_oversize = n,
                "bytes" => self.stats.bytes_recorded = n,
                _ => return Err(CaptureError::InvalidSnapshot(format!("unknown {k}"))),
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CaptureError {
    ZeroCapacity,
    RecordLimitTooSmall(usize),
    ReservedRuleId,
    ZeroSampleRate(u64),
    DuplicateRule(u64),
    InvalidSnapshot(String),
}
impl Display for CaptureError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroCapacity => write!(f, "capture capacity must be positive"),
            Self::RecordLimitTooSmall(v) => write!(
                f,
                "capture record limit {v} is smaller than an Ethernet header"
            ),
            Self::ReservedRuleId => write!(f, "capture rule id zero is reserved"),
            Self::ZeroSampleRate(id) => write!(f, "capture rule {id} has zero sample interval"),
            Self::DuplicateRule(id) => write!(f, "duplicate capture rule {id}"),
            Self::InvalidSnapshot(m) => write!(f, "invalid capture cursor v1: {m}"),
        }
    }
}
impl Error for CaptureError {}

#[cfg(test)]
mod tests {
    use super::*;
    fn p(v: u16) -> PortId {
        PortId::new(v).unwrap()
    }
    fn v(x: u16) -> VlanId {
        VlanId::new(x).unwrap()
    }
    #[test]
    fn sampling_and_capacity_are_accounted() {
        let mut r = Recorder::new(1, 100).unwrap();
        r.replace_rules(vec![CaptureRule {
            id: 1,
            enabled: true,
            point: PointFilter::Both,
            port: None,
            vlan: None,
            sample_every: 1,
        }])
        .unwrap();
        let o = || Observation {
            decision_id: 1,
            point: ObservationPoint::Ingress,
            port: p(1),
            group: None,
            vlan: v(10),
            tick: 1,
            tagged: false,
            bytes: &[0u8; 60],
        };
        assert!(matches!(r.observe(o()), ObserveResult::Recorded { .. }));
        assert!(matches!(r.observe(o()), ObserveResult::Dropped { .. }));
        assert_eq!(r.stats().dropped_capacity, 1);
    }
    #[test]
    fn egress_filter_does_not_record_ingress() {
        let mut r = Recorder::new(2, 100).unwrap();
        r.replace_rules(vec![CaptureRule {
            id: 2,
            enabled: true,
            point: PointFilter::Egress,
            port: None,
            vlan: None,
            sample_every: 1,
        }])
        .unwrap();
        assert_eq!(
            r.observe(Observation {
                decision_id: 1,
                point: ObservationPoint::Ingress,
                port: p(1),
                group: None,
                vlan: v(10),
                tick: 1,
                tagged: false,
                bytes: &[0; 60]
            }),
            ObserveResult::Ignored
        );
    }
}
