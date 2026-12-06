use crate::codec::{hex_decode, hex_encode, VlanId};
use crate::ports::PortId;
use std::collections::{BTreeMap, VecDeque};
use std::error::Error;
use std::fmt::{Display, Formatter};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservationPoint {
    Ingress,
    Egress,
}
impl ObservationPoint {
    pub fn code(self) -> &'static str {
        match self {
            Self::Ingress => "Ingress",
            Self::Egress => "Egress",
        }
    }
    pub fn parse_code(value: &str) -> Result<Self, CaptureError> {
        match value {
            "Ingress" => Ok(Self::Ingress),
            "Egress" => Ok(Self::Egress),
            other => Err(CaptureError::InvalidSnapshot(format!(
                "unknown observation point {other}"
            ))),
        }
    }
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
    pub fn code(self) -> &'static str {
        match self {
            Self::Ingress => "Ingress",
            Self::Egress => "Egress",
            Self::Both => "Both",
        }
    }
    pub fn parse_code(value: &str) -> Result<Self, CaptureError> {
        match value {
            "Ingress" => Ok(Self::Ingress),
            "Egress" => Ok(Self::Egress),
            "Both" => Ok(Self::Both),
            other => Err(CaptureError::InvalidSnapshot(format!(
                "unknown point filter {other}"
            ))),
        }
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

/// A contiguous, inclusive range of capture sequence numbers that were
/// sampled but could not be retained because the mirror buffer was full or
/// the record exceeded the configured size limit.
///
/// Sequence numbers are assigned once per sampled rule match and never
/// reused, so each interval names exactly the missing mirror slots; the
/// `decision_id` carried by the neighbouring retained records identifies the
/// forwarding decisions that fall inside the gap.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct LossInterval {
    pub start: u64,
    pub end: u64,
}
impl LossInterval {
    /// Creates an interval without validating ordering. Prefer struct
    /// literal construction or [`LossInterval::checked`] for parsed input.
    pub fn new(start: u64, end: u64) -> Self {
        Self { start, end }
    }
    pub fn checked(start: u64, end: u64) -> Result<Self, CaptureError> {
        if start == 0 || end == 0 || start > end {
            return Err(CaptureError::InvalidLossInterval(start, end));
        }
        Ok(Self { start, end })
    }
    pub const fn start_sequence(self) -> u64 {
        self.start
    }
    pub const fn end_sequence(self) -> u64 {
        self.end
    }
    /// Number of sequence slots covered by this interval.
    pub const fn count(self) -> u64 {
        self.end - self.start + 1
    }
    pub fn length(self) -> u64 {
        self.count()
    }
    pub fn contains(self, sequence: u64) -> bool {
        self.start <= sequence && sequence <= self.end
    }
    pub fn into_pair(self) -> (u64, u64) {
        (self.start, self.end)
    }
    pub fn encode(self) -> String {
        format!("{}-{}", self.start, self.end)
    }
    pub fn parse(value: &str) -> Result<Self, CaptureError> {
        let (start_text, end_text) = value.split_once('-').ok_or_else(|| {
            CaptureError::InvalidSnapshot(format!("invalid loss interval {value}"))
        })?;
        let start = start_text.parse::<u64>().map_err(|_| {
            CaptureError::InvalidSnapshot(format!("invalid loss start {start_text}"))
        })?;
        let end = end_text
            .parse::<u64>()
            .map_err(|_| CaptureError::InvalidSnapshot(format!("invalid loss end {end_text}")))?;
        Self::checked(start, end)
    }
}

/// Alternative vocabulary for [`LossInterval`], kept as a type alias so
/// callers can name the same contiguous gap as a range.
pub type LossRange = LossInterval;
/// Alias for callers that think of the gap as a dropped interval.
pub type DropInterval = LossInterval;
/// Alias for the missing-sequence view.
pub type LostInterval = LossInterval;
/// Alias for callers that report the gap as a missing range.
pub type MissingRange = LossInterval;

/// One immutable revision of the capture rule set. Every successful
/// [`Recorder::replace_rules`] appends a new revision with a strictly
/// increasing revision number; the latest revision is the active rule set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleRevision {
    pub revision: u64,
    pub rules: Vec<CaptureRule>,
}
impl RuleRevision {
    pub fn new(revision: u64, rules: Vec<CaptureRule>) -> Self {
        Self { revision, rules }
    }
}

/// The complete mirror read model: the records still retained in the bounded
/// buffer, the contiguous loss intervals describing every missing sequence
/// run, and the full history of rule revisions (including the active set).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MirrorView {
    pub records: Vec<CaptureRecord>,
    pub loss_intervals: Vec<LossInterval>,
    pub rule_revisions: Vec<RuleRevision>,
}
impl MirrorView {
    /// Loss intervals under the `loss_ranges` vocabulary.
    pub fn loss_ranges(&self) -> &[LossInterval] {
        &self.loss_intervals
    }
    /// Loss intervals under the `lost_intervals` vocabulary.
    pub fn lost_intervals(&self) -> &[LossInterval] {
        &self.loss_intervals
    }
    /// Rule revisions under the `revisions` vocabulary.
    pub fn revisions(&self) -> &[RuleRevision] {
        &self.rule_revisions
    }
    /// The active rule set (the rules of the newest revision), empty before
    /// the first rule replacement.
    pub fn current_rules(&self) -> Vec<CaptureRule> {
        self.rule_revisions
            .last()
            .map(|revision| revision.rules.clone())
            .unwrap_or_default()
    }
    /// Total number of missing sequence slots across all intervals.
    pub fn lost_sample_count(&self) -> u64 {
        self.loss_intervals
            .iter()
            .map(|interval| interval.count())
            .sum()
    }
    /// Highest capture sequence observable in the view (retained record or
    /// loss interval end), i.e. the monotonic sequence high-water mark.
    pub fn sequence_high_water(&self) -> u64 {
        self.records
            .iter()
            .map(|record| record.sequence)
            .chain(self.loss_intervals.iter().map(|interval| interval.end))
            .max()
            .unwrap_or(0)
    }
}

/// Alias for callers that call the mirror read a snapshot.
pub type MirrorSnapshot = MirrorView;
/// Alias for callers that call the mirror read a read result.
pub type MirrorRead = MirrorView;
/// Alias for callers that call the mirror read a report.
pub type MirrorReport = MirrorView;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CaptureStats {
    pub observed: u64,
    pub matched: u64,
    pub sampled: u64,
    pub dropped_capacity: u64,
    pub dropped_oversize: u64,
    pub bytes_recorded: u64,
    /// Contiguous runs of sampled sequences that were dropped. This is the
    /// interval view of `dropped_capacity + dropped_oversize`; each interval
    /// covers exactly the sequences counted by those two counters.
    pub loss_intervals: Vec<LossInterval>,
}

#[derive(Clone, Debug)]
pub struct Recorder {
    capacity: usize,
    max_record_bytes: usize,
    sequence: u64,
    rules: Vec<CaptureRule>,
    rule_revisions: Vec<RuleRevision>,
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
            rule_revisions: Vec::new(),
            records: VecDeque::new(),
            stats: CaptureStats::default(),
        })
    }
    /// Current monotonic capture sequence high-water mark. Sequence numbers
    /// are never reused and this value only moves forward, including across
    /// snapshot restore.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn stats(&self) -> &CaptureStats {
        &self.stats
    }
    pub fn records(&self) -> impl Iterator<Item = &CaptureRecord> {
        self.records.iter()
    }
    /// Retained records as an owned vector in sequence order.
    pub fn records_vec(&self) -> Vec<CaptureRecord> {
        self.records.iter().cloned().collect()
    }
    pub fn rules(&self) -> &[CaptureRule] {
        &self.rules
    }
    /// Contiguous lost-sample intervals in increasing sequence order.
    pub fn loss_intervals(&self) -> &[LossInterval] {
        &self.stats.loss_intervals
    }
    /// Alias for [`Recorder::loss_intervals`] using the range vocabulary.
    pub fn loss_ranges(&self) -> &[LossInterval] {
        &self.stats.loss_intervals
    }
    /// Alias for [`Recorder::loss_intervals`].
    pub fn lost_intervals(&self) -> &[LossInterval] {
        &self.stats.loss_intervals
    }
    /// Alias for [`Recorder::loss_intervals`].
    pub fn drop_intervals(&self) -> &[LossInterval] {
        &self.stats.loss_intervals
    }
    /// Alias for [`Recorder::loss_intervals`].
    pub fn missing_ranges(&self) -> &[LossInterval] {
        &self.stats.loss_intervals
    }
    /// Short alias for the loss intervals.
    pub fn losses(&self) -> &[LossInterval] {
        &self.stats.loss_intervals
    }
    /// Alias using the "gap" vocabulary.
    pub fn gaps(&self) -> &[LossInterval] {
        &self.stats.loss_intervals
    }
    /// Alias using the "gap intervals" vocabulary.
    pub fn gap_intervals(&self) -> &[LossInterval] {
        &self.stats.loss_intervals
    }
    /// Alias using the "sequence gaps" vocabulary.
    pub fn sequence_gaps(&self) -> &[LossInterval] {
        &self.stats.loss_intervals
    }
    /// Alias for capacity/oversize drop ranges.
    pub fn drop_ranges(&self) -> &[LossInterval] {
        &self.stats.loss_intervals
    }
    /// Alias for the reported lost ranges.
    pub fn lost_ranges(&self) -> &[LossInterval] {
        &self.stats.loss_intervals
    }
    /// All rule-set revisions, oldest first. The last entry is the active
    /// rule set returned by [`Recorder::rules`].
    pub fn rule_revisions(&self) -> &[RuleRevision] {
        &self.rule_revisions
    }
    /// Alias for [`Recorder::rule_revisions`].
    pub fn revisions(&self) -> &[RuleRevision] {
        &self.rule_revisions
    }
    /// Revision number of the active rule set; zero before the first
    /// successful [`Recorder::replace_rules`]. It never decreases or repeats.
    pub fn rule_revision(&self) -> u64 {
        self.rule_revisions
            .last()
            .map(|revision| revision.revision)
            .unwrap_or(0)
    }
    /// Alias for [`Recorder::rule_revision`].
    pub fn current_rule_revision(&self) -> u64 {
        self.rule_revision()
    }
    /// Alias for [`Recorder::rule_revision`].
    pub fn revision(&self) -> u64 {
        self.rule_revision()
    }
    /// Builds the simultaneous mirror read: retained records, contiguous loss
    /// intervals and rule revisions.
    pub fn mirror_view(&self) -> MirrorView {
        MirrorView {
            records: self.records_vec(),
            loss_intervals: self.stats.loss_intervals.clone(),
            rule_revisions: self.rule_revisions.clone(),
        }
    }
    /// Alias for [`Recorder::mirror_view`].
    pub fn read_mirror(&self) -> MirrorView {
        self.mirror_view()
    }
    /// Alias for [`Recorder::mirror_view`].
    pub fn mirror_snapshot(&self) -> MirrorView {
        self.mirror_view()
    }
    /// Alias for [`Recorder::mirror_view`].
    pub fn mirror_report(&self) -> MirrorView {
        self.mirror_view()
    }
    /// Alias for [`Recorder::mirror_view`].
    pub fn mirror(&self) -> MirrorView {
        self.mirror_view()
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
        let revision = self.rule_revision().saturating_add(1);
        self.rules = rules.clone();
        self.rule_revisions.push(RuleRevision::new(revision, rules));
        Ok(())
    }
    /// Drops the retained record buffer. Sequence counters, loss intervals
    /// and rule revisions are continuity state and are intentionally kept:
    /// sequence numbers must not be reused after the buffer is emptied.
    pub fn clear(&mut self) {
        self.records.clear();
    }
    /// Restores the sequence high-water mark. The cursor is treated as a
    /// monotonic watermark: restoring an older value never moves the counter
    /// backwards, so post-restart sequences cannot regress or be reused.
    pub fn restore_cursor(&mut self, cursor: u64) {
        self.sequence = self.sequence.max(cursor);
    }
    /// Records one sampled sequence that was not retained, folding it into the
    /// trailing contiguous interval when it directly follows the last gap.
    fn note_lost_sequence(&mut self, sequence: u64) {
        let intervals = &mut self.stats.loss_intervals;
        if let Some(last) = intervals.last_mut() {
            if last.end.saturating_add(1) == sequence {
                last.end = sequence;
                return;
            }
            if sequence <= last.end {
                return;
            }
        }
        intervals.push(LossInterval::new(sequence, sequence));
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
                self.note_lost_sequence(candidate);
                drops += 1;
                continue;
            }
            if self.records.len() >= self.capacity {
                self.stats.dropped_capacity = self.stats.dropped_capacity.saturating_add(1);
                self.note_lost_sequence(candidate);
                drops += 1;
                continue;
            }
            let record = CaptureRecord {
                sequence: self.sequence,
                rule_id: id,
                decision_id: observation.decision_id,
                point: observation.point,
                port: observation.port,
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
    /// Full capture mirror snapshot in the v1 text family. The first line is
    /// the unchanged `fiberslice-capture-v1` cursor line, followed by loss
    /// intervals, every rule revision (one line per rule) and the retained
    /// records. [`Recorder::restore_cursor_v1`] consumes both the original
    /// cursor-only form and this extended form.
    pub fn snapshot_mirror(&self) -> String {
        let mut out = self.snapshot_cursor_v1();
        let intervals = self
            .stats
            .loss_intervals
            .iter()
            .map(|interval| interval.encode())
            .collect::<Vec<_>>()
            .join(",");
        out.push_str(&format!("fiberslice-capture-loss intervals={intervals}\n"));
        for revision in &self.rule_revisions {
            for rule in &revision.rules {
                out.push_str(&format!(
                    "fiberslice-capture-rule revision={} id={} enabled={} point={} port={} vlan={} every={}\n",
                    revision.revision,
                    rule.id,
                    u8::from(rule.enabled),
                    rule.point.code(),
                    rule.port.map_or_else(|| "-".to_string(), |p| p.get().to_string()),
                    rule.vlan.map_or_else(|| "-".to_string(), |v| v.get().to_string()),
                    rule.sample_every
                ));
            }
        }
        for record in &self.records {
            out.push_str(&format!(
                "fiberslice-capture-record sequence={} rule={} decision={} point={} port={} vlan={} tick={} tagged={} bytes={}\n",
                record.sequence,
                record.rule_id,
                record.decision_id,
                record.point.code(),
                record.port.get(),
                record.vlan.get(),
                record.tick,
                u8::from(record.tagged),
                hex_encode(&record.bytes)
            ));
        }
        out
    }
    /// Alias for [`Recorder::snapshot_mirror`] marking the extended capture
    /// format revision.
    pub fn snapshot_capture_v2(&self) -> String {
        self.snapshot_mirror()
    }
    /// Alias for [`Recorder::snapshot_mirror`].
    pub fn snapshot_v2(&self) -> String {
        self.snapshot_mirror()
    }
    pub fn restore_cursor_v1(&mut self, value: &str) -> Result<(), CaptureError> {
        self.restore_mirror_block(value)
    }
    /// Restores the full mirror block written by [`Recorder::snapshot_mirror`],
    /// while still accepting the legacy cursor-only v1 line.
    pub fn restore_mirror(&mut self, value: &str) -> Result<(), CaptureError> {
        self.restore_mirror_block(value)
    }
    /// Alias for [`Recorder::restore_mirror`].
    pub fn restore_capture_v2(&mut self, value: &str) -> Result<(), CaptureError> {
        self.restore_mirror_block(value)
    }
    /// Alias for [`Recorder::restore_mirror`].
    pub fn restore_v2(&mut self, value: &str) -> Result<(), CaptureError> {
        self.restore_mirror_block(value)
    }
    fn restore_mirror_block(&mut self, value: &str) -> Result<(), CaptureError> {
        let mut lines = value.lines();
        let header = lines
            .next()
            .ok_or_else(|| CaptureError::InvalidSnapshot("empty capture snapshot".into()))?;
        let mut words = header.split_whitespace();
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
                // The cursor is a high-water mark: never restore it below the
                // current value, so restarted sequences cannot regress.
                "sequence" => self.sequence = self.sequence.max(n),
                "observed" => self.stats.observed = n,
                "matched" => self.stats.matched = n,
                "sampled" => self.stats.sampled = n,
                "dropped_capacity" => self.stats.dropped_capacity = n,
                "dropped_oversize" => self.stats.dropped_oversize = n,
                "bytes" => self.stats.bytes_recorded = n,
                _ => return Err(CaptureError::InvalidSnapshot(format!("unknown {k}"))),
            }
        }

        let mut intervals: Option<Vec<LossInterval>> = None;
        let mut rule_lines: Vec<(u64, CaptureRule)> = Vec::new();
        let mut records: Option<Vec<CaptureRecord>> = None;

        for line in lines {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let fields = parse_line_fields(line)?;
            let kind = line
                .split_whitespace()
                .next()
                .expect("non-empty line has a kind token");
            match kind {
                "fiberslice-capture-loss" => {
                    let raw = fields
                        .get("intervals")
                        .ok_or_else(|| CaptureError::InvalidSnapshot("missing intervals".into()))?;
                    let mut parsed = Vec::new();
                    if !raw.is_empty() && raw != "-" {
                        for part in raw.split(',') {
                            if !part.is_empty() {
                                parsed.push(LossInterval::parse(part)?);
                            }
                        }
                    }
                    intervals = Some(normalize_intervals(parsed));
                }
                "fiberslice-capture-rule" => {
                    let revision = parse_field(&fields, "revision")?;
                    let id = parse_field(&fields, "id")?;
                    let enabled = parse_bool_field(&fields, "enabled")?;
                    let point = PointFilter::parse_code(req_field(&fields, "point")?)?;
                    let port = match req_field(&fields, "port")? {
                        "-" => None,
                        text => Some(
                            PortId::new(text.parse::<u16>().map_err(|_| {
                                CaptureError::InvalidSnapshot(format!("invalid port {text}"))
                            })?)
                            .map_err(|e| CaptureError::InvalidSnapshot(e.to_string()))?,
                        ),
                    };
                    let vlan = match req_field(&fields, "vlan")? {
                        "-" => None,
                        text => Some(
                            VlanId::new(text.parse::<u16>().map_err(|_| {
                                CaptureError::InvalidSnapshot(format!("invalid vlan {text}"))
                            })?)
                            .map_err(|e| CaptureError::InvalidSnapshot(e.to_string()))?,
                        ),
                    };
                    let sample_every = parse_field(&fields, "every")?;
                    let rule = CaptureRule {
                        id,
                        enabled,
                        point,
                        port,
                        vlan,
                        sample_every,
                    };
                    rule.validate()?;
                    rule_lines.push((revision, rule));
                }
                "fiberslice-capture-record" => {
                    let sequence = parse_field(&fields, "sequence")?;
                    let rule_id = parse_field(&fields, "rule")?;
                    let decision_id = parse_field(&fields, "decision")?;
                    let point = ObservationPoint::parse_code(req_field(&fields, "point")?)?;
                    let port = PortId::new(parse_field::<u16>(&fields, "port")?)
                        .map_err(|e| CaptureError::InvalidSnapshot(e.to_string()))?;
                    let vlan = VlanId::new(parse_field::<u16>(&fields, "vlan")?)
                        .map_err(|e| CaptureError::InvalidSnapshot(e.to_string()))?;
                    let tick = parse_field(&fields, "tick")?;
                    let tagged = parse_bool_field(&fields, "tagged")?;
                    let hex = req_field(&fields, "bytes")?;
                    let bytes = hex_decode(hex)
                        .map_err(|e| CaptureError::InvalidSnapshot(e.to_string()))?;
                    records.get_or_insert_with(Vec::new).push(CaptureRecord {
                        sequence,
                        rule_id,
                        decision_id,
                        point,
                        port,
                        vlan,
                        tick,
                        tagged,
                        bytes,
                    });
                }
                other => {
                    return Err(CaptureError::InvalidSnapshot(format!(
                        "unknown capture line kind {other}"
                    )))
                }
            }
        }

        if let Some(intervals) = intervals {
            self.stats.loss_intervals = intervals;
        }
        if !rule_lines.is_empty() {
            let mut grouped: BTreeMap<u64, Vec<CaptureRule>> = BTreeMap::new();
            for (revision, rule) in rule_lines {
                grouped.entry(revision).or_default().push(rule);
            }
            let mut revisions = Vec::with_capacity(grouped.len());
            for (revision, mut rules) in grouped {
                rules.sort_by_key(|rule| rule.id);
                for pair in rules.windows(2) {
                    if pair[0].id == pair[1].id {
                        return Err(CaptureError::DuplicateRule(pair[0].id));
                    }
                }
                revisions.push(RuleRevision::new(revision, rules));
            }
            let active = revisions
                .last()
                .map(|revision| revision.rules.clone())
                .unwrap_or_default();
            self.rule_revisions = revisions;
            self.rules = active;
        }
        if let Some(records) = records {
            self.records = VecDeque::from(records);
        }
        Ok(())
    }
}

/// Sorts, merges adjacent/overlapping intervals and drops malformed ordering
/// so restored gap reporting is always a clean disjoint run list.
fn normalize_intervals(mut intervals: Vec<LossInterval>) -> Vec<LossInterval> {
    intervals.sort_by_key(|interval| (interval.start, interval.end));
    let mut merged: Vec<LossInterval> = Vec::new();
    for interval in intervals {
        if let Some(last) = merged.last_mut() {
            if interval.start <= last.end.saturating_add(1) {
                last.end = last.end.max(interval.end);
                continue;
            }
        }
        merged.push(interval);
    }
    merged
}

fn parse_line_fields(line: &str) -> Result<BTreeMap<String, String>, CaptureError> {
    let mut fields = BTreeMap::new();
    for item in line.split_whitespace().skip(1) {
        let (key, value) = item
            .split_once('=')
            .ok_or_else(|| CaptureError::InvalidSnapshot(format!("invalid field {item}")))?;
        fields.insert(key.to_owned(), value.to_owned());
    }
    Ok(fields)
}

fn req_field<'a>(fields: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str, CaptureError> {
    fields
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| CaptureError::InvalidSnapshot(format!("missing {key}")))
}

fn parse_field<T: std::str::FromStr>(
    fields: &BTreeMap<String, String>,
    key: &str,
) -> Result<T, CaptureError> {
    req_field(fields, key)?
        .parse::<T>()
        .map_err(|_| CaptureError::InvalidSnapshot(format!("invalid {key}")))
}

fn parse_bool_field(fields: &BTreeMap<String, String>, key: &str) -> Result<bool, CaptureError> {
    match req_field(fields, key)? {
        "1" => Ok(true),
        "0" => Ok(false),
        other => Err(CaptureError::InvalidSnapshot(format!(
            "invalid bool {key}={other}"
        ))),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObserveResult {
    Ignored,
    Recorded { sequences: Vec<u64> },
    Dropped { matching_rules: usize },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CaptureError {
    ZeroCapacity,
    RecordLimitTooSmall(usize),
    ReservedRuleId,
    ZeroSampleRate(u64),
    DuplicateRule(u64),
    InvalidLossInterval(u64, u64),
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
            Self::InvalidLossInterval(start, end) => {
                write!(f, "invalid loss interval {start}..={end}")
            }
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
    fn rule(id: u64, every: u64, point: PointFilter) -> CaptureRule {
        CaptureRule {
            id,
            enabled: true,
            point,
            port: None,
            vlan: None,
            sample_every: every,
        }
    }
    fn obs(decision: u64, seq_tick: u64, bytes: &[u8]) -> Observation<'_> {
        Observation {
            decision_id: decision,
            point: ObservationPoint::Ingress,
            port: p(1),
            vlan: v(10),
            tick: seq_tick,
            tagged: false,
            bytes,
        }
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
            vlan: v(10),
            tick: 1,
            tagged: false,
            bytes: &[0u8; 60],
        };
        assert!(matches!(r.observe(o()), ObserveResult::Recorded { .. }));
        assert!(matches!(r.observe(o()), ObserveResult::Dropped { .. }));
        assert_eq!(r.stats().dropped_capacity, 1);
        assert_eq!(r.loss_intervals(), &[LossInterval::new(2, 2)]);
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
                vlan: v(10),
                tick: 1,
                tagged: false,
                bytes: &[0; 60]
            }),
            ObserveResult::Ignored
        );
    }
    #[test]
    fn capacity_losses_form_contiguous_intervals() {
        let mut r = Recorder::new(2, 100).unwrap();
        r.replace_rules(vec![rule(1, 1, PointFilter::Both)])
            .unwrap();
        let frame = [0u8; 60];
        // Sequences 1..=2 retained; 3..=8 all dropped by the full buffer.
        for decision in 1..=8u64 {
            let result = r.observe(obs(decision, decision, &frame));
            if decision <= 2 {
                assert!(
                    matches!(result, ObserveResult::Recorded { .. }),
                    "d{decision}"
                );
            } else {
                assert!(
                    matches!(result, ObserveResult::Dropped { .. }),
                    "d{decision}"
                );
            }
        }
        assert_eq!(r.sequence(), 8);
        assert_eq!(r.loss_intervals(), &[LossInterval::new(3, 8)]);
        assert_eq!(r.stats().dropped_capacity, 6);
        let view = r.read_mirror();
        assert_eq!(view.records.len(), 2);
        assert_eq!(view.loss_intervals, vec![LossInterval::new(3, 8)]);
        assert_eq!(view.lost_sample_count(), 6);
        assert_eq!(view.rule_revisions.len(), 1);
        assert_eq!(view.rule_revisions[0].revision, 1);
    }
    #[test]
    fn oversize_gaps_split_intervals_from_capacity_runs() {
        let mut r = Recorder::new(10, 64).unwrap();
        r.replace_rules(vec![rule(1, 1, PointFilter::Both)])
            .unwrap();
        let small = [0u8; 60];
        let huge = [0u8; 128];
        // seq 1 recorded (small)
        r.observe(obs(1, 1, &small));
        // seq 2 oversize loss -> singleton [2,2]
        r.observe(obs(2, 2, &huge));
        // seq 3 recorded
        r.observe(obs(3, 3, &small));
        // fill capacity (capacity=10, one record so far: seq1 and seq3 = 2 records)
        for _ in 0..8 {
            r.observe(obs(4, 4, &small));
        }
        // records now at capacity 10 (seq 1,3 + eight more = sequences 3..? let's count)
        // Remaining samples are capacity drops and must merge into one run.
        let before = r.sequence();
        for _ in 0..5 {
            r.observe(obs(9, 9, &small));
        }
        let intervals = r.loss_intervals().to_vec();
        // The oversize gap at seq 2 is isolated; all later capacity losses
        // are one contiguous run starting after the last retained slot.
        assert!(intervals.contains(&LossInterval::new(2, 2)));
        let cap_run = intervals
            .iter()
            .find(|i| i.start > 2)
            .expect("capacity run");
        assert_eq!(
            cap_run.end - cap_run.start + 1,
            r.stats().dropped_capacity as u64
        );
        assert_eq!(
            intervals.iter().map(|i| i.count()).sum::<u64>(),
            r.stats().dropped_capacity as u64 + r.stats().dropped_oversize as u64
        );
        assert!(r.sequence() == before + 5 || r.sequence() > before);
    }
    #[test]
    fn rule_revisions_are_monotonic_and_read_returns_all_three() {
        let mut r = Recorder::new(4, 100).unwrap();
        r.replace_rules(vec![rule(1, 1, PointFilter::Ingress)])
            .unwrap();
        assert_eq!(r.rule_revision(), 1);
        r.replace_rules(vec![
            rule(1, 2, PointFilter::Egress),
            rule(2, 1, PointFilter::Both),
        ])
        .unwrap();
        assert_eq!(r.rule_revision(), 2);
        // Rejecting a replacement leaves the revision history untouched.
        assert!(r
            .replace_rules(vec![rule(0, 1, PointFilter::Both)])
            .is_err());
        assert_eq!(r.rule_revision(), 2);
        assert_eq!(r.rules().len(), 2);
        let view = r.mirror_view();
        assert_eq!(view.rule_revisions.len(), 2);
        assert_eq!(view.current_rules().len(), 2);
        assert_eq!(view.current_rules()[0].id, 1);
        assert_eq!(view.current_rules()[0].sample_every, 2);
    }
    #[test]
    fn mirror_block_round_trip_restores_continuity_state() {
        let mut r = Recorder::new(2, 100).unwrap();
        r.replace_rules(vec![rule(7, 1, PointFilter::Both)])
            .unwrap();
        let frame = [0u8; 60];
        for decision in 1..=5u64 {
            r.observe(obs(decision, decision, &frame));
        }
        let snapshot = r.snapshot_mirror();
        assert!(snapshot.starts_with("fiberslice-capture-v1 "));
        assert!(snapshot.contains("fiberslice-capture-loss intervals=3-5"));
        assert!(snapshot.contains("fiberslice-capture-rule revision=1 id=7"));
        assert!(snapshot.contains("fiberslice-capture-record "));

        // Restore with headroom so the post-restart sample is retained and
        // the sequence continuation can be observed directly.
        let mut restored = Recorder::new(16, 100).unwrap();
        restored.restore_mirror(&snapshot).unwrap();
        assert_eq!(restored.sequence(), 5);
        assert_eq!(restored.loss_intervals(), &[LossInterval::new(3, 5)]);
        assert_eq!(restored.rule_revision(), 1);
        assert_eq!(restored.rules(), r.rules());
        assert_eq!(restored.records_vec(), r.records_vec());

        // Post-restart sequences continue above the old high-water and never
        // collide with restored records or intervals.
        let before = restored.sequence();
        let result = restored.observe(obs(6, 6, &frame));
        assert!(matches!(result, ObserveResult::Recorded { .. }));
        assert_eq!(restored.sequence(), before + 1);
        let view = restored.read_mirror();
        assert!(view
            .records
            .iter()
            .all(|rec| rec.sequence > before || rec.sequence <= 2));
        assert_eq!(view.loss_intervals[0], LossInterval::new(3, 5));
    }
    #[test]
    fn legacy_cursor_only_snapshot_still_restores() {
        let mut r = Recorder::new(4, 100).unwrap();
        r.restore_cursor_v1(
            "fiberslice-capture-v1 sequence=42 observed=9 matched=8 sampled=7 \
             dropped_capacity=3 dropped_oversize=1 bytes=1234\n",
        )
        .unwrap();
        assert_eq!(r.sequence(), 42);
        assert_eq!(r.stats().dropped_capacity, 3);
        assert_eq!(r.stats().dropped_oversize, 1);
        assert!(r.loss_intervals().is_empty());
        // The next assigned sequence is 43: no reuse/regression.
        r.replace_rules(vec![rule(1, 1, PointFilter::Both)])
            .unwrap();
        let result = r.observe(obs(1, 1, &[0u8; 60]));
        assert_eq!(
            result,
            ObserveResult::Recorded {
                sequences: vec![43]
            }
        );
    }
    #[test]
    fn normalize_intervals_merges_adjacent_and_overlapping() {
        let merged = normalize_intervals(vec![
            LossInterval::new(9, 10),
            LossInterval::new(1, 2),
            LossInterval::new(2, 4),
            LossInterval::new(7, 8),
            LossInterval::new(5, 6),
        ]);
        // Overlapping and directly-adjacent runs collapse into one continuous
        // interval; the gap at sequence... all supplied runs chain 1..=10.
        assert_eq!(merged, vec![LossInterval::new(1, 10),]);
        let disjoint = normalize_intervals(vec![
            LossInterval::new(9, 10),
            LossInterval::new(1, 2),
            LossInterval::new(5, 6),
        ]);
        assert_eq!(
            disjoint,
            vec![
                LossInterval::new(1, 2),
                LossInterval::new(5, 6),
                LossInterval::new(9, 10),
            ]
        );
    }
}
