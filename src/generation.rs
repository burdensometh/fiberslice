//! Atomic configuration generations for groups of port modes.
//!
//! A set of access/trunk port changes is staged as one
//! [`ConfigGenerationBatch`] (or through a [`GenerationPreparation`] held by a
//! [`crate::Bridge`]). While a generation is preparing, forwarding keeps using
//! the complete active generation. [`crate::Bridge::commit_port_generation`]
//! swaps in the candidate table in a single assignment, so the first frame
//! after commit classifies and encodes against the new generation everywhere.
//!
//! Plans that were already issued against the superseded generation and have
//! not been materialized are explicitly invalidated by the commit and reported
//! in [`GenerationCommitReceipt::invalidated_decisions`].

use crate::codec::VlanId;
use crate::ports::{PortConfig, PortError, PortId, PortMutation, PortTable};
use std::error::Error;
use std::fmt::{Display, Formatter};

/// A monotonically increasing configuration generation identifier.
///
/// A configuration generation is exactly one committed [`PortTable`]
/// generation: a whole group of port mutations advances it once.
pub type GenerationId = u64;

/// The status interface for grouped configuration updates.
///
/// `active_generation` is the generation currently serving traffic (the complete
/// old generation before commit, the complete new generation afterwards).
/// `preparing_generation` is `Some(id)` while a group is staged but not yet
/// committed, and `None` when no preparation is open.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GenerationStatus {
    /// Generation currently in effect (生效代).
    pub active_generation: GenerationId,
    /// Generation being prepared (准备代); `None` when idle.
    pub preparing_generation: Option<GenerationId>,
}

impl GenerationStatus {
    pub fn new(
        active_generation: GenerationId,
        preparing_generation: Option<GenerationId>,
    ) -> Self {
        Self {
            active_generation,
            preparing_generation,
        }
    }

    /// Whether a grouped generation is currently being prepared.
    pub fn is_preparing(&self) -> bool {
        self.preparing_generation.is_some()
    }

    /// The active (effective) generation id.
    pub fn active(&self) -> GenerationId {
        self.active_generation
    }

    /// The preparing generation id, if any.
    pub fn preparing(&self) -> Option<GenerationId> {
        self.preparing_generation
    }
}

impl Display for GenerationStatus {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "generation active={} preparing={}",
            self.active_generation,
            match self.preparing_generation {
                Some(id) => id.to_string(),
                None => "-".into(),
            }
        )
    }
}

/// An ordered, reusable group of port mutations that must activate together.
///
/// The batch itself is inert: it can be built anywhere, inspected, and then
/// committed against a [`PortTable`] (or through [`crate::Bridge`]). Applying
/// it advances the table generation exactly once.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ConfigGenerationBatch {
    label: Option<String>,
    mutations: Vec<PortMutation>,
}

/// Shorthand alias for a port configuration generation batch.
pub type PortGenerationBatch = ConfigGenerationBatch;
/// Short alias for a configuration generation batch.
pub type GenerationBatch = ConfigGenerationBatch;
/// Short alias for a configuration batch.
pub type ConfigBatch = ConfigGenerationBatch;
/// A grouped set of port modes that activates as one generation.
pub type PortGeneration = ConfigGenerationBatch;
/// Alias spelling for the configuration generation batch.
pub type ConfigurationGeneration = ConfigGenerationBatch;
/// Short alias for a configuration generation batch.
pub type ConfigGeneration = ConfigGenerationBatch;
/// Alias for the generation status interface.
pub type PortGenerationStatus = GenerationStatus;
/// Alias for the generation status interface.
pub type ConfigGenerationStatus = GenerationStatus;

impl ConfigGenerationBatch {
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach a human-readable label carried into commit receipts/logs.
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    /// Add a full port configuration (upsert) to the group.
    pub fn put(mut self, config: PortConfig) -> Self {
        self.mutations.push(PortMutation::Put(config));
        self
    }

    /// Add a full port configuration (upsert) to the group.
    pub fn add(self, config: PortConfig) -> Self {
        self.put(config)
    }

    /// Add a full port configuration (upsert) to the group.
    pub fn stage(self, config: PortConfig) -> Self {
        self.put(config)
    }

    /// Append a mutation in place.
    pub fn push(&mut self, mutation: PortMutation) {
        self.mutations.push(mutation);
    }

    /// Add a guarded port removal to the group.
    pub fn delete(mut self, id: PortId, expected_revision: u64) -> Self {
        self.mutations.push(PortMutation::Delete {
            id,
            expected_revision,
        });
        self
    }

    /// Add a guarded port removal to the group.
    pub fn remove(self, id: PortId, expected_revision: u64) -> Self {
        self.delete(id, expected_revision)
    }

    pub fn len(&self) -> usize {
        self.mutations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.mutations.is_empty()
    }

    pub fn mutations(&self) -> &[PortMutation] {
        &self.mutations
    }

    /// Consume the batch and return its mutations.
    pub fn into_mutations(self) -> Vec<PortMutation> {
        self.mutations
    }

    /// All port ids touched by this group, sorted and de-duplicated.
    pub fn port_ids(&self) -> Vec<PortId> {
        let mut ids: Vec<PortId> = self.mutations.iter().map(PortMutation::port_id).collect();
        ids.sort();
        ids.dedup();
        ids
    }

    /// Validate and apply the whole group to a clone of `current`, advancing
    /// the generation once. The active table is not modified.
    pub fn apply_to(&self, current: &PortTable) -> Result<PortTable, GenerationError> {
        if self.mutations.is_empty() {
            return Err(GenerationError::EmptyBatch);
        }
        let mut candidate = current.clone();
        candidate
            .apply_mutations(&self.mutations)
            .map_err(GenerationError::Port)?;
        Ok(candidate)
    }
}

/// A live preparation: a private candidate table plus the staged mutations.
///
/// Created by [`crate::Bridge::begin_port_generation`] (or
/// [`crate::Bridge::open_generation_transaction`]); staging validates each
/// mutation against the candidate immediately. The candidate's generation is
/// reserved as [`Self::target_generation`], i.e. exactly one above the active
/// generation at open time.
#[derive(Clone, Debug)]
pub struct GenerationPreparation {
    target_generation: GenerationId,
    candidate: PortTable,
    mutations: Vec<PortMutation>,
}

/// Alias for the stateful generation transaction.
pub type PortGenerationTransaction = GenerationPreparation;
/// Short alias for the generation transaction.
pub type GenerationTx = GenerationPreparation;

impl GenerationPreparation {
    /// Open a preparation against the active table, reserving the next
    /// generation id.
    pub fn open(active: &PortTable) -> Self {
        let target_generation = active.generation().saturating_add(1);
        let mut candidate = active.clone();
        candidate.set_generation(target_generation);
        Self {
            target_generation,
            candidate,
            mutations: Vec::new(),
        }
    }

    /// Reconstruct a preparation from an already-built candidate and mutations
    /// (used by one-shot batch commits).
    pub fn from_parts(candidate: PortTable, mutations: Vec<PortMutation>) -> Self {
        let target_generation = candidate.generation();
        Self {
            target_generation,
            candidate,
            mutations,
        }
    }

    /// The preparing generation id (准备代).
    pub fn target_generation(&self) -> GenerationId {
        self.target_generation
    }

    /// The private candidate table that will become active on commit.
    pub fn candidate(&self) -> &PortTable {
        &self.candidate
    }

    /// Mutations staged so far.
    pub fn mutations(&self) -> &[PortMutation] {
        &self.mutations
    }

    pub fn len(&self) -> usize {
        self.mutations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.mutations.is_empty()
    }

    /// Stage a full port configuration, validating it against the candidate.
    pub fn stage_put(&mut self, config: PortConfig) -> Result<(), GenerationError> {
        self.candidate
            .apply_one(config.clone())
            .map_err(GenerationError::Port)?;
        self.mutations.push(PortMutation::Put(config));
        Ok(())
    }

    /// Stage a guarded port removal, validating it against the candidate.
    pub fn stage_delete(
        &mut self,
        id: PortId,
        expected_revision: u64,
    ) -> Result<(), GenerationError> {
        self.candidate
            .remove_one(id, expected_revision)
            .map_err(GenerationError::Port)?;
        self.mutations.push(PortMutation::Delete {
            id,
            expected_revision,
        });
        Ok(())
    }

    /// Stage any mutation.
    pub fn stage(&mut self, mutation: PortMutation) -> Result<(), GenerationError> {
        match mutation {
            PortMutation::Put(config) => self.stage_put(config),
            PortMutation::Delete {
                id,
                expected_revision,
            } => self.stage_delete(id, expected_revision),
        }
    }

    /// Alias for [`Self::stage_put`].
    pub fn add(&mut self, config: PortConfig) -> Result<(), GenerationError> {
        self.stage_put(config)
    }

    /// Stage an access port mode, advancing the revision past the candidate's
    /// current revision when the constructor default is not newer.
    pub fn add_access(
        &mut self,
        id: PortId,
        name: impl Into<String>,
        vlan: VlanId,
    ) -> Result<(), GenerationError> {
        let mut config = PortConfig::access(id, name, vlan);
        self.fresh_revision(&mut config);
        self.stage_put(config)
    }

    /// Stage a trunk port mode, advancing the revision past the candidate's
    /// current revision when the constructor default is not newer.
    pub fn add_trunk(
        &mut self,
        id: PortId,
        name: impl Into<String>,
        allowed: impl IntoIterator<Item = VlanId>,
        native: Option<VlanId>,
    ) -> Result<(), GenerationError> {
        let mut config =
            PortConfig::trunk(id, name, allowed, native).map_err(GenerationError::Port)?;
        self.fresh_revision(&mut config);
        self.stage_put(config)
    }

    fn fresh_revision(&self, config: &mut PortConfig) {
        if let Some(current) = self.candidate.get(config.id) {
            if config.revision <= current.revision {
                config.revision = current.revision.saturating_add(1);
            }
        }
    }

    /// Consume the preparation into `(candidate table, mutations)`.
    pub fn into_parts(self) -> (PortTable, Vec<PortMutation>) {
        (self.candidate, self.mutations)
    }

    /// Status view while this preparation is open.
    pub fn status_against(&self, active_generation: GenerationId) -> GenerationStatus {
        GenerationStatus::new(active_generation, Some(self.target_generation))
    }
}

/// Outcome of committing a grouped configuration generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenerationCommitReceipt {
    /// The generation that is now active (the group's single generation).
    pub generation: GenerationId,
    /// The active generation before the commit (the complete old generation).
    pub previous_generation: GenerationId,
    /// Status after the commit: active set to `generation`, no preparation.
    pub status: GenerationStatus,
    /// The mutations that formed the committed group.
    pub mutations: Vec<PortMutation>,
    /// Port ids touched by the group, sorted and de-duplicated.
    pub changed_ports: Vec<PortId>,
    /// Every decision issued against the previous generation (including plans
    /// already materialized into receipts the caller may still hold).
    pub superseded_decisions: Vec<u64>,
    /// Decision ids of old-generation plans that were explicitly invalidated
    /// because they had not been materialized/sent.
    pub invalidated_decisions: Vec<u64>,
    /// Number of explicitly invalidated outstanding plans.
    pub invalidated_plans: usize,
}

impl GenerationCommitReceipt {
    /// The decision ids explicitly invalidated by this commit.
    pub fn invalidated_plan_ids(&self) -> &[u64] {
        &self.invalidated_decisions
    }

    /// Alias for [`Self::invalidated_plan_ids`].
    pub fn invalidated(&self) -> &[u64] {
        &self.invalidated_decisions
    }

    /// Whether the commit invalidated at least one outstanding plan.
    pub fn had_invalidated_plans(&self) -> bool {
        !self.invalidated_decisions.is_empty()
    }
}

/// Errors specific to grouped configuration generations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GenerationError {
    /// No preparation is open, so there is nothing to commit or abort.
    NoPreparation,
    /// A preparation is already open (or a transaction object is pending).
    PreparationInProgress,
    /// A batch contained no mutations.
    EmptyBatch,
    /// A staged configuration failed port-table validation.
    Port(PortError),
    /// A retained plan was rejected because its generation was invalidated.
    PlanInvalidated {
        decision_id: u64,
        planned_generation: GenerationId,
        committed_generation: GenerationId,
    },
}

impl Display for GenerationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoPreparation => write!(f, "no port generation preparation is open"),
            Self::PreparationInProgress => {
                write!(f, "a port generation preparation is already in progress")
            }
            Self::EmptyBatch => write!(f, "configuration generation batch is empty"),
            Self::Port(error) => error.fmt(f),
            Self::PlanInvalidated {
                decision_id,
                planned_generation,
                committed_generation,
            } => write!(
                f,
                "plan {decision_id} bound to generation {planned_generation} was invalidated by commit to generation {committed_generation}"
            ),
        }
    }
}

impl Error for GenerationError {}

impl From<PortError> for GenerationError {
    fn from(error: PortError) -> Self {
        Self::Port(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::VlanId;
    use crate::ports::PortMode;

    fn vlan(value: u16) -> VlanId {
        VlanId::new(value).unwrap()
    }
    fn port(value: u16) -> PortId {
        PortId::new(value).unwrap()
    }

    fn old_table() -> PortTable {
        let mut table = PortTable::new();
        table
            .apply(PortConfig::access(port(1), "a", vlan(10)))
            .unwrap();
        table
            .apply(PortConfig::access(port(2), "b", vlan(10)))
            .unwrap();
        table
            .apply(PortConfig::trunk(port(3), "t", [vlan(10), vlan(20)], None).unwrap())
            .unwrap();
        table
    }

    #[test]
    fn batch_advances_generation_once_for_whole_group() {
        let active = old_table();
        assert_eq!(active.generation(), 3);
        let mut a = PortConfig::access(port(1), "a", vlan(20));
        a.revision = 2;
        let mut b = PortConfig::access(port(2), "b", vlan(20));
        b.revision = 2;
        let mut t = PortConfig::trunk(port(3), "t", [vlan(20)], Some(vlan(20))).unwrap();
        t.revision = 2;
        let batch = ConfigGenerationBatch::new().put(a).put(b).put(t);
        let candidate = batch.apply_to(&active).unwrap();
        assert_eq!(candidate.generation(), 4);
        // The active table is untouched.
        assert_eq!(active.generation(), 3);
        assert_eq!(
            active.by_name("a").unwrap().mode,
            PortMode::access(vlan(10))
        );
        // The candidate carries the complete new group uniformly.
        assert_eq!(
            candidate.by_name("a").unwrap().mode,
            PortMode::access(vlan(20))
        );
        assert_eq!(
            candidate.by_name("t").unwrap().mode,
            PortMode::trunk([vlan(20)], Some(vlan(20))).unwrap()
        );
    }

    #[test]
    fn preparation_reserves_target_and_stages_eagerly() {
        let active = old_table();
        let mut prep = GenerationPreparation::open(&active);
        assert_eq!(prep.target_generation(), 4);
        assert_eq!(
            prep.status_against(active.generation()),
            GenerationStatus::new(3, Some(4))
        );
        let mut a = PortConfig::access(port(1), "a", vlan(20));
        a.revision = 2;
        prep.stage_put(a).unwrap();
        assert_eq!(prep.candidate().generation(), 4);
        // Stale revision is rejected at staging time and candidate stays valid.
        let stale = PortConfig::access(port(2), "b", vlan(30));
        assert!(matches!(
            prep.stage_put(stale),
            Err(GenerationError::Port(PortError::StaleRevision { .. }))
        ));
        assert_eq!(prep.mutations().len(), 1);
    }

    #[test]
    fn empty_batch_is_rejected() {
        let table = old_table();
        let batch = ConfigGenerationBatch::new();
        assert!(matches!(
            batch.apply_to(&table),
            Err(GenerationError::EmptyBatch)
        ));
    }

    #[test]
    fn status_display_reports_both_generations() {
        let status = GenerationStatus::new(7, Some(8));
        assert_eq!(status.to_string(), "generation active=7 preparing=8");
        let idle = GenerationStatus::new(7, None);
        assert_eq!(idle.to_string(), "generation active=7 preparing=-");
        assert_eq!(idle.active(), 7);
        assert_eq!(idle.preparing(), None);
        assert!(!idle.is_preparing());
    }
}
