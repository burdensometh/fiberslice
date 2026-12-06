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
use crate::generation::{
    ConfigGenerationBatch, GenerationCommitReceipt, GenerationError, GenerationPreparation,
    GenerationStatus,
};
use crate::ports::{PortConfig, PortError, PortId, PortMode, PortMutation, PortTable};
use crate::topology::{
    PortRole, PortState, Topology, TopologyError, TopologyEvent, TopologyReceipt,
};
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};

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

/// A plan generated against a configuration generation but not yet
/// materialized/sent.
///
/// Obtain one with [`Bridge::plan_forward`], then either send it with
/// [`Bridge::send_prepared`] or let a generation commit explicitly invalidate
/// it. The raw ingress bytes are borrowed for the lifetime of the pending
/// forward so capture observations can record the exact wire bytes.
pub struct PendingForward<'a> {
    pub ingress: PortId,
    pub bytes: &'a [u8],
    pub ingress_tagged: bool,
    pub classified: crate::ports::ClassifiedFrame,
    pub learn: LearnReceipt,
    pub plan: ForwardPlan,
}

impl<'a> PendingForward<'a> {
    /// The decision identifier of the retained plan.
    pub fn decision_id(&self) -> u64 {
        self.plan.decision_id
    }

    /// The port-table generation the retained plan was bound to.
    pub fn generation(&self) -> u64 {
        self.plan.port_generation
    }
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
    generation_tx: Option<GenerationPreparation>,
    last_generation_commit: Option<GenerationCommitReceipt>,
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
            generation_tx: None,
            last_generation_commit: None,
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
    /// The planning authority, including the explicit plan-invalidation ledger.
    pub fn planner(&self) -> &Planner {
        &self.planner
    }
    /// The current active port-table (configuration) generation.
    pub fn generation(&self) -> u64 {
        self.ports.generation()
    }
    /// The preparing generation id while a grouped update is staged, else `None`.
    pub fn preparing_generation(&self) -> Option<u64> {
        self.generation_tx
            .as_ref()
            .map(GenerationPreparation::target_generation)
    }
    /// Decisions explicitly invalidated by configuration-generation commits.
    pub fn invalidated_plan_decisions(&self) -> Vec<u64> {
        self.planner.invalidated_decisions()
    }
    /// Alias for [`Bridge::invalidated_plan_decisions`].
    pub fn invalidated_plans(&self) -> Vec<u64> {
        self.planner.invalidated_decisions()
    }
    /// Decision ids bound to the generation superseded by the last commit.
    pub fn superseded_plan_decisions(&self) -> Vec<u64> {
        self.last_generation_commit
            .as_ref()
            .map(|receipt| receipt.superseded_decisions.clone())
            .unwrap_or_default()
    }
    /// The receipt of the most recent configuration-generation commit.
    pub fn last_generation_commit(&self) -> Option<&GenerationCommitReceipt> {
        self.last_generation_commit.as_ref()
    }
    /// Whether a decision is still valid (not explicitly invalidated).
    pub fn is_plan_valid(&self, decision_id: u64) -> bool {
        !self.planner.is_plan_invalidated(decision_id)
    }
    /// Low-level materialization of a retained plan, with generation and
    /// explicit-invalidation checks.
    pub fn materialize_plan(
        &mut self,
        plan: &ForwardPlan,
        classified: &crate::ports::ClassifiedFrame,
    ) -> Result<MaterializedPlan, BridgeError> {
        self.planner
            .materialize(
                plan,
                classified,
                &self.ports,
                &self.topology,
                &self.fdb,
                self.config.pad_to_minimum,
            )
            .map_err(BridgeError::Forward)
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
        let (classified, ingress_tagged, learn) = self.classify_learn(ingress, bytes)?;
        let plan = self.make_plan(&classified)?;
        self.complete_receipt(ingress, bytes, ingress_tagged, classified, learn, plan)
    }

    /// First half of [`Bridge::process`]: advance the tick, decode, classify
    /// against the active generation and learn the source MAC.
    fn classify_learn(
        &mut self,
        ingress: PortId,
        bytes: &[u8],
    ) -> Result<(crate::ports::ClassifiedFrame, bool, LearnReceipt), BridgeError> {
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
        Ok((classified, ingress_tagged, learn))
    }

    /// Plan the egress set against the current authorities.
    fn make_plan(
        &mut self,
        classified: &crate::ports::ClassifiedFrame,
    ) -> Result<ForwardPlan, BridgeError> {
        self.planner
            .plan(
                classified,
                &self.ports,
                &self.fdb,
                &self.topology,
                self.tick,
            )
            .map_err(BridgeError::Forward)
    }

    /// Second half of [`Bridge::process`]: capture the ingress bytes,
    /// materialize every egress wire image, observe egress captures and build
    /// the receipt.
    fn complete_receipt(
        &mut self,
        ingress: PortId,
        bytes: &[u8],
        ingress_tagged: bool,
        classified: crate::ports::ClassifiedFrame,
        learn: LearnReceipt,
        plan: ForwardPlan,
    ) -> Result<ForwardReceipt, BridgeError> {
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

    /// Generate a forwarding plan under the current active generation without
    /// materializing or sending it. The returned [`PendingForward`] retains the
    /// plan; a later generation commit explicitly invalidates it, and
    /// [`Bridge::send_prepared`] rejects an invalidated plan.
    pub fn plan_forward<'a>(
        &mut self,
        ingress: PortId,
        bytes: &'a [u8],
    ) -> Result<PendingForward<'a>, BridgeError> {
        let (classified, ingress_tagged, learn) = self.classify_learn(ingress, bytes)?;
        let plan = self.make_plan(&classified)?;
        Ok(PendingForward {
            ingress,
            bytes,
            ingress_tagged,
            classified,
            learn,
            plan,
        })
    }

    /// Alias for [`Bridge::plan_forward`].
    pub fn plan_frame<'a>(
        &mut self,
        ingress: PortId,
        bytes: &'a [u8],
    ) -> Result<PendingForward<'a>, BridgeError> {
        self.plan_forward(ingress, bytes)
    }

    /// Alias for [`Bridge::plan_forward`].
    pub fn prepare_frame<'a>(
        &mut self,
        ingress: PortId,
        bytes: &'a [u8],
    ) -> Result<PendingForward<'a>, BridgeError> {
        self.plan_forward(ingress, bytes)
    }

    /// Materialize and deliver a previously generated pending plan.
    ///
    /// Fails with [`BridgeError::PlanInvalidated`] when a configuration commit
    /// superseded the plan's generation before it was sent.
    pub fn send_prepared(
        &mut self,
        pending: PendingForward<'_>,
    ) -> Result<ForwardReceipt, BridgeError> {
        if self.planner.is_plan_invalidated(pending.plan.decision_id) {
            let committed = self
                .planner
                .invalidated_by_generation(pending.plan.decision_id)
                .unwrap_or(0);
            return Err(BridgeError::PlanInvalidated {
                decision_id: pending.plan.decision_id,
                planned_generation: pending.plan.port_generation,
                committed_generation: committed,
            });
        }
        self.complete_receipt(
            pending.ingress,
            pending.bytes,
            pending.ingress_tagged,
            pending.classified,
            pending.learn,
            pending.plan,
        )
    }

    /// Alias for [`Bridge::send_prepared`].
    pub fn send_pending(
        &mut self,
        pending: PendingForward<'_>,
    ) -> Result<ForwardReceipt, BridgeError> {
        self.send_prepared(pending)
    }

    /// Alias for [`Bridge::send_prepared`].
    pub fn submit_prepared(
        &mut self,
        pending: PendingForward<'_>,
    ) -> Result<ForwardReceipt, BridgeError> {
        self.send_prepared(pending)
    }

    // ------------------------------------------------------------------
    // Atomic configuration generations (grouped access/trunk activation)
    // ------------------------------------------------------------------

    /// Status interface: reports the active (effective) generation and the
    /// generation currently being prepared, if any.
    pub fn generation_status(&self) -> GenerationStatus {
        match &self.generation_tx {
            Some(tx) => {
                GenerationStatus::new(self.ports.generation(), Some(tx.target_generation()))
            }
            None => GenerationStatus::new(self.ports.generation(), None),
        }
    }

    /// Alias for [`Bridge::generation_status`].
    pub fn config_generation_status(&self) -> GenerationStatus {
        self.generation_status()
    }

    /// Alias for [`Bridge::generation_status`].
    pub fn port_generation_status(&self) -> GenerationStatus {
        self.generation_status()
    }

    /// Alias for [`Bridge::generation_status`].
    pub fn generation_state(&self) -> GenerationStatus {
        self.generation_status()
    }

    /// Alias for [`Bridge::generation_status`].
    pub fn generation_info(&self) -> GenerationStatus {
        self.generation_status()
    }

    /// Alias for [`Bridge::generation_status`].
    pub fn generation_overview(&self) -> GenerationStatus {
        self.generation_status()
    }

    /// Alias for [`Bridge::generation_status`].
    pub fn config_status(&self) -> GenerationStatus {
        self.generation_status()
    }

    /// Alias for [`Bridge::generation_status`].
    pub fn status(&self) -> GenerationStatus {
        self.generation_status()
    }

    /// Open a grouped configuration generation and reserve its preparing
    /// generation id (`active + 1`). Idempotent: an already open preparation
    /// returns its existing target.
    pub fn begin_port_generation(&mut self) -> Result<u64, BridgeError> {
        if let Some(tx) = &self.generation_tx {
            return Ok(tx.target_generation());
        }
        let tx = GenerationPreparation::open(&self.ports);
        let target = tx.target_generation();
        self.generation_tx = Some(tx);
        Ok(target)
    }

    /// Alias for [`Bridge::begin_port_generation`].
    pub fn begin_config_generation(&mut self) -> Result<u64, BridgeError> {
        self.begin_port_generation()
    }

    /// Alias for [`Bridge::begin_port_generation`].
    pub fn prepare_port_generation(&mut self) -> Result<u64, BridgeError> {
        self.begin_port_generation()
    }

    /// Alias for [`Bridge::begin_port_generation`].
    pub fn prepare_config_generation(&mut self) -> Result<u64, BridgeError> {
        self.begin_port_generation()
    }

    /// Alias for [`Bridge::begin_port_generation`].
    pub fn begin_generation(&mut self) -> Result<u64, BridgeError> {
        self.begin_port_generation()
    }

    /// Alias for [`Bridge::begin_port_generation`].
    pub fn prepare_generation(&mut self) -> Result<u64, BridgeError> {
        self.begin_port_generation()
    }

    /// Alias for [`Bridge::begin_port_generation`].
    pub fn start_generation(&mut self) -> Result<u64, BridgeError> {
        self.begin_port_generation()
    }

    /// Open a standalone transaction object backed by a private candidate
    /// table. The Bridge's stateful preparation slot must be idle.
    pub fn open_generation_transaction(&mut self) -> Result<GenerationPreparation, BridgeError> {
        if self.generation_tx.is_some() {
            return Err(BridgeError::Generation(
                GenerationError::PreparationInProgress,
            ));
        }
        Ok(GenerationPreparation::open(&self.ports))
    }

    /// Alias for [`Bridge::open_generation_transaction`]: a builder-style
    /// preparation whose `add_access`/`add_trunk`/`stage_put` methods stage the
    /// group and which is committed with [`Bridge::commit_transaction`].
    pub fn generation_builder(&mut self) -> Result<GenerationPreparation, BridgeError> {
        self.open_generation_transaction()
    }

    /// Alias for [`Bridge::open_generation_transaction`].
    pub fn prepare_transaction(&mut self) -> Result<GenerationPreparation, BridgeError> {
        self.open_generation_transaction()
    }

    /// Consume and return the explicit plan-invalidation ledger.
    pub fn drain_invalidated_plans(&mut self) -> Vec<u64> {
        self.planner.drain_invalidated()
    }

    /// Ensure a stateful preparation exists (staging may start without an
    /// explicit begin).
    fn ensure_generation_tx(&mut self) -> &mut GenerationPreparation {
        if self.generation_tx.is_none() {
            self.generation_tx = Some(GenerationPreparation::open(&self.ports));
        }
        self.generation_tx.as_mut().expect("generation tx")
    }

    /// Stage a complete port configuration into the open generation.
    ///
    /// The active table is not modified; validation and revision checks run
    /// against the candidate so a bad group fails before commit. Port
    /// validation errors are surfaced as [`BridgeError::Port`], matching
    /// [`Bridge::apply_port`].
    pub fn stage_port_config(&mut self, config: PortConfig) -> Result<(), BridgeError> {
        let tx = self.ensure_generation_tx();
        match tx.stage_put(config) {
            Ok(()) => Ok(()),
            Err(GenerationError::Port(error)) => Err(BridgeError::Port(error)),
            Err(error) => Err(BridgeError::Generation(error)),
        }
    }

    /// Alias for [`Bridge::stage_port_config`].
    pub fn stage_port(&mut self, config: PortConfig) -> Result<(), BridgeError> {
        self.stage_port_config(config)
    }

    /// Alias for [`Bridge::stage_port_config`].
    pub fn stage_config(&mut self, config: PortConfig) -> Result<(), BridgeError> {
        self.stage_port_config(config)
    }

    /// Alias for [`Bridge::stage_port_config`].
    pub fn add_port_config(&mut self, config: PortConfig) -> Result<(), BridgeError> {
        self.stage_port_config(config)
    }

    /// Stage an access port mode. The port revision is advanced automatically
    /// from the candidate's current revision so a mode change is accepted under
    /// the optimistic revision contract.
    pub fn stage_access(
        &mut self,
        id: PortId,
        name: impl Into<String>,
        vlan: VlanId,
    ) -> Result<(), BridgeError> {
        let mut config = PortConfig::access(id, name, vlan);
        self.bump_staged_revision(&mut config);
        self.stage_port_config(config)
    }

    /// Alias for [`Bridge::stage_access`].
    pub fn prepare_access(
        &mut self,
        id: PortId,
        name: impl Into<String>,
        vlan: VlanId,
    ) -> Result<(), BridgeError> {
        self.stage_access(id, name, vlan)
    }

    /// Alias for [`Bridge::stage_access`].
    pub fn stage_access_port(
        &mut self,
        id: PortId,
        name: impl Into<String>,
        vlan: VlanId,
    ) -> Result<(), BridgeError> {
        self.stage_access(id, name, vlan)
    }

    /// Stage a trunk port mode. The port revision is advanced automatically
    /// from the candidate's current revision.
    pub fn stage_trunk(
        &mut self,
        id: PortId,
        name: impl Into<String>,
        allowed: impl IntoIterator<Item = VlanId>,
        native: Option<VlanId>,
    ) -> Result<(), BridgeError> {
        let mut config = PortConfig::trunk(id, name, allowed, native).map_err(BridgeError::Port)?;
        self.bump_staged_revision(&mut config);
        self.stage_port_config(config)
    }

    /// Alias for [`Bridge::stage_trunk`].
    pub fn prepare_trunk(
        &mut self,
        id: PortId,
        name: impl Into<String>,
        allowed: impl IntoIterator<Item = VlanId>,
        native: Option<VlanId>,
    ) -> Result<(), BridgeError> {
        self.stage_trunk(id, name, allowed, native)
    }

    /// Alias for [`Bridge::stage_trunk`].
    pub fn stage_trunk_port(
        &mut self,
        id: PortId,
        name: impl Into<String>,
        allowed: impl IntoIterator<Item = VlanId>,
        native: Option<VlanId>,
    ) -> Result<(), BridgeError> {
        self.stage_trunk(id, name, allowed, native)
    }

    /// Stage a guarded port removal using an explicit expected revision.
    pub fn stage_remove(&mut self, id: PortId, expected_revision: u64) -> Result<(), BridgeError> {
        let tx = self.ensure_generation_tx();
        match tx.stage_delete(id, expected_revision) {
            Ok(()) => Ok(()),
            Err(GenerationError::Port(error)) => Err(BridgeError::Port(error)),
            Err(error) => Err(BridgeError::Generation(error)),
        }
    }

    /// Stage removal of a port, taking the expected revision from the
    /// candidate's current configuration.
    pub fn stage_remove_port(&mut self, id: PortId) -> Result<(), BridgeError> {
        let revision = {
            let tx = self.ensure_generation_tx();
            tx.candidate()
                .get(id)
                .map(|port| port.revision)
                .ok_or(BridgeError::Port(PortError::UnknownPort(id)))?
        };
        self.stage_remove(id, revision)
    }

    /// Advance a convenience-built config's revision past the candidate's
    /// current revision for the same port, creating the preparation if needed.
    fn bump_staged_revision(&mut self, config: &mut PortConfig) {
        let tx = self.ensure_generation_tx();
        if let Some(current) = tx.candidate().get(config.id) {
            if config.revision <= current.revision {
                config.revision = current.revision.saturating_add(1);
            }
        }
    }

    /// Commit the open stateful generation: atomically swap the candidate
    /// table into effect, run the port/FDB/topology side effects of the group
    /// and explicitly invalidate outstanding plans bound to the old generation.
    pub fn commit_port_generation(&mut self) -> Result<GenerationCommitReceipt, BridgeError> {
        let tx = self
            .generation_tx
            .take()
            .ok_or(BridgeError::Generation(GenerationError::NoPreparation))?;
        self.commit_preparation(tx)
    }

    /// Alias for [`Bridge::commit_port_generation`].
    pub fn commit_config_generation(&mut self) -> Result<GenerationCommitReceipt, BridgeError> {
        self.commit_port_generation()
    }

    /// Alias for [`Bridge::commit_port_generation`].
    pub fn commit_generation(&mut self) -> Result<GenerationCommitReceipt, BridgeError> {
        self.commit_port_generation()
    }

    /// Alias for [`Bridge::commit_port_generation`].
    pub fn commit(&mut self) -> Result<GenerationCommitReceipt, BridgeError> {
        self.commit_port_generation()
    }

    /// Commit a standalone transaction object produced by
    /// [`Bridge::open_generation_transaction`].
    pub fn commit_preparation(
        &mut self,
        preparation: GenerationPreparation,
    ) -> Result<GenerationCommitReceipt, BridgeError> {
        let previous_generation = self.ports.generation();
        let (candidate, mutations) = preparation.into_parts();
        let new_generation = candidate.generation();

        // The single atomic switch: every subsequent classification, plan and
        // encoding observes the complete new generation.
        let previous_table = std::mem::replace(&mut self.ports, candidate);

        let mut changed_ports = Vec::new();
        for mutation in &mutations {
            let id = mutation.port_id();
            changed_ports.push(id);
            match mutation {
                PortMutation::Put(config) => {
                    let mode_or_admin_changed = previous_table.get(id).is_none_or(|old| {
                        old.mode != config.mode || old.admin_up != config.admin_up
                    });
                    self.topology.ensure_forwarding(id);
                    if mode_or_admin_changed {
                        self.fdb.invalidate_port(id, true);
                    }
                }
                PortMutation::Delete { .. } => {
                    self.fdb.invalidate_port(id, false);
                    let epoch = self.topology.applied_epoch().saturating_add(1).max(1);
                    let _ = self.topology.apply(TopologyEvent {
                        port: id,
                        role: PortRole::Disabled,
                        state: PortState::Down,
                        epoch,
                        reason: "port-removed-by-generation".into(),
                    });
                }
            }
        }
        changed_ports.sort();
        changed_ports.dedup();

        // Every decision bound to the superseded generation is now stale.
        let superseded_decisions = self.planner.decisions_for_generation(previous_generation);
        // Explicitly invalidate plans generated under the old generation that
        // were never materialized/sent.
        let invalidated_decisions = self
            .planner
            .invalidate_generation(previous_generation, new_generation);

        let status = GenerationStatus::new(self.ports.generation(), None);
        let receipt = GenerationCommitReceipt {
            generation: new_generation,
            previous_generation,
            status,
            mutations,
            changed_ports,
            superseded_decisions,
            invalidated_plans: invalidated_decisions.len(),
            invalidated_decisions,
        };
        self.last_generation_commit = Some(receipt.clone());
        Ok(receipt)
    }

    /// Alias for [`Bridge::commit_preparation`].
    pub fn commit_transaction(
        &mut self,
        preparation: GenerationPreparation,
    ) -> Result<GenerationCommitReceipt, BridgeError> {
        self.commit_preparation(preparation)
    }

    /// Validate and commit a fully built batch in one call (no open
    /// preparation required).
    pub fn commit_generation_batch(
        &mut self,
        batch: ConfigGenerationBatch,
    ) -> Result<GenerationCommitReceipt, BridgeError> {
        if self.generation_tx.is_some() {
            return Err(BridgeError::Generation(
                GenerationError::PreparationInProgress,
            ));
        }
        let candidate = batch
            .apply_to(&self.ports)
            .map_err(BridgeError::Generation)?;
        let preparation = GenerationPreparation::from_parts(candidate, batch.into_mutations());
        self.commit_preparation(preparation)
    }

    /// Alias for [`Bridge::commit_generation_batch`].
    pub fn commit_batch(
        &mut self,
        batch: ConfigGenerationBatch,
    ) -> Result<GenerationCommitReceipt, BridgeError> {
        self.commit_generation_batch(batch)
    }

    /// Activate a complete group of port configurations as one generation.
    ///
    /// This is the one-call form of begin/stage/commit: revisions that are not
    /// strictly newer than the candidate are advanced automatically so the group
    /// can be supplied with the same constructors used by the scenario format.
    pub fn apply_configuration_group(
        &mut self,
        configs: Vec<PortConfig>,
    ) -> Result<GenerationCommitReceipt, BridgeError> {
        // A one-call group supersedes any half-staged stateful preparation.
        self.generation_tx = None;
        let mut preparation = GenerationPreparation::open(&self.ports);
        for mut config in configs {
            if let Some(current) = preparation.candidate().get(config.id) {
                if config.revision <= current.revision {
                    config.revision = current.revision.saturating_add(1);
                }
            }
            match preparation.stage_put(config) {
                Ok(()) => {}
                Err(GenerationError::Port(error)) => return Err(BridgeError::Port(error)),
                Err(error) => return Err(BridgeError::Generation(error)),
            }
        }
        self.commit_preparation(preparation)
    }

    /// Alias for [`Bridge::apply_configuration_group`].
    pub fn apply_port_group(
        &mut self,
        configs: Vec<PortConfig>,
    ) -> Result<GenerationCommitReceipt, BridgeError> {
        self.apply_configuration_group(configs)
    }

    /// Alias for [`Bridge::apply_configuration_group`].
    pub fn reconfigure_ports(
        &mut self,
        configs: Vec<PortConfig>,
    ) -> Result<GenerationCommitReceipt, BridgeError> {
        self.apply_configuration_group(configs)
    }

    /// Alias for [`Bridge::apply_configuration_group`].
    pub fn update_port_group(
        &mut self,
        configs: Vec<PortConfig>,
    ) -> Result<GenerationCommitReceipt, BridgeError> {
        self.apply_configuration_group(configs)
    }

    /// Alias for [`Bridge::apply_configuration_group`].
    pub fn apply_port_modes(
        &mut self,
        configs: Vec<PortConfig>,
    ) -> Result<GenerationCommitReceipt, BridgeError> {
        self.apply_configuration_group(configs)
    }

    /// Discard the open preparation without touching the active generation.
    pub fn abort_port_generation(&mut self) -> Result<(), BridgeError> {
        self.generation_tx
            .take()
            .ok_or(BridgeError::Generation(GenerationError::NoPreparation))?;
        Ok(())
    }

    /// Alias for [`Bridge::abort_port_generation`].
    pub fn abort_config_generation(&mut self) -> Result<(), BridgeError> {
        self.abort_port_generation()
    }

    /// Alias for [`Bridge::abort_port_generation`].
    pub fn abort_generation(&mut self) -> Result<(), BridgeError> {
        self.abort_port_generation()
    }

    /// Alias for [`Bridge::abort_port_generation`].
    pub fn cancel_generation(&mut self) -> Result<(), BridgeError> {
        self.abort_port_generation()
    }

    /// Alias for [`Bridge::abort_port_generation`].
    pub fn discard_generation(&mut self) -> Result<(), BridgeError> {
        self.abort_port_generation()
    }

    pub fn snapshot_v1(&self) -> String {
        let mut out = format!(
            "fiberslice-bridge-v1 tick={} decision={} pad={}\n",
            self.tick,
            self.planner.next_decision_id().saturating_sub(1),
            self.config.pad_to_minimum as u8
        );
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
        out.push_str("[fdb]\n");
        out.push_str(&self.fdb.snapshot_v1(self.tick));
        out.push_str("[topology]\n");
        out.push_str(&self.topology.snapshot_v1());
        out.push_str("[capture]\n");
        out.push_str(&self.capture.snapshot_cursor_v1());
        out.push_str("[end]\n");
        out
    }

    pub fn restore_v1(
        config: BridgeConfig,
        snapshot: &str,
        restored_now: u64,
        downtime: u64,
    ) -> Result<Self, BridgeError> {
        let sections = split_sections(snapshot)?;
        let header = sections
            .get("header")
            .ok_or_else(|| BridgeError::InvalidSnapshot("missing header".into()))?;
        let fields = parse_header(header.trim(), "fiberslice-bridge-v1")?;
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
        bridge.fdb =
            ForwardingDatabase::restore_v1(fdb, bridge.tick, downtime).map_err(BridgeError::Fdb)?;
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
    Generation(GenerationError),
    PlanInvalidated {
        decision_id: u64,
        planned_generation: u64,
        committed_generation: u64,
    },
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
            Self::InvalidSnapshot(m) => write!(f, "invalid bridge v1 snapshot: {m}"),
            Self::Scenario(m) => write!(f, "scenario failed: {m}"),
            Self::Io(m) => write!(f, "I/O failed: {m}"),
            Self::Generation(e) => e.fmt(f),
            Self::PlanInvalidated {
                decision_id,
                planned_generation,
                committed_generation,
            } => write!(
                f,
                "plan {decision_id} generated under generation {planned_generation} was invalidated by the commit to generation {committed_generation}; it must not be sent"
            ),
        }
    }
}
impl Error for BridgeError {}

impl From<GenerationError> for BridgeError {
    fn from(error: GenerationError) -> Self {
        Self::Generation(error)
    }
}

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

    fn broadcast_bytes() -> Vec<u8> {
        EthernetFrame::new(MacAddr::BROADCAST, mac(1), None, 0x800, vec![1])
            .unwrap()
            .encode(false)
            .unwrap()
    }

    #[test]
    fn generation_group_switches_atomically_and_invalidates_old_plan() {
        let mut b = bridge();
        let raw = broadcast_bytes();

        // Complete old generation: access VLAN 10 -> access p2 untagged, trunk p3 tagged 10.
        let old = b.process(p(1), &raw).unwrap();
        assert_eq!(
            old.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
            vec![p(2), p(3)]
        );
        assert_eq!(
            old.outputs
                .iter()
                .find(|o| o.port == p(3))
                .unwrap()
                .frame
                .tag
                .unwrap()
                .vid,
            10
        );
        assert_eq!(b.generation(), 3);

        // Prepare the group: status exposes preparing=4 alongside active=3.
        assert_eq!(b.begin_port_generation().unwrap(), 4);
        assert_eq!(b.generation_status(), GenerationStatus::new(3, Some(4)));
        b.stage_access(p(1), "a", v(20)).unwrap();
        b.stage_access(p(2), "b", v(20)).unwrap();

        // Mid-staging frame still sees the complete old rules (no mixed group).
        let mid = b.process(p(1), &raw).unwrap();
        assert_eq!(
            mid.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
            vec![p(2), p(3)]
        );
        assert_eq!(
            mid.outputs
                .iter()
                .find(|o| o.port == p(3))
                .unwrap()
                .frame
                .tag
                .unwrap()
                .vid,
            10
        );

        // A plan generated under gen 3 but not sent yet.
        let pending = b.plan_forward(p(1), &raw).unwrap();
        let pending_id = pending.decision_id();
        assert_eq!(pending.generation(), 3);
        assert!(b.is_plan_valid(pending_id));

        // Finish the group (trunk now native VLAN 20) and commit once.
        b.stage_trunk(p(3), "t", [v(20)], Some(v(20))).unwrap();
        let receipt = b.commit_port_generation().unwrap();
        assert_eq!(receipt.previous_generation, 3);
        assert_eq!(receipt.generation, 4);
        assert_eq!(receipt.status, GenerationStatus::new(4, None));
        assert_eq!(receipt.invalidated_decisions, vec![pending_id]);
        // The two earlier process() decisions (already materialized) plus the
        // pending one were all bound to generation 3.
        assert_eq!(receipt.superseded_decisions, vec![1, 2, pending_id]);
        assert_eq!(b.superseded_plan_decisions(), vec![1, 2, pending_id]);
        assert_eq!(b.generation_status(), GenerationStatus::new(4, None));
        assert_eq!(b.last_generation_commit().unwrap().generation, 4);
        assert!(!b.is_plan_valid(pending_id));

        // The old pending plan is explicitly rejected on send.
        assert!(matches!(
            b.send_prepared(pending),
            Err(BridgeError::PlanInvalidated { .. })
        ));

        // First frame after commit uses the new generation on every port:
        // p2 access VLAN20 untagged and p3 trunk native VLAN20 untagged.
        let first = b.process(p(1), &raw).unwrap();
        assert_eq!(first.plan.port_generation, 4);
        assert_eq!(
            first.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
            vec![p(2), p(3)]
        );
        for out in &first.outputs {
            assert_eq!(out.frame.tag, None, "port {} must be untagged", out.port);
        }
    }

    #[test]
    fn aborting_preparation_preserves_active_generation() {
        let mut b = bridge();
        let raw = broadcast_bytes();
        b.begin_generation().unwrap();
        b.stage_access(p(1), "a", v(99)).unwrap();
        assert_eq!(b.generation_status(), GenerationStatus::new(3, Some(4)));
        b.abort_generation().unwrap();
        assert_eq!(b.generation_status(), GenerationStatus::new(3, None));
        let r = b.process(p(1), &raw).unwrap();
        assert_eq!(
            r.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
            vec![p(2), p(3)]
        );
        assert_eq!(r.outputs[1].frame.tag.unwrap().vid, 10);
        assert!(matches!(
            b.commit_generation(),
            Err(BridgeError::Generation(
                crate::generation::GenerationError::NoPreparation
            ))
        ));
    }

    #[test]
    fn one_call_group_from_empty_advances_generation_once() {
        let mut b = Bridge::new(BridgeConfig::default()).unwrap();
        let receipt = b
            .apply_configuration_group(vec![
                PortConfig::access(p(1), "a", v(10)),
                PortConfig::access(p(2), "b", v(10)),
                PortConfig::trunk(p(3), "t", [v(10), v(20)], None).unwrap(),
            ])
            .unwrap();
        assert_eq!(receipt.generation, 1);
        assert_eq!(receipt.previous_generation, 0);
        assert_eq!(b.generation_status(), GenerationStatus::new(1, None));
        let r = b.process(p(1), &broadcast_bytes()).unwrap();
        assert_eq!(
            r.outputs.iter().map(|o| o.port).collect::<Vec<_>>(),
            vec![p(2), p(3)]
        );
        assert_eq!(r.outputs[1].frame.tag.unwrap().vid, 10);
    }
}
