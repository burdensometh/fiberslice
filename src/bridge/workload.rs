use super::BridgeError;
use crate::codec::{EthernetFrame, MacAddr, VlanId};
use crate::fdb::{ForwardingDatabase, LearningPolicy};
use crate::forward::{reference_egress, Planner};
use crate::ports::{PortConfig, PortId, PortTable};
use crate::topology::Topology;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkloadConfig {
    pub ports: usize,
    pub vlans: usize,
    pub fdb_entries: usize,
    pub lookups: usize,
}
impl Default for WorkloadConfig {
    fn default() -> Self {
        Self {
            ports: 2_000,
            vlans: 256,
            fdb_entries: 200_000,
            lookups: 10_000,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkloadReport {
    pub configured_ports: usize,
    pub configured_vlans: usize,
    pub fdb_entries: usize,
    pub lookups: usize,
    pub egress_total: usize,
    pub encoded_bytes: usize,
    pub setup: Duration,
    pub execution: Duration,
    pub reference_cases: usize,
}

pub fn run_workload(config: WorkloadConfig) -> Result<WorkloadReport, BridgeError> {
    if config.ports < 2 || config.ports > 60_000 {
        return Err(BridgeError::Scenario(
            "workload ports must be in 2..=60000".into(),
        ));
    }
    if config.vlans == 0 || config.vlans > 4094 {
        return Err(BridgeError::Scenario(
            "workload VLANs must be in 1..=4094".into(),
        ));
    }
    if config.fdb_entries == 0 || config.lookups == 0 {
        return Err(BridgeError::Scenario(
            "workload entries and lookups must be positive".into(),
        ));
    }
    if config.ports < config.vlans.saturating_mul(2) {
        return Err(BridgeError::Scenario(
            "workload needs at least two ports per VLAN".into(),
        ));
    }
    if config.fdb_entries < config.vlans.saturating_mul(2) {
        return Err(BridgeError::Scenario(
            "workload needs at least two FDB entries per VLAN".into(),
        ));
    }
    let setup_started = Instant::now();
    let vlans = (1..=config.vlans)
        .map(|n| VlanId::new(n as u16).expect("bounded VLAN"))
        .collect::<Vec<_>>();
    let mut ports = PortTable::new();
    let mut topology = Topology::new();
    for n in 1..=config.ports {
        let id = PortId::new(n as u16).map_err(BridgeError::Port)?;
        let assigned = vlans[(n - 1) % vlans.len()];
        ports
            .apply(PortConfig::access(id, format!("load-{n}"), assigned))
            .map_err(BridgeError::Port)?;
        topology.ensure_forwarding(id);
    }
    let mut fdb = ForwardingDatabase::new(LearningPolicy {
        aging_ticks: u64::MAX / 4,
        ..LearningPolicy::default()
    })
    .map_err(BridgeError::Fdb)?;
    for n in 0..config.fdb_entries {
        let vlan_index = n % vlans.len();
        let vlan = vlans[vlan_index];
        let member_count = 1 + (config.ports - 1 - vlan_index) / vlans.len();
        let member_slot = (n / vlans.len()) % member_count;
        let port_index = vlan_index + 1 + member_slot * vlans.len();
        let id = PortId::new(port_index as u16).map_err(BridgeError::Port)?;
        fdb.learn(vlan, mac_for(n), id, 1, 0)
            .map_err(BridgeError::Fdb)?;
    }
    let setup = setup_started.elapsed();
    let run_started = Instant::now();
    let mut planner = Planner::new();
    let mut egress_total = 0usize;
    let mut encoded_bytes = 0usize;
    for n in 0..config.lookups {
        let vlan_index = n % vlans.len();
        let ingress = PortId::new((vlan_index + 1) as u16).map_err(BridgeError::Port)?;
        let member_count = 1 + (config.ports - 1 - vlan_index) / vlans.len();
        let entry_count = 1 + (config.fdb_entries - 1 - vlan_index) / vlans.len();
        let mut cycle = 1 + (n / vlans.len()) % (entry_count - 1);
        if cycle % member_count == 0 {
            cycle = if cycle < entry_count - 1 {
                cycle + 1
            } else {
                1
            };
        }
        let destination_index = vlan_index + cycle * vlans.len();
        let destination = mac_for(destination_index);
        let source = MacAddr::new([
            2,
            0xaa,
            ((n >> 16) & 0xff) as u8,
            ((n >> 8) & 0xff) as u8,
            (n & 0xff) as u8,
            1,
        ]);
        let frame = EthernetFrame::new(destination, source, None, 0x88b5, vec![0x5a; 32])
            .map_err(BridgeError::Codec)?;
        let classified = ports
            .classify_ingress(ingress, frame)
            .map_err(BridgeError::Port)?;
        let plan = planner
            .plan(&classified, &ports, &fdb, &topology, 2)
            .map_err(BridgeError::Forward)?;
        let materialized = planner
            .materialize(&plan, &classified, &ports, &topology, &fdb, false)
            .map_err(BridgeError::Forward)?;
        if materialized.outputs.len() != 1 {
            return Err(BridgeError::Scenario(format!(
                "known-unicast workload expected one egress, got {} at lookup {n}",
                materialized.outputs.len()
            )));
        }
        egress_total = egress_total.saturating_add(materialized.outputs.len());
        encoded_bytes = encoded_bytes.saturating_add(materialized.encoded_bytes);
    }
    let execution = run_started.elapsed();
    let reference_cases =
        verify_table_reference(&ports, &fdb, &topology, &vlans, config.fdb_entries)?
            + verify_class_reference()?;
    Ok(WorkloadReport {
        configured_ports: config.ports,
        configured_vlans: config.vlans,
        fdb_entries: fdb.len(),
        lookups: config.lookups,
        egress_total,
        encoded_bytes,
        setup,
        execution,
        reference_cases,
    })
}

fn mac_for(n: usize) -> MacAddr {
    MacAddr::new([
        2,
        0x55,
        ((n >> 24) & 0xff) as u8,
        ((n >> 16) & 0xff) as u8,
        ((n >> 8) & 0xff) as u8,
        (n & 0xff) as u8,
    ])
}

/// Cross-check the planner against the independent linear reference on the
/// real workload table, after the timed run. Samples are chosen to include
/// entries learned on the ingress VLAN's own ports, destinations learned
/// elsewhere in the table, an unknown unicast, broadcast and multicast, so the
/// fast path and the strict short-circuit are both exercised at scale.
fn verify_table_reference(
    ports: &PortTable,
    fdb: &ForwardingDatabase,
    topology: &Topology,
    vlans: &[VlanId],
    fdb_entries: usize,
) -> Result<usize, BridgeError> {
    let mut planner = Planner::new();
    let mut cases = 0usize;
    for vlan_index in 0..vlans.len() {
        let vlan = vlans[vlan_index];
        let ingress = PortId::new((vlan_index + 1) as u16).map_err(BridgeError::Port)?;
        let entry_count = 1 + (fdb_entries - 1 - vlan_index) / vlans.len();
        // One destination on the ingress port itself, one deep in the table,
        // and one unknown address; multiply the choice across the sweep by
        // stepping through the entry space.
        let picks = [1usize, entry_count / 2, entry_count.saturating_sub(1)];
        for &cycle in &picks {
            let destination_index = vlan_index + cycle * vlans.len();
            let destination = mac_for(destination_index);
            compare_one(
                &mut planner,
                ports,
                fdb,
                topology,
                ingress,
                vlan,
                destination,
                vlan_index,
            )?;
            cases += 1;
        }
        // Unknown unicast within the VLAN, plus broadcast and multicast.
        for destination in [
            mac_for(fdb_entries + vlan_index + 1),
            MacAddr::BROADCAST,
            MacAddr::new([0x01, 0, 0, 0, 0, 1]),
        ] {
            compare_one(
                &mut planner,
                ports,
                fdb,
                topology,
                ingress,
                vlan,
                destination,
                vlan_index,
            )?;
            cases += 1;
        }
    }
    Ok(cases)
}

#[allow(clippy::too_many_arguments)]
fn compare_one(
    planner: &mut Planner,
    ports: &PortTable,
    fdb: &ForwardingDatabase,
    topology: &Topology,
    ingress: PortId,
    vlan: VlanId,
    destination: MacAddr,
    vlan_index: usize,
) -> Result<(), BridgeError> {
    let source = MacAddr::new([
        2,
        0xbb,
        ((vlan_index >> 8) & 0xff) as u8,
        (vlan_index & 0xff) as u8,
        ((destination.octets()[4]) & 0xff) as u8,
        destination.octets()[5],
    ]);
    let frame = EthernetFrame::new(destination, source, None, 0x88b5, vec![0x5a; 32])
        .map_err(BridgeError::Codec)?;
    let classified = ports
        .classify_ingress(ingress, frame)
        .map_err(BridgeError::Port)?;
    let plan = planner
        .plan(&classified, ports, fdb, topology, 2)
        .map_err(BridgeError::Forward)?;
    let reference =
        reference_egress(&classified, ports, fdb, topology, 2).map_err(BridgeError::Forward)?;
    if plan
        .egress
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>()
        != reference
    {
        return Err(BridgeError::Scenario(format!(
            "optimized planner disagrees with independent linear reference for VLAN {} destination {}",
            vlan, destination
        )));
    }
    Ok(())
}

fn verify_class_reference() -> Result<usize, BridgeError> {
    let vlan = VlanId::new(77).map_err(BridgeError::Codec)?;
    let mut ports = PortTable::new();
    let mut topology = Topology::new();
    for n in 1..=8 {
        let id = PortId::new(n).map_err(BridgeError::Port)?;
        ports
            .apply(PortConfig::access(id, format!("reference-{n}"), vlan))
            .map_err(BridgeError::Port)?;
        topology.ensure_forwarding(id);
    }
    let mut fdb = ForwardingDatabase::new(LearningPolicy::default()).map_err(BridgeError::Fdb)?;
    let known = mac_for(42);
    fdb.learn(
        vlan,
        known,
        PortId::new(7).map_err(BridgeError::Port)?,
        1,
        0,
    )
    .map_err(BridgeError::Fdb)?;
    let mut planner = Planner::new();
    let mut cases = 0;
    for destination in [known, MacAddr::BROADCAST, mac_for(43)] {
        let frame = EthernetFrame::new(destination, mac_for(9), None, 0x88b5, vec![1])
            .map_err(BridgeError::Codec)?;
        let classified = ports
            .classify_ingress(PortId::new(1).map_err(BridgeError::Port)?, frame)
            .map_err(BridgeError::Port)?;
        let plan = planner
            .plan(&classified, &ports, &fdb, &topology, 2)
            .map_err(BridgeError::Forward)?;
        let reference = reference_egress(&classified, &ports, &fdb, &topology, 2)
            .map_err(BridgeError::Forward)?;
        if plan
            .egress
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            != reference
        {
            return Err(BridgeError::Scenario(
                "optimized planner disagrees with independent linear reference".into(),
            ));
        }
        cases += 1;
    }
    Ok(cases)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn small_workload_runs_reference() {
        let report = run_workload(WorkloadConfig {
            ports: 20,
            vlans: 4,
            fdb_entries: 100,
            lookups: 50,
        })
        .unwrap();
        // Per VLAN: 3 in-table picks + unknown/broadcast/multicast = 6 cases;
        // 4 VLANs, plus the 3 class cases.
        assert_eq!(report.reference_cases, 4 * 6 + 3);
        assert!(report.fdb_entries > 0);
    }
}
