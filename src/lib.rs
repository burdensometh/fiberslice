//! FiberSlice is an in-process Ethernet bridge used for deterministic VLAN
//! forwarding experiments. It deliberately does not open raw sockets or alter
//! host networking; callers supply and receive complete Ethernet frame bytes.

pub mod bridge;
pub mod capture;
pub mod codec;
pub mod fdb;
pub mod forward;
pub mod generation;
pub mod ports;
pub mod topology;

pub use bridge::{Bridge, BridgeError, ForwardReceipt};
pub use codec::{EthernetFrame, MacAddr, VlanId, VlanTag};
pub use generation::{
    ConfigGeneration, ConfigGenerationBatch, ConfigGenerationStatus, ConfigurationGeneration,
    GenerationBatch, GenerationCommitReceipt, GenerationError, GenerationPreparation,
    GenerationStatus, GenerationTx, PortGeneration, PortGenerationBatch, PortGenerationStatus,
    PortGenerationTransaction,
};
pub use ports::{PortConfig, PortId, PortMode, PortMutation, PortTable};
