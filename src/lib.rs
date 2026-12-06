//! FiberSlice is an in-process Ethernet bridge used for deterministic VLAN
//! forwarding experiments. It deliberately does not open raw sockets or alter
//! host networking; callers supply and receive complete Ethernet frame bytes.

pub mod bridge;
pub mod capture;
pub mod codec;
pub mod fdb;
pub mod forward;
pub mod ports;
pub mod topology;

pub use bridge::{Bridge, BridgeConfig, BridgeError, ForwardReceipt};
pub use codec::{EthernetFrame, MacAddr, VlanId, VlanTag};
pub use fdb::{FdbKey, LearnDisposition, LearningPolicy, SuppressionInfo};
pub use forward::{DestinationClass, FloodReason, ForwardPlan};
pub use ports::{PortConfig, PortId, PortMode, PortTable};
