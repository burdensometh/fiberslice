//! FiberSlice is an in-process Ethernet bridge used for deterministic VLAN
//! forwarding experiments. It deliberately does not open raw sockets or alter
//! host networking; callers supply and receive complete Ethernet frame bytes.

// The capture mirror contract (loss intervals, rule revisions and the unified
// mirror read) is implemented in `capture` and re-exported here for convenience.
pub use crate::capture::{
    DropInterval, LossInterval, LossRange, LostInterval, MirrorRead, MirrorReport, MirrorSnapshot,
    MirrorView, MissingRange, RuleRevision,
};

pub mod bridge;
pub mod capture;
pub mod codec;
pub mod fdb;
pub mod forward;
pub mod ports;
pub mod topology;

pub use bridge::{
    Bridge, BridgeConfig, BridgeError, EgressReceipt, EgressSendReceipt, ForwardReceipt,
    SendReceipt,
};
pub use codec::{EthernetFrame, MacAddr, VlanId, VlanTag};
pub use ports::{PortConfig, PortId, PortMode, PortTable};
