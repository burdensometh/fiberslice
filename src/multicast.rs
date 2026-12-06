//! Alternative module path for the multicast membership authority.
//!
//! The canonical implementation lives in [`crate::mcast`]; this module exists
//! so callers can use either `fiberslice::mcast::*` or
//! `fiberslice::multicast::*` vocabulary.
pub use crate::mcast::{
    ExpiredMembership, McastError, McastFilterReason, McastKey, McastTable, MemberDisposition,
    Membership, MembershipDisposition, MembershipPolicy, MembershipReceipt, MembershipTable,
    MulticastAgeReceipt, MulticastDecision, MulticastMode, MulticastRegistry, MulticastTable,
};
