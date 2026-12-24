//! Authority-side binding lifecycle control plane for DAuth.

mod error;
mod event;
mod store;

pub use error::AuthorityError;
pub use event::{
    ActiveBinding, ApplyOutcome, ClientId, DhcpEvent, DhcpEventAdapter, DhcpEventKind, EventId,
    EventSourceId, LifecycleUpdate, ReconciliationSnapshot, RevocationReason, RevocationTombstone,
    UpdateKind,
};
pub use store::Authority;
