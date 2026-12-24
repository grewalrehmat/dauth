use std::net::Ipv4Addr;

use dauth_credentials::{Credential, LeaseId};

/// Stable identity for one authorized DHCP event producer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EventSourceId(pub [u8; 16]);

/// Stable client identity supplied by the adapter. It is not a host key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClientId(pub [u8; 16]);

/// Event IDs are generated once by the adapter and reused verbatim on retries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EventId(pub [u8; 16]);

/// DHCP lifecycle event with explicit producer ordering metadata.
///
/// `sequence` is strictly increasing per `(source, epoch, ipv4)` and must not
/// reset while that epoch is authorized. `epoch` changes only through the
/// authority's explicit administrative epoch-transition operation. A retry
/// must retain the same event ID and exact event contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhcpEvent {
    pub source: EventSourceId,
    pub epoch: u64,
    pub sequence: u64,
    pub event_id: EventId,
    pub client_id: ClientId,
    pub lease_id: LeaseId,
    pub ipv4: Ipv4Addr,
    pub mac: [u8; 6],
    pub kind: DhcpEventKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DhcpEventKind {
    /// A newly allocated lease. Reuse of a lease ID must be expressed as a
    /// renewal; a new lease ID creates a new binding generation.
    Ack {
        expires_at: u64,
    },
    Renewal {
        expires_at: u64,
    },
    Release,
    Expiration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationReason {
    Released,
    Expired,
    Reassigned,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateKind {
    CredentialIssued(Credential),
    CredentialRenewed(Credential),
    Revoked {
        lease_id: LeaseId,
        mac: [u8; 6],
        reason: RevocationReason,
        revoked_at: u64,
    },
}

/// Durable outbox update. Consumers compare `(generation, state_version)` for
/// credential/current-state updates. Revocations are scoped to the exact
/// `(IPv4, MAC, lease ID, generation)` incarnation and must never revoke a
/// newer generation. Persist the outbox cursor only after applying an update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleUpdate {
    pub cursor: u64,
    pub ipv4: Ipv4Addr,
    pub generation: u64,
    pub state_version: u64,
    pub kind: UpdateKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveBinding {
    pub client_id: ClientId,
    pub ipv4: Ipv4Addr,
    pub mac: [u8; 6],
    pub lease_id: LeaseId,
    pub generation: u64,
    pub state_version: u64,
    pub expires_at: u64,
    pub credential: Credential,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationTombstone {
    pub ipv4: Ipv4Addr,
    pub mac: [u8; 6],
    pub lease_id: LeaseId,
    pub generation: u64,
    pub state_version: u64,
    pub revoked_at: u64,
    pub reason: RevocationReason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciliationSnapshot {
    pub generated_at: u64,
    pub cursor: u64,
    pub active_bindings: Vec<ActiveBinding>,
    pub revocations: Vec<RevocationTombstone>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyOutcome {
    /// True only when this exact event was already committed earlier.
    pub duplicate: bool,
    pub updates: Vec<LifecycleUpdate>,
}

/// Integration boundary for a future DHCP server adapter. Implementations
/// deliver durable events until acknowledged. An adapter must acknowledge an
/// event only after `Authority::apply_event` succeeds (including an exact
/// duplicate retry), and must preserve event ID, epoch, sequence and payload
/// across retries and adapter restarts.
pub trait DhcpEventAdapter {
    type Error;

    fn source_id(&self) -> EventSourceId;

    fn next_event(&mut self) -> Result<Option<DhcpEvent>, Self::Error>;

    fn acknowledge(&mut self, event_id: EventId) -> Result<(), Self::Error>;
}
