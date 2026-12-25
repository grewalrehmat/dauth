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

/// Distribution cursor scoped to one caller-provisioned authority/source/epoch
/// stream. The authority identity is independent of the signing key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DistributionCursor {
    pub authority_id: [u8; 32],
    pub source: EventSourceId,
    pub epoch: u64,
    pub source_cursor: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistributionUpdate {
    pub cursor: DistributionCursor,
    pub origin: DistributionOrigin,
    pub event_id: Option<EventId>,
    pub ipv4: Ipv4Addr,
    pub generation: u64,
    pub state_version: u64,
    pub lease_id: LeaseId,
    pub kind: UpdateKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DistributionOrigin {
    ProviderEvent,
    AuthorityGenerated,
}

#[derive(Clone, Debug, PartialEq, Eq)]
/// Active projection provenance is limited to the binding's stored source and
/// epoch. It intentionally does not claim an event ID or source cursor.
pub struct DistributionActiveBinding {
    pub source: EventSourceId,
    pub epoch: u64,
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
/// Revocation provenance is stored on the tombstone and includes its source
/// cursor, origin and optional provider event ID.
pub struct DistributionRevocation {
    pub source: EventSourceId,
    pub epoch: u64,
    pub source_cursor: u64,
    pub origin: DistributionOrigin,
    pub event_id: Option<EventId>,
    pub tombstone: RevocationTombstone,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistributionReconciliation {
    pub source: EventSourceId,
    pub epoch: u64,
    pub cursor: DistributionCursor,
    pub generated_at: u64,
    pub active_bindings: Vec<DistributionActiveBinding>,
    pub revocations: Vec<DistributionRevocation>,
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
