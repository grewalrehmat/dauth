//! Canonical C1.5 distribution envelope and signature layer.
//!
//! Incremental updates and reconciliation pages each have a canonical payload
//! codec. Snapshot persistence and transport remain separate concerns.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use dauth_credentials::{Credential, TrustPolicy, CREDENTIAL_LEN};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    Authority, AuthorityError, DistributionActiveBinding, DistributionCursor, DistributionOrigin,
    DistributionReconciliation, DistributionRevocation, DistributionUpdate, EventId, EventSourceId,
    RevocationReason, UpdateKind,
};

const MAGIC: &[u8; 10] = b"DAUTH-DIST";
const VERSION: u16 = 1;
const DOMAIN: &[u8] = b"DAUTH-DISTRIBUTION-V1\0";
const SIGNATURE_LEN: usize = 64;
const FIXED_UNSIGNED_LEN: usize = 10 + 2 + 1 + 32 + 32 + 16 + 8 + 8 + 4;
const FIXED_SIGNED_LEN: usize = FIXED_UNSIGNED_LEN + SIGNATURE_LEN;
/// Bounded envelope payload size. This is a framing safety limit, not a
/// reconciliation page or snapshot policy.
pub const MAX_DISTRIBUTION_PAYLOAD: usize = 1024 * 1024;
const INCREMENTAL_PAYLOAD_VERSION: u8 = 1;
const INCREMENTAL_PAYLOAD_HEADER_LEN: usize = 1 + 1 + 16 + 8 + 8 + 4 + 8 + 8 + 1 + 1 + 16;
const RECONCILIATION_PAYLOAD_VERSION: u8 = 1;
const RECONCILIATION_PAGE_HEADER_LEN: usize = 1 + 16 + 8 + 8 + 4 + 4 + 1 + 2 + 2;
const ACTIVE_RECORD_LEN: usize = 235;
const REVOCATION_RECORD_FIXED_LEN: usize = 86;
/// Maximum combined active and revocation entries in a single encoded page.
pub const MAX_RECONCILIATION_PAGE_RECORDS: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IncrementalKind {
    CredentialIssued = 1,
    CredentialRenewed = 2,
    Revoked = 3,
}

impl TryFrom<u8> for IncrementalKind {
    type Error = DistributionError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::CredentialIssued),
            2 => Ok(Self::CredentialRenewed),
            3 => Ok(Self::Revoked),
            _ => Err(DistributionError::InvalidIncrementalRecord),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType {
    IncrementalUpdate = 1,
    ReconciliationPage = 2,
}

impl TryFrom<u8> for MessageType {
    type Error = DistributionError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::IncrementalUpdate),
            2 => Ok(Self::ReconciliationPage),
            _ => Err(DistributionError::InvalidMessageType),
        }
    }
}

/// Fields included in the canonical unsigned portion of a distribution
/// envelope. The message-specific payload codec validates `payload` according
/// to `message_type` before it is signed or accepted as authenticated data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistributionEnvelope {
    pub message_type: MessageType,
    pub authority_id: [u8; 32],
    pub key_id: [u8; 32],
    pub source: EventSourceId,
    pub epoch: u64,
    pub source_cursor: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
/// Syntactically parsed signed envelope. Its signature is not trusted until
/// `DistributionTrust::verify` returns `VerifiedDistributionEnvelope`.
pub struct SignedDistributionEnvelope {
    pub envelope: DistributionEnvelope,
    pub signature: [u8; SIGNATURE_LEN],
}

/// Envelope whose canonical encoding and distribution signature were verified
/// against explicit local trust. This cannot be constructed outside this
/// module because its signed representation is private.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDistributionEnvelope {
    signed: SignedDistributionEnvelope,
}

impl VerifiedDistributionEnvelope {
    pub fn envelope(&self) -> &DistributionEnvelope {
        &self.signed.envelope
    }

    pub fn signature(&self) -> &[u8; SIGNATURE_LEN] {
        &self.signed.signature
    }
}

/// Incremental update returned only after both the distribution signature and
/// embedded credential have been verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedIncrementalUpdate {
    envelope: VerifiedDistributionEnvelope,
    update: DistributionUpdate,
}

impl VerifiedIncrementalUpdate {
    pub fn envelope(&self) -> &VerifiedDistributionEnvelope {
        &self.envelope
    }

    pub fn update(&self) -> &DistributionUpdate {
        &self.update
    }
}

/// Reconciliation page returned only after both envelope signature and every
/// canonical page/credential invariant have been verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedReconciliationPage {
    envelope: VerifiedDistributionEnvelope,
    page: ReconciliationPage,
}

impl VerifiedReconciliationPage {
    pub fn envelope(&self) -> &VerifiedDistributionEnvelope {
        &self.envelope
    }

    pub fn page(&self) -> &ReconciliationPage {
        &self.page
    }
}

#[derive(Debug, Error)]
pub enum DistributionError {
    #[error(transparent)]
    Authority(#[from] AuthorityError),
    #[error("distribution envelope is malformed or noncanonical")]
    Malformed,
    #[error("distribution envelope payload exceeds the configured framing limit")]
    Oversized,
    #[error("unsupported distribution protocol version")]
    UnsupportedVersion,
    #[error("unsupported distribution message type")]
    InvalidMessageType,
    #[error("distribution envelope contains invalid source, epoch, or cursor")]
    InvalidFields,
    #[error("distribution authority identity is not trusted")]
    WrongAuthority,
    #[error("distribution signing key ID is not trusted for this authority")]
    WrongKeyId,
    #[error("trusted distribution public key is invalid")]
    InvalidTrustedKey,
    #[error("distribution envelope signature is invalid")]
    InvalidSignature,
    #[error("duplicate trusted distribution key")]
    DuplicateTrustedKey,
    #[error("unsupported incremental payload version")]
    UnsupportedPayloadVersion,
    #[error("incremental payload contains an invalid update kind or provenance")]
    InvalidIncrementalRecord,
    #[error("incremental payload is truncated, has trailing bytes, or is noncanonical")]
    InvalidIncrementalEncoding,
    #[error("incremental credential is malformed or not trusted")]
    InvalidIncrementalCredential,
    #[error("incremental credential does not match its binding metadata")]
    CredentialBindingMismatch,
    #[error("incremental payload and envelope source, epoch, cursor, or type disagree")]
    EnvelopePayloadMismatch,
    #[error("reconciliation page metadata is invalid")]
    InvalidReconciliationPage,
    #[error("reconciliation page has too many records or exceeds the payload limit")]
    OversizedReconciliationPage,
    #[error("reconciliation page record is malformed, duplicated, or out of order")]
    InvalidReconciliationRecord,
    #[error("active record credential is invalid or contradicts its binding")]
    InvalidActiveCredential,
}

/// One page of an immutable reconciliation snapshot. `source` and `epoch` are
/// carried by the authenticated envelope and repeated in records; they are
/// held here for validation but are not duplicated in the page header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciliationPage {
    pub source: EventSourceId,
    pub epoch: u64,
    pub snapshot_id: [u8; 16],
    pub generated_at: u64,
    pub snapshot_cursor: u64,
    pub page_index: u32,
    pub page_count: u32,
    pub is_final_page: bool,
    pub active_bindings: Vec<DistributionActiveBinding>,
    pub revocations: Vec<DistributionRevocation>,
}

impl ReconciliationPage {
    /// Build page metadata from an actual C1.4 source-scoped reconciliation
    /// projection. The caller supplies a record subset and administratively
    /// assigned snapshot/page metadata; this codec does not paginate or persist.
    pub fn from_projection(
        projection: &DistributionReconciliation,
        snapshot_id: [u8; 16],
        page_index: u32,
        page_count: u32,
        is_final_page: bool,
        active_bindings: Vec<DistributionActiveBinding>,
        revocations: Vec<DistributionRevocation>,
    ) -> Result<Self, DistributionError> {
        if projection.cursor.source != projection.source
            || projection.cursor.epoch != projection.epoch
        {
            return Err(DistributionError::InvalidReconciliationPage);
        }
        Ok(Self {
            source: projection.source,
            epoch: projection.epoch,
            snapshot_id,
            generated_at: projection.generated_at,
            snapshot_cursor: projection.cursor.source_cursor,
            page_index,
            page_count,
            is_final_page,
            active_bindings,
            revocations,
        })
    }
}

/// Encode an actual C1.4 outbox projection. It preserves the source-local
/// cursor and event provenance carried by `DistributionUpdate`; it does not
/// accept reconciliation active-binding projections that lack those fields.
pub fn encode_incremental_update(
    update: &DistributionUpdate,
    credential_trust: &TrustPolicy,
    now: u64,
) -> Result<Vec<u8>, DistributionError> {
    validate_projection(update, credential_trust, now)?;
    let kind = match &update.kind {
        UpdateKind::CredentialIssued(_) => IncrementalKind::CredentialIssued,
        UpdateKind::CredentialRenewed(_) => IncrementalKind::CredentialRenewed,
        UpdateKind::Revoked { .. } => IncrementalKind::Revoked,
    };
    let mut out = Vec::new();
    out.try_reserve(INCREMENTAL_PAYLOAD_HEADER_LEN + 16 + 2 + CREDENTIAL_LEN)
        .map_err(|_| DistributionError::Oversized)?;
    out.push(INCREMENTAL_PAYLOAD_VERSION);
    out.push(kind as u8);
    out.extend_from_slice(&update.cursor.source.0);
    out.extend_from_slice(&update.cursor.epoch.to_be_bytes());
    out.extend_from_slice(&update.cursor.source_cursor.to_be_bytes());
    out.extend_from_slice(&update.ipv4.octets());
    out.extend_from_slice(&update.generation.to_be_bytes());
    out.extend_from_slice(&update.state_version.to_be_bytes());
    out.push(origin_code(update.origin));
    match update.event_id {
        Some(event_id) => {
            out.push(1);
            out.extend_from_slice(&event_id.0);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&update.lease_id.0);
    match &update.kind {
        UpdateKind::CredentialIssued(credential) | UpdateKind::CredentialRenewed(credential) => {
            out.extend_from_slice(&(CREDENTIAL_LEN as u16).to_be_bytes());
            out.extend_from_slice(&credential.to_bytes());
        }
        UpdateKind::Revoked {
            lease_id,
            mac,
            reason,
            revoked_at,
        } => {
            if *lease_id != update.lease_id {
                return Err(DistributionError::InvalidIncrementalRecord);
            }
            out.extend_from_slice(mac);
            out.push(revocation_code(*reason));
            out.extend_from_slice(&revoked_at.to_be_bytes());
        }
    }
    if out.len() > MAX_DISTRIBUTION_PAYLOAD {
        return Err(DistributionError::Oversized);
    }
    Ok(out)
}

/// Decode a payload. `authority_id` is supplied by the successfully verified
/// envelope by callers. This validates the canonical payload and credential,
/// but does not authenticate an enclosing distribution signature. Use
/// `verify_incremental_envelope` for an authenticated update.
pub fn decode_incremental_update(
    bytes: &[u8],
    authority_id: [u8; 32],
    credential_trust: &TrustPolicy,
    now: u64,
) -> Result<DistributionUpdate, DistributionError> {
    if bytes.len() > MAX_DISTRIBUTION_PAYLOAD {
        return Err(DistributionError::Oversized);
    }
    if bytes.len() < INCREMENTAL_PAYLOAD_HEADER_LEN {
        return Err(DistributionError::InvalidIncrementalEncoding);
    }
    if bytes[0] != INCREMENTAL_PAYLOAD_VERSION {
        return Err(DistributionError::UnsupportedPayloadVersion);
    }
    let kind = IncrementalKind::try_from(bytes[1])?;
    let source = EventSourceId(read_array::<16>(bytes, 2)?);
    let epoch = read_u64(bytes, 18)?;
    let source_cursor = read_u64(bytes, 26)?;
    let ipv4 = Ipv4Addr::from(read_array::<4>(bytes, 34)?);
    let generation = read_u64(bytes, 38)?;
    let state_version = read_u64(bytes, 46)?;
    if generation == 0 || state_version == 0 {
        return Err(DistributionError::InvalidIncrementalRecord);
    }
    let origin = origin_from_code(read_byte(bytes, 54)?)?;
    let event_id = match read_byte(bytes, 55)? {
        0 => None,
        1 => Some(EventId(read_array::<16>(bytes, 56)?)),
        _ => return Err(DistributionError::InvalidIncrementalEncoding),
    };
    let lease_offset = if event_id.is_some() { 72 } else { 56 };
    let lease_id = dauth_credentials::LeaseId(read_array::<16>(bytes, lease_offset)?);
    validate_provenance(source, epoch, source_cursor, origin, event_id)?;
    let body_offset = lease_offset
        .checked_add(16)
        .ok_or(DistributionError::InvalidIncrementalEncoding)?;
    let update_kind = match kind {
        IncrementalKind::CredentialIssued | IncrementalKind::CredentialRenewed => {
            let length_end = body_offset
                .checked_add(2)
                .ok_or(DistributionError::InvalidIncrementalEncoding)?;
            let credential_len = usize::from(read_u16(bytes, body_offset)?);
            if credential_len != CREDENTIAL_LEN {
                return Err(DistributionError::InvalidIncrementalEncoding);
            }
            let expected = length_end
                .checked_add(credential_len)
                .ok_or(DistributionError::InvalidIncrementalEncoding)?;
            if bytes.len() != expected {
                return Err(DistributionError::InvalidIncrementalEncoding);
            }
            let encoded = bytes
                .get(length_end..expected)
                .ok_or(DistributionError::InvalidIncrementalEncoding)?;
            let credential = Credential::from_bytes(encoded)
                .map_err(|_| DistributionError::InvalidIncrementalCredential)?;
            credential
                .verify(credential_trust, now)
                .map_err(|_| DistributionError::InvalidIncrementalCredential)?;
            validate_credential_binding(&credential, ipv4, generation, lease_id)?;
            if kind == IncrementalKind::CredentialIssued {
                UpdateKind::CredentialIssued(credential)
            } else {
                UpdateKind::CredentialRenewed(credential)
            }
        }
        IncrementalKind::Revoked => {
            let expected = body_offset
                .checked_add(15)
                .ok_or(DistributionError::InvalidIncrementalEncoding)?;
            if bytes.len() != expected {
                return Err(DistributionError::InvalidIncrementalEncoding);
            }
            let mac = read_array::<6>(bytes, body_offset)?;
            let reason_offset = body_offset
                .checked_add(6)
                .ok_or(DistributionError::InvalidIncrementalEncoding)?;
            let revoked_at_offset = body_offset
                .checked_add(7)
                .ok_or(DistributionError::InvalidIncrementalEncoding)?;
            let reason = reason_from_code(read_byte(bytes, reason_offset)?)?;
            let revoked_at = read_u64(bytes, revoked_at_offset)?;
            UpdateKind::Revoked {
                lease_id,
                mac,
                reason,
                revoked_at,
            }
        }
    };
    Ok(DistributionUpdate {
        cursor: DistributionCursor {
            authority_id,
            source,
            epoch,
            source_cursor,
        },
        origin,
        event_id,
        ipv4,
        generation,
        state_version,
        lease_id,
        kind: update_kind,
    })
}

impl DistributionEnvelope {
    /// Encode the exact canonical bytes covered by the distribution signature.
    pub fn encode_unsigned(&self) -> Result<Vec<u8>, DistributionError> {
        validate_fields(self)?;
        let capacity = FIXED_UNSIGNED_LEN
            .checked_add(self.payload.len())
            .ok_or(DistributionError::Oversized)?;
        let mut out = Vec::new();
        out.try_reserve(capacity)
            .map_err(|_| DistributionError::Oversized)?;
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_be_bytes());
        out.push(self.message_type as u8);
        out.extend_from_slice(&self.authority_id);
        out.extend_from_slice(&self.key_id);
        out.extend_from_slice(&self.source.0);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.source_cursor.to_be_bytes());
        let payload_len =
            u32::try_from(self.payload.len()).map_err(|_| DistributionError::Oversized)?;
        out.extend_from_slice(&payload_len.to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }
}

impl SignedDistributionEnvelope {
    pub fn encode(&self) -> Result<Vec<u8>, DistributionError> {
        let mut out = self.envelope.encode_unsigned()?;
        out.try_reserve(SIGNATURE_LEN)
            .map_err(|_| DistributionError::Oversized)?;
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// Decode one complete envelope. The declared payload length must exactly
    /// match the frame; truncation and trailing bytes are rejected.
    pub fn decode(bytes: &[u8]) -> Result<Self, DistributionError> {
        if bytes.len() < FIXED_SIGNED_LEN {
            return Err(DistributionError::Malformed);
        }
        if bytes.len() > FIXED_SIGNED_LEN.saturating_add(MAX_DISTRIBUTION_PAYLOAD) {
            return Err(DistributionError::Oversized);
        }
        if bytes.get(..MAGIC.len()) != Some(MAGIC.as_slice()) {
            return Err(DistributionError::Malformed);
        }
        let version = read_u16(bytes, 10)?;
        if version != VERSION {
            return Err(DistributionError::UnsupportedVersion);
        }
        let message_type =
            MessageType::try_from(*bytes.get(12).ok_or(DistributionError::Malformed)?)?;
        let authority_id = read_array::<32>(bytes, 13)?;
        let key_id = read_array::<32>(bytes, 45)?;
        let source = EventSourceId(read_array::<16>(bytes, 77)?);
        let epoch = read_u64(bytes, 93)?;
        let source_cursor = read_u64(bytes, 101)?;
        let payload_len =
            usize::try_from(read_u32(bytes, 109)?).map_err(|_| DistributionError::Malformed)?;
        if payload_len > MAX_DISTRIBUTION_PAYLOAD {
            return Err(DistributionError::Oversized);
        }
        let expected = FIXED_SIGNED_LEN
            .checked_add(payload_len)
            .ok_or(DistributionError::Malformed)?;
        if bytes.len() != expected {
            return Err(DistributionError::Malformed);
        }
        let payload_end = FIXED_UNSIGNED_LEN
            .checked_add(payload_len)
            .ok_or(DistributionError::Malformed)?;
        let payload = bytes
            .get(FIXED_UNSIGNED_LEN..payload_end)
            .ok_or(DistributionError::Malformed)?
            .to_vec();
        let signature = read_array::<SIGNATURE_LEN>(bytes, payload_end)?;
        let envelope = DistributionEnvelope {
            message_type,
            authority_id,
            key_id,
            source,
            epoch,
            source_cursor,
            payload,
        };
        validate_fields(&envelope)?;
        Ok(Self {
            envelope,
            signature,
        })
    }
}

/// Trusted verification material is supplied by local configuration. Public
/// keys and algorithms in a received envelope are never accepted as trust.
#[derive(Clone, Debug)]
pub struct DistributionTrust {
    authority_id: [u8; 32],
    keys: BTreeMap<[u8; 32], VerifyingKey>,
}

impl DistributionTrust {
    /// Create trust for one explicitly configured authority and its authorized
    /// Ed25519 public keys. Key IDs are SHA-256(public key bytes).
    pub fn new(
        authority_id: [u8; 32],
        public_keys: impl IntoIterator<Item = [u8; 32]>,
    ) -> Result<Self, DistributionError> {
        let mut keys = BTreeMap::new();
        for bytes in public_keys {
            let key = VerifyingKey::from_bytes(&bytes)
                .map_err(|_| DistributionError::InvalidTrustedKey)?;
            if key.is_weak() {
                return Err(DistributionError::InvalidTrustedKey);
            }
            let key_id: [u8; 32] = Sha256::digest(bytes).into();
            if keys.insert(key_id, key).is_some() {
                return Err(DistributionError::DuplicateTrustedKey);
            }
        }
        if keys.is_empty() {
            return Err(DistributionError::InvalidTrustedKey);
        }
        Ok(Self { authority_id, keys })
    }

    /// Strictly parse and verify the signature over the exact canonical
    /// unsigned bytes received on the wire.
    pub fn verify(&self, bytes: &[u8]) -> Result<VerifiedDistributionEnvelope, DistributionError> {
        let signed = SignedDistributionEnvelope::decode(bytes)?;
        if signed.envelope.authority_id != self.authority_id {
            return Err(DistributionError::WrongAuthority);
        }
        let key = self
            .keys
            .get(&signed.envelope.key_id)
            .ok_or(DistributionError::WrongKeyId)?;
        let signature = Signature::from_bytes(&signed.signature);
        let unsigned_end = bytes
            .len()
            .checked_sub(SIGNATURE_LEN)
            .ok_or(DistributionError::Malformed)?;
        let unsigned = bytes
            .get(..unsigned_end)
            .ok_or(DistributionError::Malformed)?;
        let capacity = DOMAIN
            .len()
            .checked_add(unsigned.len())
            .ok_or(DistributionError::Oversized)?;
        let mut message = Vec::new();
        message
            .try_reserve(capacity)
            .map_err(|_| DistributionError::Oversized)?;
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(unsigned);
        key.verify(&message, &signature)
            .map_err(|_| DistributionError::InvalidSignature)?;
        Ok(VerifiedDistributionEnvelope { signed })
    }
}

/// Sign an incremental outbox projection after validating embedded credentials
/// against the authority's configured public key. Source, epoch and cursor are
/// copied verbatim into the envelope and payload.
pub fn sign_incremental_update(
    authority: &Authority,
    update: &DistributionUpdate,
    now: u64,
) -> Result<SignedDistributionEnvelope, DistributionError> {
    let authority_id = authority.distribution_authority_id()?;
    if update.cursor.authority_id != authority_id {
        return Err(DistributionError::EnvelopePayloadMismatch);
    }
    let credential_trust = TrustPolicy::ed25519([authority.public_key()])
        .map_err(|_| DistributionError::InvalidTrustedKey)?;
    let payload = encode_incremental_update(update, &credential_trust, now)?;
    sign_envelope(
        authority,
        MessageType::IncrementalUpdate,
        update.cursor.source,
        update.cursor.epoch,
        update.cursor.source_cursor,
        payload,
    )
}

/// Verify the signed envelope, decode the incremental payload, and enforce
/// exact source, epoch, and source-local cursor agreement.
pub fn verify_incremental_envelope(
    trust: &DistributionTrust,
    bytes: &[u8],
    credential_trust: &TrustPolicy,
    now: u64,
) -> Result<VerifiedIncrementalUpdate, DistributionError> {
    let envelope = trust.verify(bytes)?;
    let signed = envelope.envelope();
    if signed.message_type != MessageType::IncrementalUpdate {
        return Err(DistributionError::EnvelopePayloadMismatch);
    }
    let update =
        decode_incremental_update(&signed.payload, signed.authority_id, credential_trust, now)?;
    if update.cursor.source != signed.source
        || update.cursor.epoch != signed.epoch
        || update.cursor.source_cursor != signed.source_cursor
    {
        return Err(DistributionError::EnvelopePayloadMismatch);
    }
    Ok(VerifiedIncrementalUpdate { envelope, update })
}

/// Canonically encode one reconciliation page. Collections are sorted by
/// stable record identity, so equivalent input order produces identical bytes.
pub fn encode_reconciliation_page(
    page: &ReconciliationPage,
    credential_trust: &TrustPolicy,
    now: u64,
) -> Result<Vec<u8>, DistributionError> {
    validate_page_metadata(page)?;
    let total = page
        .active_bindings
        .len()
        .checked_add(page.revocations.len())
        .ok_or(DistributionError::OversizedReconciliationPage)?;
    if total > MAX_RECONCILIATION_PAGE_RECORDS
        || page.active_bindings.len() > u16::MAX as usize
        || page.revocations.len() > u16::MAX as usize
    {
        return Err(DistributionError::OversizedReconciliationPage);
    }
    let mut active = page.active_bindings.clone();
    active.sort_by_key(active_sort_key);
    let mut revocations = page.revocations.clone();
    revocations.sort_by_key(revocation_sort_key);
    let mut canonical = page.clone();
    canonical.active_bindings = active;
    canonical.revocations = revocations;
    validate_page_records(&canonical, credential_trust, now)?;

    let active_bytes = canonical
        .active_bindings
        .len()
        .checked_mul(ACTIVE_RECORD_LEN)
        .ok_or(DistributionError::OversizedReconciliationPage)?;
    let revocation_bytes = canonical
        .revocations
        .iter()
        .try_fold(0usize, |total, item| {
            total
                .checked_add(REVOCATION_RECORD_FIXED_LEN)
                .and_then(|length| length.checked_add(usize::from(item.event_id.is_some()) * 16))
                .ok_or(DistributionError::OversizedReconciliationPage)
        })?;
    let capacity = RECONCILIATION_PAGE_HEADER_LEN
        .checked_add(active_bytes)
        .and_then(|length| length.checked_add(revocation_bytes))
        .ok_or(DistributionError::OversizedReconciliationPage)?;
    if capacity > MAX_DISTRIBUTION_PAYLOAD {
        return Err(DistributionError::OversizedReconciliationPage);
    }
    let mut out = Vec::new();
    out.try_reserve(capacity)
        .map_err(|_| DistributionError::OversizedReconciliationPage)?;
    out.push(RECONCILIATION_PAYLOAD_VERSION);
    out.extend_from_slice(&canonical.snapshot_id);
    out.extend_from_slice(&canonical.generated_at.to_be_bytes());
    out.extend_from_slice(&canonical.snapshot_cursor.to_be_bytes());
    out.extend_from_slice(&canonical.page_index.to_be_bytes());
    out.extend_from_slice(&canonical.page_count.to_be_bytes());
    out.push(u8::from(canonical.is_final_page));
    out.extend_from_slice(&(canonical.active_bindings.len() as u16).to_be_bytes());
    out.extend_from_slice(&(canonical.revocations.len() as u16).to_be_bytes());

    for binding in &canonical.active_bindings {
        out.push(1); // active binding record
        out.extend_from_slice(&binding.source.0);
        out.extend_from_slice(&binding.epoch.to_be_bytes());
        out.extend_from_slice(&binding.ipv4.octets());
        out.extend_from_slice(&binding.client_id.0);
        out.extend_from_slice(&binding.mac);
        out.extend_from_slice(&binding.generation.to_be_bytes());
        out.extend_from_slice(&binding.state_version.to_be_bytes());
        out.extend_from_slice(&binding.lease_id.0);
        out.extend_from_slice(&binding.expires_at.to_be_bytes());
        out.extend_from_slice(&(CREDENTIAL_LEN as u16).to_be_bytes());
        out.extend_from_slice(&binding.credential.to_bytes());
        if out.len() > MAX_DISTRIBUTION_PAYLOAD {
            return Err(DistributionError::OversizedReconciliationPage);
        }
    }
    for revocation in &canonical.revocations {
        out.push(2); // revocation record
        out.extend_from_slice(&revocation.source.0);
        out.extend_from_slice(&revocation.epoch.to_be_bytes());
        out.extend_from_slice(&revocation.source_cursor.to_be_bytes());
        out.push(origin_code(revocation.origin));
        match revocation.event_id {
            Some(event_id) => {
                out.push(1);
                out.extend_from_slice(&event_id.0);
            }
            None => out.push(0),
        }
        let tombstone = &revocation.tombstone;
        out.extend_from_slice(&tombstone.ipv4.octets());
        out.extend_from_slice(&tombstone.mac);
        out.extend_from_slice(&tombstone.generation.to_be_bytes());
        out.extend_from_slice(&tombstone.state_version.to_be_bytes());
        out.extend_from_slice(&tombstone.lease_id.0);
        out.extend_from_slice(&tombstone.revoked_at.to_be_bytes());
        out.push(revocation_code(tombstone.reason));
        if out.len() > MAX_DISTRIBUTION_PAYLOAD {
            return Err(DistributionError::OversizedReconciliationPage);
        }
    }
    Ok(out)
}

/// Strictly decode one complete page. Record order must already be canonical;
/// the decoder rejects duplicates and conflicting record identities. This
/// verifies page/credential structure but not the enclosing envelope signature;
/// use `verify_reconciliation_envelope` for an authenticated page.
pub fn decode_reconciliation_page(
    bytes: &[u8],
    source: EventSourceId,
    epoch: u64,
    credential_trust: &TrustPolicy,
    now: u64,
) -> Result<ReconciliationPage, DistributionError> {
    if bytes.len() > MAX_DISTRIBUTION_PAYLOAD {
        return Err(DistributionError::OversizedReconciliationPage);
    }
    if bytes.len() < RECONCILIATION_PAGE_HEADER_LEN {
        return Err(DistributionError::InvalidReconciliationPage);
    }
    let mut reader = PageReader::new(bytes);
    if reader.byte()? != RECONCILIATION_PAYLOAD_VERSION {
        return Err(DistributionError::UnsupportedPayloadVersion);
    }
    let snapshot_id = reader.array::<16>()?;
    let generated_at = reader.u64()?;
    let snapshot_cursor = reader.u64()?;
    let page_index = reader.u32()?;
    let page_count = reader.u32()?;
    let is_final_page = match reader.byte()? {
        0 => false,
        1 => true,
        _ => return Err(DistributionError::InvalidReconciliationPage),
    };
    let active_count = usize::from(reader.u16()?);
    let revocation_count = usize::from(reader.u16()?);
    let count = active_count
        .checked_add(revocation_count)
        .ok_or(DistributionError::OversizedReconciliationPage)?;
    if count > MAX_RECONCILIATION_PAGE_RECORDS {
        return Err(DistributionError::OversizedReconciliationPage);
    }
    let mut active_bindings = Vec::new();
    let mut revocations = Vec::new();
    active_bindings
        .try_reserve(active_count)
        .map_err(|_| DistributionError::OversizedReconciliationPage)?;
    revocations
        .try_reserve(revocation_count)
        .map_err(|_| DistributionError::OversizedReconciliationPage)?;
    for _ in 0..active_count {
        if reader.byte()? != 1 {
            return Err(DistributionError::InvalidReconciliationRecord);
        }
        let record_source = EventSourceId(reader.array::<16>()?);
        let record_epoch = reader.u64()?;
        let ipv4 = Ipv4Addr::from(reader.array::<4>()?);
        let client_id = crate::ClientId(reader.array::<16>()?);
        let mac = reader.array::<6>()?;
        let generation = reader.u64()?;
        let state_version = reader.u64()?;
        let lease_id = dauth_credentials::LeaseId(reader.array::<16>()?);
        let expires_at = reader.u64()?;
        if usize::from(reader.u16()?) != CREDENTIAL_LEN {
            return Err(DistributionError::InvalidReconciliationRecord);
        }
        let credential = Credential::from_bytes(&reader.array::<CREDENTIAL_LEN>()?)
            .map_err(|_| DistributionError::InvalidActiveCredential)?;
        credential
            .verify(credential_trust, now)
            .map_err(|_| DistributionError::InvalidActiveCredential)?;
        let binding = credential.fields().binding;
        if binding.ipv4 != ipv4.octets()
            || binding.mac != mac
            || binding.generation != generation
            || binding.lease_id != lease_id
            || binding.expiry != expires_at
        {
            return Err(DistributionError::InvalidActiveCredential);
        }
        active_bindings.push(DistributionActiveBinding {
            source: record_source,
            epoch: record_epoch,
            client_id,
            ipv4,
            mac,
            lease_id,
            generation,
            state_version,
            expires_at,
            credential,
        });
    }
    for _ in 0..revocation_count {
        if reader.byte()? != 2 {
            return Err(DistributionError::InvalidReconciliationRecord);
        }
        let record_source = EventSourceId(reader.array::<16>()?);
        let record_epoch = reader.u64()?;
        let source_cursor = reader.u64()?;
        let origin = origin_from_code(reader.byte()?)?;
        let event_id = match reader.byte()? {
            0 => None,
            1 => Some(EventId(reader.array::<16>()?)),
            _ => return Err(DistributionError::InvalidReconciliationRecord),
        };
        let ipv4 = Ipv4Addr::from(reader.array::<4>()?);
        let mac = reader.array::<6>()?;
        let generation = reader.u64()?;
        let state_version = reader.u64()?;
        let lease_id = dauth_credentials::LeaseId(reader.array::<16>()?);
        let revoked_at = reader.u64()?;
        let reason = reason_from_code(reader.byte()?)?;
        revocations.push(DistributionRevocation {
            source: record_source,
            epoch: record_epoch,
            source_cursor,
            origin,
            event_id,
            tombstone: crate::RevocationTombstone {
                ipv4,
                mac,
                lease_id,
                generation,
                state_version,
                revoked_at,
                reason,
            },
        });
    }
    if !reader.is_finished() {
        return Err(DistributionError::InvalidReconciliationPage);
    }
    let page = ReconciliationPage {
        source,
        epoch,
        snapshot_id,
        generated_at,
        snapshot_cursor,
        page_index,
        page_count,
        is_final_page,
        active_bindings,
        revocations,
    };
    validate_page_metadata(&page)?;
    validate_page_records(&page, credential_trust, now)?;
    Ok(page)
}

pub fn sign_reconciliation_page(
    authority: &Authority,
    page: &ReconciliationPage,
    now: u64,
) -> Result<SignedDistributionEnvelope, DistributionError> {
    authority.distribution_authority_id()?;
    let credential_trust = TrustPolicy::ed25519([authority.public_key()])
        .map_err(|_| DistributionError::InvalidTrustedKey)?;
    let payload = encode_reconciliation_page(page, &credential_trust, now)?;
    sign_envelope(
        authority,
        MessageType::ReconciliationPage,
        page.source,
        page.epoch,
        page.snapshot_cursor,
        payload,
    )
}

pub fn verify_reconciliation_envelope(
    trust: &DistributionTrust,
    bytes: &[u8],
    credential_trust: &TrustPolicy,
    now: u64,
) -> Result<VerifiedReconciliationPage, DistributionError> {
    let envelope = trust.verify(bytes)?;
    let signed = envelope.envelope();
    if signed.message_type != MessageType::ReconciliationPage {
        return Err(DistributionError::EnvelopePayloadMismatch);
    }
    let page = decode_reconciliation_page(
        &signed.payload,
        signed.source,
        signed.epoch,
        credential_trust,
        now,
    )?;
    if page.snapshot_cursor != signed.source_cursor {
        return Err(DistributionError::EnvelopePayloadMismatch);
    }
    Ok(VerifiedReconciliationPage { envelope, page })
}

fn validate_page_metadata(page: &ReconciliationPage) -> Result<(), DistributionError> {
    if page.source.0 == [0; 16]
        || page.epoch == 0
        || page.snapshot_id == [0; 16]
        || page.generated_at == 0
        || page.page_count == 0
        || page.page_index >= page.page_count
        || page.is_final_page != (page.page_index == page.page_count - 1)
    {
        return Err(DistributionError::InvalidReconciliationPage);
    }
    Ok(())
}

fn validate_page_records(
    page: &ReconciliationPage,
    credential_trust: &TrustPolicy,
    now: u64,
) -> Result<(), DistributionError> {
    let total = page
        .active_bindings
        .len()
        .checked_add(page.revocations.len())
        .ok_or(DistributionError::OversizedReconciliationPage)?;
    if total > MAX_RECONCILIATION_PAGE_RECORDS {
        return Err(DistributionError::OversizedReconciliationPage);
    }
    let mut active_ids = BTreeSet::new();
    let mut active_ips = BTreeSet::new();
    let mut prior_active = None;
    for active in &page.active_bindings {
        if active.source != page.source
            || active.epoch != page.epoch
            || active.generation == 0
            || active.state_version == 0
        {
            return Err(DistributionError::InvalidReconciliationRecord);
        }
        let key = active_sort_key(active);
        if prior_active.is_some_and(|prior| prior >= key)
            || !active_ids.insert(key)
            || !active_ips.insert(active.ipv4.octets())
        {
            return Err(DistributionError::InvalidReconciliationRecord);
        }
        prior_active = Some(key);
        active
            .credential
            .verify(credential_trust, now)
            .map_err(|_| DistributionError::InvalidActiveCredential)?;
        let binding = active.credential.fields().binding;
        if binding.ipv4 != active.ipv4.octets()
            || binding.mac != active.mac
            || binding.generation != active.generation
            || binding.lease_id != active.lease_id
            || binding.expiry != active.expires_at
        {
            return Err(DistributionError::InvalidActiveCredential);
        }
        if active.expires_at <= page.generated_at {
            return Err(DistributionError::InvalidActiveCredential);
        }
    }
    let mut revocation_ids = BTreeSet::new();
    let mut cursors = BTreeSet::new();
    let mut prior_revocation = None;
    for revocation in &page.revocations {
        if revocation.source != page.source
            || revocation.epoch != page.epoch
            || revocation.source_cursor == 0
            || revocation.source_cursor > page.snapshot_cursor
            || revocation.tombstone.generation == 0
            || revocation.tombstone.state_version == 0
            || revocation.tombstone.revoked_at == 0
            || revocation.tombstone.revoked_at > page.generated_at
        {
            return Err(DistributionError::InvalidReconciliationRecord);
        }
        validate_provenance(
            revocation.source,
            revocation.epoch,
            revocation.source_cursor,
            revocation.origin,
            revocation.event_id,
        )
        .map_err(|_| DistributionError::InvalidReconciliationRecord)?;
        let key = revocation_sort_key(revocation);
        let identity = (
            revocation.tombstone.ipv4.octets(),
            revocation.tombstone.generation,
            revocation.tombstone.lease_id.0,
        );
        let cursor_identity = (
            revocation.source.0,
            revocation.epoch,
            revocation.source_cursor,
        );
        if prior_revocation.is_some_and(|prior| prior >= key)
            || !revocation_ids.insert(identity)
            || !cursors.insert(cursor_identity)
            || active_ids.contains(&(
                revocation.source.0,
                revocation.epoch,
                revocation.tombstone.ipv4.octets(),
                revocation.tombstone.generation,
                revocation.tombstone.lease_id.0,
            ))
        {
            return Err(DistributionError::InvalidReconciliationRecord);
        }
        prior_revocation = Some(key);
    }
    Ok(())
}

fn active_sort_key(active: &DistributionActiveBinding) -> ([u8; 16], u64, [u8; 4], u64, [u8; 16]) {
    (
        active.source.0,
        active.epoch,
        active.ipv4.octets(),
        active.generation,
        active.lease_id.0,
    )
}

fn revocation_sort_key(
    revocation: &DistributionRevocation,
) -> ([u8; 16], u64, u64, [u8; 4], u64, [u8; 16]) {
    (
        revocation.source.0,
        revocation.epoch,
        revocation.source_cursor,
        revocation.tombstone.ipv4.octets(),
        revocation.tombstone.generation,
        revocation.tombstone.lease_id.0,
    )
}

struct PageReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> PageReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], DistributionError> {
        let end = self
            .offset
            .checked_add(N)
            .ok_or(DistributionError::InvalidReconciliationPage)?;
        let value = read_array::<N>(self.bytes, self.offset)
            .map_err(|_| DistributionError::InvalidReconciliationPage)?;
        self.offset = end;
        Ok(value)
    }

    fn byte(&mut self) -> Result<u8, DistributionError> {
        let value = *self
            .bytes
            .get(self.offset)
            .ok_or(DistributionError::InvalidReconciliationPage)?;
        self.offset = self
            .offset
            .checked_add(1)
            .ok_or(DistributionError::InvalidReconciliationPage)?;
        Ok(value)
    }

    fn u16(&mut self) -> Result<u16, DistributionError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, DistributionError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, DistributionError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn is_finished(&self) -> bool {
        self.offset == self.bytes.len()
    }
}

fn validate_projection(
    update: &DistributionUpdate,
    credential_trust: &TrustPolicy,
    now: u64,
) -> Result<(), DistributionError> {
    validate_provenance(
        update.cursor.source,
        update.cursor.epoch,
        update.cursor.source_cursor,
        update.origin,
        update.event_id,
    )?;
    if update.generation == 0 || update.state_version == 0 {
        return Err(DistributionError::InvalidIncrementalRecord);
    }
    match &update.kind {
        UpdateKind::CredentialIssued(credential) | UpdateKind::CredentialRenewed(credential) => {
            credential
                .verify(credential_trust, now)
                .map_err(|_| DistributionError::InvalidIncrementalCredential)?;
            validate_credential_binding(
                credential,
                update.ipv4,
                update.generation,
                update.lease_id,
            )?;
        }
        UpdateKind::Revoked { lease_id, .. } if *lease_id != update.lease_id => {
            return Err(DistributionError::InvalidIncrementalRecord)
        }
        UpdateKind::Revoked { .. } => {}
    }
    Ok(())
}

fn validate_provenance(
    source: EventSourceId,
    epoch: u64,
    cursor: u64,
    origin: DistributionOrigin,
    event_id: Option<EventId>,
) -> Result<(), DistributionError> {
    if source.0 == [0; 16] || epoch == 0 || cursor == 0 {
        return Err(DistributionError::InvalidIncrementalRecord);
    }
    match (origin, event_id) {
        (DistributionOrigin::ProviderEvent, Some(id)) if id.0 != [0; 16] => Ok(()),
        (DistributionOrigin::AuthorityGenerated, None) => Ok(()),
        _ => Err(DistributionError::InvalidIncrementalRecord),
    }
}

fn validate_credential_binding(
    credential: &Credential,
    ipv4: Ipv4Addr,
    generation: u64,
    lease_id: dauth_credentials::LeaseId,
) -> Result<(), DistributionError> {
    let binding = &credential.fields().binding;
    if binding.ipv4 != ipv4.octets()
        || binding.generation != generation
        || binding.lease_id != lease_id
    {
        return Err(DistributionError::CredentialBindingMismatch);
    }
    Ok(())
}

fn origin_code(origin: DistributionOrigin) -> u8 {
    match origin {
        DistributionOrigin::ProviderEvent => 1,
        DistributionOrigin::AuthorityGenerated => 2,
    }
}

fn origin_from_code(value: u8) -> Result<DistributionOrigin, DistributionError> {
    match value {
        1 => Ok(DistributionOrigin::ProviderEvent),
        2 => Ok(DistributionOrigin::AuthorityGenerated),
        _ => Err(DistributionError::InvalidIncrementalRecord),
    }
}

fn revocation_code(reason: RevocationReason) -> u8 {
    match reason {
        RevocationReason::Released => 1,
        RevocationReason::Expired => 2,
        RevocationReason::Reassigned => 3,
    }
}

fn reason_from_code(value: u8) -> Result<RevocationReason, DistributionError> {
    match value {
        1 => Ok(RevocationReason::Released),
        2 => Ok(RevocationReason::Expired),
        3 => Ok(RevocationReason::Reassigned),
        _ => Err(DistributionError::InvalidIncrementalRecord),
    }
}

fn read_byte(bytes: &[u8], offset: usize) -> Result<u8, DistributionError> {
    bytes
        .get(offset)
        .copied()
        .ok_or(DistributionError::InvalidIncrementalEncoding)
}

/// Construct and sign a distribution envelope with the authority's existing
/// signing identity. This is the only authority distribution-signing entry
/// point; callers cannot select a signature algorithm or provide arbitrary
/// signing bytes without the fixed envelope framing/domain.
fn sign_envelope(
    authority: &Authority,
    message_type: MessageType,
    source: EventSourceId,
    epoch: u64,
    source_cursor: u64,
    payload: Vec<u8>,
) -> Result<SignedDistributionEnvelope, DistributionError> {
    // Required before any signing operation. This fails for legacy M4 opens.
    let authority_id = authority.distribution_authority_id()?;
    let public_key = authority.public_key();
    let key_id: [u8; 32] = Sha256::digest(public_key).into();
    let envelope = DistributionEnvelope {
        message_type,
        authority_id,
        key_id,
        source,
        epoch,
        source_cursor,
        payload,
    };
    let unsigned = envelope.encode_unsigned()?;
    let signature = authority.sign_distribution_bytes(&unsigned)?;
    Ok(SignedDistributionEnvelope {
        envelope,
        signature,
    })
}

/// Compute the stable key identifier used by local trust configuration.
pub fn key_id(public_key: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(public_key).into()
}

/// Domain prefix exposed for interoperability tests and documentation. The
/// caller still cannot use it to obtain private signing material.
pub const fn signature_domain() -> &'static [u8] {
    DOMAIN
}

fn validate_fields(envelope: &DistributionEnvelope) -> Result<(), DistributionError> {
    if envelope.source.0 == [0; 16]
        || envelope.epoch == 0
        || (envelope.message_type == MessageType::IncrementalUpdate && envelope.source_cursor == 0)
    {
        return Err(DistributionError::InvalidFields);
    }
    if envelope.payload.len() > MAX_DISTRIBUTION_PAYLOAD {
        return Err(DistributionError::Oversized);
    }
    Ok(())
}

fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], DistributionError> {
    let end = offset.checked_add(N).ok_or(DistributionError::Malformed)?;
    bytes
        .get(offset..end)
        .ok_or(DistributionError::Malformed)?
        .try_into()
        .map_err(|_| DistributionError::Malformed)
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, DistributionError> {
    Ok(u16::from_be_bytes(read_array(bytes, offset)?))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, DistributionError> {
    Ok(u32::from_be_bytes(read_array(bytes, offset)?))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, DistributionError> {
    Ok(u64::from_be_bytes(read_array(bytes, offset)?))
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use dauth_credentials::{AuthorityKeypair, Binding, HostKeypair, LeaseId, TrustPolicy};
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;
    use crate::Authority;

    fn temp_paths(label: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let base =
            std::env::temp_dir().join(format!("dauth-dist-{label}-{}-{nonce}", std::process::id()));
        (base.with_extension("sqlite"), base.with_extension("key"))
    }

    fn authority(with_id: bool) -> (Authority, std::path::PathBuf, std::path::PathBuf) {
        let (db, key) = temp_paths(if with_id { "id" } else { "legacy" });
        let source = EventSourceId([3; 16]);
        let authority = if with_id {
            Authority::initialize_with_authority_id(&db, &key, source, 1, [9; 32]).unwrap()
        } else {
            Authority::initialize(&db, &key, source, 1).unwrap()
        };
        (authority, db, key)
    }

    fn sample() -> DistributionEnvelope {
        DistributionEnvelope {
            message_type: MessageType::IncrementalUpdate,
            authority_id: [9; 32],
            key_id: [8; 32],
            source: EventSourceId([7; 16]),
            epoch: 4,
            source_cursor: 12,
            payload: vec![0, 1, 0xff],
        }
    }

    fn authority_with_signer() -> (
        Authority,
        AuthorityKeypair,
        std::path::PathBuf,
        std::path::PathBuf,
    ) {
        let (db, key) = temp_paths("payload");
        let signer = AuthorityKeypair::generate_and_store(&key).unwrap();
        let authority = Authority::initialize_with_authority_id(
            &db,
            &key,
            EventSourceId([0x31; 16]),
            1,
            [0x91; 32],
        )
        .unwrap();
        (authority, signer, db, key)
    }

    fn credential_update(signer: &AuthorityKeypair) -> (DistributionUpdate, TrustPolicy) {
        let lease_id = LeaseId([0x44; 16]);
        let credential = Credential::issue(
            Binding {
                ipv4: [192, 0, 2, 44],
                mac: [2, 0, 0, 0, 0, 44],
                host_public_key: HostKeypair::generate().public_key(),
                generation: 7,
                lease_id,
                expiry: 10_000,
            },
            signer,
        );
        let trust = TrustPolicy::ed25519([signer.public_key_bytes()]).unwrap();
        (
            DistributionUpdate {
                cursor: DistributionCursor {
                    authority_id: [0x91; 32],
                    source: EventSourceId([0x31; 16]),
                    epoch: 3,
                    source_cursor: 19,
                },
                origin: DistributionOrigin::ProviderEvent,
                event_id: Some(EventId([0x55; 16])),
                ipv4: Ipv4Addr::new(192, 0, 2, 44),
                generation: 7,
                state_version: 8,
                lease_id,
                kind: UpdateKind::CredentialIssued(credential),
            },
            trust,
        )
    }

    fn active_record(
        signer: &AuthorityKeypair,
        source: EventSourceId,
        epoch: u64,
        last: u8,
        generation: u64,
    ) -> DistributionActiveBinding {
        let lease_id = LeaseId([last; 16]);
        let mac = [2, 0, 0, 0, 0, last];
        let ipv4 = Ipv4Addr::new(192, 0, 2, last);
        let credential = Credential::issue(
            Binding {
                ipv4: ipv4.octets(),
                mac,
                host_public_key: HostKeypair::generate().public_key(),
                generation,
                lease_id,
                expiry: 10_000,
            },
            signer,
        );
        DistributionActiveBinding {
            source,
            epoch,
            client_id: crate::ClientId([last; 16]),
            ipv4,
            mac,
            lease_id,
            generation,
            state_version: generation + 1,
            expires_at: 10_000,
            credential,
        }
    }

    fn revocation_record(
        source: EventSourceId,
        epoch: u64,
        cursor: u64,
        last: u8,
        origin: DistributionOrigin,
        event_id: Option<EventId>,
    ) -> DistributionRevocation {
        DistributionRevocation {
            source,
            epoch,
            source_cursor: cursor,
            origin,
            event_id,
            tombstone: crate::RevocationTombstone {
                ipv4: Ipv4Addr::new(192, 0, 2, last),
                mac: [2, 0, 0, 0, 0, last],
                lease_id: LeaseId([last; 16]),
                generation: 1,
                state_version: 2,
                revoked_at: 50,
                reason: RevocationReason::Released,
            },
        }
    }

    fn make_page(
        source: EventSourceId,
        epoch: u64,
        cursor: u64,
        active_bindings: Vec<DistributionActiveBinding>,
        revocations: Vec<DistributionRevocation>,
    ) -> ReconciliationPage {
        ReconciliationPage {
            source,
            epoch,
            snapshot_id: [0x81; 16],
            generated_at: 100,
            snapshot_cursor: cursor,
            page_index: 0,
            page_count: 1,
            is_final_page: true,
            active_bindings,
            revocations,
        }
    }

    #[test]
    fn incremental_credential_roundtrip_preserves_projection_fields() {
        let signer = AuthorityKeypair::generate();
        let (update, credential_trust) = credential_update(&signer);
        let bytes = encode_incremental_update(&update, &credential_trust, 100).unwrap();
        assert_eq!(bytes.len(), 232);
        assert_eq!(bytes[0], 1);
        assert_eq!(bytes[1], IncrementalKind::CredentialIssued as u8);
        assert_eq!(&bytes[2..18], &[0x31; 16]);
        assert_eq!(&bytes[18..26], &3u64.to_be_bytes());
        assert_eq!(&bytes[26..34], &19u64.to_be_bytes());
        let decoded =
            decode_incremental_update(&bytes, [0x91; 32], &credential_trust, 100).unwrap();
        assert_eq!(decoded, update);
        assert_eq!(
            encode_incremental_update(&decoded, &credential_trust, 100).unwrap(),
            bytes
        );

        let mut renewal = update.clone();
        if let UpdateKind::CredentialIssued(credential) = &renewal.kind {
            renewal.kind = UpdateKind::CredentialRenewed(credential.clone());
        }
        let renewal_bytes = encode_incremental_update(&renewal, &credential_trust, 100).unwrap();
        assert_eq!(renewal_bytes[1], IncrementalKind::CredentialRenewed as u8);
        assert_eq!(
            decode_incremental_update(&renewal_bytes, [0x91; 32], &credential_trust, 100).unwrap(),
            renewal
        );

        let mut mismatch = update;
        mismatch.ipv4 = Ipv4Addr::new(192, 0, 2, 45);
        assert!(matches!(
            encode_incremental_update(&mismatch, &credential_trust, 100),
            Err(DistributionError::CredentialBindingMismatch)
        ));
    }

    #[test]
    fn incremental_authority_revocation_keeps_optional_provenance_absent() {
        let update = DistributionUpdate {
            cursor: DistributionCursor {
                authority_id: [0x91; 32],
                source: EventSourceId([0x32; 16]),
                epoch: u64::MAX,
                source_cursor: u64::MAX,
            },
            origin: DistributionOrigin::AuthorityGenerated,
            event_id: None,
            ipv4: Ipv4Addr::new(198, 51, 100, 8),
            generation: u64::MAX,
            state_version: u64::MAX,
            lease_id: LeaseId([0x66; 16]),
            kind: UpdateKind::Revoked {
                lease_id: LeaseId([0x66; 16]),
                mac: [2, 0, 0, 0, 0, 8],
                reason: RevocationReason::Expired,
                revoked_at: u64::MAX,
            },
        };
        let empty_trust =
            TrustPolicy::ed25519([AuthorityKeypair::generate().public_key_bytes()]).unwrap();
        let bytes = encode_incremental_update(&update, &empty_trust, 0).unwrap();
        assert_eq!(bytes.len(), 87);
        assert_eq!(bytes[54], 2);
        assert_eq!(bytes[55], 0);
        let decoded = decode_incremental_update(&bytes, [0x91; 32], &empty_trust, 0).unwrap();
        assert_eq!(decoded, update);

        let mut provider_revocation = update.clone();
        provider_revocation.origin = DistributionOrigin::ProviderEvent;
        provider_revocation.event_id = Some(EventId([0x77; 16]));
        provider_revocation.cursor.source_cursor = 1;
        let provider_bytes =
            encode_incremental_update(&provider_revocation, &empty_trust, 0).unwrap();
        assert_eq!(provider_bytes[54], 1);
        assert_eq!(provider_bytes[55], 1);
        assert_eq!(
            decode_incremental_update(&provider_bytes, [0x91; 32], &empty_trust, 0).unwrap(),
            provider_revocation
        );

        let mut invalid = update.clone();
        invalid.event_id = Some(EventId([1; 16]));
        assert!(matches!(
            encode_incremental_update(&invalid, &empty_trust, 0),
            Err(DistributionError::InvalidIncrementalRecord)
        ));
        let mut invalid = update;
        invalid.origin = DistributionOrigin::ProviderEvent;
        assert!(matches!(
            encode_incremental_update(&invalid, &empty_trust, 0),
            Err(DistributionError::InvalidIncrementalRecord)
        ));
    }

    #[test]
    fn incremental_decoder_rejects_bad_lengths_enums_optional_flags_and_signatures() {
        let signer = AuthorityKeypair::generate();
        let (update, trust) = credential_update(&signer);
        let encoded = encode_incremental_update(&update, &trust, 100).unwrap();
        for end in 0..encoded.len() {
            assert!(decode_incremental_update(&encoded[..end], [0x91; 32], &trust, 100).is_err());
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(matches!(
            decode_incremental_update(&trailing, [0x91; 32], &trust, 100),
            Err(DistributionError::InvalidIncrementalEncoding)
        ));
        let mut bad_version = encoded.clone();
        bad_version[0] = 2;
        assert!(matches!(
            decode_incremental_update(&bad_version, [0x91; 32], &trust, 100),
            Err(DistributionError::UnsupportedPayloadVersion)
        ));
        let mut bad_kind = encoded.clone();
        bad_kind[1] = 77;
        assert!(matches!(
            decode_incremental_update(&bad_kind, [0x91; 32], &trust, 100),
            Err(DistributionError::InvalidIncrementalRecord)
        ));
        let mut bad_origin = encoded.clone();
        bad_origin[54] = 77;
        assert!(decode_incremental_update(&bad_origin, [0x91; 32], &trust, 100).is_err());
        let mut bad_flag = encoded.clone();
        bad_flag[55] = 2;
        assert!(matches!(
            decode_incremental_update(&bad_flag, [0x91; 32], &trust, 100),
            Err(DistributionError::InvalidIncrementalEncoding)
        ));
        let mut bad_provenance = encoded.clone();
        bad_provenance[54] = 2;
        assert!(matches!(
            decode_incremental_update(&bad_provenance, [0x91; 32], &trust, 100),
            Err(DistributionError::InvalidIncrementalRecord)
        ));
        let mut zero_generation = encoded.clone();
        zero_generation[38..46].fill(0);
        assert!(matches!(
            decode_incremental_update(&zero_generation, [0x91; 32], &trust, 100),
            Err(DistributionError::InvalidIncrementalRecord)
        ));
        let mut oversized = vec![0; MAX_DISTRIBUTION_PAYLOAD + 1];
        oversized[0] = INCREMENTAL_PAYLOAD_VERSION;
        assert!(matches!(
            decode_incremental_update(&oversized, [0x91; 32], &trust, 100),
            Err(DistributionError::Oversized)
        ));
        let mut bad_credential_len = encoded.clone();
        bad_credential_len[88..90].copy_from_slice(&141u16.to_be_bytes());
        assert!(decode_incremental_update(&bad_credential_len, [0x91; 32], &trust, 100).is_err());
        let mut malformed_credential = encoded.clone();
        malformed_credential[104..136].fill(0);
        assert!(matches!(
            decode_incremental_update(&malformed_credential, [0x91; 32], &trust, 100),
            Err(DistributionError::InvalidIncrementalCredential)
        ));
        let mut invalid_signature = encoded;
        invalid_signature[90 + 78] ^= 1;
        assert!(matches!(
            decode_incremental_update(&invalid_signature, [0x91; 32], &trust, 100),
            Err(DistributionError::InvalidIncrementalCredential)
        ));

        let mut bad_reason = encode_incremental_update(
            &DistributionUpdate {
                cursor: DistributionCursor {
                    authority_id: [0x91; 32],
                    source: EventSourceId([0x32; 16]),
                    epoch: 1,
                    source_cursor: 1,
                },
                origin: DistributionOrigin::AuthorityGenerated,
                event_id: None,
                ipv4: Ipv4Addr::new(192, 0, 2, 1),
                generation: 1,
                state_version: 1,
                lease_id: LeaseId([1; 16]),
                kind: UpdateKind::Revoked {
                    lease_id: LeaseId([1; 16]),
                    mac: [2, 0, 0, 0, 0, 1],
                    reason: RevocationReason::Released,
                    revoked_at: 1,
                },
            },
            &trust,
            100,
        )
        .unwrap();
        bad_reason[78] = 99;
        assert!(matches!(
            decode_incremental_update(&bad_reason, [0x91; 32], &trust, 100),
            Err(DistributionError::InvalidIncrementalRecord)
        ));
    }

    #[test]
    fn signed_incremental_updates_verify_and_bind_envelope_fields() {
        let (authority, signer, db, key_path) = authority_with_signer();
        let (update, credential_trust) = credential_update(&signer);
        let signed = sign_incremental_update(&authority, &update, 100).unwrap();
        let wire = signed.encode().unwrap();
        let distribution_trust =
            DistributionTrust::new([0x91; 32], [authority.public_key()]).unwrap();
        let verified =
            verify_incremental_envelope(&distribution_trust, &wire, &credential_trust, 100)
                .unwrap();
        assert_eq!(verified.envelope().envelope(), &signed.envelope);
        assert_eq!(verified.envelope().signature(), &signed.signature);
        assert_eq!(verified.update(), &update);
        let mut wrong_identity = update.clone();
        wrong_identity.cursor.authority_id[0] ^= 1;
        assert!(matches!(
            sign_incremental_update(&authority, &wrong_identity, 100),
            Err(DistributionError::EnvelopePayloadMismatch)
        ));

        let mut tampered = wire.clone();
        tampered[FIXED_UNSIGNED_LEN + 2] ^= 1;
        assert!(matches!(
            verify_incremental_envelope(&distribution_trust, &tampered, &credential_trust, 100),
            Err(DistributionError::InvalidSignature)
        ));
        let mismatched = sign_envelope(
            &authority,
            MessageType::IncrementalUpdate,
            EventSourceId([0x99; 16]),
            update.cursor.epoch,
            update.cursor.source_cursor,
            signed.envelope.payload.clone(),
        )
        .unwrap()
        .encode()
        .unwrap();
        assert!(matches!(
            verify_incremental_envelope(&distribution_trust, &mismatched, &credential_trust, 100),
            Err(DistributionError::EnvelopePayloadMismatch)
        ));
        for (epoch, cursor, message_type) in [
            (
                update.cursor.epoch + 1,
                update.cursor.source_cursor,
                MessageType::IncrementalUpdate,
            ),
            (
                update.cursor.epoch,
                update.cursor.source_cursor + 1,
                MessageType::IncrementalUpdate,
            ),
            (
                update.cursor.epoch,
                update.cursor.source_cursor,
                MessageType::ReconciliationPage,
            ),
        ] {
            let inconsistent = sign_envelope(
                &authority,
                message_type,
                update.cursor.source,
                epoch,
                cursor,
                signed.envelope.payload.clone(),
            )
            .unwrap()
            .encode()
            .unwrap();
            assert!(matches!(
                verify_incremental_envelope(
                    &distribution_trust,
                    &inconsistent,
                    &credential_trust,
                    100
                ),
                Err(DistributionError::EnvelopePayloadMismatch)
            ));
        }
        drop(authority);
        let _ = std::fs::remove_file(db);
        let _ = std::fs::remove_file(key_path);
    }

    #[test]
    fn authority_outbox_projection_flows_through_signed_incremental_codec() {
        let (authority, _signer, db, key_path) = authority_with_signer();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let source = EventSourceId([0x31; 16]);
        let client_id = crate::ClientId([0x41; 16]);
        let lease_id = LeaseId([0x51; 16]);
        authority
            .register_host_key(client_id, HostKeypair::generate().public_key())
            .unwrap();
        authority
            .apply_event(
                &crate::DhcpEvent {
                    source,
                    epoch: 1,
                    sequence: 1,
                    event_id: EventId([0x61; 16]),
                    client_id,
                    lease_id,
                    ipv4: Ipv4Addr::new(192, 0, 2, 61),
                    mac: [2, 0, 0, 0, 0, 61],
                    kind: crate::DhcpEventKind::Ack {
                        expires_at: now + 10_000,
                    },
                },
                now,
            )
            .unwrap();
        let mut updates = authority
            .distribution_updates_since(source, 1, 0, 10)
            .unwrap();
        assert_eq!(updates.len(), 1);
        let update = updates.remove(0);
        assert_eq!(update.cursor.source_cursor, 1);
        assert_eq!(update.event_id, Some(EventId([0x61; 16])));
        let wire = sign_incremental_update(&authority, &update, now)
            .unwrap()
            .encode()
            .unwrap();
        let dist_trust = DistributionTrust::new([0x91; 32], [authority.public_key()]).unwrap();
        let credential_trust = TrustPolicy::ed25519([authority.public_key()]).unwrap();
        let decoded =
            verify_incremental_envelope(&dist_trust, &wire, &credential_trust, now).unwrap();
        assert_eq!(decoded.update().cursor.authority_id, [0x91; 32]);
        assert_eq!(decoded.update().cursor.source, source);
        assert_eq!(decoded.update().cursor.epoch, 1);
        assert_eq!(decoded.update().cursor.source_cursor, 1);
        assert_eq!(decoded.update().event_id, Some(EventId([0x61; 16])));
        drop(authority);
        let _ = std::fs::remove_file(db);
        let _ = std::fs::remove_file(key_path);
    }

    #[test]
    fn reconciliation_active_only_page_sorts_and_preserves_real_fields() {
        let signer = AuthorityKeypair::generate();
        let trust = TrustPolicy::ed25519([signer.public_key_bytes()]).unwrap();
        let source = EventSourceId([0x71; 16]);
        let mut page = make_page(
            source,
            4,
            0,
            vec![
                active_record(&signer, source, 4, 9, 2),
                active_record(&signer, source, 4, 3, 1),
            ],
            vec![],
        );
        let encoded = encode_reconciliation_page(&page, &trust, 100).unwrap();
        assert_eq!(encoded[42..44], 2u16.to_be_bytes());
        assert_eq!(encoded[44..46], 0u16.to_be_bytes());
        let decoded = decode_reconciliation_page(&encoded, source, 4, &trust, 100).unwrap();
        assert_eq!(decoded.active_bindings[0].ipv4, Ipv4Addr::new(192, 0, 2, 3));
        assert_eq!(decoded.active_bindings[1].ipv4, Ipv4Addr::new(192, 0, 2, 9));
        assert_eq!(decoded.snapshot_cursor, 0);
        assert_eq!(decoded.active_bindings[0].source, source);
        assert_eq!(decoded.active_bindings[0].epoch, 4);
        assert_eq!(decoded.active_bindings[0].generation, 1);
        assert_eq!(decoded.active_bindings[0].lease_id, LeaseId([3; 16]));
        assert_eq!(
            decoded.active_bindings[0].credential.to_bytes().len(),
            CREDENTIAL_LEN
        );
        assert_eq!(encoded.len(), RECONCILIATION_PAGE_HEADER_LEN + 2 * 235);
        let mut bad_mac = page.clone();
        bad_mac.active_bindings[0].mac[5] ^= 1;
        assert!(matches!(
            encode_reconciliation_page(&bad_mac, &trust, 100),
            Err(DistributionError::InvalidActiveCredential)
        ));
        let mut bad_expiry = page.clone();
        bad_expiry.active_bindings[0].expires_at += 1;
        assert!(matches!(
            encode_reconciliation_page(&bad_expiry, &trust, 100),
            Err(DistributionError::InvalidActiveCredential)
        ));
        assert!(
            decode_reconciliation_page(&encoded, EventSourceId([0x70; 16]), 4, &trust, 100)
                .is_err()
        );

        page.active_bindings.reverse();
        assert_eq!(
            encode_reconciliation_page(&page, &trust, 100).unwrap(),
            encoded
        );
    }

    #[test]
    fn reconciliation_revocations_preserve_both_provenance_forms_and_sort() {
        let trust =
            TrustPolicy::ed25519([AuthorityKeypair::generate().public_key_bytes()]).unwrap();
        let source = EventSourceId([0x72; 16]);
        let mut page = make_page(
            source,
            5,
            u64::MAX,
            vec![],
            vec![
                revocation_record(
                    source,
                    5,
                    8,
                    8,
                    DistributionOrigin::AuthorityGenerated,
                    None,
                ),
                revocation_record(
                    source,
                    5,
                    2,
                    2,
                    DistributionOrigin::ProviderEvent,
                    Some(EventId([0x22; 16])),
                ),
            ],
        );
        let encoded = encode_reconciliation_page(&page, &trust, 100).unwrap();
        assert_eq!(encoded[42..44], 0u16.to_be_bytes());
        assert_eq!(encoded[44..46], 2u16.to_be_bytes());
        let decoded = decode_reconciliation_page(&encoded, source, 5, &trust, 100).unwrap();
        assert_eq!(decoded.revocations[0].source_cursor, 2);
        assert_eq!(
            decoded.revocations[0].origin,
            DistributionOrigin::ProviderEvent
        );
        assert_eq!(decoded.revocations[0].event_id, Some(EventId([0x22; 16])));
        assert_eq!(decoded.revocations[1].source_cursor, 8);
        assert_eq!(
            decoded.revocations[1].origin,
            DistributionOrigin::AuthorityGenerated
        );
        assert_eq!(decoded.revocations[1].event_id, None);
        let mut invalid_origin = encoded.clone();
        invalid_origin[79] = 99;
        assert!(decode_reconciliation_page(&invalid_origin, source, 5, &trust, 100).is_err());
        let mut invalid_reason = encoded.clone();
        invalid_reason[147] = 99;
        assert!(decode_reconciliation_page(&invalid_reason, source, 5, &trust, 100).is_err());

        let no_event_page = make_page(
            source,
            5,
            8,
            vec![],
            vec![
                revocation_record(
                    source,
                    5,
                    2,
                    2,
                    DistributionOrigin::AuthorityGenerated,
                    None,
                ),
                revocation_record(
                    source,
                    5,
                    8,
                    8,
                    DistributionOrigin::AuthorityGenerated,
                    None,
                ),
            ],
        );
        let mut duplicate_cursor = encode_reconciliation_page(&no_event_page, &trust, 100).unwrap();
        duplicate_cursor[46 + 86 + 25..46 + 86 + 33].copy_from_slice(&2u64.to_be_bytes());
        assert!(matches!(
            decode_reconciliation_page(&duplicate_cursor, source, 5, &trust, 100),
            Err(DistributionError::InvalidReconciliationRecord)
        ));
        page.revocations.reverse();
        assert_eq!(
            encode_reconciliation_page(&page, &trust, 100).unwrap(),
            encoded
        );
    }

    #[test]
    fn reconciliation_mixed_page_rejects_duplicates_and_conflicting_identities() {
        let signer = AuthorityKeypair::generate();
        let trust = TrustPolicy::ed25519([signer.public_key_bytes()]).unwrap();
        let source = EventSourceId([0x73; 16]);
        let mut mixed = make_page(
            source,
            6,
            4,
            vec![active_record(&signer, source, 6, 4, 1)],
            vec![revocation_record(
                source,
                6,
                4,
                5,
                DistributionOrigin::ProviderEvent,
                Some(EventId([5; 16])),
            )],
        );
        let encoded = encode_reconciliation_page(&mixed, &trust, 100).unwrap();
        let decoded = decode_reconciliation_page(&encoded, source, 6, &trust, 100).unwrap();
        assert_eq!(decoded.active_bindings.len(), 1);
        assert_eq!(decoded.revocations.len(), 1);

        mixed.active_bindings.push(mixed.active_bindings[0].clone());
        assert!(matches!(
            encode_reconciliation_page(&mixed, &trust, 100),
            Err(DistributionError::InvalidReconciliationRecord)
        ));
        mixed.active_bindings.pop();
        let mut same_ip = active_record(&signer, source, 6, 4, 2);
        same_ip.state_version = 4;
        mixed.active_bindings.push(same_ip);
        assert!(matches!(
            encode_reconciliation_page(&mixed, &trust, 100),
            Err(DistributionError::InvalidReconciliationRecord)
        ));
        mixed.active_bindings.pop();
        let mut active_revoked = mixed.clone();
        active_revoked.revocations[0] = revocation_record(
            source,
            6,
            4,
            4,
            DistributionOrigin::ProviderEvent,
            Some(EventId([4; 16])),
        );
        assert!(matches!(
            encode_reconciliation_page(&active_revoked, &trust, 100),
            Err(DistributionError::InvalidReconciliationRecord)
        ));
        let mut one = make_page(
            source,
            6,
            4,
            vec![active_record(&signer, source, 6, 4, 1)],
            vec![],
        );
        let mut duplicate_wire = encode_reconciliation_page(&one, &trust, 100).unwrap();
        duplicate_wire[42..44].copy_from_slice(&2u16.to_be_bytes());
        let record = duplicate_wire[46..].to_vec();
        duplicate_wire.extend_from_slice(&record);
        assert!(matches!(
            decode_reconciliation_page(&duplicate_wire, source, 6, &trust, 100),
            Err(DistributionError::InvalidReconciliationRecord)
        ));
        one.active_bindings.clear();
        one.active_bindings.extend(
            (0..=MAX_RECONCILIATION_PAGE_RECORDS).map(|_| active_record(&signer, source, 6, 4, 1)),
        );
        assert!(matches!(
            encode_reconciliation_page(&one, &trust, 100),
            Err(DistributionError::OversizedReconciliationPage)
        ));
        let mut conflicting = mixed.revocations[0].clone();
        conflicting.tombstone.state_version += 1;
        mixed.revocations.push(conflicting);
        assert!(matches!(
            encode_reconciliation_page(&mixed, &trust, 100),
            Err(DistributionError::InvalidReconciliationRecord)
        ));
    }

    #[test]
    fn reconciliation_page_metadata_and_decoder_are_strict() {
        let trust =
            TrustPolicy::ed25519([AuthorityKeypair::generate().public_key_bytes()]).unwrap();
        let source = EventSourceId([0x74; 16]);
        let empty = make_page(source, 1, 0, vec![], vec![]);
        let bytes = encode_reconciliation_page(&empty, &trust, 0).unwrap();
        assert_eq!(bytes.len(), RECONCILIATION_PAGE_HEADER_LEN);
        assert_eq!(
            decode_reconciliation_page(&bytes, source, 1, &trust, 0).unwrap(),
            empty
        );

        for (page_index, is_final_page) in [(0, false), (1, false), (2, true)] {
            let mut part = empty.clone();
            part.page_index = page_index;
            part.page_count = 3;
            part.is_final_page = is_final_page;
            let wire = encode_reconciliation_page(&part, &trust, 0).unwrap();
            assert_eq!(
                decode_reconciliation_page(&wire, source, 1, &trust, 0).unwrap(),
                part
            );
        }

        for (index, count, final_marker) in
            [(0, 0, true), (2, 2, true), (0, 2, true), (1, 2, false)]
        {
            let mut invalid = empty.clone();
            invalid.page_index = index;
            invalid.page_count = count;
            invalid.is_final_page = final_marker;
            assert!(encode_reconciliation_page(&invalid, &trust, 0).is_err());
        }
        let mut bad_id = empty.clone();
        bad_id.snapshot_id = [0; 16];
        assert!(encode_reconciliation_page(&bad_id, &trust, 0).is_err());
        let mut bad_timestamp = empty.clone();
        bad_timestamp.generated_at = 0;
        assert!(encode_reconciliation_page(&bad_timestamp, &trust, 0).is_err());
        let mut boundary = empty.clone();
        boundary.generated_at = u64::MAX;
        boundary.snapshot_cursor = u64::MAX;
        assert!(encode_reconciliation_page(&boundary, &trust, 0).is_ok());

        let mut unknown_version = bytes.clone();
        unknown_version[0] = 2;
        assert!(matches!(
            decode_reconciliation_page(&unknown_version, source, 1, &trust, 0),
            Err(DistributionError::UnsupportedPayloadVersion)
        ));
        let mut bad_final = bytes.clone();
        bad_final[41] = 2;
        assert!(decode_reconciliation_page(&bad_final, source, 1, &trust, 0).is_err());
        let mut too_many = bytes.clone();
        too_many[42..44].copy_from_slice(&1025u16.to_be_bytes());
        assert!(matches!(
            decode_reconciliation_page(&too_many, source, 1, &trust, 0),
            Err(DistributionError::OversizedReconciliationPage)
        ));
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_reconciliation_page(&trailing, source, 1, &trust, 0).is_err());
        let oversized = vec![0; MAX_DISTRIBUTION_PAYLOAD + 1];
        assert!(matches!(
            decode_reconciliation_page(&oversized, source, 1, &trust, 0),
            Err(DistributionError::OversizedReconciliationPage)
        ));
        assert!(
            decode_reconciliation_page(&bytes[..bytes.len() - 1], source, 1, &trust, 0).is_err()
        );
    }

    #[test]
    fn reconciliation_decoder_rejects_out_of_order_records_and_invalid_credentials() {
        let signer = AuthorityKeypair::generate();
        let trust = TrustPolicy::ed25519([signer.public_key_bytes()]).unwrap();
        let source = EventSourceId([0x75; 16]);
        let page = make_page(
            source,
            2,
            0,
            vec![
                active_record(&signer, source, 2, 1, 1),
                active_record(&signer, source, 2, 2, 1),
            ],
            vec![],
        );
        let mut encoded = encode_reconciliation_page(&page, &trust, 100).unwrap();
        for end in 0..encoded.len() {
            assert!(decode_reconciliation_page(&encoded[..end], source, 2, &trust, 100).is_err());
        }
        let mut bad_type = encoded.clone();
        bad_type[46] = 99;
        assert!(matches!(
            decode_reconciliation_page(&bad_type, source, 2, &trust, 100),
            Err(DistributionError::InvalidReconciliationRecord)
        ));
        const ACTIVE_LEN: usize = 235;
        let first = encoded[46..46 + ACTIVE_LEN].to_vec();
        let second = encoded[46 + ACTIVE_LEN..46 + ACTIVE_LEN * 2].to_vec();
        encoded[46..46 + ACTIVE_LEN].copy_from_slice(&second);
        encoded[46 + ACTIVE_LEN..46 + ACTIVE_LEN * 2].copy_from_slice(&first);
        assert!(matches!(
            decode_reconciliation_page(&encoded, source, 2, &trust, 100),
            Err(DistributionError::InvalidReconciliationRecord)
        ));

        let revocations = make_page(
            source,
            2,
            2,
            vec![],
            vec![
                revocation_record(
                    source,
                    2,
                    1,
                    1,
                    DistributionOrigin::AuthorityGenerated,
                    None,
                ),
                revocation_record(
                    source,
                    2,
                    2,
                    2,
                    DistributionOrigin::AuthorityGenerated,
                    None,
                ),
            ],
        );
        let mut revocation_wire = encode_reconciliation_page(&revocations, &trust, 100).unwrap();
        const REVOCATION_NO_EVENT_LEN: usize = 86;
        let first = revocation_wire[46..46 + REVOCATION_NO_EVENT_LEN].to_vec();
        let second = revocation_wire
            [46 + REVOCATION_NO_EVENT_LEN..46 + 2 * REVOCATION_NO_EVENT_LEN]
            .to_vec();
        revocation_wire[46..46 + REVOCATION_NO_EVENT_LEN].copy_from_slice(&second);
        revocation_wire[46 + REVOCATION_NO_EVENT_LEN..46 + 2 * REVOCATION_NO_EVENT_LEN]
            .copy_from_slice(&first);
        assert!(matches!(
            decode_reconciliation_page(&revocation_wire, source, 2, &trust, 100),
            Err(DistributionError::InvalidReconciliationRecord)
        ));

        let mut invalid_credential = encode_reconciliation_page(&page, &trust, 100).unwrap();
        invalid_credential[139 + 78] ^= 1;
        assert!(matches!(
            decode_reconciliation_page(&invalid_credential, source, 2, &trust, 100),
            Err(DistributionError::InvalidActiveCredential)
        ));
    }

    #[test]
    fn signed_reconciliation_page_binds_source_epoch_cursor_and_authority() {
        let (authority, signer, db, key_path) = authority_with_signer();
        let source = EventSourceId([0x31; 16]);
        let active = active_record(&signer, source, 1, 7, 1);
        let projection = DistributionReconciliation {
            source,
            epoch: 1,
            cursor: DistributionCursor {
                authority_id: [0x91; 32],
                source,
                epoch: 1,
                source_cursor: 0,
            },
            generated_at: 100,
            active_bindings: vec![active.clone()],
            revocations: vec![],
        };
        let page = ReconciliationPage::from_projection(
            &projection,
            [0x81; 16],
            0,
            1,
            true,
            projection.active_bindings.clone(),
            vec![],
        )
        .unwrap();
        let signed = sign_reconciliation_page(&authority, &page, 100).unwrap();
        let wire = signed.encode().unwrap();
        let distribution_trust =
            DistributionTrust::new([0x91; 32], [authority.public_key()]).unwrap();
        let credential_trust = TrustPolicy::ed25519([authority.public_key()]).unwrap();
        let verified =
            verify_reconciliation_envelope(&distribution_trust, &wire, &credential_trust, 100)
                .unwrap();
        assert_eq!(verified.envelope().envelope(), &signed.envelope);
        assert_eq!(verified.envelope().signature(), &signed.signature);
        assert_eq!(verified.page(), &page);

        let mut tampered = wire.clone();
        tampered[FIXED_UNSIGNED_LEN + RECONCILIATION_PAGE_HEADER_LEN] ^= 1;
        assert!(matches!(
            verify_reconciliation_envelope(&distribution_trust, &tampered, &credential_trust, 100),
            Err(DistributionError::InvalidSignature)
        ));
        for (authority_id, envelope_source, envelope_epoch, cursor) in [
            ([0x91; 32], EventSourceId([0x99; 16]), 1, 0),
            ([0x91; 32], source, 2, 0),
            ([0x91; 32], source, 1, 1),
            ([0x92; 32], source, 1, 0),
        ] {
            let inconsistent = DistributionEnvelope {
                message_type: MessageType::ReconciliationPage,
                authority_id,
                key_id: key_id(&authority.public_key()),
                source: envelope_source,
                epoch: envelope_epoch,
                source_cursor: cursor,
                payload: signed.envelope.payload.clone(),
            };
            let unsigned = inconsistent.encode_unsigned().unwrap();
            let signature = authority.sign_distribution_bytes(&unsigned).unwrap();
            let inconsistent_wire = SignedDistributionEnvelope {
                envelope: inconsistent,
                signature,
            }
            .encode()
            .unwrap();
            let result = verify_reconciliation_envelope(
                &distribution_trust,
                &inconsistent_wire,
                &credential_trust,
                100,
            );
            if authority_id != [0x91; 32] {
                assert!(matches!(result, Err(DistributionError::WrongAuthority)));
            } else {
                assert!(matches!(
                    result,
                    Err(DistributionError::EnvelopePayloadMismatch)
                        | Err(DistributionError::InvalidReconciliationRecord)
                ));
            }
        }
        drop(authority);
        let _ = std::fs::remove_file(db);
        let _ = std::fs::remove_file(key_path);
    }

    #[test]
    fn canonical_round_trip_and_layout() {
        let unsigned = sample().encode_unsigned().unwrap();
        assert_eq!(&unsigned[..10], MAGIC);
        assert_eq!(&unsigned[10..12], &VERSION.to_be_bytes());
        assert_eq!(unsigned[12], MessageType::IncrementalUpdate as u8);
        let mut bytes = unsigned.clone();
        bytes.extend_from_slice(&[4; 64]);
        let decoded = SignedDistributionEnvelope::decode(&bytes).unwrap();
        assert_eq!(decoded.envelope, sample());
        assert_eq!(decoded.encode().unwrap(), bytes);
    }

    #[test]
    fn rejects_truncated_trailing_oversized_and_noncanonical_frames() {
        let mut bytes = sample().encode_unsigned().unwrap();
        bytes.extend_from_slice(&[1; 64]);
        for end in 0..bytes.len() {
            assert!(SignedDistributionEnvelope::decode(&bytes[..end]).is_err());
        }
        let mut bad_magic = bytes.clone();
        bad_magic[0] ^= 1;
        assert!(matches!(
            SignedDistributionEnvelope::decode(&bad_magic),
            Err(DistributionError::Malformed)
        ));
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(matches!(
            SignedDistributionEnvelope::decode(&trailing),
            Err(DistributionError::Malformed)
        ));
        let mut bad_version = bytes.clone();
        bad_version[11] = 2;
        assert!(matches!(
            SignedDistributionEnvelope::decode(&bad_version),
            Err(DistributionError::UnsupportedVersion)
        ));
        let mut bad_type = bytes.clone();
        bad_type[12] = 99;
        assert!(matches!(
            SignedDistributionEnvelope::decode(&bad_type),
            Err(DistributionError::InvalidMessageType)
        ));
        let mut bad_len = bytes.clone();
        bad_len[112] = 4;
        assert!(matches!(
            SignedDistributionEnvelope::decode(&bad_len),
            Err(DistributionError::Malformed)
        ));
        let mut oversized = bytes;
        oversized[109..113].copy_from_slice(&((MAX_DISTRIBUTION_PAYLOAD as u32) + 1).to_be_bytes());
        assert!(matches!(
            SignedDistributionEnvelope::decode(&oversized),
            Err(DistributionError::Oversized)
        ));
    }

    #[test]
    fn signs_and_verifies_envelope_and_rejects_tampering_and_wrong_trust() {
        let (authority, db, key_path) = authority(true);
        let source = EventSourceId([3; 16]);
        let signed = sign_envelope(
            &authority,
            MessageType::ReconciliationPage,
            source,
            2,
            1,
            b"opaque".to_vec(),
        )
        .unwrap();
        let bytes = signed.encode().unwrap();
        let trust = DistributionTrust::new([9; 32], [authority.public_key()]).unwrap();
        let verified = trust.verify(&bytes).unwrap();
        assert_eq!(verified.envelope(), &signed.envelope);
        assert_eq!(verified.signature(), &signed.signature);

        let mut tampered = bytes.clone();
        tampered[FIXED_UNSIGNED_LEN] ^= 1;
        assert!(matches!(
            trust.verify(&tampered),
            Err(DistributionError::InvalidSignature)
        ));
        for offset in [12usize, 13, 45, 77, 93, 101] {
            let mut changed = bytes.clone();
            changed[offset] ^= 1;
            assert!(matches!(
                trust.verify(&changed),
                Err(DistributionError::InvalidSignature)
                    | Err(DistributionError::WrongAuthority)
                    | Err(DistributionError::WrongKeyId)
                    | Err(DistributionError::InvalidMessageType)
            ));
        }
        let other_authority = DistributionTrust::new([10; 32], [authority.public_key()]).unwrap();
        assert!(matches!(
            other_authority.verify(&bytes),
            Err(DistributionError::WrongAuthority)
        ));
        let unrelated = AuthorityKeypair::generate();
        let wrong_key = DistributionTrust::new([9; 32], [unrelated.public_key_bytes()]).unwrap();
        assert!(matches!(
            wrong_key.verify(&bytes),
            Err(DistributionError::WrongKeyId)
        ));

        let mut wrong_key_id = bytes.clone();
        wrong_key_id[45] ^= 1;
        assert!(matches!(
            trust.verify(&wrong_key_id),
            Err(DistributionError::WrongKeyId)
        ));

        drop(authority);
        let _ = std::fs::remove_file(db);
        let _ = std::fs::remove_file(key_path);
    }

    #[test]
    fn signature_without_distribution_domain_is_rejected() {
        let key = SigningKey::from_bytes(&[0x5a; 32]);
        let mut envelope = sample();
        envelope.key_id = key_id(&key.verifying_key().to_bytes());
        let unsigned = envelope.encode_unsigned().unwrap();
        let signed = SignedDistributionEnvelope {
            envelope,
            signature: key.sign(&unsigned).to_bytes(),
        };
        let trust = DistributionTrust::new([9; 32], [key.verifying_key().to_bytes()]).unwrap();
        assert!(matches!(
            trust.verify(&signed.encode().unwrap()),
            Err(DistributionError::InvalidSignature)
        ));
    }

    #[test]
    fn authority_keypair_distribution_signer_rejects_arbitrary_bytes() {
        let key = AuthorityKeypair::generate();
        assert!(matches!(
            key.sign_distribution_envelope(b"not an envelope"),
            Err(dauth_credentials::Error::InvalidDistributionEnvelope)
        ));
        let mut envelope = sample();
        envelope.key_id = key_id(&key.public_key_bytes());
        let canonical = envelope.encode_unsigned().unwrap();
        assert!(key.sign_distribution_envelope(&canonical).is_ok());
        envelope.key_id[0] ^= 1;
        assert!(matches!(
            key.sign_distribution_envelope(&envelope.encode_unsigned().unwrap()),
            Err(dauth_credentials::Error::InvalidDistributionEnvelope)
        ));
    }

    #[test]
    fn authority_and_signing_key_debug_output_redacts_private_material() {
        let key = AuthorityKeypair::generate();
        assert_eq!(format!("{key:?}"), "AuthorityKeypair([REDACTED])");
        let (authority, db, key_path) = authority(true);
        let rendered = format!("{authority:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("signing_key: \"[REDACTED]\""));
        drop(authority);
        let _ = std::fs::remove_file(db);
        let _ = std::fs::remove_file(key_path);
    }

    #[test]
    fn legacy_authority_fails_before_distribution_signing() {
        let (authority, db, key_path) = authority(false);
        let result = sign_envelope(
            &authority,
            MessageType::IncrementalUpdate,
            EventSourceId([3; 16]),
            1,
            1,
            vec![],
        );
        assert!(matches!(
            result,
            Err(DistributionError::Authority(
                AuthorityError::AuthorityIdRequired
            ))
        ));
        drop(authority);
        let _ = std::fs::remove_file(db);
        let _ = std::fs::remove_file(key_path);
    }

    #[test]
    fn trust_rejects_duplicate_and_invalid_public_keys() {
        let key = AuthorityKeypair::generate().public_key_bytes();
        assert!(matches!(
            DistributionTrust::new([1; 32], [key, key]),
            Err(DistributionError::DuplicateTrustedKey)
        ));
        assert!(matches!(
            DistributionTrust::new([1; 32], [[0; 32]]),
            Err(DistributionError::InvalidTrustedKey)
        ));
    }
}
