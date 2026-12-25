use std::fmt;
use std::fs::{self, OpenOptions};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use dauth_credentials::{
    AuthorityKeypair, Binding, Credential, HostPublicKey, LeaseId, CREDENTIAL_LEN,
};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};

use crate::error::AuthorityError;
use crate::event::{
    ActiveBinding, ApplyOutcome, ClientId, DhcpEvent, DhcpEventKind, DistributionActiveBinding,
    DistributionCursor, DistributionOrigin, DistributionReconciliation, DistributionRevocation,
    DistributionUpdate, EventId, EventSourceId, LifecycleUpdate, ReconciliationSnapshot,
    RevocationReason, RevocationTombstone, UpdateKind,
};

const SCHEMA: &str = r#"
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS metadata (
    name TEXT PRIMARY KEY NOT NULL,
    value BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS event_sources (
    source_id BLOB PRIMARY KEY NOT NULL CHECK(length(source_id) = 16),
    epoch INTEGER NOT NULL CHECK(epoch > 0)
);
CREATE TABLE IF NOT EXISTS source_epoch_transitions (
    source_id BLOB NOT NULL CHECK(length(source_id) = 16),
    previous_epoch INTEGER NOT NULL,
    authorized_epoch INTEGER NOT NULL,
    authorized_at INTEGER NOT NULL,
    PRIMARY KEY(source_id, authorized_epoch),
    FOREIGN KEY(source_id) REFERENCES event_sources(source_id)
);
CREATE TABLE IF NOT EXISTS registered_hosts (
    client_id BLOB PRIMARY KEY NOT NULL CHECK(length(client_id) = 16),
    host_key BLOB NOT NULL CHECK(length(host_key) = 32)
);
CREATE TABLE IF NOT EXISTS event_watermarks (
    source_id BLOB NOT NULL,
    epoch INTEGER NOT NULL,
    ipv4 BLOB NOT NULL CHECK(length(ipv4) = 4),
    sequence INTEGER NOT NULL,
    PRIMARY KEY(source_id, epoch, ipv4),
    FOREIGN KEY(source_id) REFERENCES event_sources(source_id)
);
CREATE TABLE IF NOT EXISTS processed_events (
    source_id BLOB NOT NULL,
    epoch INTEGER NOT NULL,
    event_id BLOB NOT NULL CHECK(length(event_id) = 16),
    payload BLOB NOT NULL,
    PRIMARY KEY(source_id, epoch, event_id),
    FOREIGN KEY(source_id) REFERENCES event_sources(source_id)
);
CREATE TABLE IF NOT EXISTS bindings (
    ipv4 BLOB PRIMARY KEY NOT NULL CHECK(length(ipv4) = 4),
    client_id BLOB NOT NULL CHECK(length(client_id) = 16),
    mac BLOB NOT NULL CHECK(length(mac) = 6),
    lease_id BLOB NOT NULL CHECK(length(lease_id) = 16),
    generation INTEGER NOT NULL,
    state_version INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    status INTEGER NOT NULL CHECK(status IN (0, 1, 2)),
    source_id BLOB NOT NULL CHECK(length(source_id) = 16),
    epoch INTEGER NOT NULL,
    sequence INTEGER NOT NULL,
    FOREIGN KEY(client_id) REFERENCES registered_hosts(client_id),
    FOREIGN KEY(source_id) REFERENCES event_sources(source_id)
);
CREATE TABLE IF NOT EXISTS revocations (
    ipv4 BLOB NOT NULL CHECK(length(ipv4) = 4),
    mac BLOB NOT NULL CHECK(length(mac) = 6),
    lease_id BLOB NOT NULL CHECK(length(lease_id) = 16),
    generation INTEGER NOT NULL,
    state_version INTEGER NOT NULL,
    revoked_at INTEGER NOT NULL,
    reason INTEGER NOT NULL CHECK(reason IN (1, 2, 3)),
    provenance_status INTEGER NOT NULL DEFAULT 1 CHECK(provenance_status IN (0, 1)),
    source_id BLOB,
    epoch INTEGER,
    origin INTEGER,
    event_id BLOB,
    source_cursor INTEGER,
    CHECK((provenance_status = 1 AND source_id IS NULL AND epoch IS NULL AND origin IS NULL AND event_id IS NULL AND source_cursor IS NULL) OR
          (provenance_status = 0 AND source_id IS NOT NULL AND length(source_id) = 16 AND epoch IS NOT NULL AND epoch > 0 AND origin IS NOT NULL AND origin IN (1, 2) AND source_cursor IS NOT NULL AND source_cursor > 0 AND ((origin = 1 AND event_id IS NOT NULL AND length(event_id) = 16) OR (origin = 2 AND event_id IS NULL)))),
    PRIMARY KEY(ipv4, lease_id, generation)
);
CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ipv4 BLOB NOT NULL CHECK(length(ipv4) = 4),
    generation INTEGER NOT NULL,
    state_version INTEGER NOT NULL,
    lease_id BLOB NOT NULL CHECK(length(lease_id) = 16),
    kind INTEGER NOT NULL CHECK(kind IN (1, 2, 3, 4, 5)),
    payload BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    provenance_status INTEGER NOT NULL DEFAULT 1 CHECK(provenance_status IN (0, 1)),
    source_id BLOB,
    epoch INTEGER,
    origin INTEGER,
    event_id BLOB,
    source_cursor INTEGER,
    CHECK((provenance_status = 1 AND source_id IS NULL AND epoch IS NULL AND origin IS NULL AND event_id IS NULL AND source_cursor IS NULL) OR
          (provenance_status = 0 AND source_id IS NOT NULL AND length(source_id) = 16 AND epoch IS NOT NULL AND epoch > 0 AND origin IS NOT NULL AND origin IN (1, 2) AND source_cursor IS NOT NULL AND source_cursor > 0 AND ((origin = 1 AND event_id IS NOT NULL AND length(event_id) = 16) OR (origin = 2 AND event_id IS NULL))))
);
CREATE TABLE IF NOT EXISTS source_delivery_cursors (
    source_id BLOB NOT NULL CHECK(length(source_id) = 16),
    epoch INTEGER NOT NULL CHECK(epoch > 0),
    next_cursor INTEGER NOT NULL CHECK(next_cursor > 0),
    PRIMARY KEY(source_id, epoch)
);
CREATE INDEX IF NOT EXISTS outbox_source_stream ON outbox(source_id, epoch, source_cursor);
CREATE INDEX IF NOT EXISTS revocations_source_stream ON revocations(source_id, epoch, source_cursor);
"#;
const DB_SCHEMA_VERSION: i64 = 2;
const LEGACY_SCHEMA_VERSION: i64 = 1;

/// SQLite-backed DAuth authority. One connection is serialized in-process;
/// `BEGIN IMMEDIATE` also serializes writers from other processes.
pub struct Authority {
    connection: Mutex<Connection>,
    signing_key: AuthorityKeypair,
    database_path: PathBuf,
    authority_id: Option<[u8; 32]>,
}

impl fmt::Debug for Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authority")
            .field("database_path", &self.database_path)
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

impl Authority {
    /// Explicit first-time provisioning. It may create a key only when the DB
    /// has no authority identity. Use `open` for process recovery.
    pub fn initialize(
        database_path: impl AsRef<Path>,
        signing_key_path: impl AsRef<Path>,
        source: EventSourceId,
        initial_epoch: u64,
    ) -> Result<Self, AuthorityError> {
        Self::initialize_internal(database_path, signing_key_path, source, initial_epoch, None)
    }

    /// Initialize with a caller-provisioned stable 32-byte authority identity.
    /// The identity is persisted independently of the signing key.
    pub fn initialize_with_authority_id(
        database_path: impl AsRef<Path>,
        signing_key_path: impl AsRef<Path>,
        source: EventSourceId,
        initial_epoch: u64,
        authority_id: [u8; 32],
    ) -> Result<Self, AuthorityError> {
        Self::initialize_internal(
            database_path,
            signing_key_path,
            source,
            initial_epoch,
            Some(authority_id),
        )
    }

    fn initialize_internal(
        database_path: impl AsRef<Path>,
        signing_key_path: impl AsRef<Path>,
        source: EventSourceId,
        initial_epoch: u64,
        authority_id: Option<[u8; 32]>,
    ) -> Result<Self, AuthorityError> {
        if initial_epoch == 0 || source.0 == [0; 16] {
            return Err(AuthorityError::InvalidEpochTransition);
        }
        let database_path = database_path.as_ref().to_owned();
        let signing_key_path = signing_key_path.as_ref();
        let mut connection = open_database(&database_path)?;
        connection.execute_batch(SCHEMA)?;
        set_database_pragmas(&connection)?;

        if metadata(&connection, "authority_public_key")?.is_some() {
            return Err(AuthorityError::AlreadyInitialized);
        }
        if has_orphaned_state(&connection)? {
            return Err(AuthorityError::OrphanedDatabaseState);
        }

        let signing_key = match fs::symlink_metadata(signing_key_path) {
            Ok(_) => AuthorityKeypair::load_from_file(signing_key_path)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                AuthorityKeypair::generate_and_store(signing_key_path)?
            }
            Err(error) => return Err(AuthorityError::KeyFile(error.into())),
        };

        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if metadata_tx(&tx, "authority_public_key")?.is_some() {
            return Err(AuthorityError::AlreadyInitialized);
        }
        tx.execute(
            "INSERT INTO metadata(name, value) VALUES('authority_public_key', ?1)",
            params![signing_key.public_key_bytes().as_slice()],
        )?;
        tx.execute(
            "INSERT INTO metadata(name, value) VALUES('schema_version', ?1)",
            params![DB_SCHEMA_VERSION.to_be_bytes().as_slice()],
        )?;
        if let Some(id) = authority_id {
            tx.execute(
                "INSERT INTO metadata(name, value) VALUES('authority_id', ?1)",
                params![id.as_slice()],
            )?;
        }
        tx.execute(
            "INSERT INTO event_sources(source_id, epoch) VALUES(?1, ?2)",
            params![source.0.as_slice(), to_sql_u64(initial_epoch)?],
        )?;
        tx.commit()?;
        Ok(Self {
            connection: Mutex::new(connection),
            signing_key,
            database_path,
            authority_id,
        })
    }

    /// Recover an initialized authority. Missing, malformed, insecure, or
    /// mismatched key material is an error; this function never creates a key.
    pub fn open(
        database_path: impl AsRef<Path>,
        signing_key_path: impl AsRef<Path>,
    ) -> Result<Self, AuthorityError> {
        Self::open_internal(database_path, signing_key_path, None)
    }

    /// Reopen only when the caller-provisioned stable identity matches exactly.
    pub fn open_with_authority_id(
        database_path: impl AsRef<Path>,
        signing_key_path: impl AsRef<Path>,
        expected_authority_id: [u8; 32],
    ) -> Result<Self, AuthorityError> {
        Self::open_internal(database_path, signing_key_path, Some(expected_authority_id))
    }

    fn open_internal(
        database_path: impl AsRef<Path>,
        signing_key_path: impl AsRef<Path>,
        expected_authority_id: Option<[u8; 32]>,
    ) -> Result<Self, AuthorityError> {
        let database_path = database_path.as_ref().to_owned();
        if !database_path.exists() {
            return Err(AuthorityError::UninitializedDatabase);
        }
        let connection = open_database(&database_path)?;
        set_database_pragmas(&connection)?;
        migrate_to_v2(&connection)?;
        let authority_id = match expected_authority_id {
            Some(expected) => {
                let count: i64 = connection.query_row(
                    "SELECT COUNT(*) FROM metadata WHERE name='authority_id'",
                    [],
                    |r| r.get(0),
                )?;
                if count != 1 {
                    return Err(AuthorityError::InvalidAuthorityIdMetadata);
                }
                let stored = metadata(&connection, "authority_id")?
                    .ok_or(AuthorityError::InvalidAuthorityIdMetadata)?;
                let stored: [u8; 32] = stored
                    .try_into()
                    .map_err(|_| AuthorityError::InvalidAuthorityIdMetadata)?;
                if stored != expected {
                    return Err(AuthorityError::AuthorityIdMismatch);
                }
                Some(stored)
            }
            None => None,
        };
        let stored_key = metadata(&connection, "authority_public_key")?
            .ok_or(AuthorityError::UninitializedDatabase)?;
        let signing_key = AuthorityKeypair::load_from_file(signing_key_path)?;
        if stored_key.as_slice() != signing_key.public_key_bytes() {
            return Err(AuthorityError::AuthorityIdentityMismatch);
        }
        let schema_version = metadata(&connection, "schema_version")?
            .ok_or(AuthorityError::UninitializedDatabase)?;
        if schema_version.as_slice() != DB_SCHEMA_VERSION.to_be_bytes() {
            return Err(AuthorityError::OrphanedDatabaseState);
        }
        let source_count: i64 =
            connection.query_row("SELECT COUNT(*) FROM event_sources", [], |row| row.get(0))?;
        if source_count != 1 {
            return Err(AuthorityError::OrphanedDatabaseState);
        }
        let authority = Self {
            connection: Mutex::new(connection),
            signing_key,
            database_path,
            authority_id,
        };
        authority.process_expirations(unix_now()?)?;
        Ok(authority)
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing_key.public_key_bytes()
    }

    /// Returns the caller-provisioned identity when this authority was opened
    /// through the identity-aware API. Legacy M4 opens return `None`.
    pub fn authority_id(&self) -> Option<[u8; 32]> {
        self.authority_id
    }

    /// Gate for future distribution signing. Legacy M4 authorities have no
    /// provisioned ID and must fail rather than derive one from their key.
    pub fn distribution_authority_id(&self) -> Result<[u8; 32], AuthorityError> {
        self.authority_id.ok_or(AuthorityError::AuthorityIdRequired)
    }

    pub(crate) fn sign_distribution_bytes(
        &self,
        canonical_envelope: &[u8],
    ) -> Result<[u8; 64], AuthorityError> {
        // Keep the identity gate adjacent to the signing operation. Legacy
        // M4 authorities must never acquire an implicit distribution identity.
        self.distribution_authority_id()?;
        Ok(self
            .signing_key
            .sign_distribution_envelope(canonical_envelope)?)
    }

    /// Register a public host key through an explicit trusted onboarding path.
    /// DHCP events can refer to this client but cannot create this trust.
    pub fn register_host_key(
        &self,
        client_id: ClientId,
        host_key: HostPublicKey,
    ) -> Result<(), AuthorityError> {
        self.process_expirations(unix_now()?)?;
        if client_id.0 == [0; 16] {
            return Err(AuthorityError::InvalidEvent("client ID cannot be zero"));
        }
        let mut connection = self.lock()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<Vec<u8>> = tx
            .query_row(
                "SELECT host_key FROM registered_hosts WHERE client_id = ?1",
                params![client_id.0.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        if existing.as_deref() == Some(host_key.to_bytes().as_slice()) {
            tx.commit()?;
            return Ok(());
        }
        if existing.is_some() {
            let active: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM bindings WHERE client_id = ?1 AND status = 0)",
                params![client_id.0.as_slice()],
                |row| row.get(0),
            )?;
            if active {
                return Err(AuthorityError::HostKeyInUse);
            }
            tx.execute(
                "UPDATE registered_hosts SET host_key = ?2 WHERE client_id = ?1",
                params![client_id.0.as_slice(), host_key.to_bytes().as_slice()],
            )?;
        } else {
            tx.execute(
                "INSERT INTO registered_hosts(client_id, host_key) VALUES(?1, ?2)",
                params![client_id.0.as_slice(), host_key.to_bytes().as_slice()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Authorize exactly the next source epoch using an explicit compare-and-
    /// swap. An adapter restart must not reset sequence numbers by itself.
    pub fn authorize_next_epoch(
        &self,
        source: EventSourceId,
        expected_current_epoch: u64,
    ) -> Result<u64, AuthorityError> {
        let next = expected_current_epoch
            .checked_add(1)
            .ok_or(AuthorityError::VersionOverflow)?;
        let mut connection = self.lock()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: Option<i64> = tx
            .query_row(
                "SELECT epoch FROM event_sources WHERE source_id = ?1",
                params![source.0.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        if current.ok_or(AuthorityError::UnknownEventSource)? != to_sql_u64(expected_current_epoch)?
        {
            return Err(AuthorityError::InvalidEpochTransition);
        }
        tx.execute(
            "UPDATE event_sources SET epoch = ?2 WHERE source_id = ?1",
            params![source.0.as_slice(), to_sql_u64(next)?],
        )?;
        tx.execute(
            "INSERT INTO source_epoch_transitions(source_id, previous_epoch, authorized_epoch, authorized_at) VALUES(?1, ?2, ?3, ?4)",
            params![source.0.as_slice(), to_sql_u64(expected_current_epoch)?, to_sql_u64(next)?, to_sql_u64(unix_now()?)?],
        )?;
        tx.commit()?;
        Ok(next)
    }

    pub fn current_source_epoch(&self, source: EventSourceId) -> Result<u64, AuthorityError> {
        let connection = self.lock()?;
        let epoch: Option<i64> = connection
            .query_row(
                "SELECT epoch FROM event_sources WHERE source_id = ?1",
                params![source.0.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        from_sql_u64(epoch.ok_or(AuthorityError::UnknownEventSource)?)
    }

    /// Atomically apply one DHCP lifecycle event and persist all resulting
    /// credential/revocation updates to the durable outbox.
    pub fn apply_event(&self, event: &DhcpEvent, now: u64) -> Result<ApplyOutcome, AuthorityError> {
        let now = effective_now(now)?;
        validate_event_shape(event)?;
        self.process_expirations(now)?;

        let payload = encode_event(event);
        let mut connection = self.lock()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let source_epoch: Option<i64> = tx
            .query_row(
                "SELECT epoch FROM event_sources WHERE source_id = ?1",
                params![event.source.0.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        let source_epoch = source_epoch.ok_or(AuthorityError::UnknownEventSource)?;

        let prior_payload: Option<Vec<u8>> = tx
            .query_row(
                "SELECT payload FROM processed_events WHERE source_id = ?1 AND epoch = ?2 AND event_id = ?3",
                params![event.source.0.as_slice(), to_sql_u64(event.epoch)?, event.event_id.0.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(prior_payload) = prior_payload {
            if prior_payload != payload {
                return Err(AuthorityError::EventIdConflict);
            }
            tx.commit()?;
            return Ok(ApplyOutcome {
                duplicate: true,
                updates: Vec::new(),
            });
        }
        if source_epoch != to_sql_u64(event.epoch)? {
            return Err(AuthorityError::UnauthorizedEpoch);
        }
        let watermark: Option<i64> = tx
            .query_row(
                "SELECT sequence FROM event_watermarks WHERE source_id = ?1 AND epoch = ?2 AND ipv4 = ?3",
                params![event.source.0.as_slice(), to_sql_u64(event.epoch)?, event.ipv4.octets().as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        if watermark.is_some_and(|last| {
            to_sql_u64(event.sequence).map_or(true, |sequence| sequence <= last)
        }) {
            return Err(AuthorityError::StaleEvent);
        }
        validate_event_expiry(event, now)?;

        let before_cursor = current_cursor(&tx)?;
        self.apply_transition(&tx, event, now)?;
        tx.execute(
            "INSERT INTO processed_events(source_id, epoch, event_id, payload) VALUES(?1, ?2, ?3, ?4)",
            params![event.source.0.as_slice(), to_sql_u64(event.epoch)?, event.event_id.0.as_slice(), payload],
        )?;
        tx.execute(
            "INSERT INTO event_watermarks(source_id, epoch, ipv4, sequence) VALUES(?1, ?2, ?3, ?4) \
             ON CONFLICT(source_id, epoch, ipv4) DO UPDATE SET sequence = excluded.sequence",
            params![event.source.0.as_slice(), to_sql_u64(event.epoch)?, event.ipv4.octets().as_slice(), to_sql_u64(event.sequence)?],
        )?;
        let updates = load_updates_after(&tx, before_cursor)?;
        tx.commit()?;
        Ok(ApplyOutcome {
            duplicate: false,
            updates,
        })
    }

    /// Independently expire all due bindings and atomically append durable
    /// revocation tombstones and outbox updates.
    pub fn process_expirations(&self, now: u64) -> Result<usize, AuthorityError> {
        let now = effective_now(now)?;
        let mut connection = self.lock()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let expired = self.process_expirations_tx(&tx, now)?;
        tx.commit()?;
        Ok(expired)
    }

    fn process_expirations_tx(
        &self,
        tx: &Transaction<'_>,
        now: u64,
    ) -> Result<usize, AuthorityError> {
        let mut statement = tx.prepare(
            "SELECT ipv4, client_id, mac, lease_id, generation, state_version, expires_at, status, source_id, epoch \
             FROM bindings WHERE status = 0 AND expires_at <= ?1",
        )?;
        let rows = statement.query_map(params![to_sql_u64(now)?], binding_row_from_sql)?;
        let mut expired = Vec::new();
        for row in rows {
            expired.push(row?);
        }
        drop(statement);

        for row in &expired {
            let state_version = increment(row.state_version)?;
            revoke_tx(
                tx,
                row,
                state_version,
                now,
                RevocationReason::Expired,
                EventSourceId(row.source_id),
                row.epoch,
                2,
                None,
            )?;
            tx.execute(
                "UPDATE bindings SET status = 2, state_version = ?2 WHERE ipv4 = ?1 AND status = 0",
                params![row.ipv4.octets().as_slice(), to_sql_u64(state_version)?],
            )?;
        }
        Ok(expired.len())
    }

    /// Return a current active binding, first enforcing expiry transactionally.
    pub fn active_binding(
        &self,
        ipv4: Ipv4Addr,
        now: u64,
    ) -> Result<Option<ActiveBinding>, AuthorityError> {
        let now = effective_now(now)?;
        let mut connection = self.lock()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.process_expirations_tx(&tx, now)?;
        let row: Option<BindingRow> = tx
            .query_row(
                "SELECT ipv4, client_id, mac, lease_id, generation, state_version, expires_at, status, source_id, epoch \
                 FROM bindings WHERE ipv4 = ?1 AND status = 0 AND expires_at > ?2",
                params![ipv4.octets().as_slice(), to_sql_u64(now)?],
                binding_row_from_sql,
            )
            .optional()?;
        let active = row.map(|row| self.active_from_row(&tx, row)).transpose()?;
        tx.commit()?;
        Ok(active)
    }

    /// Durable outbox delivery. The consumer should persist its cursor only
    /// after applying each update; repeated reads are intentionally safe.
    pub fn updates_since(
        &self,
        cursor: u64,
        now: u64,
    ) -> Result<Vec<LifecycleUpdate>, AuthorityError> {
        let now = effective_now(now)?;
        self.process_expirations(now)?;
        let connection = self.lock()?;
        load_updates_after(&connection, cursor)
    }

    /// Source-scoped distribution updates ordered by source-local cursor.
    /// Limits are bounded to 1..=1024. Any unresolved legacy row blocks the
    /// projection because its source cannot be safely inferred.
    pub fn distribution_updates_since(
        &self,
        source: EventSourceId,
        epoch: u64,
        after: u64,
        limit: usize,
    ) -> Result<Vec<DistributionUpdate>, AuthorityError> {
        if source.0 == [0; 16]
            || epoch == 0
            || after > i64::MAX as u64
            || !(1..=1024).contains(&limit)
        {
            return Err(AuthorityError::InvalidDistributionRequest);
        }
        let now = unix_now()?;
        self.process_expirations(now)?;
        let connection = self.lock()?;
        ensure_distribution_complete(&connection)?;
        let authority_id = self.distribution_authority_id()?;
        let mut statement=connection.prepare("SELECT source_cursor,origin,event_id,ipv4,generation,state_version,lease_id,kind,payload,created_at FROM outbox WHERE source_id=?1 AND epoch=?2 AND source_cursor>?3 ORDER BY source_cursor LIMIT ?4")?;
        let rows = statement.query_map(
            params![
                source.0.as_slice(),
                to_sql_u64(epoch)?,
                to_sql_u64(after)?,
                limit as i64
            ],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, Vec<u8>>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, Vec<u8>>(8)?,
                    r.get::<_, i64>(9)?,
                ))
            },
        )?;
        let mut updates = Vec::new();
        for row in rows {
            let (cursor, origin, event, ip, generation, version, lease, kind, payload, created) =
                row?;
            let origin = distribution_origin(origin)?;
            let event_id = event
                .map(|b| array_from_slice(&b).map(EventId))
                .transpose()?;
            let lease_id = LeaseId(array_from_slice(&lease)?);
            let update_kind = match kind {
                1 | 2 => {
                    if payload.len() != CREDENTIAL_LEN {
                        return Err(AuthorityError::InvalidEvent(
                            "corrupt distribution credential",
                        ));
                    }
                    let c = Credential::from_bytes(&payload)?;
                    if kind == 1 {
                        UpdateKind::CredentialIssued(c)
                    } else {
                        UpdateKind::CredentialRenewed(c)
                    }
                }
                3..=5 => UpdateKind::Revoked {
                    lease_id,
                    mac: array_from_slice(&payload)?,
                    reason: reason_from_code(kind - 2)?,
                    revoked_at: from_sql_u64(created)?,
                },
                _ => {
                    return Err(AuthorityError::InvalidEvent(
                        "unknown distribution update kind",
                    ))
                }
            };
            updates.push(DistributionUpdate {
                cursor: DistributionCursor {
                    authority_id,
                    source,
                    epoch,
                    source_cursor: from_sql_u64(cursor)?,
                },
                origin,
                event_id,
                ipv4: Ipv4Addr::from(array_from_slice(&ip)?),
                generation: from_sql_u64(generation)?,
                state_version: from_sql_u64(version)?,
                lease_id,
                kind: update_kind,
            });
        }
        Ok(updates)
    }

    /// Consistent, bounded source/epoch reconciliation projection. Unknown
    /// historical provenance fails closed instead of being silently omitted.
    pub fn distribution_reconcile(
        &self,
        source: EventSourceId,
        epoch: u64,
        now: u64,
    ) -> Result<DistributionReconciliation, AuthorityError> {
        if source.0 == [0; 16] || epoch == 0 {
            return Err(AuthorityError::InvalidDistributionRequest);
        }
        let now = effective_now(now)?;
        let mut connection = self.lock()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.process_expirations_tx(&tx, now)?;
        ensure_distribution_complete(&tx)?;
        let count:i64=tx.query_row("SELECT count(*) FROM bindings WHERE status=0 AND expires_at>?1 AND source_id=?2 AND epoch=?3",params![to_sql_u64(now)?,source.0.as_slice(),to_sql_u64(epoch)?],|r|r.get(0))?;
        let revoked:i64=tx.query_row("SELECT count(*) FROM revocations WHERE provenance_status=0 AND source_id=?1 AND epoch=?2",params![source.0.as_slice(),to_sql_u64(epoch)?],|r|r.get(0))?;
        if count + revoked > 10_000 {
            return Err(AuthorityError::InvalidDistributionRequest);
        }
        let authority_id = self.distribution_authority_id()?;
        let next: Option<i64> = tx
            .query_row(
                "SELECT next_cursor FROM source_delivery_cursors WHERE source_id=?1 AND epoch=?2",
                params![source.0.as_slice(), to_sql_u64(epoch)?],
                |r| r.get(0),
            )
            .optional()?;
        let cursor = next
            .unwrap_or(1)
            .checked_sub(1)
            .ok_or(AuthorityError::VersionOverflow)?;
        let mut active = Vec::new();
        let mut st=tx.prepare("SELECT ipv4,client_id,mac,lease_id,generation,state_version,expires_at,status,source_id,epoch FROM bindings WHERE status=0 AND expires_at>?1 AND source_id=?2 AND epoch=?3 ORDER BY ipv4")?;
        let rows = st.query_map(
            params![to_sql_u64(now)?, source.0.as_slice(), to_sql_u64(epoch)?],
            binding_row_from_sql,
        )?;
        for row in rows {
            let b = row?;
            let full = self.active_from_row(&tx, b)?;
            active.push(DistributionActiveBinding {
                source,
                epoch,
                client_id: full.client_id,
                ipv4: full.ipv4,
                mac: full.mac,
                lease_id: full.lease_id,
                generation: full.generation,
                state_version: full.state_version,
                expires_at: full.expires_at,
                credential: full.credential,
            });
        }
        drop(st);
        let mut revocations = Vec::new();
        let mut st=tx.prepare("SELECT ipv4,mac,lease_id,generation,state_version,revoked_at,reason,origin,event_id,source_cursor FROM revocations WHERE provenance_status=0 AND source_id=?1 AND epoch=?2 ORDER BY source_cursor")?;
        let rows = st.query_map(params![source.0.as_slice(), to_sql_u64(epoch)?], |r| {
            Ok((
                tombstone_from_sql(r)?,
                r.get::<_, i64>(7)?,
                r.get::<_, Option<Vec<u8>>>(8)?,
                r.get::<_, i64>(9)?,
            ))
        })?;
        for row in rows {
            let (tombstone, origin, event, cursor) = row?;
            revocations.push(DistributionRevocation {
                source,
                epoch,
                source_cursor: from_sql_u64(cursor)?,
                origin: distribution_origin(origin)?,
                event_id: event
                    .map(|b| array_from_slice(&b).map(EventId))
                    .transpose()?,
                tombstone,
            });
        }
        drop(st);
        tx.commit()?;
        Ok(DistributionReconciliation {
            source,
            epoch,
            cursor: DistributionCursor {
                authority_id,
                source,
                epoch,
                source_cursor: from_sql_u64(cursor)?,
            },
            generated_at: now,
            active_bindings: active,
            revocations,
        })
    }

    /// Full reconciliation state including every retained revocation tombstone.
    /// Expiration is enforced before any active binding is returned.
    pub fn reconcile(&self, now: u64) -> Result<ReconciliationSnapshot, AuthorityError> {
        let now = effective_now(now)?;
        let mut connection = self.lock()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.process_expirations_tx(&tx, now)?;
        let mut stmt = tx.prepare(
            "SELECT ipv4, client_id, mac, lease_id, generation, state_version, expires_at, status, source_id, epoch \
             FROM bindings WHERE status = 0 AND expires_at > ?1 ORDER BY ipv4",
        )?;
        let rows = stmt.query_map(params![to_sql_u64(now)?], binding_row_from_sql)?;
        let mut active_bindings = Vec::new();
        for row in rows {
            active_bindings.push(self.active_from_row(&tx, row?)?);
        }
        drop(stmt);
        let mut stmt = tx.prepare(
            "SELECT ipv4, mac, lease_id, generation, state_version, revoked_at, reason FROM revocations ORDER BY ipv4, generation",
        )?;
        let rows = stmt.query_map([], tombstone_from_sql)?;
        let mut revocations = Vec::new();
        for row in rows {
            revocations.push(row?);
        }
        drop(stmt);
        let cursor = current_cursor(&tx)?;
        tx.commit()?;
        Ok(ReconciliationSnapshot {
            generated_at: now,
            cursor,
            active_bindings,
            revocations,
        })
    }

    fn active_from_row(
        &self,
        connection: &Connection,
        row: BindingRow,
    ) -> Result<ActiveBinding, AuthorityError> {
        let host_bytes: Vec<u8> = connection.query_row(
            "SELECT host_key FROM registered_hosts WHERE client_id = ?1",
            params![row.client_id.0.as_slice()],
            |result| result.get(0),
        )?;
        let host_key = HostPublicKey::from_bytes(array_from_slice(&host_bytes)?)?;
        let credential = Credential::issue(
            Binding {
                ipv4: row.ipv4.octets(),
                mac: row.mac,
                host_public_key: host_key,
                generation: row.generation,
                lease_id: row.lease_id,
                expiry: row.expires_at,
            },
            &self.signing_key,
        );
        Ok(ActiveBinding {
            client_id: row.client_id,
            ipv4: row.ipv4,
            mac: row.mac,
            lease_id: row.lease_id,
            generation: row.generation,
            state_version: row.state_version,
            expires_at: row.expires_at,
            credential,
        })
    }

    fn apply_transition(
        &self,
        tx: &Transaction<'_>,
        event: &DhcpEvent,
        now: u64,
    ) -> Result<(), AuthorityError> {
        let current = current_binding_tx(tx, event.ipv4)?;
        let host_bytes: Option<Vec<u8>> = tx
            .query_row(
                "SELECT host_key FROM registered_hosts WHERE client_id = ?1",
                params![event.client_id.0.as_slice()],
                |row| row.get(0),
            )
            .optional()?;

        match event.kind {
            DhcpEventKind::Ack { expires_at } => {
                let host_key = host_bytes.ok_or(AuthorityError::HostNotRegistered)?;
                let host_key = HostPublicKey::from_bytes(array_from_slice(&host_key)?)?;
                if current
                    .as_ref()
                    .is_some_and(|row| row.lease_id == event.lease_id)
                {
                    return Err(AuthorityError::InvalidTransition);
                }
                let generation = match current.as_ref() {
                    Some(row) => {
                        if row.status == STATUS_ACTIVE {
                            revoke_tx(
                                tx,
                                row,
                                increment(row.state_version)?,
                                now,
                                RevocationReason::Reassigned,
                                event.source,
                                event.epoch,
                                1,
                                Some(event.event_id),
                            )?;
                        }
                        increment(row.generation)?
                    }
                    None => 1,
                };
                let version = current
                    .as_ref()
                    .map(|row| increment(row.state_version))
                    .transpose()?
                    .unwrap_or(1);
                let credential = Credential::issue(
                    Binding {
                        ipv4: event.ipv4.octets(),
                        mac: event.mac,
                        host_public_key: host_key,
                        generation,
                        lease_id: event.lease_id,
                        expiry: expires_at,
                    },
                    &self.signing_key,
                );
                write_binding(tx, event, generation, version, expires_at, STATUS_ACTIVE)?;
                insert_credential_update(tx, event, generation, version, true, now, credential)?;
            }
            DhcpEventKind::Renewal { expires_at } => {
                let row = current.ok_or(AuthorityError::BindingNotActive)?;
                if row.status != STATUS_ACTIVE
                    || row.client_id != event.client_id
                    || row.lease_id != event.lease_id
                    || row.mac != event.mac
                    || expires_at <= row.expires_at
                {
                    return Err(AuthorityError::InvalidTransition);
                }
                let host_bytes = host_bytes.ok_or(AuthorityError::HostNotRegistered)?;
                let host_key = HostPublicKey::from_bytes(array_from_slice(&host_bytes)?)?;
                let generation = row.generation;
                let version = increment(row.state_version)?;
                let credential = Credential::issue(
                    Binding {
                        ipv4: event.ipv4.octets(),
                        mac: event.mac,
                        host_public_key: host_key,
                        generation,
                        lease_id: event.lease_id,
                        expiry: expires_at,
                    },
                    &self.signing_key,
                );
                write_binding(tx, event, generation, version, expires_at, STATUS_ACTIVE)?;
                insert_credential_update(tx, event, generation, version, false, now, credential)?;
            }
            DhcpEventKind::Release | DhcpEventKind::Expiration => {
                let reason = if event.kind == DhcpEventKind::Release {
                    RevocationReason::Released
                } else {
                    RevocationReason::Expired
                };
                if let Some(row) = current {
                    if row.status != STATUS_ACTIVE {
                        if row.lease_id == event.lease_id && row.client_id == event.client_id {
                            return Ok(());
                        }
                        return Err(AuthorityError::InvalidTransition);
                    }
                    if row.client_id != event.client_id
                        || row.lease_id != event.lease_id
                        || row.mac != event.mac
                    {
                        return Err(AuthorityError::InvalidTransition);
                    }
                    if reason == RevocationReason::Expired && now < row.expires_at {
                        return Err(AuthorityError::InvalidTransition);
                    }
                    let version = increment(row.state_version)?;
                    revoke_tx(
                        tx,
                        &row,
                        version,
                        now,
                        reason,
                        event.source,
                        event.epoch,
                        1,
                        Some(event.event_id),
                    )?;
                    tx.execute(
                        "UPDATE bindings SET status = ?2, state_version = ?3, source_id = ?4, epoch = ?5, sequence = ?6 WHERE ipv4 = ?1",
                        params![event.ipv4.octets().as_slice(), if reason == RevocationReason::Released { STATUS_RELEASED } else { STATUS_EXPIRED }, to_sql_u64(version)?, event.source.0.as_slice(), to_sql_u64(event.epoch)?, to_sql_u64(event.sequence)?],
                    )?;
                } else {
                    return Err(AuthorityError::BindingNotActive);
                }
            }
        }
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, AuthorityError> {
        self.connection.lock().map_err(|_| AuthorityError::Poisoned)
    }
}

fn open_database(path: &Path) -> Result<Connection, AuthorityError> {
    prepare_database_file(path)?;
    let connection = Connection::open(path)?;
    connection.busy_timeout(std::time::Duration::from_secs(10))?;
    set_database_pragmas(&connection)?;
    Ok(connection)
}

fn migrate_to_v2(connection: &Connection) -> Result<(), AuthorityError> {
    migrate_to_v2_inject(connection, None)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MigrationFailurePoint {
    AfterBegin,
    AfterTableCreation,
    DuringCopy,
    AfterIndexes,
    BeforeVersion,
    BeforeCommit,
}

fn migrate_to_v2_inject(
    connection: &Connection,
    failure: Option<MigrationFailurePoint>,
) -> Result<(), AuthorityError> {
    let version =
        metadata(connection, "schema_version")?.ok_or(AuthorityError::UninitializedDatabase)?;
    if version.as_slice() == DB_SCHEMA_VERSION.to_be_bytes() {
        return Ok(());
    }
    if version.as_slice() != LEGACY_SCHEMA_VERSION.to_be_bytes() {
        return Err(AuthorityError::OrphanedDatabaseState);
    }
    connection.execute_batch("BEGIN IMMEDIATE")?;
    let result = (|| -> Result<(), rusqlite::Error> {
        inject_migration_failure(failure, MigrationFailurePoint::AfterBegin)?;
        connection.execute_batch(
        "
         CREATE TABLE outbox_v2 (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           ipv4 BLOB NOT NULL CHECK(length(ipv4)=4), generation INTEGER NOT NULL,
           state_version INTEGER NOT NULL, lease_id BLOB NOT NULL CHECK(length(lease_id)=16),
           kind INTEGER NOT NULL CHECK(kind IN (1,2,3,4,5)), payload BLOB NOT NULL, created_at INTEGER NOT NULL,
           provenance_status INTEGER NOT NULL CHECK(provenance_status IN (0,1)), source_id BLOB, epoch INTEGER,
           origin INTEGER, event_id BLOB, source_cursor INTEGER,
           CHECK((provenance_status=1 AND source_id IS NULL AND epoch IS NULL AND origin IS NULL AND event_id IS NULL AND source_cursor IS NULL) OR
                 (provenance_status=0 AND source_id IS NOT NULL AND length(source_id)=16 AND epoch IS NOT NULL AND epoch>0 AND origin IS NOT NULL AND origin IN (1,2) AND source_cursor IS NOT NULL AND source_cursor>0 AND ((origin=1 AND event_id IS NOT NULL AND length(event_id)=16) OR (origin=2 AND event_id IS NULL))))
         );
         CREATE TABLE revocations_v2 (
           ipv4 BLOB NOT NULL CHECK(length(ipv4)=4), mac BLOB NOT NULL CHECK(length(mac)=6),
           lease_id BLOB NOT NULL CHECK(length(lease_id)=16), generation INTEGER NOT NULL, state_version INTEGER NOT NULL,
           revoked_at INTEGER NOT NULL, reason INTEGER NOT NULL CHECK(reason IN (1,2,3)),
           provenance_status INTEGER NOT NULL CHECK(provenance_status IN (0,1)), source_id BLOB, epoch INTEGER,
           origin INTEGER, event_id BLOB, source_cursor INTEGER,
           CHECK((provenance_status=1 AND source_id IS NULL AND epoch IS NULL AND origin IS NULL AND event_id IS NULL AND source_cursor IS NULL) OR
                 (provenance_status=0 AND source_id IS NOT NULL AND length(source_id)=16 AND epoch IS NOT NULL AND epoch>0 AND origin IS NOT NULL AND origin IN (1,2) AND source_cursor IS NOT NULL AND source_cursor>0 AND ((origin=1 AND event_id IS NOT NULL AND length(event_id)=16) OR (origin=2 AND event_id IS NULL)))),
           PRIMARY KEY(ipv4,lease_id,generation)
         );"
        )?;
        inject_migration_failure(failure, MigrationFailurePoint::AfterTableCreation)?;
        if failure == Some(MigrationFailurePoint::DuringCopy) {
            connection.execute_batch("CREATE TEMP TRIGGER inject_copy_failure BEFORE INSERT ON outbox_v2 BEGIN SELECT RAISE(ABORT, 'injected copy failure'); END;")?;
        }
        connection.execute_batch(
        "INSERT INTO outbox_v2(id,ipv4,generation,state_version,lease_id,kind,payload,created_at,provenance_status)
           SELECT id,ipv4,generation, state_version,lease_id,kind,payload,created_at,1 FROM outbox;
         INSERT INTO revocations_v2(ipv4,mac,lease_id,generation,state_version,revoked_at,reason,provenance_status)
           SELECT ipv4,mac,lease_id,generation,state_version,revoked_at,reason,1 FROM revocations;"
        )?;
        connection.execute_batch(
        "DROP TABLE outbox; DROP TABLE revocations;
         ALTER TABLE outbox_v2 RENAME TO outbox;
         ALTER TABLE revocations_v2 RENAME TO revocations;
         CREATE TABLE source_delivery_cursors(source_id BLOB NOT NULL CHECK(length(source_id)=16), epoch INTEGER NOT NULL CHECK(epoch>0), next_cursor INTEGER NOT NULL CHECK(next_cursor>0), PRIMARY KEY(source_id,epoch));
         CREATE INDEX outbox_source_stream ON outbox(source_id,epoch,source_cursor);
         CREATE INDEX revocations_source_stream ON revocations(source_id,epoch,source_cursor);"
        )?;
        inject_migration_failure(failure, MigrationFailurePoint::AfterIndexes)?;
        inject_migration_failure(failure, MigrationFailurePoint::BeforeVersion)?;
        connection.execute(
            "UPDATE metadata SET value = ?1 WHERE name='schema_version'",
            params![DB_SCHEMA_VERSION.to_be_bytes().as_slice()],
        )?;
        inject_migration_failure(failure, MigrationFailurePoint::BeforeCommit)?;
        connection.execute_batch("COMMIT")?;
        Ok(())
    })();
    if let Err(original) = result {
        let rollback = connection.execute_batch("ROLLBACK");
        let rollback_text = match rollback {
            Ok(()) => "succeeded".to_owned(),
            Err(error) => format!("failed: {error}"),
        };
        return Err(AuthorityError::MigrationFailure {
            cause: original.to_string(),
            rollback: rollback_text,
        });
    }
    Ok(())
}

fn inject_migration_failure(
    requested: Option<MigrationFailurePoint>,
    current: MigrationFailurePoint,
) -> Result<(), rusqlite::Error> {
    if requested == Some(current) {
        Err(rusqlite::Error::InvalidQuery)
    } else {
        Ok(())
    }
}

#[cfg(unix)]
fn prepare_database_file(path: &Path) -> Result<(), AuthorityError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.is_file() || metadata.uid() != unsafe { libc::geteuid() } {
                return Err(AuthorityError::UnsafeDatabaseFile);
            }
            if metadata.mode() & 0o077 != 0 {
                return Err(AuthorityError::InsecureDatabasePermissions);
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
            {
                Ok(file) => {
                    file.sync_all()?;
                    Ok(())
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    prepare_database_file(path)
                }
                Err(error) => Err(AuthorityError::Io(error)),
            }
        }
        Err(error) => Err(AuthorityError::Io(error)),
    }
}

#[cfg(not(unix))]
fn prepare_database_file(_path: &Path) -> Result<(), AuthorityError> {
    Err(AuthorityError::UnsafeDatabaseFile)
}

fn set_database_pragmas(connection: &Connection) -> Result<(), AuthorityError> {
    connection.execute_batch(
        "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;",
    )?;
    Ok(())
}

fn metadata(connection: &Connection, name: &str) -> Result<Option<Vec<u8>>, AuthorityError> {
    connection
        .query_row(
            "SELECT value FROM metadata WHERE name = ?1",
            params![name],
            |row| row.get(0),
        )
        .optional()
        .map_err(Into::into)
}

fn metadata_tx(tx: &Transaction<'_>, name: &str) -> Result<Option<Vec<u8>>, AuthorityError> {
    tx.query_row(
        "SELECT value FROM metadata WHERE name = ?1",
        params![name],
        |row| row.get(0),
    )
    .optional()
    .map_err(Into::into)
}

fn has_orphaned_state(connection: &Connection) -> Result<bool, AuthorityError> {
    let exists: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM event_sources UNION ALL SELECT 1 FROM source_epoch_transitions UNION ALL SELECT 1 FROM registered_hosts \
         UNION ALL SELECT 1 FROM event_watermarks UNION ALL SELECT 1 FROM processed_events \
         UNION ALL SELECT 1 FROM bindings UNION ALL SELECT 1 FROM revocations UNION ALL SELECT 1 FROM outbox)",
        [],
        |row| row.get(0),
    )?;
    Ok(exists)
}

fn validate_event_shape(event: &DhcpEvent) -> Result<(), AuthorityError> {
    if event.source.0 == [0; 16] {
        return Err(AuthorityError::InvalidEvent("source ID cannot be zero"));
    }
    if event.event_id.0 == [0; 16] {
        return Err(AuthorityError::InvalidEvent("event ID cannot be zero"));
    }
    if event.client_id.0 == [0; 16] {
        return Err(AuthorityError::InvalidEvent("client ID cannot be zero"));
    }
    if event.lease_id.0 == [0; 16] {
        return Err(AuthorityError::InvalidEvent("lease ID cannot be zero"));
    }
    if event.epoch == 0 || event.sequence == 0 {
        return Err(AuthorityError::InvalidEvent(
            "epoch and sequence must be positive",
        ));
    }
    if event.ipv4.is_unspecified() || event.ipv4.is_multicast() || event.ipv4.is_broadcast() {
        return Err(AuthorityError::InvalidEvent("IP address is not unicast"));
    }
    if event.mac == [0; 6] || event.mac == [0xff; 6] || event.mac[0] & 1 != 0 {
        return Err(AuthorityError::InvalidEvent("MAC address is not unicast"));
    }
    Ok(())
}

fn validate_event_expiry(event: &DhcpEvent, now: u64) -> Result<(), AuthorityError> {
    match event.kind {
        DhcpEventKind::Ack { expires_at } | DhcpEventKind::Renewal { expires_at }
            if expires_at <= now =>
        {
            Err(AuthorityError::InvalidEvent(
                "lease expiry must be later than event processing time",
            ))
        }
        _ => Ok(()),
    }
}

fn encode_event(event: &DhcpEvent) -> Vec<u8> {
    let mut output = Vec::with_capacity(100);
    output.extend_from_slice(b"DAUTH-DHCP-EVENT-V1\0");
    output.extend_from_slice(&event.source.0);
    output.extend_from_slice(&event.epoch.to_be_bytes());
    output.extend_from_slice(&event.sequence.to_be_bytes());
    output.extend_from_slice(&event.event_id.0);
    output.extend_from_slice(&event.client_id.0);
    output.extend_from_slice(&event.lease_id.0);
    output.extend_from_slice(&event.ipv4.octets());
    output.extend_from_slice(&event.mac);
    match event.kind {
        DhcpEventKind::Ack { expires_at } => {
            output.push(1);
            output.extend_from_slice(&expires_at.to_be_bytes());
        }
        DhcpEventKind::Renewal { expires_at } => {
            output.push(2);
            output.extend_from_slice(&expires_at.to_be_bytes());
        }
        DhcpEventKind::Release => output.push(3),
        DhcpEventKind::Expiration => output.push(4),
    }
    output
}

fn current_binding_tx(
    tx: &Transaction<'_>,
    ipv4: Ipv4Addr,
) -> Result<Option<BindingRow>, AuthorityError> {
    tx.query_row(
        "SELECT ipv4, client_id, mac, lease_id, generation, state_version, expires_at, status, source_id, epoch \
         FROM bindings WHERE ipv4 = ?1",
        params![ipv4.octets().as_slice()],
        binding_row_from_sql,
    )
    .optional()
    .map_err(Into::into)
}

fn binding_row_from_sql(row: &rusqlite::Row<'_>) -> rusqlite::Result<BindingRow> {
    let ipv4: Vec<u8> = row.get(0)?;
    let client_id: Vec<u8> = row.get(1)?;
    let mac: Vec<u8> = row.get(2)?;
    let lease_id: Vec<u8> = row.get(3)?;
    Ok(BindingRow {
        ipv4: Ipv4Addr::from(array_sql(&ipv4)?),
        client_id: ClientId(array_sql(&client_id)?),
        mac: array_sql(&mac)?,
        lease_id: LeaseId(array_sql(&lease_id)?),
        generation: sql_u64(row.get(4)?)?,
        state_version: sql_u64(row.get(5)?)?,
        expires_at: sql_u64(row.get(6)?)?,
        status: row.get(7)?,
        source_id: array_sql(&row.get::<_, Vec<u8>>(8)?)?,
        epoch: sql_u64(row.get(9)?)?,
    })
}

fn write_binding(
    tx: &Transaction<'_>,
    event: &DhcpEvent,
    generation: u64,
    state_version: u64,
    expires_at: u64,
    status: i64,
) -> Result<(), AuthorityError> {
    tx.execute(
        "INSERT INTO bindings(ipv4, client_id, mac, lease_id, generation, state_version, expires_at, status, source_id, epoch, sequence) \
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
         ON CONFLICT(ipv4) DO UPDATE SET client_id=excluded.client_id, mac=excluded.mac, lease_id=excluded.lease_id, \
         generation=excluded.generation, state_version=excluded.state_version, expires_at=excluded.expires_at, \
         status=excluded.status, source_id=excluded.source_id, epoch=excluded.epoch, sequence=excluded.sequence",
        params![event.ipv4.octets().as_slice(), event.client_id.0.as_slice(), event.mac.as_slice(), event.lease_id.0.as_slice(),
            to_sql_u64(generation)?, to_sql_u64(state_version)?, to_sql_u64(expires_at)?, status,
            event.source.0.as_slice(), to_sql_u64(event.epoch)?, to_sql_u64(event.sequence)?],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn revoke_tx(
    tx: &Transaction<'_>,
    binding: &BindingRow,
    state_version: u64,
    revoked_at: u64,
    reason: RevocationReason,
    source: EventSourceId,
    epoch: u64,
    origin: i64,
    event_id: Option<EventId>,
) -> Result<(), AuthorityError> {
    let reason_code = reason_code(reason);
    let cursor = allocate_source_cursor(tx, source, epoch)?;
    tx.execute(
        "INSERT OR IGNORE INTO revocations(ipv4, mac, lease_id, generation, state_version, revoked_at, reason, provenance_status, source_id, epoch, origin, event_id, source_cursor) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?10, ?11, ?12)",
        params![binding.ipv4.octets().as_slice(), binding.mac.as_slice(), binding.lease_id.0.as_slice(), to_sql_u64(binding.generation)?,
            to_sql_u64(state_version)?, to_sql_u64(revoked_at)?, reason_code, source.0.as_slice(), to_sql_u64(epoch)?, origin, event_id.map(|id| id.0.to_vec()), to_sql_u64(cursor)?],
    )?;
    tx.execute(
        "INSERT INTO outbox(ipv4, generation, state_version, lease_id, kind, payload, created_at, provenance_status, source_id, epoch, origin, event_id, source_cursor) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?10, ?11, ?12)",
        params![binding.ipv4.octets().as_slice(), to_sql_u64(binding.generation)?, to_sql_u64(state_version)?, binding.lease_id.0.as_slice(),
            reason_code + 2, binding.mac.as_slice(), to_sql_u64(revoked_at)?, source.0.as_slice(), to_sql_u64(epoch)?, origin, event_id.map(|id| id.0.to_vec()), to_sql_u64(cursor)?],
    )?;
    Ok(())
}

fn insert_credential_update(
    tx: &Transaction<'_>,
    event: &DhcpEvent,
    generation: u64,
    state_version: u64,
    issued: bool,
    created_at: u64,
    credential: Credential,
) -> Result<(), AuthorityError> {
    let cursor = allocate_source_cursor(tx, event.source, event.epoch)?;
    tx.execute(
        "INSERT INTO outbox(ipv4, generation, state_version, lease_id, kind, payload, created_at, provenance_status, source_id, epoch, origin, event_id, source_cursor) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, 1, ?10, ?11)",
        params![event.ipv4.octets().as_slice(), to_sql_u64(generation)?, to_sql_u64(state_version)?, event.lease_id.0.as_slice(),
            if issued { 1 } else { 2 }, credential.to_bytes().as_slice(), to_sql_u64(created_at)?, event.source.0.as_slice(), to_sql_u64(event.epoch)?, event.event_id.0.as_slice(), to_sql_u64(cursor)?],
    )?;
    Ok(())
}

fn allocate_source_cursor(
    tx: &Transaction<'_>,
    source: EventSourceId,
    epoch: u64,
) -> Result<u64, AuthorityError> {
    let next: Option<i64> = tx
        .query_row(
            "SELECT next_cursor FROM source_delivery_cursors WHERE source_id=?1 AND epoch=?2",
            params![source.0.as_slice(), to_sql_u64(epoch)?],
            |r| r.get(0),
        )
        .optional()?;
    let cursor = next.unwrap_or(1);
    let following = cursor
        .checked_add(1)
        .ok_or(AuthorityError::VersionOverflow)?;
    if next.is_some() {
        tx.execute(
            "UPDATE source_delivery_cursors SET next_cursor=?3 WHERE source_id=?1 AND epoch=?2",
            params![source.0.as_slice(), to_sql_u64(epoch)?, following],
        )?;
    } else {
        tx.execute(
            "INSERT INTO source_delivery_cursors(source_id,epoch,next_cursor) VALUES(?1,?2,?3)",
            params![source.0.as_slice(), to_sql_u64(epoch)?, following],
        )?;
    }
    from_sql_u64(cursor)
}

fn load_updates_after(
    connection: &Connection,
    cursor: u64,
) -> Result<Vec<LifecycleUpdate>, AuthorityError> {
    let mut statement = connection.prepare(
        "SELECT id, ipv4, generation, state_version, lease_id, kind, payload, created_at FROM outbox WHERE id > ?1 ORDER BY id",
    )?;
    let rows = statement.query_map(params![to_sql_u64(cursor)?], |row| {
        let id: i64 = row.get(0)?;
        let ip: Vec<u8> = row.get(1)?;
        let generation: i64 = row.get(2)?;
        let state_version: i64 = row.get(3)?;
        let lease_id: Vec<u8> = row.get(4)?;
        let kind: i64 = row.get(5)?;
        let payload: Vec<u8> = row.get(6)?;
        let created_at: i64 = row.get(7)?;
        Ok((
            id,
            ip,
            generation,
            state_version,
            lease_id,
            kind,
            payload,
            created_at,
        ))
    })?;
    let mut updates = Vec::new();
    for row in rows {
        let (id, ip, generation, state_version, lease_id, kind, payload, created_at) = row?;
        let lease_id = LeaseId(array_from_slice(&lease_id)?);
        let kind = match kind {
            1 | 2 => {
                if payload.len() != CREDENTIAL_LEN {
                    return Err(AuthorityError::InvalidEvent(
                        "corrupt credential outbox payload",
                    ));
                }
                let credential = Credential::from_bytes(&payload)?;
                if kind == 1 {
                    UpdateKind::CredentialIssued(credential)
                } else {
                    UpdateKind::CredentialRenewed(credential)
                }
            }
            3..=5 => UpdateKind::Revoked {
                lease_id,
                mac: array_from_slice(&payload)?,
                reason: reason_from_code(kind - 2)?,
                revoked_at: from_sql_u64(created_at)?,
            },
            _ => return Err(AuthorityError::InvalidEvent("unknown outbox update kind")),
        };
        updates.push(LifecycleUpdate {
            cursor: from_sql_u64(id)?,
            ipv4: Ipv4Addr::from(array_from_slice(&ip)?),
            generation: from_sql_u64(generation)?,
            state_version: from_sql_u64(state_version)?,
            kind,
        });
    }
    Ok(updates)
}

fn current_cursor(connection: &Connection) -> Result<u64, AuthorityError> {
    let cursor: i64 =
        connection.query_row("SELECT COALESCE(MAX(id), 0) FROM outbox", [], |row| {
            row.get(0)
        })?;
    from_sql_u64(cursor)
}

fn ensure_distribution_complete(connection: &Connection) -> Result<(), AuthorityError> {
    let unknown: i64=connection.query_row("SELECT (SELECT count(*) FROM outbox WHERE provenance_status=1)+(SELECT count(*) FROM revocations WHERE provenance_status=1)",[],|r|r.get(0))?;
    if unknown != 0 {
        return Err(AuthorityError::LegacyProvenanceUnresolved);
    }
    Ok(())
}

fn distribution_origin(origin: i64) -> Result<DistributionOrigin, AuthorityError> {
    match origin {
        1 => Ok(DistributionOrigin::ProviderEvent),
        2 => Ok(DistributionOrigin::AuthorityGenerated),
        _ => Err(AuthorityError::InvalidEvent("invalid distribution origin")),
    }
}

fn tombstone_from_sql(row: &rusqlite::Row<'_>) -> rusqlite::Result<RevocationTombstone> {
    let ip: Vec<u8> = row.get(0)?;
    let mac: Vec<u8> = row.get(1)?;
    let lease_id: Vec<u8> = row.get(2)?;
    let generation = sql_u64(row.get(3)?)?;
    let state_version = sql_u64(row.get(4)?)?;
    let revoked_at = sql_u64(row.get(5)?)?;
    let reason = reason_from_code(row.get(6)?).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            6,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })?;
    Ok(RevocationTombstone {
        ipv4: Ipv4Addr::from(array_sql(&ip)?),
        mac: array_sql(&mac)?,
        lease_id: LeaseId(array_sql(&lease_id)?),
        generation,
        state_version,
        revoked_at,
        reason,
    })
}

fn reason_code(reason: RevocationReason) -> i64 {
    match reason {
        RevocationReason::Released => 1,
        RevocationReason::Expired => 2,
        RevocationReason::Reassigned => 3,
    }
}

fn reason_from_code(code: i64) -> Result<RevocationReason, AuthorityError> {
    match code {
        1 => Ok(RevocationReason::Released),
        2 => Ok(RevocationReason::Expired),
        3 => Ok(RevocationReason::Reassigned),
        _ => Err(AuthorityError::InvalidEvent("unknown revocation reason")),
    }
}

fn increment(value: u64) -> Result<u64, AuthorityError> {
    value.checked_add(1).ok_or(AuthorityError::VersionOverflow)
}

fn to_sql_u64(value: u64) -> Result<i64, AuthorityError> {
    i64::try_from(value).map_err(|_| AuthorityError::VersionOverflow)
}

fn from_sql_u64(value: i64) -> Result<u64, AuthorityError> {
    u64::try_from(value).map_err(|_| AuthorityError::VersionOverflow)
}

fn sql_u64(value: i64) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Integer,
            "negative unsigned database value".into(),
        )
    })
}

fn array_from_slice<const N: usize>(bytes: &[u8]) -> Result<[u8; N], AuthorityError> {
    bytes
        .try_into()
        .map_err(|_| AuthorityError::InvalidEvent("corrupt fixed-width database value"))
}

fn array_sql<const N: usize>(bytes: &[u8]) -> rusqlite::Result<[u8; N]> {
    bytes.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Blob,
            "invalid fixed-width value".into(),
        )
    })
}

fn unix_now() -> Result<u64, AuthorityError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| AuthorityError::Clock)
}

fn effective_now(supplied: u64) -> Result<u64, AuthorityError> {
    Ok(supplied.max(unix_now()?))
}

#[cfg(test)]
mod migration_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(1);

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "dauth-v1-migration-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&dir).unwrap();
            let db = dir.join("authority.sqlite");
            let c = Connection::open(&db).unwrap();
            c.execute_batch("PRAGMA foreign_keys=ON;
                CREATE TABLE metadata(name TEXT PRIMARY KEY NOT NULL,value BLOB NOT NULL);
                CREATE TABLE event_sources(source_id BLOB PRIMARY KEY NOT NULL CHECK(length(source_id)=16),epoch INTEGER NOT NULL CHECK(epoch>0));
                CREATE TABLE source_epoch_transitions(source_id BLOB NOT NULL,previous_epoch INTEGER NOT NULL,authorized_epoch INTEGER NOT NULL,authorized_at INTEGER NOT NULL,PRIMARY KEY(source_id,authorized_epoch),FOREIGN KEY(source_id) REFERENCES event_sources(source_id));
                CREATE TABLE registered_hosts(client_id BLOB PRIMARY KEY NOT NULL CHECK(length(client_id)=16),host_key BLOB NOT NULL CHECK(length(host_key)=32));
                CREATE TABLE event_watermarks(source_id BLOB NOT NULL,epoch INTEGER NOT NULL,ipv4 BLOB NOT NULL CHECK(length(ipv4)=4),sequence INTEGER NOT NULL,PRIMARY KEY(source_id,epoch,ipv4),FOREIGN KEY(source_id) REFERENCES event_sources(source_id));
                CREATE TABLE processed_events(source_id BLOB NOT NULL,epoch INTEGER NOT NULL,event_id BLOB NOT NULL CHECK(length(event_id)=16),payload BLOB NOT NULL,PRIMARY KEY(source_id,epoch,event_id),FOREIGN KEY(source_id) REFERENCES event_sources(source_id));
                CREATE TABLE bindings(ipv4 BLOB PRIMARY KEY NOT NULL CHECK(length(ipv4)=4),client_id BLOB NOT NULL CHECK(length(client_id)=16),mac BLOB NOT NULL CHECK(length(mac)=6),lease_id BLOB NOT NULL CHECK(length(lease_id)=16),generation INTEGER NOT NULL,state_version INTEGER NOT NULL,expires_at INTEGER NOT NULL,status INTEGER NOT NULL CHECK(status IN(0,1,2)),source_id BLOB NOT NULL CHECK(length(source_id)=16),epoch INTEGER NOT NULL,sequence INTEGER NOT NULL,FOREIGN KEY(client_id) REFERENCES registered_hosts(client_id),FOREIGN KEY(source_id) REFERENCES event_sources(source_id));
                CREATE TABLE revocations(ipv4 BLOB NOT NULL CHECK(length(ipv4)=4),mac BLOB NOT NULL CHECK(length(mac)=6),lease_id BLOB NOT NULL CHECK(length(lease_id)=16),generation INTEGER NOT NULL,state_version INTEGER NOT NULL,revoked_at INTEGER NOT NULL,reason INTEGER NOT NULL CHECK(reason IN(1,2,3)),PRIMARY KEY(ipv4,lease_id,generation));
                CREATE TABLE outbox(id INTEGER PRIMARY KEY AUTOINCREMENT,ipv4 BLOB NOT NULL CHECK(length(ipv4)=4),generation INTEGER NOT NULL,state_version INTEGER NOT NULL,lease_id BLOB NOT NULL CHECK(length(lease_id)=16),kind INTEGER NOT NULL CHECK(kind IN(1,2,3,4,5)),payload BLOB NOT NULL,created_at INTEGER NOT NULL);
                INSERT INTO metadata VALUES('authority_public_key',zeroblob(32));
                INSERT INTO metadata VALUES('schema_version',X'0000000000000001');
                INSERT INTO event_sources VALUES(zeroblob(16),1);
                INSERT INTO registered_hosts VALUES(zeroblob(16),zeroblob(32));
                INSERT INTO event_watermarks VALUES(zeroblob(16),1,X'c0000201',7);
                INSERT INTO processed_events VALUES(zeroblob(16),1,zeroblob(16),X'0102');
                INSERT INTO bindings VALUES(X'c0000201',zeroblob(16),X'020000000001',zeroblob(16),1,1,9999999999,0,zeroblob(16),1,7);
                INSERT INTO bindings VALUES(X'c0000202',zeroblob(16),X'020000000002',X'01000000000000000000000000000000',2,2,1,2,zeroblob(16),1,8);
                INSERT INTO outbox VALUES(1,X'c0000201',1,1,zeroblob(16),1,zeroblob(142),100);
                INSERT INTO outbox VALUES(2,X'c0000202',2,2,zeroblob(16),3,X'020000000002',101);
                INSERT INTO revocations VALUES(X'c0000202',X'020000000002',zeroblob(16),2,2,101,1);
                INSERT INTO revocations VALUES(X'c0000203',X'020000000003',X'01000000000000000000000000000000',3,3,102,2);") .unwrap();
            Self(dir)
        }
        fn db(&self) -> PathBuf {
            self.0.join("authority.sqlite")
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn actual_v1_database_migrates_and_preserves_unknown_rows() {
        let f = Fixture::new();
        let c = Connection::open(f.db()).unwrap();
        migrate_to_v2(&c).unwrap();
        let version: Vec<u8> = c
            .query_row(
                "SELECT value FROM metadata WHERE name='schema_version'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(version, DB_SCHEMA_VERSION.to_be_bytes());
        assert_eq!(
            c.query_row("SELECT count(*) FROM outbox", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert_eq!(
            c.query_row("SELECT count(*) FROM revocations", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            2
        );
        for table in ["outbox", "revocations"] {
            assert_eq!(c.query_row(&format!("SELECT count(*) FROM {table} WHERE provenance_status=1 AND source_id IS NULL AND epoch IS NULL AND origin IS NULL AND event_id IS NULL AND source_cursor IS NULL"),[],|r|r.get::<_,i64>(0)).unwrap(),2);
        }
        assert_eq!(
            c.query_row("SELECT count(*) FROM bindings", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert_eq!(
            c.query_row("SELECT count(*) FROM processed_events", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert_eq!(
            c.query_row("SELECT sequence FROM event_watermarks", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            7
        );
        drop(c);
        let reopened = Connection::open(f.db()).unwrap();
        migrate_to_v2(&reopened).unwrap();
    }

    #[test]
    fn provenance_constraints_reject_invalid_combinations() {
        let f = Fixture::new();
        let c = Connection::open(f.db()).unwrap();
        migrate_to_v2(&c).unwrap();
        let sql = "INSERT INTO outbox(ipv4,generation,state_version,lease_id,kind,payload,created_at,provenance_status,source_id,epoch,origin,event_id,source_cursor) VALUES(X'c0000209',1,1,zeroblob(16),1,zeroblob(142),1,?1,?2,?3,?4,?5,?6)";
        let insert = |status: i64,
                      source: Option<&[u8]>,
                      epoch: Option<i64>,
                      origin: Option<i64>,
                      event: Option<&[u8]>,
                      cursor: Option<i64>| {
            c.execute(
                sql,
                rusqlite::params![status, source, epoch, origin, event, cursor],
            )
        };
        assert!(insert(1, None, None, None, None, None).is_ok());
        c.execute("DELETE FROM outbox WHERE ipv4=X'c0000209'", [])
            .unwrap();
        assert!(insert(1, Some(&[1; 16]), Some(1), Some(1), Some(&[2; 16]), Some(1)).is_err());
        assert!(insert(0, None, Some(1), Some(1), Some(&[2; 16]), Some(1)).is_err());
        assert!(insert(0, Some(&[1; 16]), None, Some(1), Some(&[2; 16]), Some(1)).is_err());
        assert!(insert(0, Some(&[1; 16]), Some(1), Some(1), Some(&[2; 16]), None).is_err());
        assert!(insert(0, Some(&[1; 15]), Some(1), Some(1), Some(&[2; 16]), Some(1)).is_err());
        assert!(insert(0, Some(&[1; 16]), Some(1), Some(9), Some(&[2; 16]), Some(1)).is_err());
        assert!(insert(0, Some(&[1; 16]), Some(1), Some(1), None, Some(1)).is_err());
        assert!(insert(0, Some(&[1; 16]), Some(1), Some(2), Some(&[2; 16]), Some(1)).is_err());
        assert!(insert(0, Some(&[1; 16]), Some(1), Some(1), Some(&[2; 16]), Some(1)).is_ok());
        c.execute("DELETE FROM outbox WHERE ipv4=X'c0000209'", [])
            .unwrap();
        assert!(insert(0, Some(&[1; 16]), Some(1), Some(2), None, Some(1)).is_ok());
    }

    #[test]
    fn fresh_authority_initializes_directly_at_v2() {
        let f = Fixture::new();
        let db = f.0.join("fresh.sqlite");
        let key = f.0.join("fresh.seed");
        let source = EventSourceId([3; 16]);
        let _authority = Authority::initialize(&db, &key, source, 1).unwrap();
        let c = Connection::open(db).unwrap();
        assert_eq!(
            metadata(&c, "schema_version").unwrap().unwrap(),
            DB_SCHEMA_VERSION.to_be_bytes()
        );
        for name in ["outbox_source_stream", "revocations_source_stream"] {
            assert_eq!(
                c.query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type='index' AND name=?1",
                    params![name],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
                1
            );
        }
        for name in [
            "source_delivery_cursors",
            "outbox",
            "revocations",
            "event_sources",
        ] {
            assert_eq!(
                c.query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1",
                    params![name],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
                1
            );
        }
        assert_eq!(
            c.query_row("SELECT count(*) FROM outbox", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            c.query_row(
                "SELECT count(*) FROM event_sources WHERE source_id=?1 AND epoch=1",
                params![source.0.as_slice()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
    }

    #[test]
    fn authority_open_automatically_migrates_real_v1_and_reopens() {
        let f = Fixture::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(f.db(), fs::Permissions::from_mode(0o600)).unwrap();
        }
        let key_path = f.0.join("authority.seed");
        let key = AuthorityKeypair::generate_and_store(&key_path).unwrap();
        let c = Connection::open(f.db()).unwrap();
        c.execute(
            "UPDATE metadata SET value=?1 WHERE name='authority_public_key'",
            params![key.public_key_bytes().as_slice()],
        )
        .unwrap();
        drop(c);
        let authority = Authority::open(f.db(), &key_path).unwrap();
        drop(authority);
        let reopened = Authority::open(f.db(), &key_path).unwrap();
        assert_eq!(reopened.public_key(), key.public_key_bytes());
        let c = Connection::open(f.db()).unwrap();
        assert_eq!(
            metadata(&c, "schema_version").unwrap().unwrap(),
            DB_SCHEMA_VERSION.to_be_bytes()
        );
        assert_eq!(c.query_row("SELECT count(*) FROM outbox WHERE provenance_status=1 AND source_id IS NULL AND epoch IS NULL AND origin IS NULL AND event_id IS NULL AND source_cursor IS NULL",[],|r|r.get::<_,i64>(0)).unwrap(),2);
    }

    #[test]
    fn each_injected_migration_failure_rolls_back_reuses_connection_and_retries() {
        for point in [
            MigrationFailurePoint::AfterBegin,
            MigrationFailurePoint::AfterTableCreation,
            MigrationFailurePoint::DuringCopy,
            MigrationFailurePoint::AfterIndexes,
            MigrationFailurePoint::BeforeVersion,
            MigrationFailurePoint::BeforeCommit,
        ] {
            let f = Fixture::new();
            let c = Connection::open(f.db()).unwrap();
            let failure = migrate_to_v2_inject(&c, Some(point)).unwrap_err();
            assert!(
                matches!(failure, AuthorityError::MigrationFailure { ref rollback, .. } if rollback == "succeeded"),
                "{point:?}: {failure}"
            );
            assert!(c.is_autocommit(), "transaction remains open at {point:?}");
            assert_eq!(
                c.query_row(
                    "SELECT value FROM metadata WHERE name='schema_version'",
                    [],
                    |r| r.get::<_, Vec<u8>>(0)
                )
                .unwrap(),
                LEGACY_SCHEMA_VERSION.to_be_bytes()
            );
            assert_eq!(
                c.query_row("SELECT count(*) FROM outbox", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                2
            );
            assert_eq!(c.query_row("SELECT count(*) FROM sqlite_master WHERE name IN('outbox_v2','revocations_v2','source_delivery_cursors','outbox_source_stream','revocations_source_stream')",[],|r|r.get::<_,i64>(0)).unwrap(),0);
            migrate_to_v2(&c).unwrap();
            assert_eq!(
                c.query_row(
                    "SELECT count(*) FROM outbox WHERE provenance_status=1",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
                2
            );
        }
    }

    #[test]
    fn expiration_helper_uses_caller_transaction_without_committing() {
        let f = Fixture::new();
        let db = f.0.join("helper.sqlite");
        let key = f.0.join("helper.seed");
        let source = EventSourceId([9; 16]);
        let authority = Authority::initialize(&db, &key, source, 1).unwrap();
        let client = ClientId([8; 16]);
        authority
            .register_host_key(
                client,
                dauth_credentials::HostKeypair::generate().public_key(),
            )
            .unwrap();
        let now = unix_now().unwrap();
        let ip = Ipv4Addr::new(192, 0, 2, 88);
        let lease = LeaseId([6; 16]);
        let event = DhcpEvent {
            source,
            epoch: 1,
            sequence: 1,
            event_id: EventId([5; 16]),
            client_id: client,
            lease_id: lease,
            ipv4: ip,
            mac: [2, 0, 0, 0, 0, 88],
            kind: DhcpEventKind::Ack {
                expires_at: now + 10,
            },
        };
        authority.apply_event(&event, now).unwrap();
        let mut connection = authority.lock().unwrap();
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        assert_eq!(authority.process_expirations_tx(&tx, now + 11).unwrap(), 1);
        assert_eq!(
            tx.query_row(
                "SELECT status FROM bindings WHERE ipv4=?1",
                params![ip.octets().as_slice()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            STATUS_EXPIRED
        );
        assert_eq!(
            tx.query_row(
                "SELECT count(*) FROM revocations WHERE lease_id=?1",
                params![lease.0.as_slice()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        drop(tx);
        assert!(connection.is_autocommit());
        assert_eq!(
            connection
                .query_row(
                    "SELECT status FROM bindings WHERE ipv4=?1",
                    params![ip.octets().as_slice()],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            STATUS_ACTIVE
        );
        assert_eq!(
            connection
                .query_row(
                    "SELECT count(*) FROM revocations WHERE lease_id=?1",
                    params![lease.0.as_slice()],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
    }

    fn fresh_paths(f: &Fixture, name: &str) -> (PathBuf, PathBuf) {
        (
            f.0.join(format!("{name}.sqlite")),
            f.0.join(format!("{name}.seed")),
        )
    }

    #[test]
    fn provisioned_authority_id_roundtrips_and_mismatch_fails_closed() {
        let f = Fixture::new();
        let (db, key) = fresh_paths(&f, "identity");
        let id = [0x44; 32];
        let source = EventSourceId([0x55; 16]);
        let a = Authority::initialize_with_authority_id(&db, &key, source, 1, id).unwrap();
        assert_eq!(a.authority_id(), Some(id));
        drop(a);
        let reopened = Authority::open_with_authority_id(&db, &key, id).unwrap();
        assert_eq!(reopened.authority_id(), Some(id));
        drop(reopened);
        assert!(matches!(
            Authority::open_with_authority_id(&db, &key, [0x45; 32]),
            Err(AuthorityError::AuthorityIdMismatch)
        ));
    }

    #[test]
    fn identity_aware_open_rejects_missing_malformed_and_duplicate_metadata() {
        let f = Fixture::new();
        let (db, key) = fresh_paths(&f, "missing");
        let authority_id = [0x46; 32];
        Authority::initialize(&db, &key, EventSourceId([0x56; 16]), 1).unwrap();
        let legacy = Authority::open(&db, &key).unwrap();
        assert_eq!(legacy.authority_id(), None);
        assert!(matches!(
            legacy.distribution_authority_id(),
            Err(AuthorityError::AuthorityIdRequired)
        ));
        assert!(matches!(
            Authority::open_with_authority_id(&db, &key, authority_id),
            Err(AuthorityError::InvalidAuthorityIdMetadata)
        ));

        let (db, key) = fresh_paths(&f, "malformed");
        Authority::initialize_with_authority_id(
            &db,
            &key,
            EventSourceId([0x57; 16]),
            1,
            authority_id,
        )
        .unwrap();
        let c = Connection::open(&db).unwrap();
        c.execute(
            "UPDATE metadata SET value=X'01' WHERE name='authority_id'",
            [],
        )
        .unwrap();
        drop(c);
        assert!(matches!(
            Authority::open_with_authority_id(&db, &key, authority_id),
            Err(AuthorityError::InvalidAuthorityIdMetadata)
        ));

        let (db, key) = fresh_paths(&f, "duplicate");
        Authority::initialize_with_authority_id(
            &db,
            &key,
            EventSourceId([0x58; 16]),
            1,
            authority_id,
        )
        .unwrap();
        let c = Connection::open(&db).unwrap();
        c.execute_batch("ALTER TABLE metadata RENAME TO metadata_pk; CREATE TABLE metadata(name TEXT NOT NULL,value BLOB NOT NULL); INSERT INTO metadata SELECT * FROM metadata_pk; DROP TABLE metadata_pk;").unwrap();
        c.execute(
            "INSERT INTO metadata VALUES('authority_id',?1)",
            params![authority_id.as_slice()],
        )
        .unwrap();
        drop(c);
        assert!(matches!(
            Authority::open_with_authority_id(&db, &key, authority_id),
            Err(AuthorityError::InvalidAuthorityIdMetadata)
        ));
    }

    #[test]
    fn identity_initialization_is_atomic_and_retryable() {
        let f = Fixture::new();
        let (db, key) = fresh_paths(&f, "atomic-id");
        let c = Connection::open(&db).unwrap();
        c.execute_batch("CREATE TABLE metadata(name TEXT PRIMARY KEY NOT NULL,value BLOB NOT NULL); CREATE TRIGGER reject_id BEFORE INSERT ON metadata WHEN NEW.name='authority_id' BEGIN SELECT RAISE(ABORT,'injected identity failure'); END;").unwrap();
        drop(c);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let id = [0x47; 32];
        let source = EventSourceId([0x59; 16]);
        assert!(Authority::initialize_with_authority_id(&db, &key, source, 1, id).is_err());
        let c = Connection::open(&db).unwrap();
        assert_eq!(c.query_row("SELECT count(*) FROM metadata WHERE name IN('authority_id','authority_public_key','schema_version')",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        c.execute_batch("DROP TRIGGER reject_id;").unwrap();
        drop(c);
        let authority = Authority::initialize_with_authority_id(&db, &key, source, 1, id).unwrap();
        assert_eq!(authority.authority_id(), Some(id));
    }

    #[test]
    fn legacy_apis_do_not_adopt_identity_and_signing_key_rotation_keeps_id() {
        let f = Fixture::new();
        let (db, key) = fresh_paths(&f, "rotation");
        let id = [0x48; 32];
        Authority::initialize_with_authority_id(&db, &key, EventSourceId([0x5a; 16]), 1, id)
            .unwrap();
        let _legacy_api = Authority::open(&db, &key).unwrap();
        fs::remove_file(&key).unwrap();
        let new_key = AuthorityKeypair::generate_and_store(&key).unwrap();
        let c = Connection::open(&db).unwrap();
        c.execute(
            "UPDATE metadata SET value=?1 WHERE name='authority_public_key'",
            params![new_key.public_key_bytes().as_slice()],
        )
        .unwrap();
        drop(c);
        let rotated = Authority::open_with_authority_id(&db, &key, id).unwrap();
        assert_eq!(rotated.authority_id(), Some(id));
        assert_eq!(rotated.public_key(), new_key.public_key_bytes());
    }
}

const STATUS_ACTIVE: i64 = 0;
const STATUS_RELEASED: i64 = 1;
const STATUS_EXPIRED: i64 = 2;

#[derive(Clone)]
struct BindingRow {
    ipv4: Ipv4Addr,
    client_id: ClientId,
    mac: [u8; 6],
    lease_id: LeaseId,
    generation: u64,
    state_version: u64,
    expires_at: u64,
    status: i64,
    source_id: [u8; 16],
    epoch: u64,
}
