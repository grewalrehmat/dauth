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
    ActiveBinding, ApplyOutcome, ClientId, DhcpEvent, DhcpEventKind, EventSourceId,
    LifecycleUpdate, ReconciliationSnapshot, RevocationReason, RevocationTombstone, UpdateKind,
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
    created_at INTEGER NOT NULL
);
"#;

const DB_SCHEMA_VERSION: i64 = 1;

/// SQLite-backed DAuth authority. One connection is serialized in-process;
/// `BEGIN IMMEDIATE` also serializes writers from other processes.
pub struct Authority {
    connection: Mutex<Connection>,
    signing_key: AuthorityKeypair,
    database_path: PathBuf,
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
        tx.execute(
            "INSERT INTO event_sources(source_id, epoch) VALUES(?1, ?2)",
            params![source.0.as_slice(), to_sql_u64(initial_epoch)?],
        )?;
        tx.commit()?;
        Ok(Self {
            connection: Mutex::new(connection),
            signing_key,
            database_path,
        })
    }

    /// Recover an initialized authority. Missing, malformed, insecure, or
    /// mismatched key material is an error; this function never creates a key.
    pub fn open(
        database_path: impl AsRef<Path>,
        signing_key_path: impl AsRef<Path>,
    ) -> Result<Self, AuthorityError> {
        let database_path = database_path.as_ref().to_owned();
        if !database_path.exists() {
            return Err(AuthorityError::UninitializedDatabase);
        }
        let connection = open_database(&database_path)?;
        set_database_pragmas(&connection)?;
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
        };
        authority.process_expirations(unix_now()?)?;
        Ok(authority)
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing_key.public_key_bytes()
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
        let mut statement = tx.prepare(
            "SELECT ipv4, client_id, mac, lease_id, generation, state_version, expires_at, status \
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
            revoke_tx(&tx, row, state_version, now, RevocationReason::Expired)?;
            tx.execute(
                "UPDATE bindings SET status = 2, state_version = ?2 WHERE ipv4 = ?1 AND status = 0",
                params![row.ipv4.octets().as_slice(), to_sql_u64(state_version)?],
            )?;
        }
        tx.commit()?;
        Ok(expired.len())
    }

    /// Return a current active binding, first enforcing expiry transactionally.
    pub fn active_binding(
        &self,
        ipv4: Ipv4Addr,
        now: u64,
    ) -> Result<Option<ActiveBinding>, AuthorityError> {
        let now = effective_now(now)?;
        self.process_expirations(now)?;
        let connection = self.lock()?;
        let row: Option<BindingRow> = connection
            .query_row(
                "SELECT ipv4, client_id, mac, lease_id, generation, state_version, expires_at, status \
                 FROM bindings WHERE ipv4 = ?1 AND status = 0 AND expires_at > ?2",
                params![ipv4.octets().as_slice(), to_sql_u64(now)?],
                binding_row_from_sql,
            )
            .optional()?;
        row.map(|row| self.active_from_row(&connection, row))
            .transpose()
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

    /// Full reconciliation state including every retained revocation tombstone.
    /// Expiration is enforced before any active binding is returned.
    pub fn reconcile(&self, now: u64) -> Result<ReconciliationSnapshot, AuthorityError> {
        let now = effective_now(now)?;
        self.process_expirations(now)?;
        let connection = self.lock()?;
        let tx = connection.unchecked_transaction()?;
        let mut stmt = tx.prepare(
            "SELECT ipv4, client_id, mac, lease_id, generation, state_version, expires_at, status \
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
                    revoke_tx(tx, &row, version, now, reason)?;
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
        "SELECT ipv4, client_id, mac, lease_id, generation, state_version, expires_at, status \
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

fn revoke_tx(
    tx: &Transaction<'_>,
    binding: &BindingRow,
    state_version: u64,
    revoked_at: u64,
    reason: RevocationReason,
) -> Result<(), AuthorityError> {
    let reason_code = reason_code(reason);
    tx.execute(
        "INSERT OR IGNORE INTO revocations(ipv4, mac, lease_id, generation, state_version, revoked_at, reason) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![binding.ipv4.octets().as_slice(), binding.mac.as_slice(), binding.lease_id.0.as_slice(), to_sql_u64(binding.generation)?,
            to_sql_u64(state_version)?, to_sql_u64(revoked_at)?, reason_code],
    )?;
    tx.execute(
        "INSERT INTO outbox(ipv4, generation, state_version, lease_id, kind, payload, created_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![binding.ipv4.octets().as_slice(), to_sql_u64(binding.generation)?, to_sql_u64(state_version)?, binding.lease_id.0.as_slice(),
            reason_code + 2, binding.mac.as_slice(), to_sql_u64(revoked_at)?],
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
    tx.execute(
        "INSERT INTO outbox(ipv4, generation, state_version, lease_id, kind, payload, created_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![event.ipv4.octets().as_slice(), to_sql_u64(generation)?, to_sql_u64(state_version)?, event.lease_id.0.as_slice(),
            if issued { 1 } else { 2 }, credential.to_bytes().as_slice(), to_sql_u64(created_at)?],
    )?;
    Ok(())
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
}
