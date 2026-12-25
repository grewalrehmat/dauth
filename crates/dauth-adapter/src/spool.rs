use std::fs::{self, OpenOptions};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use dauth_authority::{ClientId, DhcpEvent, DhcpEventKind, EventId, EventSourceId};
use dauth_credentials::LeaseId;
use rand_core::{OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use crate::{wire::encode_event, AdapterError};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY NOT NULL,
    value BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS sequence_counters (
    ipv4 BLOB PRIMARY KEY NOT NULL CHECK(length(ipv4) = 4),
    sequence INTEGER NOT NULL CHECK(sequence > 0)
);
CREATE TABLE IF NOT EXISTS pending_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id BLOB UNIQUE NOT NULL CHECK(length(event_id) = 16),
    ipv4 BLOB NOT NULL CHECK(length(ipv4) = 4),
    sequence INTEGER NOT NULL CHECK(sequence > 0),
    payload BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS provider_events (
    provider_id BLOB PRIMARY KEY NOT NULL CHECK(length(provider_id) = 16),
    event_id BLOB UNIQUE NOT NULL CHECK(length(event_id) = 16),
    ipv4 BLOB NOT NULL CHECK(length(ipv4) = 4),
    sequence INTEGER NOT NULL CHECK(sequence > 0),
    payload BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS pending_events_order ON pending_events(id);
"#;
const SPOOL_SCHEMA_VERSION: [u8; 2] = 1u16.to_be_bytes();

/// Input facts mapped by a future provider-specific DHCP adapter. Event source,
/// epoch, sequence and event ID are assigned by the durable spool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhcpEventDraft {
    pub client_id: ClientId,
    pub lease_id: LeaseId,
    pub ipv4: Ipv4Addr,
    pub mac: [u8; 6],
    pub kind: DhcpEventKind,
}

/// Provider facts with stable event identity and authoritative per-IP order.
/// Source and epoch are deliberately resolved from the opened spool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderEvent {
    pub provider_event_id: [u8; 16],
    pub sequence: u64,
    pub client_id: ClientId,
    pub lease_id: LeaseId,
    pub ipv4: Ipv4Addr,
    pub mac: [u8; 6],
    pub kind: DhcpEventKind,
}

/// Durable exact-retry queue for one provisioned event source. Acknowledged
/// events are removed only after the authority confirms commit or an exact
/// duplicate. Sequence counters remain durable after queue acknowledgement.
pub struct EventSpool {
    connection: Mutex<Connection>,
    path: PathBuf,
    source: EventSourceId,
    epoch: u64,
}

impl std::fmt::Debug for EventSpool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventSpool")
            .field("path", &self.path)
            .field("source", &self.source)
            .field("epoch", &self.epoch)
            .finish()
    }
}

impl EventSpool {
    /// Maps provider identity and ordering transactionally. Retries return the
    /// exact original event; sequence gaps are valid, rollback is rejected.
    pub fn append_provider(&self, input: ProviderEvent) -> Result<DhcpEvent, AdapterError> {
        if input.provider_event_id == [0; 16]
            || input.sequence == 0
            || input.sequence > i64::MAX as u64
        {
            return Err(AdapterError::InvalidEvent);
        }
        let mut connection = self.lock()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<Vec<u8>> = tx
            .query_row(
                "SELECT payload FROM provider_events WHERE provider_id = ?1",
                params![input.provider_event_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(payload) = existing {
            let event = crate::decode_event(&payload)?;
            if event.sequence == input.sequence
                && event.ipv4 == input.ipv4
                && event.client_id == input.client_id
                && event.lease_id == input.lease_id
                && event.mac == input.mac
                && event.kind == input.kind
            {
                return Ok(event);
            }
            return Err(AdapterError::InvalidEvent);
        }
        let previous: Option<i64> = tx
            .query_row(
                "SELECT sequence FROM sequence_counters WHERE ipv4 = ?1",
                params![input.ipv4.octets().as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        if previous.is_some_and(|value| input.sequence <= value as u64) {
            return Err(AdapterError::InvalidEvent);
        }
        let event = DhcpEvent {
            source: self.source,
            epoch: self.epoch,
            sequence: input.sequence,
            event_id: EventId(input.provider_event_id),
            client_id: input.client_id,
            lease_id: input.lease_id,
            ipv4: input.ipv4,
            mac: input.mac,
            kind: input.kind,
        };
        let payload = encode_event(&event)?;
        tx.execute("INSERT INTO sequence_counters(ipv4, sequence) VALUES(?1, ?2) ON CONFLICT(ipv4) DO UPDATE SET sequence=excluded.sequence", params![input.ipv4.octets().as_slice(), input.sequence as i64])?;
        tx.execute(
            "INSERT INTO pending_events(event_id, ipv4, sequence, payload) VALUES(?1, ?2, ?3, ?4)",
            params![
                event.event_id.0.as_slice(),
                input.ipv4.octets().as_slice(),
                input.sequence as i64,
                payload
            ],
        )?;
        tx.execute("INSERT INTO provider_events(provider_id,event_id,ipv4,sequence,payload) VALUES(?1,?2,?3,?4,?5)", params![input.provider_event_id.as_slice(), event.event_id.0.as_slice(), input.ipv4.octets().as_slice(), input.sequence as i64, payload])?;
        tx.commit()?;
        Ok(event)
    }
    /// Opens or explicitly initializes a spool. Existing spool metadata wins
    /// for the epoch; a process restart must not reset the sequence space.
    pub fn open(
        path: impl AsRef<Path>,
        source: EventSourceId,
        initial_epoch: u64,
    ) -> Result<Self, AdapterError> {
        if source.0 == [0; 16] || initial_epoch == 0 || initial_epoch > i64::MAX as u64 {
            return Err(AdapterError::InvalidMetadata);
        }
        let path = path.as_ref().to_owned();
        prepare_spool_file(&path)?;
        let connection = Connection::open(&path)?;
        connection.busy_timeout(std::time::Duration::from_secs(10))?;
        connection.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;",
        )?;
        connection.execute_batch(SCHEMA)?;

        let tx = connection.unchecked_transaction()?;
        let stored_source: Option<Vec<u8>> = tx
            .query_row(
                "SELECT value FROM metadata WHERE key = 'source_id'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let stored_epoch: Option<Vec<u8>> = tx
            .query_row(
                "SELECT value FROM metadata WHERE key = 'epoch'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let stored_version: Option<Vec<u8>> = tx
            .query_row(
                "SELECT value FROM metadata WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let epoch = match (stored_source, stored_epoch) {
            (None, None) if stored_version.is_none() => {
                tx.execute(
                    "INSERT INTO metadata(key, value) VALUES('source_id', ?1)",
                    params![source.0.as_slice()],
                )?;
                tx.execute(
                    "INSERT INTO metadata(key, value) VALUES('epoch', ?1)",
                    params![initial_epoch.to_be_bytes().as_slice()],
                )?;
                tx.execute(
                    "INSERT INTO metadata(key, value) VALUES('schema_version', ?1)",
                    params![SPOOL_SCHEMA_VERSION.as_slice()],
                )?;
                initial_epoch
            }
            (Some(stored_source), Some(stored_epoch))
                if stored_version.as_deref() == Some(SPOOL_SCHEMA_VERSION.as_slice()) =>
            {
                if stored_source.as_slice() != source.0 {
                    return Err(AdapterError::SourceMismatch);
                }
                let epoch_bytes: [u8; 8] = stored_epoch
                    .as_slice()
                    .try_into()
                    .map_err(|_| AdapterError::InvalidMetadata)?;
                let epoch = u64::from_be_bytes(epoch_bytes);
                if epoch == 0 || epoch > i64::MAX as u64 {
                    return Err(AdapterError::InvalidMetadata);
                }
                epoch
            }
            _ => return Err(AdapterError::InvalidMetadata),
        };
        tx.commit()?;
        Ok(Self {
            connection: Mutex::new(connection),
            path,
            source,
            epoch,
        })
    }

    pub fn source_id(&self) -> EventSourceId {
        self.source
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Assign a stable event ID and next per-IP sequence, then durably enqueue
    /// the exact encoded event before returning it to the producer.
    pub fn append(&self, draft: DhcpEventDraft) -> Result<DhcpEvent, AdapterError> {
        let mut connection = self.lock()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous: Option<i64> = tx
            .query_row(
                "SELECT sequence FROM sequence_counters WHERE ipv4 = ?1",
                params![draft.ipv4.octets().as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        let sequence = previous
            .unwrap_or(0)
            .checked_add(1)
            .filter(|value| *value > 0)
            .ok_or(AdapterError::CounterOverflow)?;
        let mut event_bytes = [0; 16];
        OsRng.fill_bytes(&mut event_bytes);
        if event_bytes == [0; 16] {
            event_bytes[15] = 1;
        }
        let event = DhcpEvent {
            source: self.source,
            epoch: self.epoch,
            sequence: sequence as u64,
            event_id: EventId(event_bytes),
            client_id: draft.client_id,
            lease_id: draft.lease_id,
            ipv4: draft.ipv4,
            mac: draft.mac,
            kind: draft.kind,
        };
        let payload = encode_event(&event)?;
        tx.execute(
            "INSERT INTO sequence_counters(ipv4, sequence) VALUES(?1, ?2) \
             ON CONFLICT(ipv4) DO UPDATE SET sequence = excluded.sequence",
            params![draft.ipv4.octets().as_slice(), sequence],
        )?;
        tx.execute(
            "INSERT INTO pending_events(event_id, ipv4, sequence, payload) VALUES(?1, ?2, ?3, ?4)",
            params![
                event.event_id.0.as_slice(),
                draft.ipv4.octets().as_slice(),
                sequence,
                payload
            ],
        )?;
        tx.commit()?;
        Ok(event)
    }

    pub fn next_pending(&self) -> Result<Option<DhcpEvent>, AdapterError> {
        let connection = self.lock()?;
        let payload: Option<Vec<u8>> = connection
            .query_row(
                "SELECT payload FROM pending_events ORDER BY id LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        payload.map(|bytes| crate::decode_event(&bytes)).transpose()
    }

    /// Acknowledge only the matching persisted event after authority commit or
    /// exact-duplicate confirmation. False means it was already absent.
    pub fn acknowledge(&self, event_id: EventId) -> Result<bool, AdapterError> {
        let connection = self.lock()?;
        Ok(connection.execute(
            "DELETE FROM pending_events WHERE event_id = ?1",
            params![event_id.0.as_slice()],
        )? == 1)
    }

    pub fn pending_count(&self) -> Result<u64, AdapterError> {
        let connection = self.lock()?;
        let count: i64 =
            connection.query_row("SELECT COUNT(*) FROM pending_events", [], |row| row.get(0))?;
        u64::try_from(count).map_err(|_| AdapterError::InvalidMetadata)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, AdapterError> {
        self.connection
            .lock()
            .map_err(|_| AdapterError::InvalidMetadata)
    }
}

#[cfg(unix)]
fn prepare_spool_file(path: &Path) -> Result<(), AdapterError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let parent = path.parent().ok_or(AdapterError::UnsafeSocketDirectory)?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir()
        || parent_metadata.uid() != unsafe { libc::geteuid() }
        || parent_metadata.mode() & 0o022 != 0
    {
        return Err(AdapterError::UnsafeSocketDirectory);
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.is_file() || metadata.uid() != unsafe { libc::geteuid() } {
                return Err(AdapterError::InvalidMetadata);
            }
            if metadata.mode() & 0o077 != 0 {
                return Err(AdapterError::InvalidMetadata);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)?;
            file.sync_all()?;
            std::fs::File::open(parent)?.sync_all()?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[cfg(not(unix))]
fn prepare_spool_file(_path: &Path) -> Result<(), AdapterError> {
    Err(AdapterError::InvalidMetadata)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(1);

    struct TempDb(PathBuf);

    impl TempDb {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "dauth-spool-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path.join("spool.sqlite"))
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(self.0.parent().unwrap());
        }
    }

    fn draft() -> DhcpEventDraft {
        DhcpEventDraft {
            client_id: ClientId([2; 16]),
            lease_id: LeaseId([3; 16]),
            ipv4: Ipv4Addr::new(192, 0, 2, 45),
            mac: [2, 0, 0, 0, 0, 45],
            kind: DhcpEventKind::Ack { expires_at: 10_000 },
        }
    }

    fn provider(id: u8, sequence: u64) -> ProviderEvent {
        let d = draft();
        ProviderEvent {
            provider_event_id: [id; 16],
            sequence,
            client_id: d.client_id,
            lease_id: d.lease_id,
            ipv4: d.ipv4,
            mac: d.mac,
            kind: d.kind,
        }
    }

    #[test]
    fn provider_identity_retry_conflict_distinct_ids_and_restart() {
        let db = TempDb::new();
        let source = EventSourceId([1; 16]);
        let spool = EventSpool::open(&db.0, source, 7).unwrap();
        let first = spool.append_provider(provider(4, 3)).unwrap();
        assert_eq!(first, spool.append_provider(provider(4, 3)).unwrap());
        let different = spool.append_provider(provider(5, 4)).unwrap();
        assert_eq!(first.client_id, different.client_id);
        assert_ne!(first.event_id, different.event_id);
        assert!(matches!(
            spool.append_provider(provider(4, 8)),
            Err(AdapterError::InvalidEvent)
        ));
        drop(spool);
        let recovered = EventSpool::open(&db.0, source, 1).unwrap();
        assert_eq!(first, recovered.append_provider(provider(4, 3)).unwrap());
        assert_eq!(first.source, source);
        assert_eq!(first.epoch, 7);
    }

    #[test]
    fn provider_order_gaps_stale_duplicates_and_ips() {
        let db = TempDb::new();
        let spool = EventSpool::open(&db.0, EventSourceId([1; 16]), 2).unwrap();
        spool.append_provider(provider(1, 2)).unwrap();
        spool.append_provider(provider(2, 9)).unwrap();
        assert!(matches!(
            spool.append_provider(provider(3, 9)),
            Err(AdapterError::InvalidEvent)
        ));
        assert!(matches!(
            spool.append_provider(provider(4, 1)),
            Err(AdapterError::InvalidEvent)
        ));
        let mut other_ip = provider(5, 1);
        other_ip.ipv4 = Ipv4Addr::new(192, 0, 2, 46);
        assert_eq!(spool.append_provider(other_ip).unwrap().sequence, 1);
    }

    #[test]
    fn concurrent_provider_submissions_serialize_identity_and_conflicts() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let db = TempDb::new();
        let source = EventSourceId([7; 16]);
        let first = Arc::new(EventSpool::open(&db.0, source, 4).unwrap());
        let second = Arc::new(EventSpool::open(&db.0, source, 4).unwrap());
        let barrier = Arc::new(Barrier::new(3));
        let mut threads = Vec::new();
        for spool in [Arc::clone(&first), Arc::clone(&second)] {
            let barrier = Arc::clone(&barrier);
            threads.push(thread::spawn(move || {
                barrier.wait();
                spool.append_provider(provider(31, 8)).unwrap()
            }));
        }
        barrier.wait();
        let a = threads.remove(0).join().unwrap();
        let b = threads.remove(0).join().unwrap();
        assert_eq!(a, b);
        assert_eq!(first.pending_count().unwrap(), 1);
        {
            let connection = first.lock().unwrap();
            let mappings: i64 = connection
                .query_row("SELECT count(*) FROM provider_events", [], |r| r.get(0))
                .unwrap();
            let watermarks: i64 = connection
                .query_row(
                    "SELECT count(*) FROM sequence_counters WHERE sequence=8",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!((mappings, watermarks), (1, 1));
        }

        let barrier = Arc::new(Barrier::new(3));
        let mut threads = Vec::new();
        for (spool, expiry) in [(Arc::clone(&first), 90), (Arc::clone(&second), 91)] {
            let barrier = Arc::clone(&barrier);
            threads.push(thread::spawn(move || {
                let mut input = provider(32, 9);
                input.kind = DhcpEventKind::Ack { expires_at: expiry };
                barrier.wait();
                spool.append_provider(input)
            }));
        }
        barrier.wait();
        let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(AdapterError::InvalidEvent)))
                .count(),
            1
        );
        assert_eq!(first.pending_count().unwrap(), 2);
        let durable = first
            .append_provider({
                let mut i = provider(32, 9);
                i.kind = DhcpEventKind::Ack { expires_at: 90 };
                i
            })
            .or_else(|_| {
                let mut i = provider(32, 9);
                i.kind = DhcpEventKind::Ack { expires_at: 91 };
                first.append_provider(i)
            })
            .unwrap();
        assert_eq!(durable.sequence, 9);
    }

    #[test]
    fn provider_mapping_rolls_back_on_final_insert_failure_and_retry_succeeds() {
        let db = TempDb::new();
        let spool = EventSpool::open(&db.0, EventSourceId([1; 16]), 2).unwrap();
        {
            let connection = spool.lock().unwrap();
            connection.execute_batch("CREATE TRIGGER fail_provider BEFORE INSERT ON provider_events BEGIN SELECT RAISE(ABORT, 'injected'); END;").unwrap();
        }
        let event = provider(9, 6);
        assert!(spool.append_provider(event).is_err());
        assert_eq!(spool.pending_count().unwrap(), 0);
        {
            let connection = spool.lock().unwrap();
            let count: i64 = connection
                .query_row("SELECT count(*) FROM sequence_counters", [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 0);
            connection
                .execute_batch("DROP TRIGGER fail_provider;")
                .unwrap();
        }
        let committed = spool.append_provider(event).unwrap();
        assert_eq!(committed.sequence, 6);
        assert_eq!(spool.next_pending().unwrap(), Some(committed));
    }

    #[test]
    fn provider_lifecycle_facts_preserve_all_mapped_fields() {
        let db = TempDb::new();
        let source = EventSourceId([8; 16]);
        let spool = EventSpool::open(&db.0, source, 11).unwrap();
        let kinds = [
            DhcpEventKind::Ack { expires_at: 100 },
            DhcpEventKind::Renewal { expires_at: 200 },
            DhcpEventKind::Release,
            DhcpEventKind::Expiration,
            DhcpEventKind::Ack { expires_at: 300 },
        ];
        for (index, kind) in kinds.into_iter().enumerate() {
            let mut input = provider(index as u8 + 1, index as u64 + 1);
            input.kind = kind;
            input.lease_id = LeaseId([index as u8 + 20; 16]);
            input.ipv4 = Ipv4Addr::new(192, 0, 2, index as u8 + 1);
            input.mac = [2, 0, 0, 0, 0, index as u8 + 1];
            let output = spool.append_provider(input).unwrap();
            assert_eq!(output.source, source);
            assert_eq!(output.epoch, 11);
            assert_eq!(output.event_id.0, input.provider_event_id);
            assert_eq!(output.sequence, input.sequence);
            assert_eq!(output.lease_id, input.lease_id);
            assert_eq!(output.ipv4, input.ipv4);
            assert_eq!(output.mac, input.mac);
            assert_eq!(output.kind, input.kind);
        }
    }

    #[test]
    fn configured_sources_scope_identical_provider_ids_and_missing_order_fails_closed() {
        let first_db = TempDb::new();
        let second_db = TempDb::new();
        let first = EventSpool::open(&first_db.0, EventSourceId([1; 16]), 3).unwrap();
        let second = EventSpool::open(&second_db.0, EventSourceId([2; 16]), 3).unwrap();
        let a = first.append_provider(provider(44, 1)).unwrap();
        let b = second.append_provider(provider(44, 1)).unwrap();
        assert_eq!(a.event_id, b.event_id);
        assert_ne!(a.source, b.source);
        assert!(matches!(
            first.append_provider(provider(45, 0)),
            Err(AdapterError::InvalidEvent)
        ));
    }

    #[test]
    fn event_and_sequence_survive_spool_restart_until_acknowledged() {
        let db = TempDb::new();
        let source = EventSourceId([1; 16]);
        let first = EventSpool::open(&db.0, source, 4).unwrap();
        let event = first.append(draft()).unwrap();
        drop(first);

        let recovered = EventSpool::open(&db.0, source, 1).unwrap();
        assert_eq!(recovered.epoch(), 4);
        assert_eq!(recovered.next_pending().unwrap(), Some(event.clone()));
        assert!(recovered.acknowledge(event.event_id).unwrap());
        assert_eq!(recovered.pending_count().unwrap(), 0);
        let second = recovered.append(draft()).unwrap();
        assert_eq!(second.sequence, event.sequence + 1);
    }

    #[test]
    fn spool_rejects_source_identity_change() {
        let db = TempDb::new();
        EventSpool::open(&db.0, EventSourceId([1; 16]), 1).unwrap();
        assert!(matches!(
            EventSpool::open(&db.0, EventSourceId([2; 16]), 1),
            Err(AdapterError::SourceMismatch)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn spool_file_is_owner_only_and_symlinks_are_rejected() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let db = TempDb::new();
        EventSpool::open(&db.0, EventSourceId([1; 16]), 1).unwrap();
        assert_eq!(
            fs::metadata(&db.0).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let link = db.0.parent().unwrap().join("spool-link.sqlite");
        symlink(&db.0, &link).unwrap();
        assert!(matches!(
            EventSpool::open(link, EventSourceId([1; 16]), 1),
            Err(AdapterError::InvalidMetadata)
        ));
    }
}
