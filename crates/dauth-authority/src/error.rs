use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuthorityError {
    #[error("distribution projection is incomplete because legacy provenance is unresolved")]
    LegacyProvenanceUnresolved,
    #[error("distribution projection request or configured limit is invalid")]
    InvalidDistributionRequest,
    #[error("schema migration failed: {cause}; rollback result: {rollback}")]
    MigrationFailure { cause: String, rollback: String },
    #[error("authority database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("authority storage I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    KeyFile(#[from] dauth_credentials::AuthorityKeyFileError),
    #[error(transparent)]
    Credential(#[from] dauth_credentials::Error),
    #[error("authority database has no persisted authority identity")]
    UninitializedDatabase,
    #[error("authority database must be a regular file owned by the service user")]
    UnsafeDatabaseFile,
    #[error("authority database permissions grant access to group or other users")]
    InsecureDatabasePermissions,
    #[error("authority is already initialized; use open for recovery")]
    AlreadyInitialized,
    #[error("authority signing key does not match the persisted authority identity")]
    AuthorityIdentityMismatch,
    #[error("configured authority ID does not match persisted authority ID")]
    AuthorityIdMismatch,
    #[error("authority ID metadata is missing, malformed, or duplicated")]
    InvalidAuthorityIdMetadata,
    #[error("distribution signing requires an explicitly provisioned authority ID")]
    AuthorityIdRequired,
    #[error("database has state but no authority identity")]
    OrphanedDatabaseState,
    #[error("event source is not registered")]
    UnknownEventSource,
    #[error("event source epoch is not the currently authorized epoch")]
    UnauthorizedEpoch,
    #[error("event source epoch transition was not authorized or is not the next epoch")]
    InvalidEpochTransition,
    #[error("event is stale or out of order")]
    StaleEvent,
    #[error("event ID was previously used with different event contents")]
    EventIdConflict,
    #[error("event is invalid: {0}")]
    InvalidEvent(&'static str),
    #[error("event is not a valid transition from the current binding state")]
    InvalidTransition,
    #[error("the client has no explicitly registered host public key")]
    HostNotRegistered,
    #[error("host key cannot be replaced while the client has an active binding")]
    HostKeyInUse,
    #[error("binding does not exist or is no longer active")]
    BindingNotActive,
    #[error("requested generation or state version exceeds the supported range")]
    VersionOverflow,
    #[error("authority state lock was poisoned")]
    Poisoned,
    #[error("system clock is before the Unix epoch")]
    Clock,
}
