use std::io;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("adapter spool database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("adapter spool I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("adapter spool belongs to a different event source")]
    SourceMismatch,
    #[error("adapter spool database has invalid or unsupported metadata")]
    InvalidMetadata,
    #[error("event source, epoch, sequence, or identity is invalid")]
    InvalidEvent,
    #[error("event sequence or epoch exceeded SQLite's supported range")]
    CounterOverflow,
    #[error("event frame is malformed or exceeds the configured limit")]
    InvalidFrame,
    #[error("event was rejected by the authority; it remains in the spool")]
    Rejected,
    #[error("authority could not process the event; retry it later")]
    RetryLater,
    #[error("UDS peer is not authorized for this event source")]
    UnauthorizedPeer,
    #[error("UDS peer credentials could not be verified")]
    PeerCredentialFailure,
    #[error("configured socket path already exists")]
    SocketPathExists,
    #[error("UDS socket parent directory is not safely permissioned")]
    UnsafeSocketDirectory,
    #[error("configured socket access mode or group is invalid")]
    InvalidSocketAccess,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngestReply {
    Accepted,
    Duplicate,
    Retry,
    Rejected,
}
