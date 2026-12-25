use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuthorityKeyFileError {
    #[error("authority key file I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("authority key file must be a regular file owned by the service user")]
    UnsafeFile,
    #[error("authority key file permissions grant access to group or other users")]
    InsecurePermissions,
    #[error("authority key file must contain exactly 32 bytes")]
    InvalidLength,
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("credential length is {actual} bytes; expected exactly {expected}")]
    InvalidLength { actual: usize, expected: usize },
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u16),
    #[error("unsupported signature algorithm: {0}")]
    UnsupportedAlgorithm(u16),
    #[error("signature algorithm {0} is not allowed by local policy")]
    AlgorithmNotAllowed(u16),
    #[error("protocol version {0} is not allowed by local policy")]
    VersionNotAllowed(u16),
    #[error("credential expired at {expiry}; verification time is {now}")]
    Expired { expiry: u64, now: u64 },
    #[error("credential signature did not verify against any trusted authority key")]
    InvalidSignature,
    #[error("credential contains an invalid Ed25519 host public key")]
    InvalidHostPublicKey,
    #[error("host signature is invalid")]
    InvalidHostSignature,
    #[error("trust policy must contain at least one authority key")]
    EmptyAuthorityKeys,
    #[error("trust policy contains an invalid Ed25519 authority key at index {index}")]
    InvalidAuthorityKey { index: usize },
    #[error("trust policy contains a duplicate authority key at index {index}")]
    DuplicateAuthorityKey { index: usize },
    #[error("distribution signing input is not a canonical envelope for this key")]
    InvalidDistributionEnvelope,
}
