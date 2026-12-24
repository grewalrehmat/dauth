use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("{message} length is {actual} bytes; expected exactly {expected}")]
    InvalidLength {
        message: &'static str,
        actual: usize,
        expected: usize,
    },
    #[error("unsupported authentication protocol version: {0}")]
    UnsupportedVersion(u16),
    #[error("unsupported host signature algorithm: {0}")]
    UnsupportedAlgorithm(u16),
    #[error("request lifetime must be greater than zero")]
    InvalidLifetime,
    #[error("request expiration time overflowed")]
    TimeOverflow,
    #[error("operating system randomness source failed")]
    RandomnessUnavailable,
    #[error("nonce collision while registering a new request")]
    NonceCollision,
    #[error("outstanding request store lock was poisoned")]
    StorePoisoned,
    #[error("nonce is not registered as an outstanding request")]
    UnknownNonce,
    #[error("outstanding request has expired")]
    ExpiredRequest,
    #[error("outstanding request has already been consumed")]
    ConsumedRequest,
    #[error("response request fields do not match the outstanding request")]
    RequestMismatch,
    #[error("request target does not match the authenticated responder")]
    TargetMismatch,
    #[error("host key does not match the public key in the DAuth credential")]
    HostKeyMismatch,
    #[error("response fields do not match the DAuth credential binding")]
    BindingMismatch,
    #[error(transparent)]
    Credential(#[from] dauth_credentials::Error),
}
