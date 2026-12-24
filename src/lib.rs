//! DAuth credential foundation, milestone 1.
//!
//! Version 1 credentials use a canonical 142-byte encoding. The signature
//! authenticates the 78-byte header with a protocol-specific domain prefix.

mod credential;
mod error;
mod keys;
mod trust;

pub use credential::{
    Binding, Credential, CredentialFields, LeaseId, CREDENTIAL_LEN, PROTOCOL_VERSION_V1,
    SIGNATURE_ALGORITHM_ED25519,
};
pub use error::{AuthorityKeyFileError, Error};
pub use keys::{AuthorityKeypair, HostKeypair, HostPublicKey};
pub use trust::TrustPolicy;
