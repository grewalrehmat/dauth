//! Nonce-based DAuth host authentication, Milestone 2.
//!
//! This crate produces authenticated results for a future networking layer. It
//! does not parse ARP or modify an operating-system cache.

mod error;
mod outstanding;
mod request;
mod response;

pub use error::ProtocolError;
pub use outstanding::OutstandingRequestStore;
pub use request::AuthenticationRequest;
pub use response::AuthenticationResponse;

pub const AUTH_PROTOCOL_VERSION: u16 = 1;
pub const SIGNATURE_ALGORITHM_ED25519: u16 = 1;
pub const REQUEST_LEN: usize = 48;
pub const RESPONSE_FIELDS_LEN: usize = 80;
pub const RESPONSE_LEN: usize = 286;
pub const CREDENTIAL_LEN: usize = dauth_credentials::CREDENTIAL_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedResponse {
    responder_ip: [u8; 4],
    responder_mac: [u8; 6],
    generation: u64,
    lease_id: [u8; 16],
    nonce: [u8; 32],
    credential_expiry: u64,
}

impl VerifiedResponse {
    pub fn responder_ip(&self) -> [u8; 4] {
        self.responder_ip
    }
    pub fn responder_mac(&self) -> [u8; 6] {
        self.responder_mac
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn lease_id(&self) -> [u8; 16] {
        self.lease_id
    }
    pub fn nonce(&self) -> [u8; 32] {
        self.nonce
    }
    pub fn credential_expiry(&self) -> u64 {
        self.credential_expiry
    }
}
