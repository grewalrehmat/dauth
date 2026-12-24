use crate::{ProtocolError, AUTH_PROTOCOL_VERSION, REQUEST_LEN};

/// A canonical, unsigned request for a target host to prove its identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthenticationRequest {
    pub(crate) version: u16,
    pub(crate) requester_ip: [u8; 4],
    pub(crate) requester_mac: [u8; 6],
    pub(crate) target_ip: [u8; 4],
    pub(crate) nonce: [u8; 32],
}

impl AuthenticationRequest {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != REQUEST_LEN {
            return Err(ProtocolError::InvalidLength {
                message: "request",
                actual: bytes.len(),
                expected: REQUEST_LEN,
            });
        }
        let version = u16::from_be_bytes([bytes[0], bytes[1]]);
        if version != AUTH_PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        Ok(Self {
            version,
            requester_ip: bytes[2..6].try_into().expect("length checked"),
            requester_mac: bytes[6..12].try_into().expect("length checked"),
            target_ip: bytes[12..16].try_into().expect("length checked"),
            nonce: bytes[16..48].try_into().expect("length checked"),
        })
    }

    pub fn to_bytes(self) -> [u8; REQUEST_LEN] {
        let mut bytes = [0; REQUEST_LEN];
        bytes[0..2].copy_from_slice(&self.version.to_be_bytes());
        bytes[2..6].copy_from_slice(&self.requester_ip);
        bytes[6..12].copy_from_slice(&self.requester_mac);
        bytes[12..16].copy_from_slice(&self.target_ip);
        bytes[16..48].copy_from_slice(&self.nonce);
        bytes
    }

    pub fn requester_ip(&self) -> [u8; 4] {
        self.requester_ip
    }

    pub fn requester_mac(&self) -> [u8; 6] {
        self.requester_mac
    }

    pub fn target_ip(&self) -> [u8; 4] {
        self.target_ip
    }

    pub fn nonce(&self) -> [u8; 32] {
        self.nonce
    }
}
