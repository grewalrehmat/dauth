use dauth_credentials::{Credential, HostKeypair, TrustPolicy};

use crate::{
    AuthenticationRequest, ProtocolError, AUTH_PROTOCOL_VERSION, CREDENTIAL_LEN,
    RESPONSE_FIELDS_LEN, RESPONSE_LEN, SIGNATURE_ALGORITHM_ED25519,
};

const REQUEST_CONTEXT: &[u8] = b"DAUTH\0HOST-AUTH\0REQUEST\0V1\0";
const RESPONSE_CONTEXT: &[u8] = b"DAUTH\0HOST-AUTH\0RESPONSE\0V1\0";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticationResponse {
    pub(crate) version: u16,
    pub(crate) algorithm: u16,
    pub(crate) responder_ip: [u8; 4],
    pub(crate) responder_mac: [u8; 6],
    pub(crate) requester_ip: [u8; 4],
    pub(crate) requester_mac: [u8; 6],
    pub(crate) nonce: [u8; 32],
    pub(crate) generation: u64,
    pub(crate) lease_id: [u8; 16],
    pub(crate) signature: [u8; 64],
    pub(crate) credential: Credential,
}

impl AuthenticationResponse {
    pub fn respond(
        request: &AuthenticationRequest,
        credential: &Credential,
        host_key: &HostKeypair,
        trust: &TrustPolicy,
        now: u64,
    ) -> Result<Self, ProtocolError> {
        credential.verify(trust, now)?;
        let binding = credential.fields().binding;
        if request.target_ip != binding.ipv4 {
            return Err(ProtocolError::TargetMismatch);
        }
        if host_key.public_key() != binding.host_public_key {
            return Err(ProtocolError::HostKeyMismatch);
        }

        let mut response = Self {
            version: AUTH_PROTOCOL_VERSION,
            algorithm: SIGNATURE_ALGORITHM_ED25519,
            responder_ip: binding.ipv4,
            responder_mac: binding.mac,
            requester_ip: request.requester_ip,
            requester_mac: request.requester_mac,
            nonce: request.nonce,
            generation: binding.generation,
            lease_id: binding.lease_id.0,
            signature: [0; 64],
            credential: credential.clone(),
        };
        let input = signing_input(
            &request.to_bytes(),
            &response.fields_bytes(),
            &response.credential.to_bytes(),
        );
        response.signature = host_key.sign_message(&input);
        Ok(response)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != RESPONSE_LEN {
            return Err(ProtocolError::InvalidLength {
                message: "response",
                actual: bytes.len(),
                expected: RESPONSE_LEN,
            });
        }
        let version = read_u16(bytes, 0);
        if version != AUTH_PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let algorithm = read_u16(bytes, 2);
        if algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return Err(ProtocolError::UnsupportedAlgorithm(algorithm));
        }

        let credential = Credential::from_bytes(&bytes[144..144 + CREDENTIAL_LEN])?;
        Ok(Self {
            version,
            algorithm,
            responder_ip: bytes[4..8].try_into().expect("length checked"),
            responder_mac: bytes[8..14].try_into().expect("length checked"),
            requester_ip: bytes[14..18].try_into().expect("length checked"),
            requester_mac: bytes[18..24].try_into().expect("length checked"),
            nonce: bytes[24..56].try_into().expect("length checked"),
            generation: u64::from_be_bytes(bytes[56..64].try_into().expect("length checked")),
            lease_id: bytes[64..80].try_into().expect("length checked"),
            signature: bytes[80..144].try_into().expect("length checked"),
            credential,
        })
    }

    pub fn to_bytes(&self) -> [u8; RESPONSE_LEN] {
        let mut bytes = [0; RESPONSE_LEN];
        bytes[..RESPONSE_FIELDS_LEN].copy_from_slice(&self.fields_bytes());
        bytes[80..144].copy_from_slice(&self.signature);
        bytes[144..].copy_from_slice(&self.credential.to_bytes());
        bytes
    }

    pub fn nonce(&self) -> [u8; 32] {
        self.nonce
    }

    pub fn responder_ip(&self) -> [u8; 4] {
        self.responder_ip
    }

    pub fn responder_mac(&self) -> [u8; 6] {
        self.responder_mac
    }

    pub(crate) fn fields_bytes(&self) -> [u8; RESPONSE_FIELDS_LEN] {
        let mut bytes = [0; RESPONSE_FIELDS_LEN];
        bytes[0..2].copy_from_slice(&self.version.to_be_bytes());
        bytes[2..4].copy_from_slice(&self.algorithm.to_be_bytes());
        bytes[4..8].copy_from_slice(&self.responder_ip);
        bytes[8..14].copy_from_slice(&self.responder_mac);
        bytes[14..18].copy_from_slice(&self.requester_ip);
        bytes[18..24].copy_from_slice(&self.requester_mac);
        bytes[24..56].copy_from_slice(&self.nonce);
        bytes[56..64].copy_from_slice(&self.generation.to_be_bytes());
        bytes[64..80].copy_from_slice(&self.lease_id);
        bytes
    }
}

pub(crate) fn signing_input(
    request_bytes: &[u8; crate::REQUEST_LEN],
    response_fields: &[u8; RESPONSE_FIELDS_LEN],
    credential_bytes: &[u8; CREDENTIAL_LEN],
) -> Vec<u8> {
    let mut input = Vec::with_capacity(
        REQUEST_CONTEXT.len()
            + request_bytes.len()
            + RESPONSE_CONTEXT.len()
            + response_fields.len()
            + credential_bytes.len(),
    );
    input.extend_from_slice(REQUEST_CONTEXT);
    input.extend_from_slice(request_bytes);
    input.extend_from_slice(RESPONSE_CONTEXT);
    input.extend_from_slice(response_fields);
    input.extend_from_slice(credential_bytes);
    input
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}
