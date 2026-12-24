use std::collections::HashMap;
use std::sync::Mutex;

use dauth_credentials::TrustPolicy;
use rand_core::{OsRng, RngCore};

use crate::{
    response::signing_input, AuthenticationRequest, AuthenticationResponse, ProtocolError,
    VerifiedResponse, AUTH_PROTOCOL_VERSION, REQUEST_LEN, SIGNATURE_ALGORITHM_ED25519,
};

#[derive(Clone, Copy, Debug)]
struct OutstandingEntry {
    request: AuthenticationRequest,
    created_at: u64,
    expires_at: u64,
    consumed: bool,
}

/// Thread-safe, process-local store of requests awaiting one authenticated response.
#[derive(Debug, Default)]
pub struct OutstandingRequestStore {
    requests: Mutex<HashMap<[u8; 32], OutstandingEntry>>,
}

impl OutstandingRequestStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create_request(
        &self,
        requester_ip: [u8; 4],
        requester_mac: [u8; 6],
        target_ip: [u8; 4],
        now: u64,
        lifetime_seconds: u64,
    ) -> Result<AuthenticationRequest, ProtocolError> {
        if lifetime_seconds == 0 {
            return Err(ProtocolError::InvalidLifetime);
        }
        let expires_at = now
            .checked_add(lifetime_seconds)
            .ok_or(ProtocolError::TimeOverflow)?;
        for _ in 0..8 {
            let mut nonce = [0; 32];
            OsRng
                .try_fill_bytes(&mut nonce)
                .map_err(|_| ProtocolError::RandomnessUnavailable)?;
            let request = AuthenticationRequest {
                version: AUTH_PROTOCOL_VERSION,
                requester_ip,
                requester_mac,
                target_ip,
                nonce,
            };
            match self.register(request, now, expires_at) {
                Ok(()) => return Ok(request),
                Err(ProtocolError::NonceCollision) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(ProtocolError::NonceCollision)
    }

    pub fn verify_and_consume(
        &self,
        response_bytes: &[u8],
        trust: &TrustPolicy,
        now: u64,
    ) -> Result<VerifiedResponse, ProtocolError> {
        let response = AuthenticationResponse::from_bytes(response_bytes)?;
        if response.algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return Err(ProtocolError::UnsupportedAlgorithm(response.algorithm));
        }
        let entry = {
            let requests = self
                .requests
                .lock()
                .map_err(|_| ProtocolError::StorePoisoned)?;
            let entry = requests
                .get(&response.nonce)
                .ok_or(ProtocolError::UnknownNonce)?;
            if now >= entry.expires_at {
                return Err(ProtocolError::ExpiredRequest);
            }
            if entry.consumed {
                return Err(ProtocolError::ConsumedRequest);
            }
            if response.version != entry.request.version
                || response.requester_ip != entry.request.requester_ip
                || response.requester_mac != entry.request.requester_mac
                || response.responder_ip != entry.request.target_ip
                || response.nonce != entry.request.nonce
            {
                return Err(ProtocolError::RequestMismatch);
            }
            *entry
        };

        let credential = &response.credential;
        credential.verify(trust, now)?;
        let binding = credential.fields().binding;
        if response.responder_ip != binding.ipv4
            || response.responder_mac != binding.mac
            || response.generation != binding.generation
            || response.lease_id != binding.lease_id.0
        {
            return Err(ProtocolError::BindingMismatch);
        }

        let request_bytes: [u8; REQUEST_LEN] = entry.request.to_bytes();
        let credential_bytes = credential.to_bytes();
        let input = signing_input(&request_bytes, &response.fields_bytes(), &credential_bytes);
        binding
            .host_public_key
            .verify_message(&input, &response.signature)?;

        let mut requests = self
            .requests
            .lock()
            .map_err(|_| ProtocolError::StorePoisoned)?;
        let current = requests
            .get_mut(&response.nonce)
            .ok_or(ProtocolError::UnknownNonce)?;
        if now >= current.expires_at {
            return Err(ProtocolError::ExpiredRequest);
        }
        if current.consumed {
            return Err(ProtocolError::ConsumedRequest);
        }
        if current.request != entry.request
            || current.created_at != entry.created_at
            || current.expires_at != entry.expires_at
        {
            return Err(ProtocolError::RequestMismatch);
        }
        current.consumed = true;

        Ok(VerifiedResponse {
            responder_ip: response.responder_ip,
            responder_mac: response.responder_mac,
            generation: response.generation,
            lease_id: response.lease_id,
            nonce: response.nonce,
            credential_expiry: binding.expiry,
        })
    }

    fn register(
        &self,
        request: AuthenticationRequest,
        created_at: u64,
        expires_at: u64,
    ) -> Result<(), ProtocolError> {
        let mut requests = self
            .requests
            .lock()
            .map_err(|_| ProtocolError::StorePoisoned)?;
        requests.retain(|_, entry| created_at < entry.expires_at);
        if requests.contains_key(&request.nonce) {
            return Err(ProtocolError::NonceCollision);
        }
        requests.insert(
            request.nonce,
            OutstandingEntry {
                request,
                created_at,
                expires_at,
                consumed: false,
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_nonce_registration_is_rejected() {
        let store = OutstandingRequestStore::new();
        let request = AuthenticationRequest {
            version: AUTH_PROTOCOL_VERSION,
            requester_ip: [192, 0, 2, 1],
            requester_mac: [2, 0, 0, 0, 0, 1],
            target_ip: [192, 0, 2, 2],
            nonce: [7; 32],
        };
        store.register(request, 10, 20).unwrap();
        assert!(matches!(
            store.register(request, 11, 21),
            Err(ProtocolError::NonceCollision)
        ));
    }
}
