use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use std::fmt;

use crate::Error;

/// Host-side Ed25519 keypair. The private key is never serialised.
pub struct HostKeypair(SigningKey);

impl HostKeypair {
    pub fn generate() -> Self {
        Self(SigningKey::generate(&mut OsRng))
    }

    pub fn public_key(&self) -> HostPublicKey {
        HostPublicKey(self.0.verifying_key().to_bytes())
    }

    /// Sign protocol bytes while keeping the private key encapsulated.
    /// Callers should use a protocol-specific domain-separated message.
    pub fn sign_message(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }
}

impl fmt::Debug for HostKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HostKeypair([REDACTED])")
    }
}

/// DAuth authority signing key. Keep this only in the issuer process.
pub struct AuthorityKeypair(SigningKey);

impl AuthorityKeypair {
    pub fn generate() -> Self {
        Self(SigningKey::generate(&mut OsRng))
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Signature {
        self.0.sign(message)
    }
}

impl fmt::Debug for AuthorityKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthorityKeypair([REDACTED])")
    }
}

/// Public Ed25519 key belonging to a host.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HostPublicKey(pub(crate) [u8; 32]);

impl HostPublicKey {
    /// Parse and validate a 32-byte Ed25519 verifying key.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, Error> {
        if !validate_public_key(&bytes) {
            return Err(Error::InvalidHostPublicKey);
        }
        Ok(Self(bytes))
    }

    pub fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        if validate_public_key(&self.0) {
            Ok(())
        } else {
            Err(Error::InvalidHostPublicKey)
        }
    }

    /// Verify a message with this validated host public key.
    pub fn verify_message(&self, message: &[u8], signature: &[u8; 64]) -> Result<(), Error> {
        self.validate()?;
        let key = VerifyingKey::from_bytes(&self.0).map_err(|_| Error::InvalidHostPublicKey)?;
        let signature = Signature::from_bytes(signature);
        key.verify_strict(message, &signature)
            .map_err(|_| Error::InvalidHostSignature)
    }
}

impl fmt::Debug for HostPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("HostPublicKey").field(&self.0).finish()
    }
}

pub(crate) fn validate_public_key(public_key: &[u8; 32]) -> bool {
    const FIELD_MODULUS_LE: [u8; 32] = [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ];

    let mut encoded_y = *public_key;
    encoded_y[31] &= 0x7f;
    let canonical_y =
        encoded_y.iter().rev().cmp(FIELD_MODULUS_LE.iter().rev()) == std::cmp::Ordering::Less;

    canonical_y && VerifyingKey::from_bytes(public_key).is_ok_and(|key| !key.is_weak())
}

pub(crate) fn verify(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<bool, Error> {
    let Ok(key) = VerifyingKey::from_bytes(public_key) else {
        return Ok(false);
    };
    if key.is_weak() {
        return Ok(false);
    }
    let signature = Signature::from_bytes(signature);
    Ok(key.verify_strict(message, &signature).is_ok())
}
