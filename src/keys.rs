use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroize;

use crate::{AuthorityKeyFileError, Error};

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

    /// Create a new authority key file without replacing an existing file.
    /// The private key bytes are never returned to the caller.
    pub fn generate_and_store(path: impl AsRef<Path>) -> Result<Self, AuthorityKeyFileError> {
        let key = Self::generate();
        let mut bytes = key.0.to_bytes();
        let result = write_secret_file(path.as_ref(), &bytes);
        bytes.zeroize();
        result.map(|()| key)
    }

    /// Load an existing authority key. This never creates a replacement key.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, AuthorityKeyFileError> {
        let mut file = open_secret_file(path.as_ref())?;
        let mut seed = [0u8; 32];
        if let Err(error) = file.read_exact(&mut seed) {
            seed.zeroize();
            return if error.kind() == std::io::ErrorKind::UnexpectedEof {
                Err(AuthorityKeyFileError::InvalidLength)
            } else {
                Err(error.into())
            };
        }
        let mut extra = [0u8; 1];
        match file.read(&mut extra) {
            Ok(0) => {}
            Ok(_) => {
                seed.zeroize();
                extra.zeroize();
                return Err(AuthorityKeyFileError::InvalidLength);
            }
            Err(error) => {
                seed.zeroize();
                extra.zeroize();
                return Err(error.into());
            }
        }
        extra.zeroize();
        let key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Ok(Self(key))
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Signature {
        self.0.sign(message)
    }

    /// Sign only a structurally canonical DAuth distribution envelope whose
    /// Key ID names this key. Arbitrary message bytes are rejected.
    pub fn sign_distribution_envelope(&self, canonical_envelope: &[u8]) -> Result<[u8; 64], Error> {
        validate_distribution_envelope(canonical_envelope, &self.public_key_bytes())?;
        const DOMAIN: &[u8] = b"DAUTH-DISTRIBUTION-V1\0";
        let capacity = DOMAIN
            .len()
            .checked_add(canonical_envelope.len())
            .ok_or(Error::InvalidDistributionEnvelope)?;
        let mut message = Vec::new();
        message
            .try_reserve(capacity)
            .map_err(|_| Error::InvalidDistributionEnvelope)?;
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(canonical_envelope);
        Ok(self.0.sign(&message).to_bytes())
    }
}

fn validate_distribution_envelope(bytes: &[u8], public_key: &[u8; 32]) -> Result<(), Error> {
    const MAGIC: &[u8; 10] = b"DAUTH-DIST";
    const FIXED_UNSIGNED: usize = 113;
    const MAX_PAYLOAD: usize = 1024 * 1024;
    if bytes.len() < FIXED_UNSIGNED || bytes.len() > FIXED_UNSIGNED + MAX_PAYLOAD {
        return Err(Error::InvalidDistributionEnvelope);
    }
    if bytes.get(..10) != Some(MAGIC.as_slice())
        || bytes.get(10..12) != Some(1u16.to_be_bytes().as_slice())
        || !matches!(bytes.get(12), Some(1 | 2))
    {
        return Err(Error::InvalidDistributionEnvelope);
    }
    let expected_key_id: [u8; 32] = Sha256::digest(public_key).into();
    if bytes.get(45..77) != Some(expected_key_id.as_slice())
        || bytes
            .get(77..93)
            .map_or(true, |source| source.iter().all(|byte| *byte == 0))
    {
        return Err(Error::InvalidDistributionEnvelope);
    }
    let epoch = bytes
        .get(93..101)
        .and_then(|field| <[u8; 8]>::try_from(field).ok())
        .map(u64::from_be_bytes)
        .ok_or(Error::InvalidDistributionEnvelope)?;
    let cursor = bytes
        .get(101..109)
        .and_then(|field| <[u8; 8]>::try_from(field).ok())
        .map(u64::from_be_bytes)
        .ok_or(Error::InvalidDistributionEnvelope)?;
    if epoch == 0 || (bytes[12] == 1 && cursor == 0) {
        return Err(Error::InvalidDistributionEnvelope);
    }
    let payload_len = bytes
        .get(109..113)
        .and_then(|field| <[u8; 4]>::try_from(field).ok())
        .map(u32::from_be_bytes)
        .and_then(|length| usize::try_from(length).ok())
        .ok_or(Error::InvalidDistributionEnvelope)?;
    let expected_len = FIXED_UNSIGNED
        .checked_add(payload_len)
        .ok_or(Error::InvalidDistributionEnvelope)?;
    if payload_len > MAX_PAYLOAD || bytes.len() != expected_len {
        return Err(Error::InvalidDistributionEnvelope);
    }
    Ok(())
}

#[cfg(unix)]
fn write_secret_file(path: &Path, bytes: &[u8; 32]) -> Result<(), AuthorityKeyFileError> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn write_secret_file(_path: &Path, _bytes: &[u8; 32]) -> Result<(), AuthorityKeyFileError> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "secure authority key files require Unix file permissions",
    )
    .into())
}

#[cfg(unix)]
fn open_secret_file(path: &Path) -> Result<File, AuthorityKeyFileError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != unsafe { libc::geteuid() } {
        return Err(AuthorityKeyFileError::UnsafeFile);
    }
    if metadata.mode() & 0o077 != 0 {
        return Err(AuthorityKeyFileError::InsecurePermissions);
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_secret_file(_path: &Path) -> Result<File, AuthorityKeyFileError> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "secure authority key files require Unix file permissions",
    )
    .into())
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
