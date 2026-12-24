use std::collections::BTreeSet;

use crate::keys;

use crate::{Error, SIGNATURE_ALGORITHM_ED25519};

/// Explicit verifier configuration. Public keys must come from a trusted
/// configuration channel; credentials cannot add keys to this set.
#[derive(Clone, Debug)]
pub struct TrustPolicy {
    authority_keys: Vec<[u8; 32]>,
    allowed_algorithms: BTreeSet<u16>,
    allowed_versions: BTreeSet<u16>,
}

impl TrustPolicy {
    pub fn new(
        authority_keys: impl IntoIterator<Item = [u8; 32]>,
        allowed_algorithms: impl IntoIterator<Item = u16>,
        allowed_versions: impl IntoIterator<Item = u16>,
    ) -> Result<Self, Error> {
        let authority_keys: Vec<_> = authority_keys.into_iter().collect();
        if authority_keys.is_empty() {
            return Err(Error::EmptyAuthorityKeys);
        }

        let mut seen = BTreeSet::new();
        for (index, key) in authority_keys.iter().enumerate() {
            if !keys::validate_public_key(key) {
                return Err(Error::InvalidAuthorityKey { index });
            }
            if !seen.insert(*key) {
                return Err(Error::DuplicateAuthorityKey { index });
            }
        }

        Ok(Self {
            authority_keys,
            allowed_algorithms: allowed_algorithms.into_iter().collect(),
            allowed_versions: allowed_versions.into_iter().collect(),
        })
    }

    pub fn ed25519(authority_keys: impl IntoIterator<Item = [u8; 32]>) -> Result<Self, Error> {
        Self::new(authority_keys, [SIGNATURE_ALGORITHM_ED25519], [1])
    }

    pub(crate) fn check_algorithm(&self, algorithm: u16) -> Result<(), Error> {
        if !self.allowed_algorithms.contains(&algorithm) {
            return Err(Error::AlgorithmNotAllowed(algorithm));
        }
        Ok(())
    }

    pub(crate) fn check_version(&self, version: u16) -> Result<(), Error> {
        if !self.allowed_versions.contains(&version) {
            return Err(Error::VersionNotAllowed(version));
        }
        Ok(())
    }

    pub(crate) fn authority_keys(&self) -> &[[u8; 32]] {
        &self.authority_keys
    }
}
