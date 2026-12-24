use crate::{keys, AuthorityKeypair, Error, HostPublicKey, TrustPolicy};

pub const PROTOCOL_VERSION_V1: u16 = 1;
pub const SIGNATURE_ALGORITHM_ED25519: u16 = 1;
pub const CREDENTIAL_LEN: usize = 142;
const HEADER_LEN: usize = 78;
const DOMAIN: &[u8] = b"DAUTH\0CREDENTIAL\0SIGNATURE\0V1\0";

/// Opaque 16-byte DHCP lease identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseId(pub [u8; 16]);

/// Values authenticated by DAuth. The host key is public and is included in
/// the credential; no host or authority private key is included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub ipv4: [u8; 4],
    pub mac: [u8; 6],
    pub host_public_key: HostPublicKey,
    pub generation: u64,
    pub lease_id: LeaseId,
    pub expiry: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredentialFields {
    pub protocol_version: u16,
    pub signature_algorithm: u16,
    pub binding: Binding,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    fields: CredentialFields,
    signature: [u8; 64],
}

impl Credential {
    pub fn issue(binding: Binding, authority: &AuthorityKeypair) -> Self {
        let fields = CredentialFields {
            protocol_version: PROTOCOL_VERSION_V1,
            signature_algorithm: SIGNATURE_ALGORITHM_ED25519,
            binding,
        };
        let header = encode_header(&fields);
        let signature = authority.sign(&signing_input(&header)).to_bytes();
        Self { fields, signature }
    }

    pub fn fields(&self) -> &CredentialFields {
        &self.fields
    }

    pub fn to_bytes(&self) -> [u8; CREDENTIAL_LEN] {
        let header = encode_header(&self.fields);
        let mut bytes = [0u8; CREDENTIAL_LEN];
        bytes[..HEADER_LEN].copy_from_slice(&header);
        bytes[HEADER_LEN..].copy_from_slice(&self.signature);
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != CREDENTIAL_LEN {
            return Err(Error::InvalidLength {
                actual: bytes.len(),
                expected: CREDENTIAL_LEN,
            });
        }
        let version = read_u16(bytes, 0);
        if version != PROTOCOL_VERSION_V1 {
            return Err(Error::UnsupportedVersion(version));
        }
        let algorithm = read_u16(bytes, 2);
        if algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return Err(Error::UnsupportedAlgorithm(algorithm));
        }

        let mut host_key_bytes = [0; 32];
        host_key_bytes.copy_from_slice(&bytes[14..46]);
        let host_public_key = HostPublicKey::from_bytes(host_key_bytes)?;
        let mut lease_id = [0; 16];
        lease_id.copy_from_slice(&bytes[54..70]);
        let mut ipv4 = [0; 4];
        ipv4.copy_from_slice(&bytes[4..8]);
        let mut mac = [0; 6];
        mac.copy_from_slice(&bytes[8..14]);
        let mut signature = [0; 64];
        signature.copy_from_slice(&bytes[HEADER_LEN..]);

        Ok(Self {
            fields: CredentialFields {
                protocol_version: version,
                signature_algorithm: algorithm,
                binding: Binding {
                    ipv4,
                    mac,
                    host_public_key,
                    generation: read_u64(bytes, 46),
                    lease_id: LeaseId(lease_id),
                    expiry: read_u64(bytes, 70),
                },
            },
            signature,
        })
    }

    /// Verify against explicitly configured trust and a caller-supplied time.
    pub fn verify(&self, trust: &TrustPolicy, now: u64) -> Result<(), Error> {
        trust.check_version(self.fields.protocol_version)?;
        trust.check_algorithm(self.fields.signature_algorithm)?;
        self.fields.binding.host_public_key.validate()?;
        if now >= self.fields.binding.expiry {
            return Err(Error::Expired {
                expiry: self.fields.binding.expiry,
                now,
            });
        }
        let header = encode_header(&self.fields);
        let input = signing_input(&header);
        for key in trust.authority_keys() {
            if keys::verify(key, &input, &self.signature)? {
                return Ok(());
            }
        }
        Err(Error::InvalidSignature)
    }
}

fn encode_header(fields: &CredentialFields) -> [u8; HEADER_LEN] {
    let mut out = [0; HEADER_LEN];
    out[0..2].copy_from_slice(&fields.protocol_version.to_be_bytes());
    out[2..4].copy_from_slice(&fields.signature_algorithm.to_be_bytes());
    out[4..8].copy_from_slice(&fields.binding.ipv4);
    out[8..14].copy_from_slice(&fields.binding.mac);
    out[14..46].copy_from_slice(&fields.binding.host_public_key.0);
    out[46..54].copy_from_slice(&fields.binding.generation.to_be_bytes());
    out[54..70].copy_from_slice(&fields.binding.lease_id.0);
    out[70..78].copy_from_slice(&fields.binding.expiry.to_be_bytes());
    out
}

fn signing_input(header: &[u8; HEADER_LEN]) -> Vec<u8> {
    let mut input = Vec::with_capacity(DOMAIN.len() + HEADER_LEN);
    input.extend_from_slice(DOMAIN);
    input.extend_from_slice(header);
    input
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    // Called only after from_bytes has enforced the exact fixed credential length.
    u64::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LeaseId;

    #[test]
    fn signed_credential_with_invalid_host_key_is_rejected() {
        let authority = AuthorityKeypair::generate();
        let invalid_binding = Binding {
            ipv4: [192, 0, 2, 1],
            mac: [2, 0, 0, 0, 0, 1],
            host_public_key: HostPublicKey([0xFF; 32]),
            generation: 1,
            lease_id: LeaseId([1; 16]),
            expiry: 2_000_000_000,
        };
        let signed = Credential::issue(invalid_binding, &authority);
        let trust = TrustPolicy::ed25519([authority.public_key_bytes()]).unwrap();
        assert!(matches!(
            signed.verify(&trust, 1_900_000_000),
            Err(Error::InvalidHostPublicKey)
        ));
        assert!(matches!(
            Credential::from_bytes(&signed.to_bytes()),
            Err(Error::InvalidHostPublicKey)
        ));
    }
}
