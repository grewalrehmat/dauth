use dauth_credentials::{
    AuthorityKeypair, Binding, Credential, Error, HostKeypair, LeaseId, TrustPolicy,
    CREDENTIAL_LEN, PROTOCOL_VERSION_V1, SIGNATURE_ALGORITHM_ED25519,
};

fn fixture() -> (Credential, AuthorityKeypair, [u8; 32], TrustPolicy) {
    let host = HostKeypair::generate();
    let authority = AuthorityKeypair::generate();
    let binding = Binding {
        ipv4: [192, 0, 2, 10],
        mac: [0x02, 0, 0, 0, 0, 10],
        host_public_key: host.public_key(),
        generation: 7,
        lease_id: LeaseId([0xA5; 16]),
        expiry: 2_000_000_000,
    };
    let credential = Credential::issue(binding, &authority);
    let authority_public_key = authority.public_key_bytes();
    let trust = TrustPolicy::ed25519([authority_public_key]).unwrap();
    (credential, authority, authority_public_key, trust)
}

#[test]
fn issue_roundtrip_verify_and_deterministic_encoding() {
    let (credential, _, _, trust) = fixture();
    let first = credential.to_bytes();
    let second = credential.to_bytes();
    assert_eq!(first, second);
    assert_eq!(first.len(), CREDENTIAL_LEN);
    let decoded = Credential::from_bytes(&first).unwrap();
    assert_eq!(decoded, credential);
    decoded.verify(&trust, 1_900_000_000).unwrap();
}

#[test]
fn host_keypair_can_be_generated() {
    let host = HostKeypair::generate();
    assert_ne!(host.public_key().to_bytes(), [0; 32]);
}

#[test]
fn every_binding_field_is_signature_covered() {
    let (credential, _, _, trust) = fixture();
    let original = credential.to_bytes();
    for index in [4, 8, 14, 46, 54, 70] {
        let mut changed = original;
        changed[index] ^= 1;
        assert!(Credential::from_bytes(&changed)
            .and_then(|credential| credential.verify(&trust, 1_900_000_000))
            .is_err());
    }
}

#[test]
fn version_and_algorithm_are_signed_and_policy_checked() {
    let (credential, _, authority_public_key, _) = fixture();
    let original = credential.to_bytes();

    let mut changed_version = original;
    changed_version[1] = 2;
    assert!(matches!(
        Credential::from_bytes(&changed_version),
        Err(Error::UnsupportedVersion(2))
    ));

    let mut changed_algorithm = original;
    changed_algorithm[3] = 2;
    assert!(matches!(
        Credential::from_bytes(&changed_algorithm),
        Err(Error::UnsupportedAlgorithm(2))
    ));

    let no_algorithms =
        TrustPolicy::new([authority_public_key], [], [PROTOCOL_VERSION_V1]).unwrap();
    assert!(matches!(
        credential.verify(&no_algorithms, 1_900_000_000),
        Err(Error::AlgorithmNotAllowed(SIGNATURE_ALGORITHM_ED25519))
    ));
    let no_versions =
        TrustPolicy::new([authority_public_key], [SIGNATURE_ALGORITHM_ED25519], []).unwrap();
    assert!(matches!(
        credential.verify(&no_versions, 1_900_000_000),
        Err(Error::VersionNotAllowed(PROTOCOL_VERSION_V1))
    ));
}

#[test]
fn invalid_signature_wrong_authority_and_expiry_are_rejected() {
    let (credential, _, _, trust) = fixture();
    let mut bytes = credential.to_bytes();
    bytes[100] ^= 0x80;
    assert!(matches!(
        Credential::from_bytes(&bytes)
            .unwrap()
            .verify(&trust, 1_900_000_000),
        Err(Error::InvalidSignature)
    ));

    let other = AuthorityKeypair::generate();
    let wrong_trust = TrustPolicy::ed25519([other.public_key_bytes()]).unwrap();
    assert!(matches!(
        credential.verify(&wrong_trust, 1_900_000_000),
        Err(Error::InvalidSignature)
    ));
    assert!(matches!(
        credential.verify(&trust, 2_000_000_000),
        Err(Error::Expired { .. })
    ));
}

#[test]
fn malformed_lengths_and_private_key_exclusion() {
    let (credential, _, _, _) = fixture();
    let bytes = credential.to_bytes();
    assert!(matches!(
        Credential::from_bytes(&bytes[..CREDENTIAL_LEN - 1]),
        Err(Error::InvalidLength { .. })
    ));
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    assert!(matches!(
        Credential::from_bytes(&trailing),
        Err(Error::InvalidLength { .. })
    ));
    let host = HostKeypair::generate();
    let authority = AuthorityKeypair::generate();
    assert_eq!(format!("{host:?}"), "HostKeypair([REDACTED])");
    assert_eq!(format!("{authority:?}"), "AuthorityKeypair([REDACTED])");
}

#[test]
fn arbitrary_malformed_lengths_return_errors_without_panicking() {
    for len in 0..=300 {
        let input = vec![0xFF; len];
        let result = std::panic::catch_unwind(|| Credential::from_bytes(&input));
        assert!(result.is_ok(), "parser panicked for input length {len}");
        if len != CREDENTIAL_LEN {
            assert!(matches!(result.unwrap(), Err(Error::InvalidLength { .. })));
        }
    }
}

#[test]
fn empty_trust_policy_is_rejected() {
    assert!(matches!(
        TrustPolicy::ed25519([]),
        Err(Error::EmptyAuthorityKeys)
    ));
}

#[test]
fn invalid_authority_key_is_rejected_at_construction() {
    assert!(matches!(
        TrustPolicy::ed25519([[0xFF; 32]]),
        Err(Error::InvalidAuthorityKey { index: 0 })
    ));
}

#[test]
fn invalid_key_before_valid_key_is_rejected_at_construction() {
    let (_, _, valid_key, _) = fixture();
    assert!(matches!(
        TrustPolicy::ed25519([[0xFF; 32], valid_key]),
        Err(Error::InvalidAuthorityKey { index: 0 })
    ));
}

#[test]
fn duplicate_authority_keys_are_rejected() {
    let (_, _, authority_key, _) = fixture();
    assert!(matches!(
        TrustPolicy::ed25519([authority_key, authority_key]),
        Err(Error::DuplicateAuthorityKey { index: 1 })
    ));
}

#[test]
fn multiple_valid_authority_keys_verify() {
    let (credential, _, signing_authority_key, _) = fixture();
    let other_authority = AuthorityKeypair::generate();
    let trust =
        TrustPolicy::ed25519([other_authority.public_key_bytes(), signing_authority_key]).unwrap();
    credential.verify(&trust, 1_900_000_000).unwrap();
}

#[test]
fn host_public_key_parser_rejects_invalid_key() {
    assert!(matches!(
        dauth_credentials::HostPublicKey::from_bytes([0xFF; 32]),
        Err(Error::InvalidHostPublicKey)
    ));
}
