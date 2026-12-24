use std::sync::Arc;

use dauth_credentials::{AuthorityKeypair, Binding, Credential, HostKeypair, LeaseId, TrustPolicy};
use dauth_protocol::{
    AuthenticationRequest, AuthenticationResponse, OutstandingRequestStore, ProtocolError,
    AUTH_PROTOCOL_VERSION, REQUEST_LEN, RESPONSE_LEN, SIGNATURE_ALGORITHM_ED25519,
};

struct Fixture {
    authority: AuthorityKeypair,
    host: HostKeypair,
    credential: Credential,
    trust: TrustPolicy,
}

fn fixture(expiry: u64) -> Fixture {
    let authority = AuthorityKeypair::generate();
    let host = HostKeypair::generate();
    let credential = Credential::issue(
        Binding {
            ipv4: [192, 0, 2, 20],
            mac: [2, 0, 0, 0, 0, 20],
            host_public_key: host.public_key(),
            generation: 9,
            lease_id: LeaseId([0x31; 16]),
            expiry,
        },
        &authority,
    );
    let trust = TrustPolicy::ed25519([authority.public_key_bytes()]).unwrap();
    Fixture {
        authority,
        host,
        credential,
        trust,
    }
}

fn make_request(
    store: &OutstandingRequestStore,
    target: [u8; 4],
    now: u64,
    lifetime: u64,
) -> AuthenticationRequest {
    store
        .create_request([192, 0, 2, 10], [2, 0, 0, 0, 0, 10], target, now, lifetime)
        .unwrap()
}

fn response_bytes(f: &Fixture, request: &AuthenticationRequest, now: u64) -> [u8; RESPONSE_LEN] {
    AuthenticationResponse::respond(request, &f.credential, &f.host, &f.trust, now)
        .unwrap()
        .to_bytes()
}

#[test]
fn full_exchange_verifies_and_consumes_nonce_once() {
    let f = fixture(10_000);
    let store = OutstandingRequestStore::new();
    let request = make_request(&store, [192, 0, 2, 20], 100, 30);
    let request_bytes = request.to_bytes();
    assert_eq!(request_bytes.len(), REQUEST_LEN);
    assert_eq!(
        AuthenticationRequest::from_bytes(&request_bytes).unwrap(),
        request
    );

    let bytes = response_bytes(&f, &request, 100);
    let parsed = AuthenticationResponse::from_bytes(&bytes).unwrap();
    assert_eq!(parsed.nonce(), request.nonce());
    let verified = store.verify_and_consume(&bytes, &f.trust, 101).unwrap();
    assert_eq!(verified.responder_ip(), [192, 0, 2, 20]);
    assert_eq!(verified.responder_mac(), [2, 0, 0, 0, 0, 20]);
    assert_eq!(verified.generation(), 9);
    assert_eq!(verified.lease_id(), [0x31; 16]);
    assert_eq!(verified.credential_expiry(), 10_000);
    assert!(matches!(
        store.verify_and_consume(&bytes, &f.trust, 101),
        Err(ProtocolError::ConsumedRequest)
    ));
}

#[test]
fn request_response_encoding_rejects_bad_lengths_versions_and_algorithms() {
    let f = fixture(10_000);
    let store = OutstandingRequestStore::new();
    let request = make_request(&store, [192, 0, 2, 20], 100, 30);
    let mut req = request.to_bytes();
    req[1] = 2;
    assert!(matches!(
        AuthenticationRequest::from_bytes(&req),
        Err(ProtocolError::UnsupportedVersion(2))
    ));
    assert!(matches!(
        AuthenticationRequest::from_bytes(&req[..47]),
        Err(ProtocolError::InvalidLength { .. })
    ));

    let mut response = response_bytes(&f, &request, 100);
    response[1] = 2;
    assert!(matches!(
        AuthenticationResponse::from_bytes(&response),
        Err(ProtocolError::UnsupportedVersion(2))
    ));
    response = response_bytes(&f, &request, 100);
    response[3] = 2;
    assert!(matches!(
        AuthenticationResponse::from_bytes(&response),
        Err(ProtocolError::UnsupportedAlgorithm(2))
    ));
    response = response_bytes(&f, &request, 100);
    let mut trailing = response.to_vec();
    trailing.push(0);
    assert!(matches!(
        AuthenticationResponse::from_bytes(&trailing),
        Err(ProtocolError::InvalidLength { .. })
    ));
}

#[test]
fn malformed_lengths_do_not_panic() {
    for len in 0..=320 {
        let input = vec![0xFF; len];
        assert!(std::panic::catch_unwind(|| AuthenticationRequest::from_bytes(&input)).is_ok());
        assert!(std::panic::catch_unwind(|| AuthenticationResponse::from_bytes(&input)).is_ok());
    }
}

#[test]
fn unknown_expired_and_other_requests_are_rejected() {
    let f = fixture(10_000);
    let store = OutstandingRequestStore::new();
    let expired_request = make_request(&store, [192, 0, 2, 20], 100, 1);
    let expired_response = response_bytes(&f, &expired_request, 100);
    assert!(matches!(
        store.verify_and_consume(&expired_response, &f.trust, 101),
        Err(ProtocolError::ExpiredRequest)
    ));

    let other_store = OutstandingRequestStore::new();
    let unregistered = make_request(&other_store, [192, 0, 2, 20], 100, 30);
    let unregistered_response = response_bytes(&f, &unregistered, 100);
    assert!(matches!(
        store.verify_and_consume(&unregistered_response, &f.trust, 101),
        Err(ProtocolError::UnknownNonce)
    ));

    let first = make_request(&store, [192, 0, 2, 20], 100, 30);
    let second = make_request(&store, [192, 0, 2, 20], 100, 30);
    let first_response = response_bytes(&f, &first, 100);
    let second_response = response_bytes(&f, &second, 100);
    let mut wrong_nonce = first_response;
    wrong_nonce[24..56].copy_from_slice(&second.nonce());
    assert!(store
        .verify_and_consume(&wrong_nonce, &f.trust, 101)
        .is_err());
    assert!(store
        .verify_and_consume(&second_response, &f.trust, 101)
        .is_ok());
}

#[test]
fn tampering_each_response_field_is_rejected() {
    let f = fixture(10_000);
    for index in [4, 8, 14, 18, 24, 56, 64, 80] {
        let store = OutstandingRequestStore::new();
        let request = make_request(&store, [192, 0, 2, 20], 100, 30);
        let mut bytes = response_bytes(&f, &request, 100);
        bytes[index] ^= 1;
        assert!(
            store.verify_and_consume(&bytes, &f.trust, 101).is_err(),
            "accepted tampering at byte {index}"
        );
    }
}

#[test]
fn failed_verification_does_not_consume_request() {
    let f = fixture(10_000);
    let store = OutstandingRequestStore::new();
    let request = make_request(&store, [192, 0, 2, 20], 100, 30);
    let valid = response_bytes(&f, &request, 100);
    let mut bad = valid;
    bad[80] ^= 0x80;
    assert!(store.verify_and_consume(&bad, &f.trust, 101).is_err());
    assert!(store.verify_and_consume(&valid, &f.trust, 101).is_ok());
}

#[test]
fn concurrent_duplicate_responses_only_succeed_once() {
    let f = fixture(10_000);
    let store = Arc::new(OutstandingRequestStore::new());
    let request = make_request(&store, [192, 0, 2, 20], 100, 30);
    let response = response_bytes(&f, &request, 100);
    std::thread::scope(|scope| {
        let first_store = Arc::clone(&store);
        let first_response = response;
        let first_trust = &f.trust;
        let first = scope.spawn(move || {
            first_store
                .verify_and_consume(&first_response, first_trust, 101)
                .is_ok()
        });
        let second_store = Arc::clone(&store);
        let second_response = response;
        let second_trust = &f.trust;
        let second = scope.spawn(move || {
            second_store
                .verify_and_consume(&second_response, second_trust, 101)
                .is_ok()
        });
        let successes = usize::from(first.join().unwrap()) + usize::from(second.join().unwrap());
        assert_eq!(successes, 1);
    });
}

#[test]
fn wrong_authority_expired_credential_and_bad_host_key_are_rejected() {
    let f = fixture(10_000);
    let store = OutstandingRequestStore::new();
    let request = make_request(&store, [192, 0, 2, 20], 100, 30);
    let bytes = response_bytes(&f, &request, 100);
    let other_authority = AuthorityKeypair::generate();
    let wrong_trust = TrustPolicy::ed25519([other_authority.public_key_bytes()]).unwrap();
    assert!(matches!(
        store.verify_and_consume(&bytes, &wrong_trust, 101),
        Err(ProtocolError::Credential(_))
    ));

    let expired = fixture(101);
    let expired_store = OutstandingRequestStore::new();
    let expired_request = make_request(&expired_store, [192, 0, 2, 20], 100, 30);
    let expired_bytes = response_bytes(&expired, &expired_request, 100);
    assert!(matches!(
        expired_store.verify_and_consume(&expired_bytes, &expired.trust, 102),
        Err(ProtocolError::Credential(_))
    ));

    let bad_host_store = OutstandingRequestStore::new();
    let bad_host_request = make_request(&bad_host_store, [192, 0, 2, 20], 100, 30);
    let mut bad_host_bytes = response_bytes(&f, &bad_host_request, 100);
    bad_host_bytes[144 + 14..144 + 46].copy_from_slice(&[0xFF; 32]);
    assert!(matches!(
        AuthenticationResponse::from_bytes(&bad_host_bytes),
        Err(ProtocolError::Credential(_))
    ));
}

#[test]
fn credential_binding_mismatches_are_rejected() {
    let f = fixture(10_000);
    let store = OutstandingRequestStore::new();
    let request = make_request(&store, [192, 0, 2, 20], 100, 30);
    let response = response_bytes(&f, &request, 100);
    let mut changed_bindings = Vec::new();
    for field in 0..4 {
        let mut binding = f.credential.fields().binding;
        match field {
            0 => binding.ipv4[3] ^= 1,
            1 => binding.mac[5] ^= 1,
            2 => binding.generation += 1,
            _ => binding.lease_id.0[0] ^= 1,
        }
        changed_bindings.push(Credential::issue(binding, &f.authority).to_bytes());
    }
    for credential_bytes in changed_bindings {
        let mut altered_response = response;
        altered_response[144..].copy_from_slice(&credential_bytes);
        assert!(matches!(
            store.verify_and_consume(&altered_response, &f.trust, 101),
            Err(ProtocolError::BindingMismatch)
        ));
    }
}

#[test]
fn invalid_dauth_signature_and_wrong_host_signature_are_rejected() {
    let f = fixture(10_000);
    let store = OutstandingRequestStore::new();
    let request = make_request(&store, [192, 0, 2, 20], 100, 30);
    let valid = response_bytes(&f, &request, 100);

    let mut bad_credential = valid;
    bad_credential[144 + 80] ^= 1;
    assert!(matches!(
        store.verify_and_consume(&bad_credential, &f.trust, 101),
        Err(ProtocolError::Credential(_))
    ));

    let wrong_host = HostKeypair::generate();
    let mut wrong_host_response = valid;
    let mut input = Vec::new();
    input.extend_from_slice(b"DAUTH\0HOST-AUTH\0REQUEST\0V1\0");
    input.extend_from_slice(&request.to_bytes());
    input.extend_from_slice(b"DAUTH\0HOST-AUTH\0RESPONSE\0V1\0");
    input.extend_from_slice(&wrong_host_response[..80]);
    input.extend_from_slice(&wrong_host_response[144..]);
    wrong_host_response[80..144].copy_from_slice(&wrong_host.sign_message(&input));
    assert!(matches!(
        store.verify_and_consume(&wrong_host_response, &f.trust, 101),
        Err(ProtocolError::Credential(
            dauth_credentials::Error::InvalidHostSignature
        ))
    ));
}

#[test]
fn response_constructor_checks_responder_target_and_key() {
    let f = fixture(10_000);
    let store = OutstandingRequestStore::new();
    let wrong_target = make_request(&store, [192, 0, 2, 99], 100, 30);
    assert!(matches!(
        AuthenticationResponse::respond(&wrong_target, &f.credential, &f.host, &f.trust, 100),
        Err(ProtocolError::TargetMismatch)
    ));
    let other_host = HostKeypair::generate();
    let right_target = make_request(&store, [192, 0, 2, 20], 100, 30);
    assert!(matches!(
        AuthenticationResponse::respond(&right_target, &f.credential, &other_host, &f.trust, 100),
        Err(ProtocolError::HostKeyMismatch)
    ));
}

#[test]
fn zero_lifetime_and_overflow_are_rejected() {
    let store = OutstandingRequestStore::new();
    assert!(matches!(
        store.create_request([1; 4], [2; 6], [3; 4], 10, 0),
        Err(ProtocolError::InvalidLifetime)
    ));
    assert!(matches!(
        store.create_request([1; 4], [2; 6], [3; 4], u64::MAX, 1),
        Err(ProtocolError::TimeOverflow)
    ));
}

#[test]
fn request_wire_version_constant_is_v1_and_algorithm_is_ed25519() {
    assert_eq!(AUTH_PROTOCOL_VERSION, 1);
    assert_eq!(SIGNATURE_ALGORITHM_ED25519, 1);
}
