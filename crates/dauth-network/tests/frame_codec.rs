use dauth_credentials::{AuthorityKeypair, Binding, Credential, HostKeypair, LeaseId, TrustPolicy};
use dauth_network::{EtherType, EthernetFrame, FrameError, FrameMessage, ETHERTYPE_DAUTH_DEFAULT};
use dauth_protocol::{AuthenticationResponse, OutstandingRequestStore};

const REQUESTER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 10];
const RESPONDER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 20];

fn request_and_response() -> (
    dauth_protocol::AuthenticationRequest,
    AuthenticationResponse,
) {
    let authority = AuthorityKeypair::generate();
    let host = HostKeypair::generate();
    let credential = Credential::issue(
        Binding {
            ipv4: [192, 0, 2, 20],
            mac: RESPONDER_MAC,
            host_public_key: host.public_key(),
            generation: 1,
            lease_id: LeaseId([4; 16]),
            expiry: 10_000,
        },
        &authority,
    );
    let trust = TrustPolicy::ed25519([authority.public_key_bytes()]).unwrap();
    let store = OutstandingRequestStore::new();
    let request = store
        .create_request([192, 0, 2, 10], REQUESTER_MAC, [192, 0, 2, 20], 10, 30)
        .unwrap();
    let response =
        AuthenticationResponse::respond(&request, &credential, &host, &trust, 10).unwrap();
    (request, response)
}

#[test]
fn request_and_response_frames_roundtrip_with_exact_lengths() {
    let (request, response) = request_and_response();
    let request_frame =
        EthernetFrame::request(REQUESTER_MAC, ETHERTYPE_DAUTH_DEFAULT, request).unwrap();
    let request_bytes = request_frame.to_bytes();
    assert_eq!(request_bytes.len(), 14 + 48);
    assert_eq!(&request_bytes[0..6], &[0xFF; 6]);
    assert_eq!(&request_bytes[6..12], &REQUESTER_MAC);
    assert_eq!(&request_bytes[12..14], &0x88B5u16.to_be_bytes());
    assert_eq!(
        EthernetFrame::parse(&request_bytes, ETHERTYPE_DAUTH_DEFAULT).unwrap(),
        request_frame
    );
    assert!(matches!(
        EthernetFrame::parse(&request_bytes, ETHERTYPE_DAUTH_DEFAULT)
            .unwrap()
            .message(),
        FrameMessage::Request(_)
    ));

    let response_frame = EthernetFrame::response(
        RESPONDER_MAC,
        REQUESTER_MAC,
        ETHERTYPE_DAUTH_DEFAULT,
        response,
    )
    .unwrap();
    let response_bytes = response_frame.to_bytes();
    assert_eq!(response_bytes.len(), 14 + 286);
    assert_eq!(&response_bytes[0..6], &REQUESTER_MAC);
    assert_eq!(&response_bytes[6..12], &RESPONDER_MAC);
    assert_eq!(
        EthernetFrame::parse(&response_bytes, ETHERTYPE_DAUTH_DEFAULT).unwrap(),
        response_frame
    );
    assert!(matches!(
        EthernetFrame::parse(&response_bytes, ETHERTYPE_DAUTH_DEFAULT)
            .unwrap()
            .message(),
        FrameMessage::Response(_)
    ));
}

#[test]
fn parser_rejects_bad_lengths_ethertype_vlan_and_addresses() {
    let (request, _) = request_and_response();
    let bytes = EthernetFrame::request(REQUESTER_MAC, ETHERTYPE_DAUTH_DEFAULT, request)
        .unwrap()
        .to_bytes();
    assert!(matches!(
        EthernetFrame::parse(&bytes[..13], ETHERTYPE_DAUTH_DEFAULT),
        Err(FrameError::TruncatedEthernetHeader { .. })
    ));
    assert!(matches!(
        EthernetFrame::parse(&bytes[..bytes.len() - 1], ETHERTYPE_DAUTH_DEFAULT),
        Err(FrameError::InvalidPayloadLength { .. })
    ));
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(matches!(
        EthernetFrame::parse(&trailing, ETHERTYPE_DAUTH_DEFAULT),
        Err(FrameError::InvalidPayloadLength { .. })
    ));

    let mut vlan = bytes.clone();
    vlan[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
    assert!(matches!(
        EthernetFrame::parse(&vlan, ETHERTYPE_DAUTH_DEFAULT),
        Err(FrameError::UnsupportedVlan)
    ));
    vlan[12..14].copy_from_slice(&0x88A8u16.to_be_bytes());
    assert!(matches!(
        EthernetFrame::parse(&vlan, ETHERTYPE_DAUTH_DEFAULT),
        Err(FrameError::UnsupportedVlan)
    ));

    let alternate = EtherType::new(0x88B6).unwrap();
    assert!(matches!(
        EthernetFrame::parse(&bytes, alternate),
        Err(FrameError::WrongEtherType { .. })
    ));
    let mut bad_source = bytes;
    bad_source[6..12].copy_from_slice(&[0; 6]);
    assert!(matches!(
        EthernetFrame::parse(&bad_source, ETHERTYPE_DAUTH_DEFAULT),
        Err(FrameError::InvalidSourceMac)
    ));
    let mut bad_destination =
        EthernetFrame::request(REQUESTER_MAC, ETHERTYPE_DAUTH_DEFAULT, request)
            .unwrap()
            .to_bytes();
    bad_destination[0] = 2;
    assert!(matches!(
        EthernetFrame::parse(&bad_destination, ETHERTYPE_DAUTH_DEFAULT),
        Err(FrameError::InvalidDestinationMac)
    ));
}

#[test]
fn request_builder_rejects_invalid_sources_and_response_destinations() {
    let (request, response) = request_and_response();
    assert!(matches!(
        EthernetFrame::request([0; 6], ETHERTYPE_DAUTH_DEFAULT, request),
        Err(FrameError::InvalidSourceMac)
    ));
    assert!(matches!(
        EthernetFrame::request([1, 0, 0, 0, 0, 1], ETHERTYPE_DAUTH_DEFAULT, request),
        Err(FrameError::InvalidSourceMac)
    ));
    assert!(matches!(
        EthernetFrame::response(RESPONDER_MAC, [0; 6], ETHERTYPE_DAUTH_DEFAULT, response),
        Err(FrameError::InvalidDestinationMac)
    ));
}

#[test]
fn arbitrary_frame_lengths_never_panic() {
    for len in 0..=400 {
        let bytes = vec![0xFF; len];
        assert!(
            std::panic::catch_unwind(|| EthernetFrame::parse(&bytes, ETHERTYPE_DAUTH_DEFAULT))
                .is_ok()
        );
    }
}
