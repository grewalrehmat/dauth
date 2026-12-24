#![cfg(target_os = "linux")]

use std::net::{Ipv4Addr, UdpSocket};
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dauth_credentials::TrustPolicy;
use dauth_network::{EtherType, LinuxNetlink, ProtectedInterface};

/// Run only in a disposable Linux lab interface with CAP_NET_ADMIN and CAP_NET_RAW.
/// It preloads a deliberately incorrect neighbor row, then verifies activation
/// does not trust it and leaves its IPv4 address unauthorized until resolution.
#[test]
#[ignore = "requires a dedicated Linux lab interface and network capabilities"]
fn incorrect_preexisting_neighbor_is_blocked_after_activation() {
    let interface = required("DAUTH_M3_TEST_IFACE");
    let namespace = required("DAUTH_M3_TEST_NAMESPACE");
    assert_eq!(namespace, "dauth-m3-b", "refusing non-lab namespace");
    let current_namespace = std::fs::metadata("/proc/self/ns/net")
        .expect("unable to inspect current network namespace")
        .ino();
    let expected_namespace = std::fs::metadata(format!("/run/netns/{namespace}"))
        .expect("expected DAuth lab namespace is missing")
        .ino();
    assert!(
        current_namespace == expected_namespace,
        "refusing to run outside the expected DAuth lab namespace"
    );
    assert_eq!(interface, "eth0", "refusing non-lab interface");
    let local_ip = parse_ipv4("DAUTH_M3_TEST_LOCAL_IPV4");
    let peer_ip = parse_ipv4("DAUTH_M3_TEST_PEER_IPV4");
    let wrong_mac = parse_mac("DAUTH_M3_TEST_WRONG_MAC");
    let authority_key = parse_mac_key("DAUTH_M3_TEST_AUTHORITY_KEY");
    let trust = TrustPolicy::ed25519([authority_key]).unwrap();
    let netlink = LinuxNetlink::new();
    let identity = netlink.inspect_interface(&interface, local_ip).unwrap();

    // This is the exact stale/poisoned mapping under test; no table-wide action.
    netlink
        .add_neighbor(identity.index, peer_ip, wrong_mac)
        .unwrap();
    let protected =
        ProtectedInterface::activate(&interface, local_ip, EtherType::new(0x88B5).unwrap())
            .unwrap();

    // Link-down activation may cause the kernel to discard this exact stale
    // row. If it remains, nftables still blocks it; either way DAuth must not
    // treat the mapping as authenticated.
    if let Some(neighbor) = netlink.get_neighbor(identity.index, peer_ip).unwrap() {
        assert_eq!(neighbor.mac, wrong_mac);
    }
    assert!(!protected.is_binding_authorized(peer_ip, wrong_mac).unwrap());

    let udp = UdpSocket::bind((local_ip, 0)).unwrap();
    udp.send_to(b"DAUTH-PREAUTH", (peer_ip, 17777)).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    protected.send_request(peer_ip, now, 10).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let (verified, accepted_frame) = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "DAuth response timed out");
        if let Some(frame) = protected
            .receive(remaining.min(Duration::from_millis(500)))
            .unwrap()
        {
            // Exercise the network acceptance path with altered Ethernet
            // response packets. These begin with a real response received on
            // the lab interface, so the tests cover frame parsing, address
            // checks, nonce handling, and protocol verification together.
            let mut invalid_authority_signature = frame.clone();
            invalid_authority_signature[14 + 144 + 78] ^= 1;
            assert!(protected
                .accept_response(&invalid_authority_signature, &trust, now)
                .is_err());

            let mut invalid_host_signature = frame.clone();
            invalid_host_signature[14 + 80] ^= 1;
            assert!(protected
                .accept_response(&invalid_host_signature, &trust, now)
                .is_err());

            let mut unknown_nonce = frame.clone();
            unknown_nonce[14 + 24] ^= 1;
            assert!(protected
                .accept_response(&unknown_nonce, &trust, now)
                .is_err());

            let mut mismatched_binding = frame.clone();
            mismatched_binding[14 + 56] ^= 1;
            assert!(protected
                .accept_response(&mismatched_binding, &trust, now)
                .is_err());

            match protected.accept_response(
                &frame,
                &trust,
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            ) {
                Ok(verified) => break (verified, frame),
                Err(error) => eprintln!("candidate response rejected: {error}"),
            }
        }
    };
    assert!(protected
        .accept_response(
            &accepted_frame,
            &trust,
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .is_err());
    let authenticated_mac = verified.responder_mac();
    assert_eq!(verified.responder_ip(), peer_ip.octets());
    assert_eq!(
        netlink
            .get_neighbor(identity.index, peer_ip)
            .unwrap()
            .unwrap()
            .mac,
        authenticated_mac
    );
    assert!(protected
        .is_binding_authorized(peer_ip, authenticated_mac)
        .unwrap());
    udp.send_to(b"DAUTH-AUTHORIZED", (peer_ip, 17777)).unwrap();
}

fn required(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set for this lab test"))
}

fn parse_ipv4(name: &str) -> Ipv4Addr {
    required(name)
        .parse()
        .unwrap_or_else(|_| panic!("{name} must be an IPv4 address"))
}

fn parse_mac(name: &str) -> [u8; 6] {
    let value = required(name);
    let bytes: Vec<u8> = value
        .split(':')
        .map(|part| {
            u8::from_str_radix(part, 16).unwrap_or_else(|_| panic!("invalid MAC in {name}"))
        })
        .collect();
    bytes
        .try_into()
        .unwrap_or_else(|_| panic!("{name} must contain six octets"))
}

fn parse_mac_key(name: &str) -> [u8; 32] {
    let value = required(name);
    assert_eq!(value.len(), 64, "{name} must contain 32 hexadecimal bytes");
    let mut key = [0; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        key[index] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16)
            .unwrap_or_else(|_| panic!("invalid hexadecimal key in {name}"));
    }
    key
}
