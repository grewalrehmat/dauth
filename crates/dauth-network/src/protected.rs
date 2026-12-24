use std::net::Ipv4Addr;
use std::time::Duration;

use dauth_credentials::{Credential, HostKeypair, TrustPolicy};
use dauth_protocol::{AuthenticationResponse, OutstandingRequestStore, VerifiedResponse};
use thiserror::Error;

use crate::{
    EnforcementLease, EtherType, EthernetFrame, FirewallError, FrameError, FrameMessage,
    InterfaceIdentity, LinuxNetlink, NetlinkError, NftEnforcer, PacketIoError, PacketSocket,
};

#[derive(Debug, Error)]
pub enum ProtectedError {
    #[error(transparent)]
    Netlink(#[from] NetlinkError),
    #[error(transparent)]
    Firewall(#[from] FirewallError),
    #[error(transparent)]
    PacketIo(#[from] PacketIoError),
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error(transparent)]
    Protocol(#[from] dauth_protocol::ProtocolError),
    #[error("response Ethernet addresses do not match the authenticated binding")]
    ResponseAddressMismatch,
    #[error("credential expiry has passed")]
    Expired,
    #[error("credential does not bind this interface's IPv4 address and MAC")]
    LocalBindingMismatch,
}

/// Capability for an interface whose DAuth enforcement was installed and verified.
/// Activation first takes the link down, empties only DAuth's allowlist, installs
/// enforcement, opens the raw socket, then brings the link up. Old neighbor rows
/// are left untouched but cannot carry IPv4 traffic until verified and authorized.
pub struct ProtectedInterface {
    identity: InterfaceIdentity,
    ethertype: EtherType,
    socket: PacketSocket,
    netlink: LinuxNetlink,
    nft: NftEnforcer,
    enforcement: EnforcementLease,
    requests: OutstandingRequestStore,
}

impl ProtectedInterface {
    pub fn activate(
        interface_name: &str,
        local_ipv4: Ipv4Addr,
        ethertype: EtherType,
    ) -> Result<Self, ProtectedError> {
        let netlink = LinuxNetlink::new();
        let identity = netlink.inspect_interface(interface_name, local_ipv4)?;
        netlink.set_link_up(identity.index, false)?;
        let activated = (|| {
            let nft = NftEnforcer;
            let enforcement = nft.install_and_verify(&identity, ethertype)?;
            nft.verify(&enforcement)?;
            Ok::<_, ProtectedError>((nft, enforcement))
        })();
        let (nft, enforcement) = match activated {
            Ok(activated) => activated,
            Err(error) => {
                if identity.was_up {
                    netlink.set_link_up(identity.index, true)?;
                }
                return Err(error);
            }
        };
        if let Err(error) = netlink.set_link_up(identity.index, true) {
            if identity.was_up {
                let _ = netlink.set_link_up(identity.index, true);
            }
            return Err(error.into());
        }
        let socket = match PacketSocket::open(&identity.name, identity.mac, ethertype) {
            Ok(socket) => socket,
            Err(error) => {
                if !identity.was_up {
                    let _ = netlink.set_link_up(identity.index, false);
                }
                return Err(error.into());
            }
        };
        Ok(Self {
            identity,
            ethertype,
            socket,
            netlink,
            nft,
            enforcement,
            requests: OutstandingRequestStore::new(),
        })
    }

    pub fn identity(&self) -> &InterfaceIdentity {
        &self.identity
    }

    pub fn send_request(
        &self,
        target: Ipv4Addr,
        now: u64,
        lifetime_seconds: u64,
    ) -> Result<[u8; 32], ProtectedError> {
        let request = self.requests.create_request(
            self.identity.ipv4.octets(),
            self.identity.mac,
            target.octets(),
            now,
            lifetime_seconds,
        )?;
        let frame = EthernetFrame::request(self.identity.mac, self.ethertype, request)?;
        self.socket.send(&frame)?;
        Ok(request.nonce())
    }

    /// Authenticate and answer a request addressed to this interface.
    pub fn respond_to_frame(
        &self,
        bytes: &[u8],
        credential: &Credential,
        host_key: &HostKeypair,
        trust: &TrustPolicy,
        now: u64,
    ) -> Result<(), ProtectedError> {
        let frame = EthernetFrame::parse(bytes, self.ethertype)?;
        let FrameMessage::Request(request) = frame.message() else {
            return Err(ProtectedError::ResponseAddressMismatch);
        };
        let binding = credential.fields().binding;
        if binding.ipv4 != self.identity.ipv4.octets() || binding.mac != self.identity.mac {
            return Err(ProtectedError::LocalBindingMismatch);
        }
        if request.requester_mac() != frame.source() {
            return Err(ProtectedError::ResponseAddressMismatch);
        }
        let response = AuthenticationResponse::respond(request, credential, host_key, trust, now)?;
        let reply =
            EthernetFrame::response(self.identity.mac, frame.source(), self.ethertype, response)?;
        self.socket.send(&reply)?;
        Ok(())
    }

    /// Accepts one response frame only after M2 verifies and consumes its nonce.
    /// The verified neighbor is replaced before its exact IP/MAC pair is authorized.
    pub fn accept_response(
        &self,
        bytes: &[u8],
        trust: &TrustPolicy,
        now: u64,
    ) -> Result<VerifiedResponse, ProtectedError> {
        self.nft.verify(&self.enforcement)?;
        let frame = EthernetFrame::parse(bytes, self.ethertype)?;
        let FrameMessage::Response(response) = frame.message() else {
            return Err(ProtectedError::ResponseAddressMismatch);
        };
        if frame.destination() != self.identity.mac {
            return Err(ProtectedError::ResponseAddressMismatch);
        }
        // Reject link-layer/payload disagreement before consuming the nonce.
        if frame.source() != response.responder_mac() {
            return Err(ProtectedError::ResponseAddressMismatch);
        }
        let verified = self
            .requests
            .verify_and_consume(&response.to_bytes(), trust, now)?;
        if frame.source() != verified.responder_mac()
            || response.responder_ip() != verified.responder_ip()
        {
            return Err(ProtectedError::ResponseAddressMismatch);
        }
        let expiry = verified.credential_expiry();
        let remaining = expiry.checked_sub(now).ok_or(ProtectedError::Expired)?;
        // `now` is whole Unix seconds. Subtract one second so converting the
        // authenticated expiry to nft's relative timeout cannot extend it.
        let enforce_for = remaining.saturating_sub(1);
        if enforce_for == 0 {
            return Err(ProtectedError::Expired);
        }
        let peer_ip = Ipv4Addr::from(verified.responder_ip());
        self.netlink
            .add_neighbor(self.identity.index, peer_ip, verified.responder_mac())?;
        self.nft.authorize_binding(
            &self.enforcement,
            peer_ip,
            verified.responder_mac(),
            Duration::from_secs(enforce_for),
        )?;
        Ok(verified)
    }

    /// Revokes traffic when a binding expires. The kernel neighbor row is left
    /// in place: it is inert after revocation, avoiding an unsafe delete race.
    pub fn expire_binding(&self, ip: Ipv4Addr, mac: [u8; 6]) -> Result<(), ProtectedError> {
        self.nft.revoke_binding(&self.enforcement, ip, mac)?;
        Ok(())
    }

    pub fn is_binding_authorized(
        &self,
        ip: Ipv4Addr,
        mac: [u8; 6],
    ) -> Result<bool, ProtectedError> {
        Ok(self.nft.is_binding_authorized(&self.enforcement, ip, mac)?)
    }

    pub fn receive(&self, timeout: Duration) -> Result<Option<Vec<u8>>, ProtectedError> {
        Ok(self.socket.receive(timeout)?)
    }

    /// Leave the interface down while retaining the DAuth policy for safe recovery.
    pub fn shutdown(self) -> Result<(), ProtectedError> {
        self.netlink.set_link_up(self.identity.index, false)?;
        Ok(())
    }
}
