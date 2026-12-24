use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};

use futures_util::TryStreamExt;
use rtnetlink::packet_route::{
    address::AddressAttribute,
    link::LinkAttribute,
    neighbour::{NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState},
    AddressFamily,
};
use rtnetlink::{new_connection, Handle};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetlinkError {
    #[error("interface {0:?} was not found")]
    InterfaceNotFound(String),
    #[error("interface index {0} was not found")]
    InterfaceIndexNotFound(u32),
    #[error("interface has no valid six-byte Ethernet MAC")]
    InvalidInterfaceMac,
    #[error("interface does not have configured IPv4 address {0}")]
    InterfaceAddressMissing(Ipv4Addr),
    #[error("interface operation failed: {0}")]
    Netlink(#[from] rtnetlink::Error),
    #[error("netlink runtime failed: {0}")]
    Runtime(std::io::Error),
    #[error("neighbor entry is missing an IPv4 destination or six-byte MAC")]
    MalformedNeighbor,
    #[error("invalid or non-unicast MAC address")]
    InvalidMac,
    #[error("invalid, non-unicast IPv4 address")]
    InvalidIp,
    #[error("verified binding is already expired")]
    ExpiredBinding,
    #[error("neighbor manager lock was poisoned")]
    Poisoned,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceIdentity {
    pub name: String,
    pub index: u32,
    pub ipv4: Ipv4Addr,
    pub mac: [u8; 6],
    pub was_up: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeighborEntry {
    pub interface_index: u32,
    pub ip: Ipv4Addr,
    pub mac: [u8; 6],
}

#[derive(Clone, Debug, Default)]
pub struct LinuxNetlink;

impl LinuxNetlink {
    pub fn new() -> Self {
        Self
    }

    pub fn inspect_interface(
        &self,
        name: &str,
        expected_ipv4: Ipv4Addr,
    ) -> Result<InterfaceIdentity, NetlinkError> {
        run(|handle| async move {
            let mut links = handle.link().get().match_name(name.to_owned()).execute();
            let link = links
                .try_next()
                .await?
                .ok_or_else(|| NetlinkError::InterfaceNotFound(name.to_owned()))?;
            let index = link.header.index;
            let was_up = link
                .header
                .flags
                .contains(rtnetlink::packet_route::link::LinkFlags::Up);
            let mac = link
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    LinkAttribute::Address(address) if address.len() == 6 => {
                        Some(address.as_slice().try_into().ok())
                    }
                    _ => None,
                })
                .flatten()
                .ok_or(NetlinkError::InvalidInterfaceMac)?;
            validate_mac(mac)?;
            validate_ip(expected_ipv4)?;

            let mut addresses = handle
                .address()
                .get()
                .set_link_index_filter(index)
                .execute();
            let mut has_expected_ipv4 = false;
            while let Some(address) = addresses.try_next().await? {
                has_expected_ipv4 |= address.attributes.iter().any(|attribute| match attribute {
                    AddressAttribute::Address(IpAddr::V4(ip))
                    | AddressAttribute::Local(IpAddr::V4(ip)) => *ip == expected_ipv4,
                    _ => false,
                });
            }
            if !has_expected_ipv4 {
                return Err(NetlinkError::InterfaceAddressMissing(expected_ipv4));
            }
            Ok(InterfaceIdentity {
                name: name.to_owned(),
                index,
                ipv4: expected_ipv4,
                mac,
                was_up,
            })
        })
    }

    pub fn set_link_up(&self, index: u32, up: bool) -> Result<(), NetlinkError> {
        run(|handle| async move {
            let mut links = handle.link().get().match_index(index).execute();
            let mut link = links
                .try_next()
                .await?
                .ok_or(NetlinkError::InterfaceIndexNotFound(index))?;
            use rtnetlink::packet_route::link::LinkFlags;
            if up {
                link.header.flags.insert(LinkFlags::Up);
            } else {
                link.header.flags.remove(LinkFlags::Up);
            }
            link.header.change_mask.insert(LinkFlags::Up);
            handle.link().change(link).execute().await?;
            Ok(())
        })
    }

    pub fn list_neighbors(&self, index: u32) -> Result<Vec<NeighborEntry>, NetlinkError> {
        run(|handle| async move {
            let mut messages = handle.neighbours().get().execute();
            let mut entries = Vec::new();
            while let Some(message) = messages.try_next().await? {
                if message.header.ifindex != index || message.header.family != AddressFamily::Inet {
                    continue;
                }
                if let Some(entry) = neighbor_from_message(index, &message) {
                    entries.push(entry);
                }
            }
            Ok(entries)
        })
    }

    pub fn get_neighbor(
        &self,
        index: u32,
        ip: Ipv4Addr,
    ) -> Result<Option<NeighborEntry>, NetlinkError> {
        Ok(self
            .list_neighbors(index)?
            .into_iter()
            .find(|entry| entry.ip == ip))
    }

    pub fn add_neighbor(&self, index: u32, ip: Ipv4Addr, mac: [u8; 6]) -> Result<(), NetlinkError> {
        validate_ip(ip)?;
        validate_mac(mac)?;
        run(|handle| async move {
            handle
                .neighbours()
                .add(index, IpAddr::V4(ip))
                .link_layer_address(&mac)
                .state(NeighbourState::Permanent)
                .replace()
                .execute()
                .await?;
            Ok(())
        })
    }
}

fn neighbor_from_message(index: u32, message: &NeighbourMessage) -> Option<NeighborEntry> {
    let ip = message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            NeighbourAttribute::Destination(NeighbourAddress::Inet(ip)) => Some(*ip),
            _ => None,
        })?;
    let mac: [u8; 6] = message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            NeighbourAttribute::LinkLayerAddress(mac) if mac.len() == 6 => {
                Some(mac.as_slice().try_into().ok())
            }
            _ => None,
        })
        .flatten()?;
    Some(NeighborEntry {
        interface_index: index,
        ip,
        mac,
    })
}

fn validate_mac(mac: [u8; 6]) -> Result<(), NetlinkError> {
    if mac == [0; 6] || mac[0] & 1 != 0 {
        Err(NetlinkError::InvalidMac)
    } else {
        Ok(())
    }
}

fn validate_ip(ip: Ipv4Addr) -> Result<(), NetlinkError> {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip == Ipv4Addr::BROADCAST {
        Err(NetlinkError::InvalidIp)
    } else {
        Ok(())
    }
}

fn run<T, F, Fut>(operation: F) -> Result<T, NetlinkError>
where
    F: FnOnce(Handle) -> Fut,
    Fut: Future<Output = Result<T, NetlinkError>>,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(NetlinkError::Runtime)?;
    runtime.block_on(async move {
        let (connection, handle, _) = new_connection().map_err(NetlinkError::Runtime)?;
        tokio::spawn(connection);
        operation(handle).await
    })
}
