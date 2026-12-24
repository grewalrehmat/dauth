//! Linux network integration for DAuth. Pure frame codecs are portable;
//! packet I/O, neighbor and firewall operations are Linux-only.

#[cfg(target_os = "linux")]
mod firewall;
mod frame;
mod frame_error;
#[cfg(target_os = "linux")]
mod linux_netlink;
mod packet_io;
#[cfg(target_os = "linux")]
mod protected;

#[cfg(target_os = "linux")]
pub use firewall::{EnforcementLease, FirewallError, NftEnforcer};
pub use frame::{EtherType, EthernetFrame, FrameMessage, ETHERTYPE_DAUTH_DEFAULT};
pub use frame_error::FrameError;
#[cfg(target_os = "linux")]
pub use linux_netlink::{InterfaceIdentity, LinuxNetlink, NeighborEntry, NetlinkError};
pub use packet_io::{PacketIoError, PacketSocket};
#[cfg(target_os = "linux")]
pub use protected::{ProtectedError, ProtectedInterface};
