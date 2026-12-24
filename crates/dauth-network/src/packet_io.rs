#[cfg(not(target_os = "linux"))]
use std::time::Duration;

use crate::FrameError;
#[cfg(not(target_os = "linux"))]
use crate::{EtherType, EthernetFrame};

#[derive(Debug, thiserror::Error)]
pub enum PacketIoError {
    #[error("raw Ethernet packet I/O is only available on Linux")]
    LinuxOnly,
    #[error("interface name is invalid or does not exist")]
    InvalidInterface,
    #[error("packet I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("received Ethernet packet exceeded the bounded receive buffer")]
    OversizedFrame,
    #[error("received packet was not associated with the bound interface and EtherType")]
    WrongPacketAssociation,
    #[error("frame source MAC does not match the opened interface MAC")]
    WrongSourceMac,
    #[error(transparent)]
    Frame(#[from] FrameError),
}

#[cfg(target_os = "linux")]
mod imp {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::{Duration, Instant};

    use crate::{EtherType, EthernetFrame, PacketIoError};

    const RECEIVE_BUFFER_LEN: usize = 2048;

    /// A raw Ethernet socket bound to one interface and one DAuth EtherType.
    pub struct PacketSocket {
        fd: OwnedFd,
        ifindex: libc::c_int,
        protocol: EtherType,
        interface_mac: [u8; 6],
    }

    impl PacketSocket {
        pub fn open(
            interface_name: &str,
            interface_mac: [u8; 6],
            protocol: EtherType,
        ) -> Result<Self, PacketIoError> {
            let interface_name =
                CString::new(interface_name).map_err(|_| PacketIoError::InvalidInterface)?;
            // SAFETY: interface_name is NUL terminated by CString and remains alive for the call.
            let ifindex = unsafe { libc::if_nametoindex(interface_name.as_ptr()) };
            if ifindex == 0 || ifindex > libc::c_int::MAX as u32 {
                return Err(PacketIoError::InvalidInterface);
            }
            // SAFETY: socket has no pointer arguments; successful fd is immediately owned below.
            let raw_fd = unsafe {
                libc::socket(
                    libc::AF_PACKET,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    i32::from(protocol.value().to_be()),
                )
            };
            if raw_fd < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            // SAFETY: raw_fd is a newly returned descriptor and has not been wrapped before.
            let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            let address = libc::sockaddr_ll {
                sll_family: libc::AF_PACKET as libc::c_ushort,
                sll_protocol: protocol.value().to_be(),
                sll_ifindex: ifindex as libc::c_int,
                sll_hatype: 0,
                sll_pkttype: 0,
                sll_halen: 0,
                sll_addr: [0; 8],
            };
            // SAFETY: address is fully initialized and its pointer/length match sockaddr_ll.
            let result = unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&address as *const libc::sockaddr_ll).cast(),
                    std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
                )
            };
            if result < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(Self {
                fd,
                ifindex: ifindex as libc::c_int,
                protocol,
                interface_mac,
            })
        }

        pub fn send(&self, frame: &EthernetFrame) -> Result<(), PacketIoError> {
            if frame.ethertype() != self.protocol {
                return Err(PacketIoError::WrongPacketAssociation);
            }
            if frame.source() != self.interface_mac {
                return Err(PacketIoError::WrongSourceMac);
            }
            let bytes = frame.to_bytes();
            let mut address = libc::sockaddr_ll {
                sll_family: libc::AF_PACKET as libc::c_ushort,
                sll_protocol: self.protocol.value().to_be(),
                sll_ifindex: self.ifindex,
                sll_hatype: 0,
                sll_pkttype: 0,
                sll_halen: 6,
                sll_addr: [0; 8],
            };
            address.sll_addr[..6].copy_from_slice(&frame.destination());
            // SAFETY: bytes and address are valid for the duration of sendto; lengths match.
            let sent = unsafe {
                libc::sendto(
                    self.fd.as_raw_fd(),
                    bytes.as_ptr().cast(),
                    bytes.len(),
                    0,
                    (&address as *const libc::sockaddr_ll).cast(),
                    std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            if sent as usize != bytes.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "partial Ethernet frame send",
                )
                .into());
            }
            Ok(())
        }

        /// Wait at most `timeout`; `None` indicates an ordinary receive timeout.
        pub fn receive(&self, timeout: Duration) -> Result<Option<Vec<u8>>, PacketIoError> {
            let started = Instant::now();
            loop {
                let remaining = timeout.saturating_sub(started.elapsed());
                let millis = remaining.as_millis().min(i32::MAX as u128) as i32;
                let mut descriptor = libc::pollfd {
                    fd: self.fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: descriptor points to one initialized pollfd for the call duration.
                let ready = unsafe { libc::poll(&mut descriptor, 1, millis) };
                if ready < 0 {
                    let error = std::io::Error::last_os_error();
                    if error.kind() == std::io::ErrorKind::Interrupted
                        && started.elapsed() < timeout
                    {
                        continue;
                    }
                    return Err(error.into());
                }
                if ready == 0 {
                    return Ok(None);
                }
                if descriptor.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                    return Err(
                        std::io::Error::other("packet socket closed or reported an error").into(),
                    );
                }
                let mut buffer = [0u8; RECEIVE_BUFFER_LEN];
                let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
                let mut address_len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                // SAFETY: buffer and sockaddr storage are writable and sized; kernel writes at most their sizes.
                let received = unsafe {
                    libc::recvfrom(
                        self.fd.as_raw_fd(),
                        buffer.as_mut_ptr().cast(),
                        buffer.len(),
                        libc::MSG_TRUNC,
                        (&mut address as *mut libc::sockaddr_ll).cast(),
                        &mut address_len,
                    )
                };
                if received < 0 {
                    let error = std::io::Error::last_os_error();
                    if error.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error.into());
                }
                if received as usize > buffer.len() {
                    return Err(PacketIoError::OversizedFrame);
                }
                if address.sll_ifindex != self.ifindex
                    || u16::from_be(address.sll_protocol) != self.protocol.value()
                {
                    return Err(PacketIoError::WrongPacketAssociation);
                }
                // Ignore the packet socket's local outgoing copy; callers process received wire frames only.
                if address.sll_pkttype == libc::PACKET_OUTGOING {
                    continue;
                }
                return Ok(Some(buffer[..received as usize].to_vec()));
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use imp::PacketSocket;

#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
pub struct PacketSocket;

#[cfg(not(target_os = "linux"))]
impl PacketSocket {
    pub fn open(
        _interface_name: &str,
        _interface_mac: [u8; 6],
        _protocol: EtherType,
    ) -> Result<Self, PacketIoError> {
        Err(PacketIoError::LinuxOnly)
    }

    pub fn send(&self, _frame: &EthernetFrame) -> Result<(), PacketIoError> {
        Err(PacketIoError::LinuxOnly)
    }

    pub fn receive(&self, _timeout: Duration) -> Result<Option<Vec<u8>>, PacketIoError> {
        Err(PacketIoError::LinuxOnly)
    }
}
