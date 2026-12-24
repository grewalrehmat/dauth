use thiserror::Error;

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("Ethernet frame is {actual} bytes; minimum is 14")]
    TruncatedEthernetHeader { actual: usize },
    #[error("unsupported EtherType 0x{0:04X}; only 0x88B5 and 0x88B6 are allowed")]
    UnsupportedEtherType(u16),
    #[error("frame EtherType 0x{actual:04X} does not match configured 0x{expected:04X}")]
    WrongEtherType { actual: u16, expected: u16 },
    #[error("VLAN-tagged Ethernet frames are not supported")]
    UnsupportedVlan,
    #[error("invalid Ethernet source MAC address")]
    InvalidSourceMac,
    #[error("invalid Ethernet destination MAC address")]
    InvalidDestinationMac,
    #[error("DAuth payload length {actual} is neither request ({request}) nor response ({response}) length")]
    InvalidPayloadLength {
        actual: usize,
        request: usize,
        response: usize,
    },
    #[error(transparent)]
    Protocol(#[from] dauth_protocol::ProtocolError),
}
