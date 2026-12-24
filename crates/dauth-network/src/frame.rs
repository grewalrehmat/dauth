use dauth_protocol::{AuthenticationRequest, AuthenticationResponse, REQUEST_LEN, RESPONSE_LEN};

use crate::FrameError;

pub const ETHERTYPE_DAUTH_DEFAULT: EtherType = EtherType(0x88B5);
const ETHERTYPE_EXPERIMENTAL_1: u16 = 0x88B5;
const ETHERTYPE_EXPERIMENTAL_2: u16 = 0x88B6;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88A8;
const ETHERNET_HEADER_LEN: usize = 14;
pub const BROADCAST_MAC: [u8; 6] = [0xFF; 6];

/// IEEE local experimental EtherType. No other values are accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EtherType(u16);

impl EtherType {
    pub fn new(value: u16) -> Result<Self, FrameError> {
        match value {
            ETHERTYPE_EXPERIMENTAL_1 | ETHERTYPE_EXPERIMENTAL_2 => Ok(Self(value)),
            other => Err(FrameError::UnsupportedEtherType(other)),
        }
    }

    pub const fn value(self) -> u16 {
        self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrameMessage {
    Request(AuthenticationRequest),
    Response(Box<AuthenticationResponse>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EthernetFrame {
    destination: [u8; 6],
    source: [u8; 6],
    ethertype: EtherType,
    message: FrameMessage,
}

impl EthernetFrame {
    pub fn request(
        source: [u8; 6],
        ethertype: EtherType,
        request: AuthenticationRequest,
    ) -> Result<Self, FrameError> {
        validate_unicast_mac(&source).map_err(|_| FrameError::InvalidSourceMac)?;
        Ok(Self {
            destination: BROADCAST_MAC,
            source,
            ethertype,
            message: FrameMessage::Request(request),
        })
    }

    pub fn response(
        source: [u8; 6],
        destination: [u8; 6],
        ethertype: EtherType,
        response: AuthenticationResponse,
    ) -> Result<Self, FrameError> {
        validate_unicast_mac(&source).map_err(|_| FrameError::InvalidSourceMac)?;
        validate_unicast_mac(&destination).map_err(|_| FrameError::InvalidDestinationMac)?;
        Ok(Self {
            destination,
            source,
            ethertype,
            message: FrameMessage::Response(Box::new(response)),
        })
    }

    pub fn parse(bytes: &[u8], configured: EtherType) -> Result<Self, FrameError> {
        if bytes.len() < ETHERNET_HEADER_LEN {
            return Err(FrameError::TruncatedEthernetHeader {
                actual: bytes.len(),
            });
        }
        let destination: [u8; 6] = bytes[0..6].try_into().expect("header length checked");
        let source: [u8; 6] = bytes[6..12].try_into().expect("header length checked");
        let actual_ethertype = u16::from_be_bytes([bytes[12], bytes[13]]);
        if actual_ethertype == ETHERTYPE_VLAN || actual_ethertype == ETHERTYPE_QINQ {
            return Err(FrameError::UnsupportedVlan);
        }
        let ethertype = EtherType::new(actual_ethertype)?;
        if ethertype != configured {
            return Err(FrameError::WrongEtherType {
                actual: ethertype.value(),
                expected: configured.value(),
            });
        }
        validate_unicast_mac(&source).map_err(|_| FrameError::InvalidSourceMac)?;

        let payload = &bytes[ETHERNET_HEADER_LEN..];
        let message = match payload.len() {
            REQUEST_LEN => {
                if destination != BROADCAST_MAC {
                    return Err(FrameError::InvalidDestinationMac);
                }
                FrameMessage::Request(AuthenticationRequest::from_bytes(payload)?)
            }
            RESPONSE_LEN => {
                validate_unicast_mac(&destination)
                    .map_err(|_| FrameError::InvalidDestinationMac)?;
                FrameMessage::Response(Box::new(AuthenticationResponse::from_bytes(payload)?))
            }
            actual => {
                return Err(FrameError::InvalidPayloadLength {
                    actual,
                    request: REQUEST_LEN,
                    response: RESPONSE_LEN,
                });
            }
        };
        Ok(Self {
            destination,
            source,
            ethertype,
            message,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let payload = match &self.message {
            FrameMessage::Request(request) => request.to_bytes().to_vec(),
            FrameMessage::Response(response) => response.to_bytes().to_vec(),
        };
        let mut bytes = Vec::with_capacity(ETHERNET_HEADER_LEN + payload.len());
        bytes.extend_from_slice(&self.destination);
        bytes.extend_from_slice(&self.source);
        bytes.extend_from_slice(&self.ethertype.value().to_be_bytes());
        bytes.extend_from_slice(&payload);
        bytes
    }

    pub fn destination(&self) -> [u8; 6] {
        self.destination
    }

    pub fn source(&self) -> [u8; 6] {
        self.source
    }

    pub fn ethertype(&self) -> EtherType {
        self.ethertype
    }

    pub fn message(&self) -> &FrameMessage {
        &self.message
    }
}

fn validate_unicast_mac(mac: &[u8; 6]) -> Result<(), ()> {
    if *mac == [0; 6] || mac[0] & 1 != 0 {
        Err(())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_local_experimental_ethertypes_are_configurable() {
        assert_eq!(EtherType::new(0x88B5).unwrap().value(), 0x88B5);
        assert_eq!(EtherType::new(0x88B6).unwrap().value(), 0x88B6);
        for value in [0x0600, 0x0800, 0x88B4, 0x88B7, 0xFFFF] {
            assert!(matches!(
                EtherType::new(value),
                Err(FrameError::UnsupportedEtherType(_))
            ));
        }
    }
}
