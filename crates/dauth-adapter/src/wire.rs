use dauth_authority::{ClientId, DhcpEvent, DhcpEventKind, EventId, EventSourceId};
use dauth_credentials::LeaseId;
use std::net::Ipv4Addr;

use crate::AdapterError;

const VERSION: u16 = 1;
const FIXED_LEN: usize = 2 + 16 + 8 + 8 + 16 + 16 + 16 + 4 + 6 + 1;
const EXPIRY_LEN: usize = 8;
pub const MAX_EVENT_FRAME: usize = FIXED_LEN + EXPIRY_LEN;

pub fn encode_event(event: &DhcpEvent) -> Result<Vec<u8>, AdapterError> {
    validate_event(event)?;
    let mut bytes = Vec::with_capacity(MAX_EVENT_FRAME);
    bytes.extend_from_slice(&VERSION.to_be_bytes());
    bytes.extend_from_slice(&event.source.0);
    bytes.extend_from_slice(&event.epoch.to_be_bytes());
    bytes.extend_from_slice(&event.sequence.to_be_bytes());
    bytes.extend_from_slice(&event.event_id.0);
    bytes.extend_from_slice(&event.client_id.0);
    bytes.extend_from_slice(&event.lease_id.0);
    bytes.extend_from_slice(&event.ipv4.octets());
    bytes.extend_from_slice(&event.mac);
    match event.kind {
        DhcpEventKind::Ack { expires_at } => {
            bytes.push(1);
            bytes.extend_from_slice(&expires_at.to_be_bytes());
        }
        DhcpEventKind::Renewal { expires_at } => {
            bytes.push(2);
            bytes.extend_from_slice(&expires_at.to_be_bytes());
        }
        DhcpEventKind::Release => bytes.push(3),
        DhcpEventKind::Expiration => bytes.push(4),
    }
    Ok(bytes)
}

pub fn decode_event(bytes: &[u8]) -> Result<DhcpEvent, AdapterError> {
    if bytes.len() < FIXED_LEN || bytes.len() > MAX_EVENT_FRAME {
        return Err(AdapterError::InvalidFrame);
    }
    if read_u16(bytes, 0)? != VERSION {
        return Err(AdapterError::InvalidFrame);
    }
    let mut offset = 2;
    let source = EventSourceId(read_array(bytes, &mut offset)?);
    let epoch = u64::from_be_bytes(read_array(bytes, &mut offset)?);
    let sequence = u64::from_be_bytes(read_array(bytes, &mut offset)?);
    let event_id = EventId(read_array(bytes, &mut offset)?);
    let client_id = ClientId(read_array(bytes, &mut offset)?);
    let lease_id = LeaseId(read_array(bytes, &mut offset)?);
    let ipv4 = Ipv4Addr::from(read_array(bytes, &mut offset)?);
    let mac = read_array(bytes, &mut offset)?;
    let kind_tag = *bytes.get(offset).ok_or(AdapterError::InvalidFrame)?;
    offset += 1;
    let kind = match kind_tag {
        1 => DhcpEventKind::Ack {
            expires_at: read_u64(bytes, &mut offset)?,
        },
        2 => DhcpEventKind::Renewal {
            expires_at: read_u64(bytes, &mut offset)?,
        },
        3 => DhcpEventKind::Release,
        4 => DhcpEventKind::Expiration,
        _ => return Err(AdapterError::InvalidFrame),
    };
    if offset != bytes.len() {
        return Err(AdapterError::InvalidFrame);
    }
    let event = DhcpEvent {
        source,
        epoch,
        sequence,
        event_id,
        client_id,
        lease_id,
        ipv4,
        mac,
        kind,
    };
    validate_event(&event)?;
    Ok(event)
}

fn validate_event(event: &DhcpEvent) -> Result<(), AdapterError> {
    if event.source.0 == [0; 16]
        || event.epoch == 0
        || event.sequence == 0
        || event.event_id.0 == [0; 16]
        || event.client_id.0 == [0; 16]
        || event.lease_id.0 == [0; 16]
        || event.ipv4.is_unspecified()
        || event.ipv4.is_multicast()
        || event.ipv4.is_broadcast()
        || event.mac == [0; 6]
        || event.mac == [0xff; 6]
        || event.mac[0] & 1 != 0
    {
        return Err(AdapterError::InvalidEvent);
    }
    Ok(())
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, AdapterError> {
    let end = offset.checked_add(2).ok_or(AdapterError::InvalidFrame)?;
    Ok(u16::from_be_bytes(
        bytes
            .get(offset..end)
            .ok_or(AdapterError::InvalidFrame)?
            .try_into()
            .map_err(|_| AdapterError::InvalidFrame)?,
    ))
}

fn read_u64(bytes: &[u8], offset: &mut usize) -> Result<u64, AdapterError> {
    Ok(u64::from_be_bytes(read_array(bytes, offset)?))
}

fn read_array<const N: usize>(bytes: &[u8], offset: &mut usize) -> Result<[u8; N], AdapterError> {
    let end = offset.checked_add(N).ok_or(AdapterError::InvalidFrame)?;
    let value = bytes
        .get(*offset..end)
        .ok_or(AdapterError::InvalidFrame)?
        .try_into()
        .map_err(|_| AdapterError::InvalidFrame)?;
    *offset = end;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> DhcpEvent {
        DhcpEvent {
            source: EventSourceId([1; 16]),
            epoch: 7,
            sequence: 9,
            event_id: EventId([2; 16]),
            client_id: ClientId([3; 16]),
            lease_id: LeaseId([4; 16]),
            ipv4: Ipv4Addr::new(192, 0, 2, 10),
            mac: [2, 0, 0, 0, 0, 10],
            kind: DhcpEventKind::Ack { expires_at: 1234 },
        }
    }

    #[test]
    fn event_wire_roundtrips_and_rejects_trailing_data() {
        let event = event();
        let bytes = encode_event(&event).unwrap();
        assert_eq!(decode_event(&bytes).unwrap(), event);
        let mut trailing = bytes;
        trailing.push(0);
        assert!(matches!(
            decode_event(&trailing),
            Err(AdapterError::InvalidFrame)
        ));
    }

    #[test]
    fn event_wire_rejects_unknown_version_and_invalid_identity() {
        let mut bytes = encode_event(&event()).unwrap();
        bytes[1] = 2;
        assert!(matches!(
            decode_event(&bytes),
            Err(AdapterError::InvalidFrame)
        ));

        let mut invalid = event();
        invalid.sequence = 0;
        assert!(matches!(
            encode_event(&invalid),
            Err(AdapterError::InvalidEvent)
        ));
    }
}
