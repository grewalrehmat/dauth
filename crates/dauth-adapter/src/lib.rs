//! Durable event spool and authenticated local transport for provider-neutral
//! DHCP adapters. No DHCP server implementation is included in this crate.

mod error;
mod spool;
mod wire;

#[cfg(target_os = "linux")]
mod uds;

pub use error::{AdapterError, IngestReply};
pub use spool::{DhcpEventDraft, EventSpool, ProviderEvent};
pub use wire::{decode_event, encode_event, MAX_EVENT_FRAME};

#[cfg(target_os = "linux")]
pub use uds::{IngestServer, UdsIngestClient, UdsServerConfig};
