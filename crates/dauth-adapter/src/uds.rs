use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use dauth_authority::{Authority, EventId, EventSourceId};

use crate::{wire, AdapterError, EventSpool, IngestReply};

const RESPONSE_ACCEPTED: u8 = 0;
const RESPONSE_DUPLICATE: u8 = 1;
const RESPONSE_REJECTED: u8 = 2;
const RESPONSE_RETRY: u8 = 3;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Debug)]
pub struct UdsServerConfig {
    pub socket_path: PathBuf,
    /// Optional group that may connect. The containing directory must be
    /// owned by the service and traversable by this group without write access.
    pub socket_group: Option<u32>,
    /// Maps kernel-authenticated peer UIDs to the only source they may submit.
    pub allowed_sources: HashMap<u32, EventSourceId>,
}

/// Linux UDS ingress. One bounded event is accepted per connection. The
/// authority transaction is committed before an Accepted reply is sent.
pub struct IngestServer {
    listener: UnixListener,
    config: UdsServerConfig,
    authority: Arc<Authority>,
    socket_identity: (u64, u64),
}

impl std::fmt::Debug for IngestServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IngestServer")
            .field("socket_path", &self.config.socket_path)
            .field("allowed_sources", &self.config.allowed_sources)
            .finish_non_exhaustive()
    }
}

impl IngestServer {
    pub fn bind(config: UdsServerConfig, authority: Arc<Authority>) -> Result<Self, AdapterError> {
        if config.allowed_sources.is_empty()
            || config
                .allowed_sources
                .values()
                .any(|source| source.0 == [0; 16])
        {
            return Err(AdapterError::InvalidMetadata);
        }
        validate_socket_directory(&config.socket_path, config.socket_group)?;
        match fs::symlink_metadata(&config.socket_path) {
            Ok(_) => return Err(AdapterError::SocketPathExists),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }

        let listener = UnixListener::bind(&config.socket_path)?;
        let metadata = match fs::symlink_metadata(&config.socket_path) {
            Ok(metadata) if metadata.file_type().is_socket() => metadata,
            Ok(_) => {
                drop(listener);
                let _ = fs::remove_file(&config.socket_path);
                return Err(AdapterError::InvalidSocketAccess);
            }
            Err(error) => {
                drop(listener);
                return Err(error.into());
            }
        };
        let socket_identity = (metadata.dev(), metadata.ino());
        let setup = (|| -> Result<(), AdapterError> {
            if let Some(group) = config.socket_group {
                let path =
                    std::ffi::CString::new(config.socket_path.as_os_str().as_encoded_bytes())
                        .map_err(|_| AdapterError::InvalidSocketAccess)?;
                // The parent directory is verified as service-owned and not
                // group or world writable, so another user cannot swap this
                // socket path.
                let result = unsafe { libc::chown(path.as_ptr(), u32::MAX, group) };
                if result != 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                fs::set_permissions(&config.socket_path, fs::Permissions::from_mode(0o660))?;
            } else {
                fs::set_permissions(&config.socket_path, fs::Permissions::from_mode(0o600))?;
            }
            listener.set_nonblocking(true)?;
            Ok(())
        })();
        if let Err(error) = setup {
            drop(listener);
            remove_socket_if_unchanged(&config.socket_path, socket_identity);
            return Err(error);
        }
        Ok(Self {
            listener,
            config,
            authority,
            socket_identity,
        })
    }

    /// Accepts connections until `shutdown` is set. Calls are handled
    /// serially, with a short read timeout and strict frame-size bound.
    pub fn run(&self, shutdown: &AtomicBool) -> Result<(), AdapterError> {
        while !shutdown.load(Ordering::Acquire) {
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_read_timeout(Some(CONNECTION_TIMEOUT))?;
                    stream.set_write_timeout(Some(CONNECTION_TIMEOUT))?;
                    let reply = self.handle(&mut stream);
                    let byte = match reply {
                        Ok(IngestReply::Accepted) => RESPONSE_ACCEPTED,
                        Ok(IngestReply::Duplicate) => RESPONSE_DUPLICATE,
                        Ok(IngestReply::Retry) => RESPONSE_RETRY,
                        Ok(IngestReply::Rejected) | Err(_) => RESPONSE_REJECTED,
                    };
                    let _ = stream.write_all(&[byte]);
                    let _ = stream.flush();
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn handle(&self, stream: &mut UnixStream) -> Result<IngestReply, AdapterError> {
        let uid = peer_uid(stream)?;
        let Some(expected_source) = self.config.allowed_sources.get(&uid) else {
            return Err(AdapterError::UnauthorizedPeer);
        };
        let mut length_bytes = [0; 4];
        stream.read_exact(&mut length_bytes)?;
        let length = u32::from_be_bytes(length_bytes) as usize;
        if length == 0 || length > wire::MAX_EVENT_FRAME {
            return Err(AdapterError::InvalidFrame);
        }
        let mut payload = vec![0; length];
        stream.read_exact(&mut payload)?;
        // The protocol is exactly one request per connection. The client half
        // closes after writing, so extra request bytes are rejected.
        let mut extra = [0; 1];
        if stream.read(&mut extra)? != 0 {
            return Err(AdapterError::InvalidFrame);
        }
        let event = wire::decode_event(&payload)?;
        if event.source != *expected_source {
            return Err(AdapterError::UnauthorizedPeer);
        }
        match self
            .authority
            .apply_event(&event, unix_now().map_err(AdapterError::Io)?)
        {
            Ok(outcome) if outcome.duplicate => Ok(IngestReply::Duplicate),
            Ok(_) => Ok(IngestReply::Accepted),
            Err(
                dauth_authority::AuthorityError::Database(_)
                | dauth_authority::AuthorityError::Io(_)
                | dauth_authority::AuthorityError::Poisoned
                | dauth_authority::AuthorityError::Clock,
            ) => Ok(IngestReply::Retry),
            Err(_) => Ok(IngestReply::Rejected),
        }
    }
}

impl Drop for IngestServer {
    fn drop(&mut self) {
        remove_socket_if_unchanged(&self.config.socket_path, self.socket_identity);
    }
}

fn remove_socket_if_unchanged(path: &Path, identity: (u64, u64)) {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if (metadata.dev(), metadata.ino()) == identity {
            let _ = fs::remove_file(path);
        }
    }
}

/// Client authenticates the local server UID, submits one event, and only
/// acknowledges its spool row after an Accepted or Duplicate response.
#[derive(Clone, Debug)]
pub struct UdsIngestClient {
    socket_path: PathBuf,
    expected_server_uid: u32,
}

impl UdsIngestClient {
    pub fn new(socket_path: impl AsRef<Path>, expected_server_uid: u32) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_owned(),
            expected_server_uid,
        }
    }

    pub fn submit(&self, event: &dauth_authority::DhcpEvent) -> Result<IngestReply, AdapterError> {
        let payload = wire::encode_event(event)?;
        let mut stream = UnixStream::connect(&self.socket_path)?;
        stream.set_read_timeout(Some(CONNECTION_TIMEOUT))?;
        stream.set_write_timeout(Some(CONNECTION_TIMEOUT))?;
        if peer_uid(&stream)? != self.expected_server_uid {
            return Err(AdapterError::PeerCredentialFailure);
        }
        let length = u32::try_from(payload.len()).map_err(|_| AdapterError::InvalidFrame)?;
        stream.write_all(&length.to_be_bytes())?;
        stream.write_all(&payload)?;
        stream.flush()?;
        stream.shutdown(std::net::Shutdown::Write)?;
        let mut response = [0];
        stream.read_exact(&mut response)?;
        match response[0] {
            RESPONSE_ACCEPTED => Ok(IngestReply::Accepted),
            RESPONSE_DUPLICATE => Ok(IngestReply::Duplicate),
            RESPONSE_RETRY => Ok(IngestReply::Retry),
            RESPONSE_REJECTED => Ok(IngestReply::Rejected),
            _ => Err(AdapterError::InvalidFrame),
        }
    }

    pub fn submit_next(&self, spool: &EventSpool) -> Result<Option<IngestReply>, AdapterError> {
        let Some(event) = spool.next_pending()? else {
            return Ok(None);
        };
        let reply = self.submit(&event)?;
        match reply {
            IngestReply::Accepted | IngestReply::Duplicate => {
                let _ = spool.acknowledge(event.event_id)?;
                Ok(Some(reply))
            }
            IngestReply::Retry => Err(AdapterError::RetryLater),
            IngestReply::Rejected => Err(AdapterError::Rejected),
        }
    }
}

fn validate_socket_directory(path: &Path, socket_group: Option<u32>) -> Result<(), AdapterError> {
    let parent = path.parent().ok_or(AdapterError::UnsafeSocketDirectory)?;
    let metadata = fs::symlink_metadata(parent)?;
    let mode = metadata.mode() & 0o777;
    if !metadata.is_dir() || metadata.uid() != unsafe { libc::geteuid() } || mode & 0o022 != 0 {
        return Err(AdapterError::UnsafeSocketDirectory);
    }
    if let Some(group) = socket_group {
        if metadata.gid() != group || mode & 0o010 == 0 {
            return Err(AdapterError::InvalidSocketAccess);
        }
    }
    Ok(())
}

fn peer_uid(stream: &UnixStream) -> Result<u32, AdapterError> {
    let mut credentials = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if result != 0 || length as usize != std::mem::size_of::<libc::ucred>() {
        return Err(AdapterError::PeerCredentialFailure);
    }
    let credentials = unsafe { credentials.assume_init() };
    u32::try_from(credentials.uid).map_err(|_| AdapterError::PeerCredentialFailure)
}

fn unix_now() -> Result<u64, std::io::Error> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_secs())
        .map_err(|_| std::io::Error::other("system clock is before Unix epoch"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use dauth_authority::{ClientId, DhcpEventKind};
    use dauth_credentials::{HostKeypair, LeaseId};
    use std::net::Ipv4Addr;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::AtomicU64;

    static NEXT: AtomicU64 = AtomicU64::new(1);

    struct Fixture {
        path: PathBuf,
        _directory: PathBuf,
        authority: Arc<Authority>,
        source: EventSourceId,
        uid: u32,
        stop: Arc<AtomicBool>,
        thread: Option<thread::JoinHandle<()>>,
    }

    impl Fixture {
        fn new(allowed_uid_offset: u32) -> Self {
            let directory = std::env::temp_dir().join(format!(
                "dauth-uds-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&directory).unwrap();
            let db = directory.join("authority.sqlite");
            let key = directory.join("authority.seed");
            let source = EventSourceId([0x41; 16]);
            let authority = Arc::new(Authority::initialize(&db, &key, source, 1).unwrap());
            authority
                .register_host_key(ClientId([0x42; 16]), HostKeypair::generate().public_key())
                .unwrap();
            let uid = unsafe { libc::geteuid() };
            let allowed_uid = uid.wrapping_add(allowed_uid_offset);
            let path = directory.join("ingest.sock");
            let server = IngestServer::bind(
                UdsServerConfig {
                    socket_path: path.clone(),
                    socket_group: None,
                    allowed_sources: HashMap::from([(allowed_uid, source)]),
                },
                Arc::clone(&authority),
            )
            .unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let server_stop = Arc::clone(&stop);
            let server_thread = thread::spawn(move || server.run(&server_stop).unwrap());
            Self {
                path,
                _directory: directory,
                authority,
                source,
                uid,
                stop,
                thread: Some(server_thread),
            }
        }

        fn client(&self) -> UdsIngestClient {
            UdsIngestClient::new(&self.path, self.uid)
        }

        fn event(&self) -> dauth_authority::DhcpEvent {
            let spool =
                EventSpool::open(self._directory.join("adapter.sqlite"), self.source, 1).unwrap();
            spool
                .append(crate::DhcpEventDraft {
                    client_id: ClientId([0x42; 16]),
                    lease_id: LeaseId([0x43; 16]),
                    ipv4: Ipv4Addr::new(192, 0, 2, 90),
                    mac: [2, 0, 0, 0, 0, 90],
                    kind: DhcpEventKind::Ack {
                        expires_at: unix_now().unwrap() + 3600,
                    },
                })
                .unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(thread) = self.thread.take() {
                thread.join().unwrap();
            }
            let _ = fs::remove_dir_all(&self._directory);
        }
    }

    #[test]
    fn unauthorized_peer_cannot_submit_event() {
        let fixture = Fixture::new(1);
        let spool =
            EventSpool::open(fixture._directory.join("adapter.sqlite"), fixture.source, 1).unwrap();
        spool
            .append(crate::DhcpEventDraft {
                client_id: ClientId([0x42; 16]),
                lease_id: LeaseId([0x43; 16]),
                ipv4: Ipv4Addr::new(192, 0, 2, 90),
                mac: [2, 0, 0, 0, 0, 90],
                kind: DhcpEventKind::Ack {
                    expires_at: unix_now().unwrap() + 3600,
                },
            })
            .unwrap();
        assert!(matches!(
            fixture.client().submit_next(&spool),
            Err(AdapterError::Rejected)
        ));
        assert_eq!(spool.pending_count().unwrap(), 1);
        assert!(fixture
            .authority
            .active_binding(Ipv4Addr::new(192, 0, 2, 90), unix_now().unwrap())
            .unwrap()
            .is_none());
    }

    #[test]
    fn authority_commit_and_duplicate_retry_are_acknowledged() {
        let fixture = Fixture::new(0);
        let event = fixture.event();
        assert_eq!(
            fixture.client().submit(&event).unwrap(),
            IngestReply::Accepted
        );
        assert_eq!(
            fixture.client().submit(&event).unwrap(),
            IngestReply::Duplicate
        );
        assert!(fixture
            .authority
            .active_binding(event.ipv4, unix_now().unwrap())
            .unwrap()
            .is_some());
    }

    #[test]
    fn spool_recovers_exact_event_after_commit_before_acknowledgement() {
        let fixture = Fixture::new(0);
        let spool_path = fixture._directory.join("adapter.sqlite");
        let spool = EventSpool::open(&spool_path, fixture.source, 1).unwrap();
        let event = spool
            .append(crate::DhcpEventDraft {
                client_id: ClientId([0x42; 16]),
                lease_id: LeaseId([0x43; 16]),
                ipv4: Ipv4Addr::new(192, 0, 2, 91),
                mac: [2, 0, 0, 0, 0, 91],
                kind: DhcpEventKind::Ack {
                    expires_at: unix_now().unwrap() + 3600,
                },
            })
            .unwrap();

        // The authority commits, but the adapter crashes before recording its
        // acknowledgement and therefore retains the event for an exact retry.
        assert_eq!(
            fixture.client().submit(&event).unwrap(),
            IngestReply::Accepted
        );
        drop(spool);
        let recovered = EventSpool::open(&spool_path, fixture.source, 99).unwrap();
        assert_eq!(recovered.next_pending().unwrap(), Some(event));
        assert_eq!(
            fixture.client().submit_next(&recovered).unwrap(),
            Some(IngestReply::Duplicate)
        );
        assert_eq!(recovered.pending_count().unwrap(), 0);
    }

    #[test]
    fn transient_authority_failure_keeps_event_for_retry() {
        let fixture = Fixture::new(0);
        let authority_db = fixture._directory.join("authority.sqlite");
        let database = rusqlite::Connection::open(&authority_db).unwrap();
        database
            .execute_batch(
                "CREATE TRIGGER reject_outbox BEFORE INSERT ON outbox
                 BEGIN SELECT RAISE(ABORT, 'injected temporary failure'); END;",
            )
            .unwrap();
        let spool =
            EventSpool::open(fixture._directory.join("adapter.sqlite"), fixture.source, 1).unwrap();
        spool
            .append(crate::DhcpEventDraft {
                client_id: ClientId([0x42; 16]),
                lease_id: LeaseId([0x43; 16]),
                ipv4: Ipv4Addr::new(192, 0, 2, 92),
                mac: [2, 0, 0, 0, 0, 92],
                kind: DhcpEventKind::Ack {
                    expires_at: unix_now().unwrap() + 3600,
                },
            })
            .unwrap();
        assert!(matches!(
            fixture.client().submit_next(&spool),
            Err(AdapterError::RetryLater)
        ));
        assert_eq!(spool.pending_count().unwrap(), 1);
        database
            .execute_batch("DROP TRIGGER reject_outbox;")
            .unwrap();
        assert_eq!(
            fixture.client().submit_next(&spool).unwrap(),
            Some(IngestReply::Accepted)
        );
        assert_eq!(spool.pending_count().unwrap(), 0);
    }

    #[test]
    fn forged_source_is_rejected_before_authority_processing() {
        let fixture = Fixture::new(0);
        let mut event = fixture.event();
        event.source = EventSourceId([0x99; 16]);
        assert_eq!(
            fixture.client().submit(&event).unwrap(),
            IngestReply::Rejected
        );
        assert!(fixture
            .authority
            .active_binding(event.ipv4, unix_now().unwrap())
            .unwrap()
            .is_none());
    }

    #[test]
    fn out_of_order_event_is_rejected_by_m4_authority() {
        let fixture = Fixture::new(0);
        let first = fixture.event();
        assert_eq!(
            fixture.client().submit(&first).unwrap(),
            IngestReply::Accepted
        );
        let mut newer = fixture.event();
        newer.event_id = dauth_authority::EventId([0x77; 16]);
        newer.sequence = first.sequence + 1;
        newer.lease_id = LeaseId([0x78; 16]);
        newer.client_id = ClientId([0x42; 16]);
        newer.mac = [2, 0, 0, 0, 0, 91];
        assert_eq!(
            fixture.client().submit(&newer).unwrap(),
            IngestReply::Accepted
        );

        let mut stale = first;
        stale.event_id = dauth_authority::EventId([0x79; 16]);
        assert_eq!(
            fixture.client().submit(&stale).unwrap(),
            IngestReply::Rejected
        );
        let active = fixture
            .authority
            .active_binding(newer.ipv4, unix_now().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(active.lease_id, newer.lease_id);
    }

    #[test]
    fn client_authenticates_expected_server_uid() {
        let fixture = Fixture::new(0);
        let wrong_server = UdsIngestClient::new(&fixture.path, fixture.uid.wrapping_add(1));
        assert!(matches!(
            wrong_server.submit(&fixture.event()),
            Err(AdapterError::PeerCredentialFailure)
        ));
    }

    #[test]
    fn oversized_request_is_rejected_without_event_processing() {
        let fixture = Fixture::new(0);
        let mut stream = UnixStream::connect(&fixture.path).unwrap();
        stream
            .write_all(&((wire::MAX_EVENT_FRAME as u32) + 1).to_be_bytes())
            .unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut response = [0];
        stream.read_exact(&mut response).unwrap();
        assert_eq!(response[0], RESPONSE_REJECTED);
        assert!(fixture
            .authority
            .active_binding(Ipv4Addr::new(192, 0, 2, 90), unix_now().unwrap())
            .unwrap()
            .is_none());
    }

    #[test]
    fn socket_is_owner_only_and_existing_paths_are_never_replaced() {
        let fixture = Fixture::new(0);
        assert_eq!(
            fs::metadata(&fixture.path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(matches!(
            IngestServer::bind(
                UdsServerConfig {
                    socket_path: fixture.path.clone(),
                    socket_group: None,
                    allowed_sources: HashMap::from([(fixture.uid, fixture.source)]),
                },
                Arc::clone(&fixture.authority),
            ),
            Err(AdapterError::SocketPathExists)
        ));
    }

    #[test]
    fn unsafe_socket_directory_is_rejected() {
        let directory = std::env::temp_dir().join(format!(
            "dauth-uds-unsafe-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o777)).unwrap();
        let db = directory.join("authority.sqlite");
        let key = directory.join("authority.seed");
        let source = EventSourceId([0x51; 16]);
        let authority = Arc::new(Authority::initialize(&db, &key, source, 1).unwrap());
        let result = IngestServer::bind(
            UdsServerConfig {
                socket_path: directory.join("ingest.sock"),
                socket_group: None,
                allowed_sources: HashMap::from([(unsafe { libc::geteuid() }, source)]),
            },
            authority,
        );
        assert!(matches!(result, Err(AdapterError::UnsafeSocketDirectory)));
        let _ = fs::remove_dir_all(directory);
    }
}
