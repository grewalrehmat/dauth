use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use dauth_authority::{
    Authority, AuthorityError, ClientId, DhcpEvent, DhcpEventKind, EventId, EventSourceId,
    RevocationReason, UpdateKind,
};
use dauth_credentials::{AuthorityKeypair, HostKeypair, LeaseId, TrustPolicy};

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "dauth-authority-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn db(&self) -> PathBuf {
        self.0.join("authority.sqlite")
    }

    fn key(&self) -> PathBuf {
        self.0.join("authority.seed")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    _dir: TempDir,
    authority: Authority,
    source: EventSourceId,
    client_a: ClientId,
    client_b: ClientId,
    ip: Ipv4Addr,
    mac_a: [u8; 6],
    mac_b: [u8; 6],
    now: u64,
}

impl Fixture {
    fn new() -> Self {
        let dir = TempDir::new();
        let source = EventSourceId([0x11; 16]);
        let client_a = ClientId([0x21; 16]);
        let client_b = ClientId([0x22; 16]);
        let ip = Ipv4Addr::new(192, 0, 2, 33);
        let mac_a = [0x02, 0, 0, 0, 0, 0x31];
        let mac_b = [0x02, 0, 0, 0, 0, 0x32];
        let authority = Authority::initialize(dir.db(), dir.key(), source, 1).unwrap();
        authority
            .register_host_key(client_a, HostKeypair::generate().public_key())
            .unwrap();
        authority
            .register_host_key(client_b, HostKeypair::generate().public_key())
            .unwrap();
        Self {
            _dir: dir,
            authority,
            source,
            client_a,
            client_b,
            ip,
            mac_a,
            mac_b,
            now: unix_now(),
        }
    }

    fn event(
        &self,
        sequence: u64,
        event_byte: u8,
        client_id: ClientId,
        lease_byte: u8,
        mac: [u8; 6],
        kind: DhcpEventKind,
    ) -> DhcpEvent {
        DhcpEvent {
            source: self.source,
            epoch: 1,
            sequence,
            event_id: EventId([event_byte; 16]),
            client_id,
            lease_id: LeaseId([lease_byte; 16]),
            ipv4: self.ip,
            mac,
            kind,
        }
    }

    fn ack(&self, sequence: u64, event_byte: u8, lease_byte: u8) -> DhcpEvent {
        self.event(
            sequence,
            event_byte,
            self.client_a,
            lease_byte,
            self.mac_a,
            DhcpEventKind::Ack {
                expires_at: self.now + 3_600,
            },
        )
    }
}

#[test]
fn new_binding_issues_compatible_credential_and_persists_outbox() {
    let fixture = Fixture::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(fixture._dir.db())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(fixture._dir.key())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let outcome = fixture
        .authority
        .apply_event(&fixture.ack(1, 1, 1), fixture.now)
        .unwrap();
    assert!(!outcome.duplicate);
    assert_eq!(outcome.updates.len(), 1);
    let UpdateKind::CredentialIssued(credential) = &outcome.updates[0].kind else {
        panic!("new assignment must issue a credential")
    };
    assert_eq!(credential.to_bytes().len(), 142);
    assert_eq!(credential.fields().binding.generation, 1);
    assert_eq!(credential.fields().binding.lease_id, LeaseId([1; 16]));
    let trust = TrustPolicy::ed25519([fixture.authority.public_key()]).unwrap();
    credential.verify(&trust, fixture.now).unwrap();
    let active = fixture
        .authority
        .active_binding(fixture.ip, fixture.now)
        .unwrap()
        .unwrap();
    assert_eq!(active.client_id, fixture.client_a);
    assert_eq!(active.mac, fixture.mac_a);
    assert_eq!(active.state_version, 1);
    assert_eq!(
        fixture.authority.updates_since(0, fixture.now).unwrap(),
        outcome.updates
    );
}

#[test]
fn renewal_extends_expiry_without_changing_binding_generation() {
    let fixture = Fixture::new();
    fixture
        .authority
        .apply_event(&fixture.ack(1, 1, 1), fixture.now)
        .unwrap();
    let renewed = fixture.event(
        2,
        2,
        fixture.client_a,
        1,
        fixture.mac_a,
        DhcpEventKind::Renewal {
            expires_at: fixture.now + 7_200,
        },
    );
    let outcome = fixture
        .authority
        .apply_event(&renewed, fixture.now + 1)
        .unwrap();
    let UpdateKind::CredentialRenewed(credential) = &outcome.updates[0].kind else {
        panic!("renewal must issue a renewed credential")
    };
    assert_eq!(credential.fields().binding.generation, 1);
    assert_eq!(credential.fields().binding.expiry, fixture.now + 7_200);
    let active = fixture
        .authority
        .active_binding(fixture.ip, fixture.now + 1)
        .unwrap()
        .unwrap();
    assert_eq!(active.state_version, 2);
}

#[test]
fn release_creates_durable_revocation_tombstone() {
    let fixture = Fixture::new();
    fixture
        .authority
        .apply_event(&fixture.ack(1, 1, 1), fixture.now)
        .unwrap();
    let release = fixture.event(
        2,
        2,
        fixture.client_a,
        1,
        fixture.mac_a,
        DhcpEventKind::Release,
    );
    let outcome = fixture
        .authority
        .apply_event(&release, fixture.now + 1)
        .unwrap();
    assert!(matches!(
        outcome.updates[0].kind,
        UpdateKind::Revoked {
            reason: RevocationReason::Released,
            ..
        }
    ));
    assert!(fixture
        .authority
        .active_binding(fixture.ip, fixture.now + 1)
        .unwrap()
        .is_none());
    let snapshot = fixture.authority.reconcile(fixture.now + 1).unwrap();
    assert_eq!(snapshot.revocations.len(), 1);
    assert_eq!(snapshot.revocations[0].lease_id, LeaseId([1; 16]));
    assert_eq!(snapshot.revocations[0].mac, fixture.mac_a);
    let UpdateKind::Revoked { mac, .. } = &outcome.updates[0].kind else {
        panic!("release must publish a revocation")
    };
    assert_eq!(*mac, fixture.mac_a);
}

#[test]
fn released_lease_id_cannot_be_reintroduced_as_a_new_assignment() {
    let fixture = Fixture::new();
    fixture
        .authority
        .apply_event(&fixture.ack(1, 1, 1), fixture.now)
        .unwrap();
    fixture
        .authority
        .apply_event(
            &fixture.event(
                2,
                2,
                fixture.client_a,
                1,
                fixture.mac_a,
                DhcpEventKind::Release,
            ),
            fixture.now + 1,
        )
        .unwrap();
    assert!(matches!(
        fixture
            .authority
            .apply_event(&fixture.ack(3, 3, 1), fixture.now + 2),
        Err(AuthorityError::InvalidTransition)
    ));
    assert!(fixture
        .authority
        .active_binding(fixture.ip, fixture.now + 2)
        .unwrap()
        .is_none());
}

#[test]
fn host_key_replacement_requires_inactive_binding_and_new_lease() {
    let fixture = Fixture::new();
    fixture
        .authority
        .apply_event(&fixture.ack(1, 1, 1), fixture.now)
        .unwrap();
    let replacement_key = HostKeypair::generate().public_key();
    assert!(matches!(
        fixture
            .authority
            .register_host_key(fixture.client_a, replacement_key),
        Err(AuthorityError::HostKeyInUse)
    ));
    fixture
        .authority
        .apply_event(
            &fixture.event(
                2,
                2,
                fixture.client_a,
                1,
                fixture.mac_a,
                DhcpEventKind::Release,
            ),
            fixture.now + 1,
        )
        .unwrap();
    fixture
        .authority
        .register_host_key(fixture.client_a, replacement_key)
        .unwrap();
    let reassigned = fixture.ack(3, 3, 2);
    let outcome = fixture
        .authority
        .apply_event(&reassigned, fixture.now + 2)
        .unwrap();
    let UpdateKind::CredentialIssued(credential) = &outcome.updates[0].kind else {
        panic!("new lease must receive a newly issued credential")
    };
    assert_eq!(credential.fields().binding.host_public_key, replacement_key);
    assert_eq!(credential.fields().binding.generation, 2);
}

#[test]
fn expiry_is_enforced_without_a_dhcp_expiration_event() {
    let fixture = Fixture::new();
    let event = fixture.event(
        1,
        1,
        fixture.client_a,
        1,
        fixture.mac_a,
        DhcpEventKind::Ack {
            expires_at: fixture.now + 5,
        },
    );
    fixture.authority.apply_event(&event, fixture.now).unwrap();
    assert_eq!(
        fixture
            .authority
            .process_expirations(fixture.now + 5)
            .unwrap(),
        1
    );
    assert!(fixture
        .authority
        .active_binding(fixture.ip, fixture.now + 5)
        .unwrap()
        .is_none());
    assert_eq!(
        fixture
            .authority
            .reconcile(fixture.now + 5)
            .unwrap()
            .revocations[0]
            .reason,
        RevocationReason::Expired
    );
}

#[test]
fn reconciliation_expires_due_rows_before_returning_active_state() {
    let fixture = Fixture::new();
    let event = fixture.event(
        1,
        1,
        fixture.client_a,
        1,
        fixture.mac_a,
        DhcpEventKind::Ack {
            expires_at: fixture.now + 5,
        },
    );
    fixture.authority.apply_event(&event, fixture.now).unwrap();
    let snapshot = fixture.authority.reconcile(fixture.now + 5).unwrap();
    assert!(snapshot.active_bindings.is_empty());
    assert_eq!(snapshot.revocations.len(), 1);
}

#[test]
fn startup_recovery_expires_due_binding_without_expiration_event() {
    let dir = TempDir::new();
    let source = EventSourceId([0x61; 16]);
    let client = ClientId([0x62; 16]);
    let now = unix_now();
    let authority = Authority::initialize(dir.db(), dir.key(), source, 1).unwrap();
    authority
        .register_host_key(client, HostKeypair::generate().public_key())
        .unwrap();
    let event = DhcpEvent {
        source,
        epoch: 1,
        sequence: 1,
        event_id: EventId([0x63; 16]),
        client_id: client,
        lease_id: LeaseId([0x64; 16]),
        ipv4: Ipv4Addr::new(192, 0, 2, 64),
        mac: [2, 0, 0, 0, 0, 0x64],
        kind: DhcpEventKind::Ack {
            expires_at: now + 3,
        },
    };
    authority.apply_event(&event, now).unwrap();
    drop(authority);
    std::thread::sleep(std::time::Duration::from_millis(3_100));
    let recovered = Authority::open(dir.db(), dir.key()).unwrap();
    assert!(recovered
        .active_binding(event.ipv4, unix_now())
        .unwrap()
        .is_none());
    assert_eq!(
        recovered.reconcile(unix_now()).unwrap().revocations.len(),
        1
    );
}

#[test]
fn ip_reassignment_increments_generation_and_old_release_is_rejected() {
    let fixture = Fixture::new();
    fixture
        .authority
        .apply_event(&fixture.ack(1, 1, 1), fixture.now)
        .unwrap();
    let reassignment = fixture.event(
        3,
        3,
        fixture.client_b,
        2,
        fixture.mac_b,
        DhcpEventKind::Ack {
            expires_at: fixture.now + 7_200,
        },
    );
    fixture
        .authority
        .apply_event(&reassignment, fixture.now + 1)
        .unwrap();
    let delayed_release = fixture.event(
        2,
        2,
        fixture.client_a,
        1,
        fixture.mac_a,
        DhcpEventKind::Release,
    );
    assert!(matches!(
        fixture
            .authority
            .apply_event(&delayed_release, fixture.now + 2),
        Err(AuthorityError::StaleEvent)
    ));
    let active = fixture
        .authority
        .active_binding(fixture.ip, fixture.now + 2)
        .unwrap()
        .unwrap();
    assert_eq!(active.client_id, fixture.client_b);
    assert_eq!(active.lease_id, LeaseId([2; 16]));
    assert_eq!(active.generation, 2);
    assert_eq!(
        fixture
            .authority
            .reconcile(fixture.now + 2)
            .unwrap()
            .revocations[0]
            .reason,
        RevocationReason::Reassigned
    );
}

#[test]
fn exact_duplicate_is_idempotent_after_restart_but_conflicting_reuse_is_rejected() {
    let dir = TempDir::new();
    let source = EventSourceId([0x41; 16]);
    let client = ClientId([0x42; 16]);
    let now = unix_now();
    let host_key = HostKeypair::generate().public_key();
    let authority = Authority::initialize(dir.db(), dir.key(), source, 1).unwrap();
    authority.register_host_key(client, host_key).unwrap();
    let event = DhcpEvent {
        source,
        epoch: 1,
        sequence: 1,
        event_id: EventId([0x43; 16]),
        client_id: client,
        lease_id: LeaseId([0x44; 16]),
        ipv4: Ipv4Addr::new(192, 0, 2, 44),
        mac: [2, 0, 0, 0, 0, 0x44],
        kind: DhcpEventKind::Ack {
            expires_at: now + 3_600,
        },
    };
    let first = authority.apply_event(&event, now).unwrap();
    drop(authority);
    let recovered = Authority::open(dir.db(), dir.key()).unwrap();
    let retry = recovered.apply_event(&event, now + 1).unwrap();
    assert!(retry.duplicate);
    assert!(retry.updates.is_empty());
    assert_eq!(recovered.updates_since(0, now + 1).unwrap(), first.updates);
    let mut changed = event;
    changed.kind = DhcpEventKind::Ack {
        expires_at: now + 9_000,
    };
    assert!(matches!(
        recovered.apply_event(&changed, now + 1),
        Err(AuthorityError::EventIdConflict)
    ));
}

#[test]
fn duplicate_retry_remains_idempotent_after_lease_expiry() {
    let dir = TempDir::new();
    let source = EventSourceId([0x71; 16]);
    let client = ClientId([0x72; 16]);
    let now = unix_now();
    let authority = Authority::initialize(dir.db(), dir.key(), source, 1).unwrap();
    authority
        .register_host_key(client, HostKeypair::generate().public_key())
        .unwrap();
    let event = DhcpEvent {
        source,
        epoch: 1,
        sequence: 1,
        event_id: EventId([0x73; 16]),
        client_id: client,
        lease_id: LeaseId([0x74; 16]),
        ipv4: Ipv4Addr::new(192, 0, 2, 74),
        mac: [2, 0, 0, 0, 0, 0x74],
        kind: DhcpEventKind::Ack {
            expires_at: now + 5,
        },
    };
    authority.apply_event(&event, now).unwrap();
    drop(authority);
    let recovered = Authority::open(dir.db(), dir.key()).unwrap();
    let retry = recovered.apply_event(&event, now + 6).unwrap();
    assert!(retry.duplicate);
    assert!(retry.updates.is_empty());
    assert!(recovered
        .active_binding(event.ipv4, now + 6)
        .unwrap()
        .is_none());
    assert_eq!(recovered.reconcile(now + 6).unwrap().revocations.len(), 1);
}

#[test]
fn sequence_reset_requires_explicit_epoch_transition_and_old_epoch_is_stale() {
    let fixture = Fixture::new();
    fixture
        .authority
        .apply_event(&fixture.ack(9, 1, 1), fixture.now)
        .unwrap();
    assert!(matches!(
        fixture
            .authority
            .apply_event(&fixture.ack(1, 2, 2), fixture.now + 1),
        Err(AuthorityError::StaleEvent)
    ));
    assert_eq!(
        fixture
            .authority
            .authorize_next_epoch(fixture.source, 1)
            .unwrap(),
        2
    );
    assert_eq!(
        fixture
            .authority
            .current_source_epoch(fixture.source)
            .unwrap(),
        2
    );
    let mut next_epoch = fixture.ack(1, 3, 2);
    next_epoch.epoch = 2;
    next_epoch.client_id = fixture.client_b;
    next_epoch.mac = fixture.mac_b;
    fixture
        .authority
        .apply_event(&next_epoch, fixture.now + 1)
        .unwrap();
    let mut stale = fixture.ack(10, 4, 3);
    stale.epoch = 1;
    assert!(matches!(
        fixture.authority.apply_event(&stale, fixture.now + 2),
        Err(AuthorityError::UnauthorizedEpoch)
    ));
    assert!(matches!(
        fixture.authority.authorize_next_epoch(fixture.source, 1),
        Err(AuthorityError::InvalidEpochTransition)
    ));
}

#[test]
fn sequence_gaps_are_allowed_but_pending_prior_epoch_events_are_rejected() {
    let fixture = Fixture::new();
    // Gaps are permitted; the authority enforces monotonicity, not contiguity.
    fixture
        .authority
        .apply_event(&fixture.ack(3, 1, 1), fixture.now)
        .unwrap();

    let delayed_old = fixture.event(
        4,
        4,
        fixture.client_a,
        1,
        fixture.mac_a,
        DhcpEventKind::Renewal {
            expires_at: fixture.now + 7_200,
        },
    );
    fixture
        .authority
        .authorize_next_epoch(fixture.source, 1)
        .unwrap();
    assert!(matches!(
        fixture.authority.apply_event(&delayed_old, fixture.now + 1),
        Err(AuthorityError::UnauthorizedEpoch)
    ));

    let mut current = fixture.ack(1, 5, 2);
    current.epoch = 2;
    current.client_id = fixture.client_b;
    current.mac = fixture.mac_b;
    fixture
        .authority
        .apply_event(&current, fixture.now + 1)
        .unwrap();
    let active = fixture
        .authority
        .active_binding(fixture.ip, fixture.now + 1)
        .unwrap()
        .unwrap();
    assert_eq!(active.client_id, fixture.client_b);
    assert_eq!(active.lease_id, LeaseId([2; 16]));
}

#[test]
fn renewal_after_release_is_rejected() {
    let fixture = Fixture::new();
    fixture
        .authority
        .apply_event(&fixture.ack(1, 1, 1), fixture.now)
        .unwrap();
    fixture
        .authority
        .apply_event(
            &fixture.event(
                2,
                2,
                fixture.client_a,
                1,
                fixture.mac_a,
                DhcpEventKind::Release,
            ),
            fixture.now + 1,
        )
        .unwrap();
    let renewal = fixture.event(
        3,
        3,
        fixture.client_a,
        1,
        fixture.mac_a,
        DhcpEventKind::Renewal {
            expires_at: fixture.now + 7_200,
        },
    );
    assert!(matches!(
        fixture.authority.apply_event(&renewal, fixture.now + 2),
        Err(AuthorityError::InvalidTransition)
    ));
    assert!(fixture
        .authority
        .active_binding(fixture.ip, fixture.now + 2)
        .unwrap()
        .is_none());
}

#[test]
fn outbox_failure_rolls_back_binding_event_and_watermark() {
    let fixture = Fixture::new();
    let connection = rusqlite::Connection::open(fixture._dir.db()).unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER reject_outbox BEFORE INSERT ON outbox
             BEGIN SELECT RAISE(ABORT, 'injected outbox failure'); END;",
        )
        .unwrap();
    let event = fixture.ack(5, 1, 1);
    assert!(matches!(
        fixture.authority.apply_event(&event, fixture.now),
        Err(AuthorityError::Database(_))
    ));
    assert!(fixture
        .authority
        .active_binding(fixture.ip, fixture.now)
        .unwrap()
        .is_none());
    connection
        .execute_batch("DROP TRIGGER reject_outbox;")
        .unwrap();

    // If processed-event or watermark data escaped the failed transaction,
    // this exact retry would be returned as a duplicate or stale.
    let applied = fixture.authority.apply_event(&event, fixture.now).unwrap();
    assert!(!applied.duplicate);
    assert_eq!(applied.updates.len(), 1);
}

#[test]
fn authority_recovery_preserves_identity_and_fails_closed_on_missing_or_changed_key() {
    let dir = TempDir::new();
    let source = EventSourceId([0x51; 16]);
    let authority = Authority::initialize(dir.db(), dir.key(), source, 1).unwrap();
    let public_key = authority.public_key();
    drop(authority);
    let recovered = Authority::open(dir.db(), dir.key()).unwrap();
    assert_eq!(recovered.public_key(), public_key);
    drop(recovered);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(dir.key()).unwrap().permissions();
        permissions.set_mode(0o644);
        fs::set_permissions(dir.key(), permissions).unwrap();
        assert!(matches!(
            Authority::open(dir.db(), dir.key()),
            Err(AuthorityError::KeyFile(_))
        ));
        let mut permissions = fs::metadata(dir.key()).unwrap().permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(dir.key(), permissions).unwrap();
    }
    fs::remove_file(dir.key()).unwrap();
    assert!(matches!(
        Authority::open(dir.db(), dir.key()),
        Err(AuthorityError::KeyFile(_))
    ));
    assert!(matches!(
        Authority::initialize(dir.db(), dir.key(), source, 1),
        Err(AuthorityError::AlreadyInitialized)
    ));
    fs::write(dir.key(), [0x55; 31]).unwrap();
    assert!(matches!(
        Authority::open(dir.db(), dir.key()),
        Err(AuthorityError::KeyFile(_))
    ));
    fs::remove_file(dir.key()).unwrap();
    AuthorityKeypair::generate_and_store(dir.key()).unwrap();
    assert!(matches!(
        Authority::open(dir.db(), dir.key()),
        Err(AuthorityError::AuthorityIdentityMismatch)
    ));
}

#[cfg(unix)]
#[test]
fn authority_key_symlinks_fail_closed() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new();
    let source = EventSourceId([0x52; 16]);
    let authority = Authority::initialize(dir.db(), dir.key(), source, 1).unwrap();
    drop(authority);
    let link = dir.0.join("authority-link.seed");
    symlink(dir.key(), &link).unwrap();
    assert!(matches!(
        Authority::open(dir.db(), link),
        Err(AuthorityError::KeyFile(_))
    ));
}

#[test]
fn revocations_survive_restart_and_reconciliation_returns_tombstone() {
    let fixture = Fixture::new();
    fixture
        .authority
        .apply_event(&fixture.ack(1, 1, 1), fixture.now)
        .unwrap();
    fixture
        .authority
        .apply_event(
            &fixture.event(
                2,
                2,
                fixture.client_a,
                1,
                fixture.mac_a,
                DhcpEventKind::Release,
            ),
            fixture.now + 1,
        )
        .unwrap();
    let db = fixture._dir.db();
    let key = fixture._dir.key();
    drop(fixture.authority);
    let recovered = Authority::open(db, key).unwrap();
    let snapshot = recovered.reconcile(fixture.now + 2).unwrap();
    assert!(snapshot.active_bindings.is_empty());
    assert_eq!(snapshot.revocations.len(), 1);
    assert_eq!(snapshot.revocations[0].reason, RevocationReason::Released);
}

#[test]
fn concurrent_reassignment_events_leave_only_highest_sequence_active() {
    let fixture = Fixture::new();
    let first = fixture.ack(1, 1, 1);
    let second = DhcpEvent {
        source: fixture.source,
        epoch: 1,
        sequence: 2,
        event_id: EventId([2; 16]),
        client_id: fixture.client_b,
        lease_id: LeaseId([2; 16]),
        ipv4: fixture.ip,
        mac: fixture.mac_b,
        kind: DhcpEventKind::Ack {
            expires_at: fixture.now + 7_200,
        },
    };
    let authority = Arc::new(fixture.authority);
    let first_authority = Arc::clone(&authority);
    let now = fixture.now;
    let thread_a = thread::spawn(move || first_authority.apply_event(&first, now));
    let second_authority = Arc::clone(&authority);
    let thread_b = thread::spawn(move || second_authority.apply_event(&second, now));
    let _ = thread_a.join().unwrap();
    let _ = thread_b.join().unwrap();
    let active = authority
        .active_binding(fixture.ip, fixture.now)
        .unwrap()
        .unwrap();
    assert_eq!(active.client_id, fixture.client_b);
    assert_eq!(active.lease_id, LeaseId([2; 16]));
    assert!(active.generation >= 1);
}

#[test]
fn concurrent_retries_commit_one_transition_and_one_duplicate() {
    let fixture = Fixture::new();
    let event = fixture.ack(1, 1, 1);
    let now = fixture.now;
    let authority = Arc::new(fixture.authority);
    let first_authority = Arc::clone(&authority);
    let first_event = event.clone();
    let thread_a = thread::spawn(move || first_authority.apply_event(&first_event, now).unwrap());
    let second_authority = Arc::clone(&authority);
    let thread_b = thread::spawn(move || second_authority.apply_event(&event, now).unwrap());
    let outcomes = [thread_a.join().unwrap(), thread_b.join().unwrap()];
    assert_eq!(
        outcomes.iter().filter(|outcome| outcome.duplicate).count(),
        1
    );
    assert_eq!(
        outcomes.iter().filter(|outcome| !outcome.duplicate).count(),
        1
    );
    assert_eq!(authority.updates_since(0, now).unwrap().len(), 1);
}

#[test]
fn separate_authority_connections_serialize_concurrent_events() {
    let fixture = Fixture::new();
    let second = Authority::open(fixture._dir.db(), fixture._dir.key()).unwrap();
    let first_event = fixture.ack(1, 1, 1);
    let second_event = DhcpEvent {
        source: fixture.source,
        epoch: 1,
        sequence: 2,
        event_id: EventId([2; 16]),
        client_id: fixture.client_b,
        lease_id: LeaseId([2; 16]),
        ipv4: fixture.ip,
        mac: fixture.mac_b,
        kind: DhcpEventKind::Ack {
            expires_at: fixture.now + 7_200,
        },
    };
    let first_authority = Arc::new(fixture.authority);
    let second_authority = Arc::new(second);
    let a = Arc::clone(&first_authority);
    let e1 = first_event;
    let now = fixture.now;
    let thread_a = thread::spawn(move || a.apply_event(&e1, now));
    let b = Arc::clone(&second_authority);
    let e2 = second_event;
    let thread_b = thread::spawn(move || b.apply_event(&e2, now));
    let _ = thread_a.join().unwrap();
    let _ = thread_b.join().unwrap();

    let active = first_authority
        .active_binding(fixture.ip, fixture.now)
        .unwrap()
        .unwrap();
    assert_eq!(active.client_id, fixture.client_b);
    assert_eq!(active.lease_id, LeaseId([2; 16]));
    let updates = first_authority.updates_since(0, fixture.now).unwrap();
    assert!((1..=3).contains(&updates.len()));
}

#[test]
fn concurrent_events_for_different_ips_both_commit() {
    let fixture = Fixture::new();
    let second = Authority::open(fixture._dir.db(), fixture._dir.key()).unwrap();
    let event_a = fixture.ack(1, 1, 1);
    let mut event_b = fixture.event(
        1,
        2,
        fixture.client_b,
        2,
        fixture.mac_b,
        DhcpEventKind::Ack {
            expires_at: fixture.now + 3_600,
        },
    );
    event_b.ipv4 = Ipv4Addr::new(192, 0, 2, 34);
    let first = Arc::new(fixture.authority);
    let second = Arc::new(second);
    let a = Arc::clone(&first);
    let b = Arc::clone(&second);
    let now = fixture.now;
    let thread_a = thread::spawn(move || a.apply_event(&event_a, now));
    let thread_b = thread::spawn(move || b.apply_event(&event_b, now));
    assert!(!thread_a.join().unwrap().unwrap().duplicate);
    assert!(!thread_b.join().unwrap().unwrap().duplicate);
    assert!(first
        .active_binding(Ipv4Addr::new(192, 0, 2, 33), now)
        .unwrap()
        .is_some());
    assert!(first
        .active_binding(Ipv4Addr::new(192, 0, 2, 34), now)
        .unwrap()
        .is_some());
}

#[test]
fn invalid_and_unregistered_events_do_not_create_bindings() {
    let fixture = Fixture::new();
    let unknown_client = ClientId([0x99; 16]);
    let unknown = fixture.event(
        1,
        1,
        unknown_client,
        1,
        fixture.mac_a,
        DhcpEventKind::Ack {
            expires_at: fixture.now + 3_600,
        },
    );
    assert!(matches!(
        fixture.authority.apply_event(&unknown, fixture.now),
        Err(AuthorityError::HostNotRegistered)
    ));
    let mut invalid = fixture.ack(1, 2, 1);
    invalid.ipv4 = Ipv4Addr::UNSPECIFIED;
    assert!(matches!(
        fixture.authority.apply_event(&invalid, fixture.now),
        Err(AuthorityError::InvalidEvent(_))
    ));
    assert!(fixture
        .authority
        .active_binding(fixture.ip, fixture.now)
        .unwrap()
        .is_none());
}

#[test]
fn early_expiration_event_cannot_revoke_a_live_lease() {
    let fixture = Fixture::new();
    fixture
        .authority
        .apply_event(&fixture.ack(1, 1, 1), fixture.now)
        .unwrap();
    let expiration = fixture.event(
        2,
        2,
        fixture.client_a,
        1,
        fixture.mac_a,
        DhcpEventKind::Expiration,
    );
    assert!(matches!(
        fixture.authority.apply_event(&expiration, fixture.now + 1),
        Err(AuthorityError::InvalidTransition)
    ));
    assert!(fixture
        .authority
        .active_binding(fixture.ip, fixture.now + 1)
        .unwrap()
        .is_some());
}

#[test]
fn stale_event_cannot_override_new_binding_even_with_higher_arrival_order() {
    let fixture = Fixture::new();
    let newest = DhcpEvent {
        source: fixture.source,
        epoch: 1,
        sequence: 12,
        event_id: EventId([12; 16]),
        client_id: fixture.client_b,
        lease_id: LeaseId([12; 16]),
        ipv4: fixture.ip,
        mac: fixture.mac_b,
        kind: DhcpEventKind::Ack {
            expires_at: fixture.now + 7_200,
        },
    };
    fixture.authority.apply_event(&newest, fixture.now).unwrap();
    let older = fixture.ack(11, 11, 11);
    assert!(matches!(
        fixture.authority.apply_event(&older, fixture.now + 1),
        Err(AuthorityError::StaleEvent)
    ));
    let active = fixture
        .authority
        .active_binding(fixture.ip, fixture.now + 1)
        .unwrap()
        .unwrap();
    assert_eq!(active.client_id, fixture.client_b);
    assert_eq!(active.lease_id, LeaseId([12; 16]));
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
