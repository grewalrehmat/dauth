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
        Self::build(false)
    }

    fn new_distribution() -> Self {
        Self::build(true)
    }

    fn build(with_authority_id: bool) -> Self {
        let dir = TempDir::new();
        let source = EventSourceId([0x11; 16]);
        let client_a = ClientId([0x21; 16]);
        let client_b = ClientId([0x22; 16]);
        let ip = Ipv4Addr::new(192, 0, 2, 33);
        let mac_a = [0x02, 0, 0, 0, 0, 0x31];
        let mac_b = [0x02, 0, 0, 0, 0, 0x32];
        let authority = if with_authority_id {
            Authority::initialize_with_authority_id(dir.db(), dir.key(), source, 1, [0x91; 32])
                .unwrap()
        } else {
            Authority::initialize(dir.db(), dir.key(), source, 1).unwrap()
        };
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

#[test]
fn provenance_and_source_cursor_follow_lifecycle_transitions() {
    let fixture = Fixture::new_distribution();
    let expiry = fixture.now + 10_000;
    let ack = fixture.event(
        1,
        0x61,
        fixture.client_a,
        0x61,
        fixture.mac_a,
        DhcpEventKind::Ack { expires_at: expiry },
    );
    fixture.authority.apply_event(&ack, fixture.now).unwrap();
    let renewal = fixture.event(
        2,
        0x62,
        fixture.client_a,
        0x61,
        fixture.mac_a,
        DhcpEventKind::Renewal {
            expires_at: expiry + 100,
        },
    );
    fixture
        .authority
        .apply_event(&renewal, fixture.now + 1)
        .unwrap();
    let reassignment = fixture.event(
        3,
        0x63,
        fixture.client_b,
        0x62,
        fixture.mac_b,
        DhcpEventKind::Ack {
            expires_at: expiry + 200,
        },
    );
    fixture
        .authority
        .apply_event(&reassignment, fixture.now + 2)
        .unwrap();
    let release = fixture.event(
        4,
        0x64,
        fixture.client_b,
        0x62,
        fixture.mac_b,
        DhcpEventKind::Release,
    );
    fixture
        .authority
        .apply_event(&release, fixture.now + 3)
        .unwrap();

    let db = rusqlite::Connection::open(fixture._dir.db()).unwrap();
    let rows: Vec<(i64, i64, Vec<u8>)> = {
        let mut statement = db.prepare("SELECT source_cursor,origin,event_id FROM outbox WHERE provenance_status=0 ORDER BY source_cursor").unwrap();
        statement
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?.unwrap_or_default(),
                ))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    assert_eq!(
        rows.iter().map(|r| r.0).collect::<Vec<_>>(),
        vec![1, 2, 3, 4, 5]
    );
    assert_eq!(rows[0].2, ack.event_id.0);
    assert_eq!(rows[1].2, renewal.event_id.0);
    assert_eq!(rows[2].2, reassignment.event_id.0);
    assert_eq!(rows[3].2, reassignment.event_id.0);
    assert_eq!(rows[4].2, release.event_id.0);
    assert!(rows.iter().all(|r| r.1 == 1));
    let tombstone: (Vec<u8>,i64,Vec<u8>,i64)=db.query_row("SELECT source_id,epoch,event_id,source_cursor FROM revocations WHERE lease_id=?1 ORDER BY generation LIMIT 1",rusqlite::params![ack.lease_id.0.as_slice()],|r|Ok((r.get(0)?,r.get(1)?,r.get::<_,Option<Vec<u8>>>(2)?.unwrap_or_default(),r.get(3)?))).unwrap();
    assert_eq!(tombstone.0, fixture.source.0);
    assert_eq!(tombstone.1, 1);
    assert_eq!(tombstone.2, reassignment.event_id.0);
    assert_eq!(tombstone.3, 3);
    let distribution = fixture
        .authority
        .distribution_updates_since(fixture.source, 1, 0, 10)
        .unwrap();
    assert_eq!(distribution.len(), 5);
    assert_eq!(distribution[2].event_id, Some(reassignment.event_id));
    assert_eq!(
        distribution[2].origin,
        dauth_authority::DistributionOrigin::ProviderEvent
    );
}

#[test]
fn authority_expiration_has_no_event_id_and_cursor_overflow_rolls_back() {
    let fixture = Fixture::new();
    let ip = Ipv4Addr::new(192, 0, 2, 99);
    let mut event = fixture.event(
        1,
        0x71,
        fixture.client_a,
        0x71,
        fixture.mac_a,
        DhcpEventKind::Ack {
            expires_at: fixture.now + 50,
        },
    );
    event.ipv4 = ip;
    fixture.authority.apply_event(&event, fixture.now).unwrap();
    fixture
        .authority
        .process_expirations(fixture.now + 51)
        .unwrap();
    let db = rusqlite::Connection::open(fixture._dir.db()).unwrap();
    let record: (i64,Vec<u8>,i64,Option<Vec<u8>>,i64)=db.query_row("SELECT origin,source_id,epoch,event_id,source_cursor FROM outbox WHERE ipv4=?1 ORDER BY id DESC LIMIT 1",rusqlite::params![ip.octets().as_slice()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
    assert_eq!(record.0, 2);
    assert_eq!(record.1, fixture.source.0);
    assert_eq!(record.2, 1);
    assert_eq!(record.3, None);
    let tombstone: (i64, Vec<u8>, i64, Option<Vec<u8>>, i64) = db
        .query_row(
            "SELECT origin,source_id,epoch,event_id,source_cursor FROM revocations WHERE ipv4=?1",
            rusqlite::params![ip.octets().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(tombstone, record);

    db.execute("INSERT INTO source_delivery_cursors(source_id,epoch,next_cursor) VALUES(?1,1,9223372036854775807) ON CONFLICT(source_id,epoch) DO UPDATE SET next_cursor=excluded.next_cursor",rusqlite::params![fixture.source.0.as_slice()]).unwrap();
    let mut next = fixture.event(
        2,
        0x72,
        fixture.client_a,
        0x72,
        fixture.mac_a,
        DhcpEventKind::Ack {
            expires_at: fixture.now + 1000,
        },
    );
    next.ipv4 = Ipv4Addr::new(192, 0, 2, 100);
    assert!(matches!(
        fixture.authority.apply_event(&next, fixture.now + 60),
        Err(AuthorityError::VersionOverflow)
    ));
    assert_eq!(
        fixture
            .authority
            .active_binding(next.ipv4, fixture.now + 60)
            .unwrap(),
        None
    );
}

#[test]
fn expiration_failure_rolls_back_all_records_and_retry_uses_next_cursor() {
    let fixture = Fixture::new();
    let expiry = fixture.now + 100;
    let event = fixture.event(
        1,
        0x91,
        fixture.client_a,
        0x91,
        fixture.mac_a,
        DhcpEventKind::Ack { expires_at: expiry },
    );
    fixture.authority.apply_event(&event, fixture.now).unwrap();
    let db = rusqlite::Connection::open(fixture._dir.db()).unwrap();
    let before: i64 = db
        .query_row(
            "SELECT next_cursor FROM source_delivery_cursors WHERE source_id=?1 AND epoch=1",
            rusqlite::params![fixture.source.0.as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    db.execute_batch("CREATE TRIGGER fail_expiry BEFORE INSERT ON outbox WHEN NEW.kind=4 BEGIN SELECT RAISE(ABORT,'injected expiry failure'); END;").unwrap();
    assert!(fixture.authority.process_expirations(expiry + 1).is_err());
    assert!(fixture
        .authority
        .active_binding(event.ipv4, expiry - 1)
        .unwrap()
        .is_some());
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM revocations WHERE lease_id=?1",
            rusqlite::params![event.lease_id.0.as_slice()],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM outbox WHERE source_cursor>=?1 AND source_id=?2",
            rusqlite::params![before, fixture.source.0.as_slice()],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    assert_eq!(
        db.query_row(
            "SELECT next_cursor FROM source_delivery_cursors WHERE source_id=?1 AND epoch=1",
            rusqlite::params![fixture.source.0.as_slice()],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        before
    );
    db.execute_batch("DROP TRIGGER fail_expiry;").unwrap();
    assert_eq!(
        fixture.authority.process_expirations(expiry + 1).unwrap(),
        1
    );
    let cursor:i64=db.query_row("SELECT source_cursor FROM outbox WHERE source_id=?1 AND epoch=1 ORDER BY source_cursor DESC LIMIT 1",rusqlite::params![fixture.source.0.as_slice()],|r|r.get(0)).unwrap();
    assert_eq!(cursor, before);
}

#[test]
fn concurrent_expiration_workers_commit_one_tombstone_and_cursor() {
    let fixture = Fixture::new();
    let expiry = fixture.now + 100;
    let event = fixture.event(
        1,
        0x92,
        fixture.client_a,
        0x92,
        fixture.mac_a,
        DhcpEventKind::Ack { expires_at: expiry },
    );
    fixture.authority.apply_event(&event, fixture.now).unwrap();
    let a = Arc::new(Authority::open(fixture._dir.db(), fixture._dir.key()).unwrap());
    let b = Arc::new(Authority::open(fixture._dir.db(), fixture._dir.key()).unwrap());
    let gate = Arc::new(std::sync::Barrier::new(3));
    let left = {
        let a = Arc::clone(&a);
        let g = Arc::clone(&gate);
        thread::spawn(move || {
            g.wait();
            a.process_expirations(expiry + 1).unwrap()
        })
    };
    let right = {
        let a = Arc::clone(&b);
        let g = Arc::clone(&gate);
        thread::spawn(move || {
            g.wait();
            a.process_expirations(expiry + 1).unwrap()
        })
    };
    gate.wait();
    let total = left.join().unwrap() + right.join().unwrap();
    assert_eq!(total, 1);
    let db = rusqlite::Connection::open(fixture._dir.db()).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM revocations WHERE lease_id=?1",
            rusqlite::params![event.lease_id.0.as_slice()],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM outbox WHERE origin=2 AND event_id IS NULL",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
}

#[test]
fn distribution_projection_is_source_epoch_scoped_and_cursor_ordered() {
    let fixture = Fixture::new_distribution();
    let now = fixture.now;
    let a = fixture.event(
        1,
        0xa1,
        fixture.client_a,
        0xa1,
        fixture.mac_a,
        DhcpEventKind::Ack {
            expires_at: now + 10_000,
        },
    );
    fixture.authority.apply_event(&a, now).unwrap();
    let updates = fixture
        .authority
        .distribution_updates_since(fixture.source, 1, 0, 1)
        .unwrap();
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].cursor.authority_id, [0x91; 32]);
    assert_eq!(updates[0].cursor.source_cursor, 1);
    assert_eq!(updates[0].event_id, Some(a.event_id));
    assert_eq!(
        updates[0].origin,
        dauth_authority::DistributionOrigin::ProviderEvent
    );
    assert_eq!(
        fixture.authority.updates_since(0, now).unwrap()[0].cursor,
        1
    );
    assert_eq!(
        fixture
            .authority
            .active_binding(a.ipv4, now)
            .unwrap()
            .unwrap()
            .lease_id,
        a.lease_id
    );
    assert_eq!(fixture.authority.reconcile(now).unwrap().cursor, 1);
    assert!(fixture
        .authority
        .distribution_updates_since(EventSourceId([0x99; 16]), 1, 0, 10)
        .unwrap()
        .is_empty());
    fixture
        .authority
        .authorize_next_epoch(fixture.source, 1)
        .unwrap();
    let mut newer = fixture.event(
        1,
        0xa2,
        fixture.client_b,
        0xa2,
        fixture.mac_b,
        DhcpEventKind::Ack {
            expires_at: now + 10_000,
        },
    );
    newer.epoch = 2;
    newer.ipv4 = Ipv4Addr::new(192, 0, 2, 102);
    fixture.authority.apply_event(&newer, now + 1).unwrap();
    let old = fixture
        .authority
        .distribution_updates_since(fixture.source, 1, 0, 10)
        .unwrap();
    let fresh = fixture
        .authority
        .distribution_updates_since(fixture.source, 2, 0, 10)
        .unwrap();
    assert_eq!(old.len(), 1);
    assert_eq!(old[0].cursor.source_cursor, 1);
    assert_eq!(fresh.len(), 1);
    assert_eq!(fresh[0].cursor.source_cursor, 1);
    assert_eq!(
        fixture
            .authority
            .updates_since(0, now + 1)
            .unwrap()
            .last()
            .unwrap()
            .cursor,
        2
    );
    assert_eq!(fixture.authority.reconcile(now + 1).unwrap().cursor, 2);
    assert!(fixture
        .authority
        .distribution_updates_since(fixture.source, 2, u64::MAX, 1)
        .is_err());
    assert!(fixture
        .authority
        .distribution_updates_since(fixture.source, 2, 0, 0)
        .is_err());
}

#[test]
fn legacy_authority_cannot_create_distribution_projection_identity() {
    let fixture = Fixture::new();
    assert!(matches!(
        fixture
            .authority
            .distribution_updates_since(fixture.source, 1, 0, 1),
        Err(AuthorityError::AuthorityIdRequired)
    ));
    assert!(matches!(
        fixture
            .authority
            .distribution_reconcile(fixture.source, 1, fixture.now),
        Err(AuthorityError::AuthorityIdRequired)
    ));
}

#[test]
fn distribution_reconciliation_and_unknown_legacy_fail_closed() {
    let fixture = Fixture::new_distribution();
    let now = fixture.now;
    let event = fixture.event(
        1,
        0xb1,
        fixture.client_a,
        0xb1,
        fixture.mac_a,
        DhcpEventKind::Ack {
            expires_at: now + 10_000,
        },
    );
    fixture.authority.apply_event(&event, now).unwrap();
    let snapshot = fixture
        .authority
        .distribution_reconcile(fixture.source, 1, now)
        .unwrap();
    assert_eq!(snapshot.cursor.source_cursor, 1);
    assert_eq!(snapshot.cursor.authority_id, [0x91; 32]);
    assert_eq!(snapshot.active_bindings.len(), 1);
    assert_eq!(snapshot.active_bindings[0].source, fixture.source);
    assert_eq!(snapshot.active_bindings[0].epoch, 1);
    assert_eq!(snapshot.active_bindings[0].lease_id, event.lease_id);
    let db = rusqlite::Connection::open(fixture._dir.db()).unwrap();
    db.execute("INSERT INTO outbox(ipv4,generation,state_version,lease_id,kind,payload,created_at) VALUES(?1,1,1,zeroblob(16),1,zeroblob(142),1)",rusqlite::params![Ipv4Addr::new(192,0,2,200).octets().as_slice()]).unwrap();
    assert!(matches!(
        fixture
            .authority
            .distribution_updates_since(fixture.source, 1, 0, 10),
        Err(AuthorityError::LegacyProvenanceUnresolved)
    ));
    assert!(matches!(
        fixture
            .authority
            .distribution_reconcile(fixture.source, 1, now),
        Err(AuthorityError::LegacyProvenanceUnresolved)
    ));
}

#[test]
fn distribution_reassignment_and_expiration_retain_record_provenance() {
    let fixture = Fixture::new_distribution();
    let now = fixture.now;
    let old = fixture.event(
        1,
        0xc1,
        fixture.client_a,
        0xc1,
        fixture.mac_a,
        DhcpEventKind::Ack {
            expires_at: now + 100,
        },
    );
    fixture.authority.apply_event(&old, now).unwrap();
    let new = fixture.event(
        2,
        0xc2,
        fixture.client_b,
        0xc2,
        fixture.mac_b,
        DhcpEventKind::Ack {
            expires_at: now + 10_000,
        },
    );
    fixture.authority.apply_event(&new, now + 1).unwrap();
    let reassigned = fixture
        .authority
        .distribution_reconcile(fixture.source, 1, now + 2)
        .unwrap();
    let tombstone = reassigned
        .revocations
        .iter()
        .find(|r| r.tombstone.lease_id == old.lease_id)
        .unwrap();
    assert_eq!(tombstone.source, fixture.source);
    assert_eq!(tombstone.epoch, 1);
    assert_eq!(
        tombstone.origin,
        dauth_authority::DistributionOrigin::ProviderEvent
    );
    assert_eq!(tombstone.event_id, Some(new.event_id));
    assert_eq!(tombstone.source_cursor, 2);
    assert_eq!(reassigned.active_bindings[0].lease_id, new.lease_id);
    assert_eq!(reassigned.active_bindings[0].source, fixture.source);
    assert_eq!(reassigned.active_bindings[0].epoch, 1);

    let expiring = fixture.event(
        3,
        0xc3,
        fixture.client_a,
        0xc3,
        fixture.mac_a,
        DhcpEventKind::Ack {
            expires_at: now + 20,
        },
    );
    let mut expiring = expiring;
    expiring.ipv4 = Ipv4Addr::new(192, 0, 2, 103);
    fixture.authority.apply_event(&expiring, now + 3).unwrap();
    let projection = fixture
        .authority
        .distribution_reconcile(fixture.source, 1, now + 21)
        .unwrap();
    let expired = projection
        .revocations
        .iter()
        .find(|r| r.tombstone.lease_id == expiring.lease_id)
        .unwrap();
    assert_eq!(
        expired.origin,
        dauth_authority::DistributionOrigin::AuthorityGenerated
    );
    assert_eq!(expired.event_id, None);
    assert_eq!(expired.source, fixture.source);
    assert_eq!(expired.epoch, 1);
    assert_eq!(expired.source_cursor, 5);
}

#[test]
fn distribution_reconcile_racing_writer_returns_one_consistent_snapshot() {
    let fixture = Fixture::new_distribution();
    let now = fixture.now;
    let reader = Arc::new(
        Authority::open_with_authority_id(fixture._dir.db(), fixture._dir.key(), [0x91; 32])
            .unwrap(),
    );
    let writer = Arc::new(
        Authority::open_with_authority_id(fixture._dir.db(), fixture._dir.key(), [0x91; 32])
            .unwrap(),
    );
    let event = fixture.event(
        1,
        0xd1,
        fixture.client_a,
        0xd1,
        fixture.mac_a,
        DhcpEventKind::Ack {
            expires_at: now + 10_000,
        },
    );
    let gate = Arc::new(std::sync::Barrier::new(3));
    let read_thread = {
        let a = Arc::clone(&reader);
        let g = Arc::clone(&gate);
        let source = fixture.source;
        thread::spawn(move || {
            g.wait();
            a.distribution_reconcile(source, 1, now)
        })
    };
    let write_thread = {
        let a = Arc::clone(&writer);
        let g = Arc::clone(&gate);
        thread::spawn(move || {
            g.wait();
            a.apply_event(&event, now)
        })
    };
    gate.wait();
    let snapshot = read_thread.join().unwrap().unwrap();
    write_thread.join().unwrap().unwrap();
    assert!(snapshot.active_bindings.is_empty() || snapshot.active_bindings.len() == 1);
    assert_eq!(
        snapshot.cursor.source_cursor,
        snapshot.active_bindings.len() as u64
    );
}

#[test]
fn distribution_projection_cap_fails_without_truncation() {
    let fixture = Fixture::new_distribution();
    let db = rusqlite::Connection::open(fixture._dir.db()).unwrap();
    for cursor in 1..=10_001i64 {
        let ipv4 = cursor.to_be_bytes()[4..].to_vec();
        let lease = cursor.to_be_bytes().repeat(2);
        let event_id = lease.clone();
        db.execute("INSERT INTO revocations(ipv4,mac,lease_id,generation,state_version,revoked_at,reason,provenance_status,source_id,epoch,origin,event_id,source_cursor) VALUES(?1,?2,?3,1,1,1,1,0,?4,1,1,?5,?6)",rusqlite::params![ipv4,[2u8,0,0,0,0,1].as_slice(),lease,fixture.source.0.as_slice(),event_id,cursor]).unwrap();
    }
    assert!(matches!(
        fixture
            .authority
            .distribution_reconcile(fixture.source, 1, fixture.now),
        Err(AuthorityError::InvalidDistributionRequest)
    ));
}

#[test]
fn independent_connections_allocate_contiguous_epoch_scoped_cursors() {
    let fixture = Fixture::new();
    let source = fixture.source;
    let now = fixture.now;
    let event_a = {
        let mut e = fixture.event(
            1,
            0x81,
            fixture.client_a,
            0x81,
            fixture.mac_a,
            DhcpEventKind::Ack {
                expires_at: now + 10_000,
            },
        );
        e.ipv4 = Ipv4Addr::new(192, 0, 2, 81);
        e
    };
    let event_b = {
        let mut e = fixture.event(
            1,
            0x82,
            fixture.client_b,
            0x82,
            fixture.mac_b,
            DhcpEventKind::Ack {
                expires_at: now + 10_000,
            },
        );
        e.ipv4 = Ipv4Addr::new(192, 0, 2, 82);
        e
    };
    let authority_a = Arc::new(Authority::open(fixture._dir.db(), fixture._dir.key()).unwrap());
    let authority_b = Arc::new(Authority::open(fixture._dir.db(), fixture._dir.key()).unwrap());
    let gate = Arc::new(std::sync::Barrier::new(3));
    let left = {
        let a = Arc::clone(&authority_a);
        let g = Arc::clone(&gate);
        let e = event_a.clone();
        thread::spawn(move || {
            g.wait();
            a.apply_event(&e, now)
        })
    };
    let right = {
        let a = Arc::clone(&authority_b);
        let g = Arc::clone(&gate);
        let e = event_b.clone();
        thread::spawn(move || {
            g.wait();
            a.apply_event(&e, now)
        })
    };
    gate.wait();
    left.join().unwrap().unwrap();
    right.join().unwrap().unwrap();
    let db = rusqlite::Connection::open(fixture._dir.db()).unwrap();
    let cursors: Vec<i64> = {
        let mut s=db.prepare("SELECT source_cursor FROM outbox WHERE source_id=?1 AND epoch=1 ORDER BY source_cursor").unwrap();
        s.query_map(rusqlite::params![source.0.as_slice()], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    assert_eq!(cursors, vec![1, 2]);
    assert_eq!(
        db.query_row(
            "SELECT next_cursor FROM source_delivery_cursors WHERE source_id=?1 AND epoch=1",
            rusqlite::params![source.0.as_slice()],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        3
    );

    authority_a.authorize_next_epoch(source, 1).unwrap();
    let epoch_two_a = {
        let mut e = event_a.clone();
        e.epoch = 2;
        e.event_id = EventId([0x83; 16]);
        e.sequence = 1;
        e.ipv4 = Ipv4Addr::new(192, 0, 2, 83);
        e
    };
    let epoch_two_b = {
        let mut e = event_b.clone();
        e.epoch = 2;
        e.event_id = EventId([0x84; 16]);
        e.sequence = 1;
        e.ipv4 = Ipv4Addr::new(192, 0, 2, 84);
        e
    };
    let gate = Arc::new(std::sync::Barrier::new(3));
    let left = {
        let a = Arc::clone(&authority_a);
        let g = Arc::clone(&gate);
        let e = epoch_two_a.clone();
        thread::spawn(move || {
            g.wait();
            a.apply_event(&e, now + 1)
        })
    };
    let right = {
        let a = Arc::clone(&authority_b);
        let g = Arc::clone(&gate);
        let e = epoch_two_b.clone();
        thread::spawn(move || {
            g.wait();
            a.apply_event(&e, now + 1)
        })
    };
    gate.wait();
    left.join().unwrap().unwrap();
    right.join().unwrap().unwrap();
    let cursors: Vec<i64> = {
        let mut s=db.prepare("SELECT source_cursor FROM outbox WHERE source_id=?1 AND epoch=2 ORDER BY source_cursor").unwrap();
        s.query_map(rusqlite::params![source.0.as_slice()], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    assert_eq!(cursors, vec![1, 2]);
    assert_eq!(
        db.query_row(
            "SELECT next_cursor FROM source_delivery_cursors WHERE source_id=?1 AND epoch=2",
            rusqlite::params![source.0.as_slice()],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        3
    );

    db.execute_batch("CREATE TRIGGER fail_cursor_test BEFORE INSERT ON outbox WHEN NEW.epoch=2 BEGIN SELECT RAISE(ABORT,'injected'); END;").unwrap();
    let mut failed = epoch_two_a;
    failed.event_id = EventId([0x85; 16]);
    failed.sequence = 2;
    failed.ipv4 = Ipv4Addr::new(192, 0, 2, 85);
    assert!(authority_a.apply_event(&failed, now + 2).is_err());
    assert_eq!(
        db.query_row(
            "SELECT next_cursor FROM source_delivery_cursors WHERE source_id=?1 AND epoch=2",
            rusqlite::params![source.0.as_slice()],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        3
    );
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM outbox WHERE event_id=?1",
            rusqlite::params![failed.event_id.0.as_slice()],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
