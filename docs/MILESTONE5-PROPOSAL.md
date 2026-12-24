# DAuth Milestone 5 proposal: DHCP integration and authority distribution

**Status:** Approved architecture. Implementation is delivered in
phase-gated commits; this document remains the design reference.

**Baseline:** M4 commit `ec41ac0` on `main`; this proposal is isolated on
`milestone-5-dhcp-integration`.

## 1. Recommended architecture

Keep `dauth-authority` as the trusted state machine and SQLite owner. Add a
small Linux authority service around it with two deliberately separate
interfaces:

1. A local event-ingestion socket for an adapter running on the DHCP server
   host. It authenticates the local process using Linux Unix-domain socket
   peer credentials and a configured UID-to-event-source mapping.
2. An HTTPS pull API for hosts and enforcement consumers. Hosts authenticate
   with a fresh challenge signed by their already registered DAuth host key.
   Enforcement consumers use separately provisioned mutual-TLS identities and
   receive the global versioned update feed.

The adapter persists an event in its own small delivery spool before reporting
success to its DHCP hook. It retries the exact event until the authority
commits it or reports that exact event as a duplicate. The authority remains
the only source of binding state. The adapter spool stores delivery metadata
and unacknowledged event envelopes; it is not a mirror or reader of the DHCP
server's lease database.

This path avoids selecting a DHCP vendor before the project has a deployment
target. A provider-neutral adapter contract and an integration-test producer
are in the mandatory first implementation. A real server hook remains a
separate adapter, implemented only after the project chooses a DHCP server.

## 2. Component boundaries

| Component | Responsibility | Trust boundary |
|---|---|---|
| Existing `dauth-authority` | Validate transitions; issue credentials; persist binding state, tombstones, and outbox | Trusted authority process and database |
| Proposed `dauth-authority-service` | Open the UDS and HTTPS listeners; authenticate callers; map requests to authority APIs; emit structured operational logs | External callers terminate here |
| Proposed provider-neutral adapter client | Normalize hook data; assign stable event identity/order; durably spool and retry events | Trusted local DHCP integration process |
| Host update client | Prove possession of a registered host key; fetch only that host's state and revocations; persist version/cursor | Host private key remains on host |
| Enforcement consumer | Authenticate as an explicitly provisioned service identity; consume global outbox and reconcile | Receives all binding lifecycle updates |

Do not add transport dependencies to `dauth-credentials`, `dauth-protocol`, or
`dauth-network`. Preserve the 142-byte credential and M1/M2 wire formats. M3
continues to enforce local authorization timeouts; the new service does not
make packet-path decisions.

## 3. Proposed crates and modules

Mandatory:

- `crates/dauth-authority-service/`: Linux daemon, configuration, UDS event
  listener, HTTPS endpoints, request authorization, service lifecycle, and
  structured logs. The authority signing key is loaded only by the trusted
  authority process and is never put in a response or log.
- `crates/dauth-adapter/`: provider-neutral event envelope, bounded framing,
  durable local spool, retry/ack client, and a test adapter. It implements the
  existing `DhcpEventAdapter` contract without depending on DHCP server code.
- Add `distribution` and `ingest` modules to `dauth-authority` only for
  domain-level operations that cannot safely be composed from the existing
  public API. Transport and socket code stay in the service crate.

Optional after the DHCP server is selected:

- A server-specific package or repository for its hook. A Kea hook would be
  C++/Kea-version coupled and should not become a dependency of the Rust
  workspace. A script adapter could be a separate executable if its event
  semantics meet the ordering contract.

## 4. API and data flow

### 4.1 DHCP event ingestion

Use a versioned, length-bounded, canonical event envelope. It carries the M4
`DhcpEvent` fields plus the envelope version; it does not accept an authority
key, credential, or arbitrary `ClientId` enrollment request. The service maps
the authenticated UDS peer UID to one configured `EventSourceId` and rejects
envelopes claiming another source. Only a separately protected administrative
operation may authorize an epoch transition.

The adapter's spool transaction assigns and persists a random 128-bit event
ID, current epoch, and a strictly increasing per-IP sequence before sending.
It stores the exact encoded payload and retries that same payload after a
timeout or process restart. It removes an item only after the authority has
committed it or confirmed an exact duplicate. The authority's existing
`apply_event` remains the final validator and transaction boundary.

The adapter maps an external client identifier only to an existing DAuth
`ClientId` enrollment. Unknown identities fail closed. Host-key registration
remains an explicit, separately authorized onboarding path.

Sequence gaps are permitted by M4; rollback is not. A process restart resumes
the saved epoch and per-IP high-water state. Epoch changes require an operator
or authorized control-plane action after the old spool has drained or been
reconciled. A caller-provided epoch is never sufficient authorization. An old
event presented with its old epoch is rejected. A compromised adapter could
still relabel old data; the service cannot infer that from an unsigned DHCP
callback and does not claim protection against that compromise.

### 4.2 Credential and revocation distribution

Use client-initiated HTTPS over TLS 1.3 with server certificate validation
against a provisioned trust anchor. Host API requests include a short-lived,
single-use server nonce and a domain-separated signature from the host's
registered `HostKeypair`. The service verifies the proof against the key
already stored for that `ClientId`. The host key is never accepted or
registered from the request. Keep this application proof separate from the
existing M2 request/response protocol.

Expose two roles:

- **Host role:** fetch current binding/credential state and lifecycle updates
  for the authenticated `ClientId` only. Responses carry `(generation,
  state_version)`, an opaque cursor, and revocation scope for the exact old
  `(IPv4, MAC, lease ID, generation)` incarnation. Return a reconciliation
  snapshot after a lost cursor or detected gap.
- **Enforcement-consumer role:** use a separately provisioned mutual-TLS
  client identity. It may consume the global M4 outbox and full reconciliation
  snapshot, because enforcement needs network-wide state. It applies updates
  idempotently and persists its cursor only after applying each update.

M4's outbox is global and its tombstones do not currently store the original
`ClientId`. Add an additive SQLite migration and typed distribution projection
that records the audience on new credential and revocation updates. Backfill
legacy audiences from the historical issued credential associated with each
tombstone; if a row cannot be safely associated, keep it visible to the
authorized global enforcement feed and do not guess a host audience. This is
internal metadata; it does not alter credential encoding or existing M4 APIs.

For each authenticated host request, return at most the host's latest active
credential and its relevant tombstones, with state versions. Consumers reject
older versions and apply revocations only to the exact incarnation. The
global feed remains ordered by durable outbox cursor. Reconciliation returns a
consistent snapshot and cursor; consumers install the snapshot before
advancing to that cursor.

### 4.3 Initial trust provisioning

There is no trust-on-first-use. An administrator provisions the authority's
Ed25519 verifying key and the HTTPS server trust anchor through a trusted
configuration channel. Host public keys are enrolled through the existing
explicit registration path and mapped to stable `ClientId`s. Enforcement
consumer certificates and allowed roles are also provisioned out of band.
Replacing any trust anchor is an explicit administrative rotation with an
overlap plan; the service never auto-registers a key learned from DHCP or an
unauthenticated request.

## 5. DHCP integration options

| Option | Advantages | Risks and costs | Recommendation |
|---|---|---|---|
| Kea hook library | Native hook points expose committed leases, renewals, releases, expiry, and recovery; callback data can be translated without polling its lease database | C++ ABI/build compatibility and Kea-version support; synchronous hook work can affect DHCP processing; a compromised Kea process remains trusted | Best first concrete vendor adapter if Kea is selected. Keep it outside the core Rust crates. |
| dnsmasq `--dhcp-script` | Small executable boundary and easy deployment | Actions are `add`/`old`/`del`; queued changes can be coalesced, startup reports existing leases, and the script interface does not supply DAuth event IDs, epochs, sequences, or lease-incarnation IDs. A sidecar would need to infer missing transitions | Not sufficient as the first production-like adapter without an explicit reconciliation design and accepted semantic limits. |
| ISC dhcpd event statements | Commit, release, and expiry events are documented | ISC says it no longer maintains this software; shell event handling and durable delivery would be operator-owned | Do not target for the initial implementation. |
| Provider-neutral hook SDK + local UDS | No server dependency; strong OS identity boundary; retry, ordering, and spool behavior can be tested independently | Does not itself supply a vendor hook; deployment still needs a small integration that maps the server's callbacks | Recommended mandatory first step. Select one real server adapter as an explicit follow-up decision. |

Kea's documented hook points include committed lease batches, renewal,
release, expiration, and recovery. Its callouts can alter server processing,
so the first hook should observe committed lifecycle events and durably enqueue
them without making authority availability a prerequisite to DHCP's ACK. The
adapter must report backlog and fail visibly if its spool is unavailable.
Kea's hook compatibility and callback behavior should be checked against the
chosen release before implementation. [Kea hook documentation](https://kea.readthedocs.io/en/stable/arm/hooks.html)

The upstream dnsmasq manual describes `add`, `old`, and `del`, startup replay
of existing leases, and coalescing that may discard intermediate changes.
That makes event history less precise than M4's strict event stream.
[dnsmasq manual](https://github.com/imp/dnsmasq/blob/master/man/dnsmasq.8)

ISC's own manual describes commit, release, and expiry events, and its current
notice says ISC no longer maintains ISC DHCP.
[ISC DHCP manual and notice](https://kb.isc.org/docs/isc-dhcp-44-manual-pages-dhcpdleases)

## 6. Threat model

| Threat | Planned control | Limit |
|---|---|---|
| Forged remote event submissions | No public event endpoint; local UDS peer UID is allowlisted and bound to a configured source | A process running as the authorized adapter UID, or a compromised DHCP server, can forge source events |
| Duplicate/replayed event | Durable spool preserves event ID and exact bytes; M4 exact duplicate is a no-op, changed-content reuse fails | Retained event records and spool need operational storage monitoring |
| Out-of-order or delayed event | M4 epoch/sequence high-water checks remain authoritative; new epochs require explicit authorization after queue drain | Relabeling by a compromised adapter is not detectable from event contents alone |
| Event loss or authority restart | Adapter spool persists until DB commit acknowledgement; SQLite outbox commits with binding transition | If the adapter's storage is lost before delivery, the authority cannot reconstruct missed events by reading the DHCP lease table; alert and operator reconciliation are required |
| Distribution replay or rollback | TLS plus host challenge nonce; cursor and `(generation, state_version)` monotonic checks; exact-incarnation revocations | A consumer that discards its cursor and fails to reconcile can miss updates; consumers must treat reconciliation as required recovery |
| Suppressed revocation | Consumers reconcile tombstones; M3 local authorization has expiry; hosts re-fetch before renewal | Revocation is delayed during disconnection and credentials remain cryptographically valid until expiry |
| Unauthorized credential fetch | Host must prove possession of an enrolled host key; request identity and audience are checked | A compromised host can access its own credentials; the authority cannot protect a host after its private key is compromised |
| Adapter/service compromise | Separate UIDs, socket permissions, narrowly scoped service roles, bounded inputs, structured audit events | A compromised authorized adapter can invent DHCP events; a compromised authority can issue credentials. M5 does not remove either trust assumption |
| Initial trust substitution | Provision authority verifying key and TLS trust anchor out of band; no TOFU or automatic enrollment | Secure provisioning and rotation remain deployment responsibilities |

TLS protects transport confidentiality and integrity but does not by itself
define application authorization. Keep role checks and host proof explicit.
TLS 1.3 leaves application certificate identity and authorization decisions to
the application protocol. [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446)
Linux `SO_PEERCRED` exposes the connected peer's process credentials and is a
useful local authorization input, but it authenticates a UID/process identity,
not the correctness of that process's DHCP claims.
[Linux `unix(7)`](https://www.man7.org/linux/man-pages/man7/unix.7.html)

## 7. Failure behavior

- If authority storage or signing fails, do not issue or renew credentials.
- If the authority is unavailable, the adapter retains and retries durable
  events; hosts and enforcement consumers retain their last accepted state
  only until existing credential or enforcement expiry. There is no fallback
  that extends trust.
- If the adapter spool is full, unwritable, corrupt, or cannot preserve exact
  event bytes, report a hard error and alarm. Do not acknowledge the event to
  the source as delivered. Since a DHCP server may already have sent its ACK,
  the result can be temporary lack of DAuth authorization; fail closed.
- If an authenticated distribution consumer presents an old cursor, return a
  reconciliation-required response. It must install the authenticated
  snapshot and then resume from the snapshot cursor.
- If a consumer is disconnected, revocation is not instantaneous. Continue to
  enforce existing M3 expiries and require reconciliation on reconnect.
- Logs use event IDs, source IDs, cursor/version, caller role, and outcome;
  never log host private keys, authority seed bytes, bearer secrets, or full
  credential payloads.

## 8. Testing strategy

Mandatory tests:

- UDS accepts only configured UIDs/source mappings and rejects malformed,
  oversized, wrong-version, and cross-source envelopes.
- The adapter spool survives restart; exact retries are acknowledged once;
  same event ID with changed bytes is rejected; sequence continues across
  restart; explicit epoch transition is blocked while old events remain.
- Inject service/process failure before apply, after SQLite commit but before
  ACK, and during response delivery. Verify retries do not duplicate state and
  the outbox remains recoverable.
- Host challenge authentication rejects unknown client IDs, unregistered or
  wrong host keys, expired/replayed nonces, malformed signatures, and role
  confusion. No request can register a key.
- Host distribution only returns its own current credential and relevant
  tombstones. Enforcement consumer receives globally ordered updates.
- Version rollback, duplicate cursor delivery, cursor gaps, missed revocations,
  reconnection reconciliation, and reassignment tombstones are tested.
- Migration from M4 schema 1 preserves bindings, event watermarks, outbox,
  and tombstones and handles unresolvable historical audience data safely.
- TLS rejects untrusted server identity, unauthorized clients, and incorrect
  roles. No plaintext remote listener is enabled by default.
- Linux integration tests use a temporary UDS and local TLS test CA; no
  production credentials or live DHCP server are required. Keep M1-M4 tests
  and the privileged M3 lab unchanged and required in CI.

## 9. Dependencies and deployment requirements

The authority service is Linux-only for the initial UDS and peer-credential
implementation. Run it under a dedicated service UID with a protected runtime
directory and restrictive socket permissions. The DHCP adapter runs under an
explicitly allowlisted UID. Host/enforcement HTTPS listeners should bind only
to configured management interfaces, require TLS, and expose no anonymous
update endpoint. Systemd service units should use least privilege and restart
policy; the exact packaging is deferred.

Implementation is expected to need an async runtime and HTTPS/TLS stack in the
service crate, plus serde-based bounded wire encoding and a SQLite-backed
adapter spool. Exact crates and versions should be selected after checking
current maintained rustls/HTTP options and the project's minimum Rust version.
Do not add the network stack to existing credential or protocol crates.

## 10. Mandatory scope, optional enhancements, and deferrals

Mandatory for the proposed M5 implementation:

- Provider-neutral authenticated local event ingestion and a durable adapter
  spool using M4 event semantics.
- Authenticated HTTPS pull distribution for enrolled hosts and provisioned
  enforcement consumers.
- Versioned host projection, global enforcement feed, and reconciliation.
- Additive schema migration for update audience metadata, with fail-safe
  historical backfill behavior.
- Failure, replay, authorization, migration, and Linux transport tests.
- Documentation for trust provisioning, operations, retries, expiry, and
  non-instant revocation.

Optional enhancements after review:

- A concrete Kea hook, once Kea release and deployment topology are selected.
- Streaming/long-poll delivery after bounded cursor polling is correct.
- Metrics export and packaging templates after operational ownership is known.

Explicitly deferred:

- DHCP server lease-database reads or synchronization as a source of truth.
- Vendor-specific integration before the target server is selected.
- IPv6, VLAN, new packet-path behavior, DHCP server control-plane writes, or
  automatic host-key enrollment.
- Cross-authority replication, HA consensus, production deployment, and
  instantaneous revocation guarantees.

## 11. Decisions requested before implementation

1. Approve the provider-neutral UDS event bridge and HTTPS pull model, or
   select a different transport/authentication boundary.
2. Confirm that an initial M5 release may ship the generic adapter SDK/test
   producer while deferring a concrete DHCP server hook; if not, name the
   DHCP server and supported version.
3. Approve application-signed host challenge authentication with a separately
   provisioned TLS server trust anchor, and mTLS for enforcement consumers.
4. Approve the additive audience-metadata migration and its fail-safe handling
   of any legacy tombstone that cannot be associated with a registered client.
5. Confirm Linux-only scope for the first service implementation.

No implementation work should begin until these architecture decisions are
reviewed.
