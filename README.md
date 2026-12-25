# DAuth credential foundation

Milestone 1 implements host key generation and DAuth-signed binding credentials. It does not implement DHCP integration, ARP handling, revocation, or network enforcement.

## Version 1 encoding

Credentials have exactly 142 bytes. Integers are unsigned, big-endian values.

| Offset | Width | Field |
|---:|---:|---|
| 0 | 2 | Protocol version (`1`) |
| 2 | 2 | Signature algorithm (`1` = Ed25519) |
| 4 | 4 | IPv4 address |
| 8 | 6 | MAC address |
| 14 | 32 | Host Ed25519 public key |
| 46 | 8 | Binding generation |
| 54 | 16 | Opaque DHCP lease ID |
| 70 | 8 | Expiry, Unix seconds |
| 78 | 64 | DAuth signature |

The signature input is `DAUTH\0CREDENTIAL\0SIGNATURE\0V1\0` followed by bytes 0–77. This includes every credential field except the signature itself. The v1 parser rejects any other total length, protocol version, or signature algorithm.

A future format must retain a version discriminator at the beginning and define its own exact canonical layout and signature context. Each parser accepts only the exact length for its version; it never guesses optional fields or ignores trailing bytes.

## Trust and key roles

`AuthorityKeypair` is for DAuth issuance. Distribute only its public key to verifiers using a trusted configuration mechanism. `TrustPolicy` takes explicit trusted authority keys, allowed algorithms, and allowed versions. Its fallible constructor rejects an empty key set, invalid or weak Ed25519 public keys, and duplicates before verification begins. Verification tries only these configured keys and never obtains trust from credential contents. Algorithm or key changes require an administrative trust configuration update.

`HostKeypair` is for the host. Only its public key is put in a credential. Credential parsing and verification reject invalid or weak Ed25519 public-key encodings, even if the authority signature itself is valid. The host private key is not exposed by this API and is not serialized. DAuth's signature authenticates the binding; it does not prove host possession, which belongs to a later challenge-response milestone.

Expiry verification receives an explicit Unix timestamp and rejects when `now >= expiry`.


## Milestone 2 host authentication

The `dauth-protocol` workspace crate implements a nonce-based proof of host-key possession. Authentication protocol version 1 is independent of the Milestone 1 credential version. Integers are unsigned big-endian values.

A request is exactly 48 bytes: version (2), requester IPv4 (4), requester MAC (6), target IPv4 (4), and a cryptographically random nonce (32). The outstanding-request store generates and records nonces with the OS RNG; caller-supplied timestamps are used for deterministic expiration checks.

A response is exactly 286 bytes: version (2), Ed25519 algorithm ID (2), responder IPv4 (4), responder MAC (6), requester IPv4 (4), requester MAC (6), nonce (32), binding generation (8), lease ID (16), host signature (64), and the 142-byte DAuth credential. The response signature input is:

```text
DAUTH\0HOST-AUTH\0REQUEST\0V1\0
|| canonical 48-byte request
|| DAUTH\0HOST-AUTH\0RESPONSE\0V1\0
|| response bytes 0–79
|| canonical 142-byte DAuth credential
```

This binds the host signature to the original request, response fields, and exact credential. Verification checks the DAuth credential and binding before validating the host signature. Only after all checks succeed does the store atomically consume the nonce. Failed attempts leave it outstanding; concurrent duplicate successes are prevented by the store mutex. The crate returns a `VerifiedResponse` and does not modify operating-system ARP state.

## Milestone 3 Linux Ethernet integration

The `dauth-network` workspace crate implements untagged Ethernet II transport,
Linux `AF_PACKET` I/O, rtnetlink interface/neighbor operations, and an
interface-scoped nftables policy. The experimental/local-use EtherType defaults
to `0x88B5`; configuration accepts only `0x88B5` or `0x88B6`. These values are
for isolated testing and are not registered production protocol identifiers.
VLAN (`0x8100`) and QinQ (`0x88A8`) frames are rejected explicitly.

`ProtectedInterface::activate` is the entry point for protected operation. It
takes the selected interface down, installs and verifies an nftables `netdev`
table for that interface, brings the interface up, then opens a raw socket.
Failure returns an error and never returns a protected handle; activation
restores the interface's previous up/down state.
No whole ruleset or neighbor table is flushed. The per-interface nft table
blocks ordinary ARP and VLAN ingress/egress, permits the configured DAuth
EtherType, and denies IPv4 egress unless the exact destination IP and Ethernet
MAC pair is in DAuth's timed authorization set. Ingress IPv4 is permitted;
ingress packets do not use the local neighbor table. The set starts empty, so
stale or poisoned neighbor rows cannot pass outbound enforcement. If an
authorized IP's neighbor row later changes to a different MAC, egress is still
blocked. Existing rows are left in place; a response is installed only after
Milestone 2 verifies and consumes its outstanding nonce. The neighbor update
is completed before the matching IP/MAC pair is authorized in nftables.

Use `send_request`, receive with a finite timeout, then pass each candidate
frame to `accept_response`. A timeout does not fall back to ARP. A responder
uses `receive` and `respond_to_frame`; requests are checked against the
responder's local credential and interface before answering. The request's
claimed requester IP/MAC are not treated as authenticated identity. Expired
bindings are removed from the nft authorization set; the neighbor row is
deliberately retained so DAuth never races another process while deleting an
entry that may have changed. Since Milestone 2's caller time is whole Unix
seconds, DAuth subtracts one second when setting the relative nft timeout. This
may revoke early by less than one second and does not extend credential expiry.
nft's set timeout expires authorization even if the daemon is killed.

The nftables `netdev` egress hook requires Linux 5.16 or newer, plus a
compatible nftables installation. Raw packet I/O and interface/firewall changes
require `CAP_NET_RAW` and `CAP_NET_ADMIN` (or equivalent root privileges).
Enforcement is attached only to the chosen interface. This prototype covers
IPv4 and ordinary ARP only; it does not provide IPv6 or VLAN protection, secure
source-address admission, routing-path protection, or a general guarantee
against every MITM. Installing a neighbor entry alone does not prove application
traffic is protected.

## Linux namespace validation

The lab uses a bridge named `d3br0` and namespaces `dauth-m3-a`, `dauth-m3-b`,
and `dauth-m3-c`, with addresses `10.77.0.2`, `.3`, and `.4`. Setup refuses
name collisions and records only created resources in
`/run/dauth-m3-lab.state`. Cleanup consults that file and removes only the lab
namespaces, veths, and bridge. No host primary interface, route, neighbor table,
or host nftables ruleset is changed. The nftables tests run inside the three
network namespaces.

On Linux 5.16+ with nftables, `iproute2`, Python 3, Rust/Cargo, root or the
required network capabilities, run:

```sh
sudo scripts/lab/setup.sh
sudo scripts/lab/run_success.sh
sudo scripts/lab/run_attacks.sh
sudo scripts/lab/run_lifecycle.sh
sudo scripts/lab/cleanup.sh
```

`run_success.sh` launches the responder in A and runs the ignored integration
test in B. B starts with a permanent, incorrect `.2 -> C-MAC` neighbor row. The
test activates nft enforcement, attempts a UDP probe before authentication,
sends the nonce request, verifies the response, consumes the nonce, replaces
the neighbor with A's authenticated MAC, authorizes that exact pair, and sends
a second UDP probe. The script asserts the pre-auth packet did not reach C, the
post-auth packet reached A, and the neighbor row now matches A.

`run_attacks.sh` first runs the requester with no live responder and injects a
malformed DAuth response. It checks that the response is rejected, the
pre-existing poisoned row is not restored, and no nft authorization is created.
It then restarts A, completes a valid resolution, sends malformed and
unrelated-target requests from C, injects an ordinary forged ARP reply, and
finally simulates a later wrong-MAC neighbor row. It asserts that ARP did not
replace the authenticated row and the wrong-MAC UDP packet did not reach C.

`run_lifecycle.sh` uses a short credential lifetime to verify that nft removes
the authorization while the neighbor row remains and traffic stops. It runs a
fresh authentication, tests graceful shutdown (policy retained, link down),
forced termination (policy retained, authenticated B traffic continues, and a
forged ARP update is blocked), and a failing `nft` executable (activation fails,
prior link state is restored, and the namespace ruleset is unchanged). The
script prints manual recovery guidance to restart the daemon, verify its owned
table, and clear its authorization set; it does not perform that recovery.
`cleanup.sh` removes the isolated namespaces and their namespace-local
firewall state.

## Milestone 4 authority control plane

`dauth-authority` is a library crate for authoritative binding lifecycle state.
It consumes typed `DhcpEvent` values through the `DhcpEventAdapter` boundary;
there is no DHCP-server-specific integration. `register_host_key` is a
separate explicit onboarding operation. DHCP events identify a client but
cannot register or replace its host public key, and host private keys never
enter the authority.

### Event ordering and transitions

Every event carries a stable source ID, source epoch, per-IP sequence, stable
event ID, client ID, lease ID, IP, MAC, and lifecycle kind. Sequence numbers
are strictly increasing for each `(source ID, epoch, IPv4)` stream; gaps are
allowed. Exact retries preserve the full event and event ID. The authority
stores accepted event payloads, so an identical retry is a no-op even after a
process restart, while reuse of an event ID with different contents is
rejected. A sequence at or below the persisted per-IP high-water mark is stale.

An adapter restart cannot reset sequence numbers inside the current epoch.
An operator or other trusted control path must call `authorize_next_epoch`
with the expected current epoch; only the next integer epoch is accepted. The
transition is a privileged control-plane action: the embedding service must
authorize it only after draining or reconciling the prior queue. The library
rejects every unprocessed event carrying an old epoch after transition, but it
cannot detect a faulty or compromised adapter that relabels an old queued
event with the new epoch. Event IDs and their complete payloads are persisted
for idempotency across retries and restarts. Sequence gaps are accepted;
sequence rollback is rejected using a durable per-IP high-water mark. The
library persists and enforces these rules independently of delivery order.

`Ack` creates a new lease incarnation. `Renewal` requires the active lease,
client, IP and MAC to match and requires a later expiry. `Release` and
`Expiration` must match the current lease. A delayed release for an older lease
cannot revoke a newer lease. An early expiration event is rejected. A new
assignment or changed lease identity increments the per-IP binding generation;
a renewal keeps that generation and advances the separate state version.
Every accepted state transition is applied under a SQLite immediate
transaction, including the binding, versions, credential or revocation, and
durable outbox entries. An in-process mutex serializes calls through one
authority instance, while SQLite serializes writers across processes.

### Persistence and expiration

SQLite stores registered host public keys, current per-IP state, per-source
epoch and per-IP sequence watermarks, exact processed event payloads, durable
revocation tombstones, and an append-only update outbox. The database and
authority signing key are separate owner-only files with mode `0600`. The
signing key is not stored in SQLite or returned through a byte-export API.
`Authority::initialize` is explicit provisioning; `Authority::open` only loads
the existing key and checks its public key against the persisted authority
identity. Missing, malformed, insecure, or mismatched key files fail closed;
recovery never generates a replacement signing key.

The authority expires bindings independently of DHCP expiration events.
`open` processes due leases during recovery, and the embedding service must
schedule `process_expirations` as a periodic timer. The process must continue
this schedule while running; an expired binding is excluded from all active
read APIs even if the timer is late. `active_binding`,
`updates_since`, and `reconcile` enforce expiry before returning state.
Expiration writes a durable
revocation tombstone and outbox update. Reconciliation returns only unexpired
active bindings plus retained tombstones, so missed revocation notifications
can be recovered.

### Distribution and failure behavior

`updates_since` provides cursor-based durable delivery of issued or renewed
credentials and revocations. `reconcile` provides a full current snapshot and
the durable tombstone set. Tombstones are retained indefinitely in this
prototype; an operator must not prune them until every consumer has completed
a compatible reconciliation. Consumers compare `(generation, state_version)` for
credential/current-state updates. Revocations apply to the exact `(IPv4, MAC,
lease ID, generation)` incarnation and must not revoke a newer generation.
Consumers persist their outbox cursor after successfully applying each update.
Delivery is not assumed to be immediate or reliable.

Revocation is not instantaneous. Existing 142-byte credentials remain
cryptographically valid until their embedded expiry, while M3 enforcement
expires its local authorization on the corresponding lease timeout. New
credentials and renewals require an available authority; there is no fallback
that extends trust when the authority or database is unavailable. Event,
storage, key, and epoch errors are returned rather than silently accepted.

Current limitations: this is a library, not a running authority daemon; no
DHCP server adapter, RPC transport, host update agent, or automatic enforcement
distribution is included. One source is provisioned per authority instance,
and its epoch transition is an administrative operation that callers must
protect. Tombstones and outbox entries are retained without compaction, so
storage grows over time. Timestamps use caller-provided Unix seconds, and
SQLite integer counters are limited to signed 64-bit values. The service is a
prototype and has not been prepared for production deployment.

## Milestone 5 Phase A and B: local ingestion and provider contract

The `dauth-adapter` crate now provides a durable SQLite event spool and a
Linux Unix-domain socket ingestion boundary. The spool persists its configured
source and epoch, assigns random event IDs and strictly increasing per-IP
sequences, and retains the exact event bytes until the authority confirms a
commit or exact duplicate. It uses SQLite WAL with `synchronous=FULL`; the
spool file is owner-only, and creation syncs its parent directory.

The UDS server maps Linux `SO_PEERCRED` UIDs to configured event sources,
rejects mismatched sources, bounds each versioned frame, and applies events
through `dauth-authority`. Socket paths must be new and live in an appropriately
protected directory; the default socket mode is `0600`, with an optional
configured group mode. The client also checks the server UID. Accepted and
duplicate replies acknowledge the spool item. Transient authority storage
failures ask the adapter to retry. Permanent rejections remain in the spool
for operator handling and are not acknowledged.

Provider integrations submit `ProviderEvent` values with a stable 16-byte
provider event ID and authoritative per-IP sequence. The spool maps that ID
directly to the DAuth event ID and persists the mapping and exact payload in
the same transaction as the per-IP watermark and pending queue row. The
configured source ID and authorized epoch are taken from spool metadata, never
from provider payload fields. Sequence gaps are accepted; rollback and reuse
of an ID with different data are rejected. Exact retries return the original
event, including after restart. Different provider IDs remain distinct even
when their DHCP facts are identical.

The authority scopes event identity by `(source, epoch, event ID)`, so separate
providers must be provisioned with distinct source IDs. Each spool is bound to
one such source namespace. A provider that cannot supply stable IDs and
per-IP ordering metadata is unsupported and must fail closed; this adapter
does not synthesize order from arrival time. The adapter owns provider mapping,
the spool owns durable retries, and the authority independently enforces
epoch authorization, idempotency, and stale-event rejection.

No concrete DHCP-server hook, distribution API, host challenge endpoint, or
enforcement-consumer TLS is included. Linux UDS tests are in the Ubuntu 24.04
workflow; portable spool/codec and existing workspace tests also run locally.

## Validation status

### Continuous integration

`.github/workflows/dauth-m3-linux.yml` runs on GitHub-hosted Ubuntu 24.04 for
pushes, pull requests, and manual dispatch. It installs Rust stable with
rustfmt/Clippy and the `nftables`, `iproute2`, and Python packages; runs
formatting, workspace tests, explicit authority lifecycle and adapter UDS
tests, Clippy, and a full workspace build; then executes setup, success,
attack, lifecycle, and cleanup scripts with elevated privileges inside the
disposable runner VM.
Namespace nftables, links, neighbors, and per-script daemon logs are uploaded
as `dauth-m3-linux-diagnostics`, including on failure. The workflow runs the
privileged tests directly; it does not convert unavailable capabilities into a
skip or a pass.

The M4 baseline's successful Ubuntu 24.04 validation run is
[51544795269](https://github.com/grewalrehmat/dauth/actions/runs/51544795269).
It ran workspace, authority, build, and Clippy checks along with the namespace
topology, authenticated resolution and poisoned-neighbor test, forged traffic
and ARP attack suite, expiry and lifecycle suite, and uploaded
`dauth-m3-linux-diagnostics`. The M5 Phase A Linux tests run on the first push
of that phase's checkpoint. If GitHub-hosted Ubuntu reports `Operation not
permitted` for
namespace or nft operations, use a dedicated Linux self-hosted runner with
root/CAP_NET_ADMIN/CAP_NET_RAW and Linux 5.16+, and change `runs-on` to labels
owned by that runner. Do not rerun the lab on the host uplink.

GitHub documents standard `ubuntu-24.04` runners as fresh Linux VMs with
passwordless `sudo`; `ubuntu-slim` is the separate unprivileged container runner
and is not selected here. The docs do not promise network-namespace capability
for this particular lab, so the workflow treats a runtime permission failure
as a failed CI job instead of assuming the VM supports it. See the [GitHub
runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).

Implemented in code and scripts: exact IP/MAC nft authorization, DAuth request
and response workflow, isolated lab setup/cleanup, pre-existing-poisoned-row
packet test, malformed response/ARP/wrong-MAC attack checks, expiry, shutdown,
crash, and nft failure scenarios. The privileged network integration test also
mutates a response frame received on the Ethernet interface to check invalid
authority and host signatures, unknown nonce, mismatched binding, and replay
rejection at the network acceptance boundary. These checks reuse the real
received frame and do not send each altered variant as a separate frame from
Attacker C; the attack harness still lacks externally injected cryptographic
forgeries.

Portable workspace tests and Linux-target compilation can be run on macOS. The
privileged namespace scripts must be run on Linux to verify actual nft syntax,
kernel packet paths, and end-to-end execution. Their output must be collected
from that Linux run; no Linux packet behavior is inferred from compilation.
The attack harness covers malformed DAuth response encoding rather than every
possible invalid-signature or replay response from an external Ethernet peer;
the network integration test checks those cases at the acceptance boundary,
while Milestone 2 protocol tests cover their protocol behavior. This project is
a lab prototype, not a production-ready ARP replacement or a guarantee against
every MITM.

### Phase C1.5 incremental update payload

Distribution signatures use the exact domain prefix `DAUTH-DISTRIBUTION-V1\0`
followed by the canonical envelope bytes excluding the 64-byte signature.
The signed bytes cover the magic, protocol version, message type, stable
caller-provisioned Authority ID, Key ID, source, epoch, cursor, payload length,
and payload. The Authority ID is persisted independently; the Key ID is
SHA-256 of the configured Ed25519 public key. Verification uses only locally
configured authority IDs and public keys.

The distribution envelope's opaque payload can carry a version 1 incremental
update. The payload uses big-endian integers and the following deterministic
layout:

| Field | Width | Values |
| --- | ---: | --- |
| Payload version | 1 | `1` |
| Record kind | 1 | issued credential `1`, renewed credential `2`, revocation `3` |
| Source ID | 16 | Exact source from the outbox projection |
| Epoch | 8 | Big-endian, nonzero |
| Source-local cursor | 8 | Big-endian, nonzero |
| IPv4 | 4 | Network byte order |
| Binding generation | 8 | Big-endian, nonzero |
| State version | 8 | Big-endian, nonzero |
| Origin | 1 | provider event `1`, authority generated `2` |
| Event ID presence | 1 | `0` absent, `1` followed by 16-byte ID |
| Lease ID | 16 | Exact lease identity |
| Record body | variable | Credential body or revocation fields below |

Credential records carry a two-byte big-endian length that must equal 142,
followed by the unchanged M1 credential bytes. Decoding checks the credential
with the caller's explicit `TrustPolicy`, including its signature and binding
fields. Revocation records carry a six-byte MAC, a one-byte reason (`Released`
`1`, `Expired` `2`, `Reassigned` `3`), and an eight-byte big-endian revocation
time.

The codec takes the C1.4 `DistributionUpdate` outbox projection, whose source,
epoch, source-local cursor, origin, and optional event ID are available for
these incremental records. It preserves those values. It does not take the
reconciliation `DistributionActiveBinding` projection: that projection has
only source and epoch, so it has no event ID or source-local cursor to encode.
Provider-event records require an event ID; authority-generated records
require it to be absent. Decoding rejects unknown discriminants, noncanonical
presence flags, invalid lengths, trailing bytes, invalid credential signatures,
and any source/epoch/cursor disagreement with the signed envelope.

The incremental payload codec does not implement durable snapshots, HTTP/TLS or
mTLS, consumer enrollment, host challenges, or immediate revocation delivery.

### Phase C1.5 reconciliation page payload

One version 1 reconciliation page is encoded as this fixed header followed by
the declared active records and then the declared revocation records. All
integers use big-endian byte order:

| Header field | Width |
| --- | ---: |
| Payload version (`1`) | 1 byte |
| Snapshot ID | 16 bytes, nonzero |
| Snapshot generation time | 8 bytes, nonzero |
| Snapshot source-local cursor | 8 bytes; zero is valid for an empty stream |
| Page index | 4 bytes, zero-based |
| Page count | 4 bytes, nonzero |
| Final-page flag | 1 byte (`0` or `1`) |
| Active record count | 2 bytes |
| Revocation record count | 2 bytes |

The final-page flag must be set exactly when `page_index == page_count - 1`.
The combined record count is limited to 1,024. The encoded payload also stays
within the envelope's 1 MiB payload limit. Empty pages are valid, including a
single empty page with snapshot cursor zero.

Each active record starts with type `1`, then source ID (16), epoch (`u64`),
IPv4 (4), client ID (16), MAC (6), generation (`u64`), state version (`u64`),
lease ID (16), expiry (`u64`), credential length (`u16`, exactly 142), and the
unchanged credential bytes. Active records have no originating cursor, event
ID, or origin field because `DistributionActiveBinding` does not provide them.
Their source and epoch must match the envelope. Credentials are parsed and
verified against explicit credential trust, and their IP, MAC, generation,
lease ID, and expiry must match the record.

Each revocation record starts with type `2`, then source ID (16), epoch (`u64`),
source-local cursor (`u64`), origin (`1` provider event, `2` authority
generated), event-ID flag (`0` absent, `1` followed by 16 bytes), IPv4 (4), MAC
(6), generation (`u64`), state version (`u64`), lease ID (16), revoked time
(`u64`), and reason (`1` released, `2` expired, `3` reassigned). Provider
events require a nonzero event ID; authority-generated records require no
event ID. Revocation cursors must not exceed the snapshot cursor.

The envelope supplies the page source and epoch, and the codec checks every
record against them. Active records are sorted by `(source, epoch, IPv4,
generation, lease ID)`. Revocations are sorted by `(source, epoch,
source-local cursor, IPv4, generation, lease ID)`. Encoding sorts input
collections; decoding requires strictly increasing keys and rejects duplicate
or conflicting binding identities, including an active and revoked version of
the same binding incarnation in one page. A valid page does not establish that
all pages of a snapshot were received or that the snapshot is complete.

This codec does not provide durable snapshot storage, a pagination service,
HTTP/HTTPS delivery, consumer enrollment, mTLS, host challenges, immediate
revocation, or automatic key rotation.
