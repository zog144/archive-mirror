# #18 — original archive application publication recovery

**Source candidate, disabled by default; NOT native receipt acceptance.**
This adapter is the archive-mirror Regular counterpart to
[host-install PR #62](https://github.com/zog144/host-install/pull/62) at
`50ecf3fe20440cc0f46be9368796cc2f39d7a6aa` and the
[root-control PR #31 signer](https://github.com/zog144/root-control/pull/31)
at `363d0ce2f42c41589f8a42e2ee65902fa8527b7e`.

## Original scope and caller

`zog.archive_mirror.application_publication_recovery.verify_original_publication`
is a disabled-by-default, source-only adapter for host-install's
`verify_application(receipt, request, signed_delivery, guard)` callback.
The caller supplies the *independently approved* archive scope, original
canonical receipt filename and the **actual host-install selected guard**,
whose `app_directory_fd`, `app_lock_fd` and
`verify_app_member` are retained under the original app lock.
The callback explicitly checks that `app_lock_fd` is the *same original*
app-owned `original-application.lock` inode via `verify_app_member`.
An unrelated lock descriptor, even in the same directory, fails closed. A production caller must select this directory from
protected STATE/install provenance, not from input JSON or current paths.
No extra lock is taken here: reacquiring the original app lock could
deadlock or break root-control's reviewed owner → app → signer lock order.

The protected owner, not the application, must authenticate the **original
signed HTTPS envelopes and request**, independently approved receipt SHA256
and original owner ledger, current signed authority/role, process identity,
source digest, STATE backing, open file mount/inode ownership and nonresident
or resident status. The source adapter verifies the corresponding original
binding and application evidence; it does **not** take signature authenticity
or physical backing on faith merely because a dictionary has the right
fields. Native receipt promotion remains owned by host-install.

## Readback and exact interrupted publication recovery

The held directory contains the application-owned provider credential
members with the original `scope_id` stem:

- `<scope_id>.secret`: original 0600 private secret, checked against bytes
  of the original *already verified* signed delivery in constant time
- `<scope_id>.json`: canonical v2 installation metadata, original
  authorization/credential revisions, exact Host/STATE/registry/provider/
  collections/role and installed timestamp
- `<scope_id>.pending.json`: optional exact original pending delivery;
  foreign or incomplete pending markers are never adopted
- `<scope_id>.revoked.json`: durable signed-revocation tombstone;
  *presence* prevents installation receipt acceptance; separate
  `verify_revocation_tombstone` authenticates the selected current
  verified revocation under the held original lock without reading
  the secret
- original canonical receipt file `<scope_id>.<delivery_id>.receipt.json`,
  **atomically published by the actual FD writer** after its original secret
  and v2 metadata, but before pending cleanup, and matched to the
  host-install independently approved receipt SHA256, request and signed
  original delivery. The record is immutable for the original operation:
  chained renewals use a distinct receipt name and retain earlier receipts

Every present member is opened with `openat`/`O_NOFOLLOW` from the
selected directory; the original custody guard checks the real descriptor,
name, mount, UID/GID, mode and inode. Readback checks size, canonical
duplicate-free JSON, file identity before/after fsync and exact bytes.
Unrecognized scope-temporary successors, symlink/foreign members and
partial receipt/secret/metadata cannot be silently discarded or repaired.

`verify_original_publication(..., finalize_exact_pending=True)` may
remove **only the exact original pending marker** when the complete
original receipt, secret and metadata have *already* been independently
matched to the original delivery. The removal and parent directory sync
occur without releasing the original application lock, followed by
fresh full application readback. If cleanup was interrupted or the app
response was lost, retry is inspect-only and idempotent: no new file,
receipt, credential FD or credential revision is created.

Missing or conflicting original receipts, missing/incorrect secret or v2
record, different pending delivery, present revoked tombstone, changed
scope/current role or uncertain app directory and lock identity are HOLD.
There is deliberately **no** fallback to construct a new receipt
from the receiving owner's memory, synthesize installed metadata or
retransfer a second credential FD. An installation where the original application never published its receipt
must remain blocked: the new original-time writer does **not** operate
retroactively on historical records. The original receipt SHA256 and
verification-time approval must be pinned independently by the receiving
owner **during the original operation**, not inferred from current app files
after a lost reply.

The separate `verify_revocation_tombstone` reads only the original
tombstone under that lock, compares exact current verified authorization
binding and revision, and retains all credential and archive bytes,
catalogue, pins and reviewed source sets. It does not create a tombstone
or let the app verify its own signing authority.

## Original shared writer-lock identity

Archive-mirror now creates the stable app-owned
`<configured-root>/provider-credentials/original-application.lock`
(0600; single link) **at the first actual writer operation**, and both
`provider_credentials.install_verified_fd` and
`provider_credentials.apply_signed_revocation` hold
`original_application_lock()` on that exact inode for every mutation.
The legacy in-memory installer also uses this writer lock, but it does
*not* retroactively mint an original FD receipt. The old
`store.named_lock("provider-credential",scope_id)` is no longer used by
these credential writers. Every active credential scope in a given
application directory serializes on the same lock.

The installer must independently pin that original lock's actual
(device, inode), UID/GID, mount and selected STATE ancestry at original
installation; never infer it from the current pathname. The existing
host-install `StateLockCustody.hold()` retains its original app lock FD
but **as of host-install PR #62 `50ecf3fe` does not expose it** to the
archive callback. Host-install must supply `app_guard.app_lock_fd=lock`
and forward it through the owner journal's `guard.app_lock_fd`, without
reopening a pathname. The archive callback already refuses a missing or
foreign descriptor and uses `verify_app_member(app_lock_fd,
"original-application.lock")` for real mount/inode/ownership checking.
That host-install interface update and an independent combined fixture
are required before signing or terminal acceptance.

Source tests exercise actual separate-process **FD renewal** and
**signed tombstone** writers: both remain blocked while another process
holds the original file lock, then complete when it releases, without
overwriting the original receipt. A separate-process recovery readback
also uses the existing inode. Native proof still requires the original
pinned lock and all writers and custodian processes to run within the
reviewed lock order (owner → app → signer), and the signer must never
acquire the held app lock a second time.

Recovery rechecks the original pending inode immediately before removal,
in addition to original JSON, secret, metadata, receipt and repeated
guarded readback. It refuses an intervening inode substitution, including
replacement with identical contents. An interrupted fsync after removal is
resolved by **inspection only**; the original secret/metadata/receipt are
never rewritten.

## Installer integration and remaining holds

Host-install's `archive_terminal_recovery.recover()` already loads the
actual original receipt from the selected app FD, checks the independently
approved digest and wraps `verify_application` in the original owner/app
lock. To integrate the real adapter, its trusted caller supplies a wrapper
bound to the exact selected scope and original receipt name and calls
`verify_original_publication(..., enabled=True)`, enabling exact pending
finalization only for a verified complete original application publication.
Then host-install must acquire the fresh independent already-open-key
root-control signer observation and commit its exact original terminal
intent/owner ledger. The application callback result is secret-free and
sets `native_accepted=False`; it cannot by itself accept a receipt.

The source tests use an application-owned disposable directory, genuine
original-time sealed-FD installation/receipt publication, exact 0600
members and real flock on the actual writer lock. Tests exercise
successful readback, exact pending recovery, replay, partial/missing
publication, original binding substitutions, symlink/hardlink/mode and
unknown temporary denial, revocation, fsync failure and separate-process
readback. They are **not** evidence for selected native STATE,
actual cross-UID process/lock custody, durable attester key provenance,
receiver-side ledger, signer nonce/sequence, or reboot acceptance. Keep
archive-mirror Issue #2 open until Work has independently verified those
real native properties and host-install/root-control have reviewed this
application contract.

**Nothing in this source change starts a service, publishes a live receipt,
uses a real provider credential, or mutates retained archives.**


## Actual original-time receipt returned on the delivery socket (2026-12-04)

The real application receiver `provider_fd_adapter.receive_verified_fd` now returns
the original canonical receipt to host-install's existing
`OriginalPublicationChannel`. No test-supplied publication hook is used by
this application entrypoint. It validates the selected app identity, sealed
credential FD, current original owner handoff fence and kernel `SO_PEERCRED`.
It captures the original connected AF_UNIX `SOCK_SEQPACKET` socket inode and
provides a private callback to the actual archive-mirror sealed-FD writer.

While holding the existing original application lock, the writer first
fsyncs its secret and v2 installation metadata, then atomically writes,
fsyncs and rereads the immutable original
`<scope_id>.<delivery_uuid>.receipt.json`. **After durable publication and
before removing pending**, the callback verifies original request/delivery
identity, the receipt protocol and the same selected socket/peer; it emits
one canonical, bounded, secret-free frame whose fields are exactly
`schema` = `zog-archive-original-receipt-publication-v1` and `receipt` =
the full canonical original receipt. It uses a single `socket.send` without
SCM_RIGHTS, new socket or alternate channel. It never transmits secret bytes
or a callback-selected digest. Only the protected owner computes and retains
the SHA256 of the receipt it actually received.

Before publication, there is no frame or owner pin. After receipt publication
but before send, receipt + original pending survive without an owner pin.
If the frame was sent but pending cleanup was interrupted, the owner may
retain its original-time pin and inspect/reconcile the exact original app
publication without another FD. The original owner records a one-shot
dispatch fence before the only SCM_RIGHTS transfer and refuses creation of
another original channel or repeat dispatch from an installing owner phase.
The app never retries a failed/partial send.

A dedicated pinned source test at
`integration/tests/test_original_receipt_host_channel.py` uses host-install
`a83bd681846604467bda2e73379c50cf14209a97`, host-identify
`59dbc181f54c6ac29ee5eb1f83b6f322fb73c037`, a root-owned synthetic
receiving owner and a real nonroot UID/GID 993 application process. It tests
actual socket/SCM_RIGHTS exchange and original owner
`OriginalPublicationChannel.retain` across four boundaries: before receipt
publication, after receipt publication before frame, after frame before
pending cleanup, and normal completion. Its canonical ledger and protected
dispatch fence retain exactly one original request/delivery, and no retry
creates a second socket, message, original publication or credential FD.

This is **source interoperation**, not a native installed service, native
authority/STATE, independent signer memory, supervisor isolation or real
provider. Host-install must update its permanent combined original sender
test to call the actual application entrypoint instead of the old synthetic
publisher, then independently approve the resulting receipt-pin transport.
Historical receipts lacking original-time owner evidence stay on HOLD.
