# Work handoff — selected archive-provider application FD reception

**Source selection:** archive-mirror [PR #3](https://github.com/zog144/archive-mirror/pull/3),
the `provider_fd_adapter.receive_verified_fd` contract and
`provider_credentials.install_verified_fd` app-private installer. PR #4's
different admission JSON and `provider_credential_fd` API are **not** part
of the selected protocol. Record the exact merged `unstable` commit in
[archive-mirror issue #2](https://github.com/zog144/archive-mirror/issues/2)
before the native test.

**Cross-owner source inputs:** host-install [PR #23](https://github.com/zog144/host-install/pull/23)
(`zog-archive-provider-fd-handoff-v1`, `SO_PEERCRED`, sealed
`SCM_RIGHTS` and signed native acknowledgements); root-control
[PR #31](https://github.com/zog144/root-control/pull/31) (protected
identity/runtime handoff); the selected archive-mirror source and exact
host-identify canonical policy pin. The two other PRs remain draft
source contracts until their owners independently accept and install
their native counterparts.

## Work scope: disposable native acceptance, synthetic credential only

1. **Preflight**: verify exact checked-out source digests and installed
   Python imports, protected source/Host fingerprint, installation and
   nonresident or resident STATE provenance, app-owned 0700 persistent
   storage, separate nonroot application UID/GID, and the protected root
   sender unit. Independently bind socket inode, peer PID/UID/GID with
   kernel `SO_PEERCRED`, process starttime, cgroup, boot ID, InvocationID,
   source digest, original owner ledger and selected current mirror-role
   revision. Do not derive these from the received JSON frame.
2. **Delivery**: under the original receiving owner's fsynced
   `installing` fence, verify the archive-only purpose
   `archive-mirror-upstream-fetch`, one current signed approval/Host
   request and one signed delivery. Send exactly one sealed anonymous
   memfd via `AF_UNIX SOCK_SEQPACKET`/`SCM_RIGHTS`. Confirm the app
   actually receives/installs the bytes under **its own** identity,
   and returns only `installed-unattested`. Independently compare
   installed bytes with the original signed delivery using the protected
   native attester; verify its Ed25519 signature, fresh nonce, original
   Host/STATE/boot/source/request/delivery and increasing sequence
   before recording a terminal installation receipt.
3. **Lost reply and restart**: lose the app response **after** its
   private atomic commit; the receiving owner remains `installing`.
   Reconcile the same operation using read-only app inspection and a
   fresh independent installed-byte witness. Reject any second FD,
   duplicate request, resumed `deliver` or fabricated receipt. Repeat
   after application restart and, where the disposable Host supports
   it, reboot with persistent STATE retained.
4. **Revocation**: first durably accept the current *signed* archive
   revocation into the common receiving-owner deny ledger. Then call
   the app-owned `apply_signed_revocation` through the separately
   authenticated native path, **without a credential FD**. Verify its
   private tombstone, `open_for` denial, signed revocation observation
   with fresh nonce/monotonic highwater and idempotent lost-reply
   reconciliation. Check denial after restart/reboot and ensure
   retained archive objects, pins, catalogue and source-set membership
   are unchanged.
5. **Negative cases**: wrong selected app UID/GID or source, wrong
   kernel sender PID/starttime/cgroup/socket, swapped Host fingerprint
   or installation/STATE/registry, old mirror lease, wrong purpose or
   collection, expired/superseded/revoked approval, wrong credential or
   authority revision, unsealed/named/multiple FDs, truncated or
   noncanonical frame, SOCK_STREAM, stale or foreign attester key,
   nonce/sequence replay and interrupted pending installation. Preserve
   the original protected records on every uncertain case.

**Prohibited shortcuts:** do not call the original in-process
`host_install.archive_provider_handoff` as native IPC; do not infer
native installation from `inspect` or a boolean witness; do not
retransfer after lost ACK. Enable FD-only source behavior only within
the disposable selected application. Do not use real provider secrets,
issuer signing keys, station credentials or host-discover enrollment
keys. No live application, registrar, DNS, nginx, archive store or
production STATE mutation in this handoff.

**Return evidence**: source and unit SHA pins, checked identity/uid
and STATE receipt, kernel peer and FD proof, original protected
request/delivery IDs, installation fsync/byte witness, signed ack,
lost-reply inspect-only recovery, revocation and reboot evidence,
negative-path dispositions. Any missing protected step remains
explicitly **NO-GO**; source CI alone cannot lift the native hold.
