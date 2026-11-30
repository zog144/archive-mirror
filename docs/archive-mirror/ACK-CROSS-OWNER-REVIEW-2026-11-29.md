# Archive-provider #58/#59 independent cross-owner review (2026-11-29)

This is a **source-only review**, not permission for a native credential
transfer, signer provisioning or production activation.

## Exact selected revisions

- archive-mirror application FD: `aba2fd4986ccbe4b4a7bd943f2d957083d6af0c9`
- host-install PR #23 ACK verifier #59 successor: `61357a5dac8467516a4acf1a55a52566b80fc292`
- root-control PR #31 attester #59 successor: `27df4bd36fb903a9a40f00d02c0bdc2897a5630c`
- host-identify original canonical provider approval: `59dbc181f54c6ac29ee5eb1f83b6f322fb73c037`

## Current independent successor disposition (2026-11-30)

**#59 source interoperation PASS on the successor pair.** The previously
blocking three cases are now mandatory positive regressions on Python 3.12
and 3.13: signed installed observation after restart; signed revocation
using current revision 2 against immutable original revision 1; signed
reattest of the unchanged original private installation after a later
approval. The suite uses actual pinned host-install and root-control
modules, captures original evidence before authority/boot changes, passes
original_evidence/current_authorization/owner_ledger separately, checks
unchanged original request/delivery/credential record bytes and inodes,
and rejects second memfd allocation. Foreign historical transfer and stale
current authority are tested independently. No historical field is
reconstructed from current state.

The findings below record predecessor problems at
host-install `15225dc94c6302856bea7eedebf81dace17d7cb4` and
root-control `354b62380d758207bab29ae77462a7ffd8f4db83` and remain
as audit history, not the successor disposition.

**Native acceptance remains NO-GO**: original signed envelopes and
verification-time provenance are modelled by synthetic dictionaries, not
provided from protected durable custody; dedicated approved archive-only
attester private-key custody, independent public-key approval, protected
owner/application locks and starttime/cgroup/STATE checks, durable nonce
and monotonic sequence are not established on a native Host. Tests do
not transfer any real credential.

## Predecessor disposition (historical, superseded by successor tests)

**#58 scoped PASS:** The host-install verifier compares ACK Host ID, registry
ID, scope, installation/STATE, credential revision, authority revision,
boot/InvocationID, and app source against selected policy. Both installed and
revoked ACKs are verified with a pinned synthetic signer; properly signed
foreign Host/registry/credential revisions are rejected, including
matching foreign ACK/transfer pairs. Exact request and delivery UUIDs are
checked. This is cryptographic identity-binding source acceptance, not
installed-byte acceptance.

**#59 predecessor BLOCK (resolved in successor source tests):** The verifier still insists that *every* original historical
transfer field equal the *current* observation policy, including boot ID,
InvocationID and authority revision. But root-control's attester correctly
emits an ACK bearing the current observation revision/boot while preserving
the original transfer's immutable request/delivery UUIDs and historical
authority/boot tuple. A valid signed revocation (current authority 2,
original delivery authority 1), or inspect-only installation after a reboot
(current boot different), is rejected. Fabricating an original transfer from
current policy or sending another credential FD is forbidden.

Tests run the **actual** pinned root attester and host verifier with a private
disposable 0700 directory, 0600 synthetic files and ephemeral Ed25519 key.
Matching original/current observations pass; foreign signed identities fail.
At these predecessor revisions, historical/current interop cases were **strict XFAIL** until
host-install versions or separates historical original-transfer validation
from current-authority/process/ACK validation. An xfail is not success evidence
for the native operation.

## Required historical/current separation

Retain, without plaintext in the ledger, authenticated original signed-delivery
reference and original verification-time host request, delivery identifiers,
credential/authority revisions, Host/installation/STATE/scope, boot and
InvocationID, source and original ledger/protected store provenance. For later
revocation or reboot, independently authenticate the *current* signed authority,
selected protected Host/installation/STATE, process UID/GID/starttime/cgroup,
boot/InvocationID, original operation/recipient, and independently selected
archive-only attester. The current observation may advance authority revision
and boot/InvocationID without rewriting any immutable historical fact.
The signed ACK should bind the **original request/delivery** and **current
observation identity**, with both verified against separately protected evidence.
Reject foreign original or current tuples independently. An expired original
delivery cannot be recreated or re-sent to synthesize a present ACK.

## Independent Ed25519 signer custody remains unproven

The root-control source helper accepts an in-memory signing key and
`independent_pin` as inputs; its fingerprint comparison proves key equality
for synthetic cases only. A native supervisor must independently provision and
approve a **dedicated archive attester key**, store its private half outside
the archive process and the root sender's credential delivery state, protect
it with non-shared custody/UID/DAC, and deliver only the pinned raw public-key
digest to host-install. Prove original source and restricted access,
rotation/recovery rules, no source-test key reuse, protected nonce challenge
and a persisted monotonic signature sequence in STATE. The app and FD
sender must be unable to select the signer or supply their own pin.

The native attester also relies on externally proven app/owner locks,
original verified signed-delivery custody and real inode/STATE provenance;
the helper's static `LIVE_ACTIVATION=False` does not supply those guards.

**Keep native Work acceptance blocked.** No production private key was created; tests use only
synthetic data.


## 2026-11-30 successor re-review

Review source pins now selected: host-install `61357a5dac8467516a4acf1a55a52566b80fc292`, root-control `27df4bd36fb903a9a40f00d02c0bdc2897a5630c`, original archive application `aba2fd4986ccbe4b4a7bd943f2d957083d6af0c9`. The independent synthetic test replaces the three strict XFAIL annotations with mandatory positive tests. It captures original evidence before later authority/boot changes, submits original_evidence, current_authorization and owner_ledger to the host verifier, and asserts exact request/delivery retention, private secret/record bytes and inode continuity, and no second memfd creation. This validates the revised source interface, **not** real signed-envelope custody or independent native signer provenance. The earlier #59 BLOCK paragraph describes the predecessor revisions; consult the CI result and issue comment for the successor disposition.

### Final independent gate, November 30, 2026

Pinned host-install `61357a5dac8467516a4acf1a55a52566b80fc292`, root-control `27df4bd36fb903a9a40f00d02c0bdc2897a5630c` and unchanged application adapter `aba2fd4986ccbe4b4a7bd943f2d957083d6af0c9`. Source CI [#46452444770](https://github.com/zog144/archive-mirror/actions/runs/46452444770) **13 passed, zero skipped/xfail on each Python 3.12 and 3.13**. [Public archive suite](https://github.com/zog144/archive-mirror/actions/runs/46452441765) and [FD source gate](https://github.com/zog144/archive-mirror/actions/runs/46452442339) also passed on exact review head `e5d64d9fdecf7d1df7c682db389f80ed24c711ba`.

**Source-disposition PASS for #59 restart/revocation/new-approval history.** No app runtime or archive native Host acceptance is implied; independently provisioned signer/private key custody, protected and actually verified original signed envelope bytes, owner/app locking and process/STATE attestation, durable nonce challenge/sequence highwater, cross-UID actual receipt and reboot evidence remain native HOLD.
