"""Pinned synthetic cross-owner review: original delivery vs current ACK.

This deliberately marks two known interoperation defects XFAIL. An XPASS means
the upstream verifier changed and the review must be repeated without the
historical XFAIL. No live signer, provider credential, or native admission.
"""
import base64
import copy
import hashlib
import importlib.util
import os
from pathlib import Path
import uuid

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


@pytest.fixture(scope="module")
def modules():
    return (
        _load(Path(os.environ["ZOG_ROOT_ATTESTER"]), "root_archive_attester"),
        _load(Path(os.environ["ZOG_HOST_IPC"]), "host_archive_ipc"),
    )


@pytest.fixture
def synthetic(tmp_path, modules):
    if os.geteuid() == 0 or os.getegid() == 0:
        pytest.fail("exact cross-owner fixture must run as a nonroot user")
    witness, host = modules
    tmp_path.chmod(0o700)
    guid = lambda: str(uuid.uuid4())
    signing_key = Ed25519PrivateKey.generate()
    raw_key = signing_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    selected = {
        "consumer":"archive-mirror", "purpose":"archive-mirror-upstream-fetch",
        "host_id":guid(), "host_fingerprint":"a"*64,
        "installation_id":guid(), "state_volume_id":guid(),
        "registry_id":"registry-a", "scope_id":"b"*64,
        "credential_id":"archive-provider-"+"b"*32, "credential_revision":1,
        "provider_id":"provider-a", "provider_origin":"https://example.invalid",
        "provider_role":"archive-mirror-provider", "role_revision":7,
        "collections":["sources"], "operations":["fetch"],
    }
    policy = {
        "schema":host.POLICY_SCHEMA,
        **{k:selected[k] for k in (
            "consumer", "purpose", "host_id", "registry_id",
            "scope_id", "installation_id", "state_volume_id",
            "credential_revision",
        )},
        "authority_revision":1,
        "app_uid":os.geteuid(), "app_gid":os.getegid(), "app_pid":os.getpid(),
        "app_source_sha256":"sha256:"+"c"*64,
        "boot_id":guid(), "invocation_id":guid(),
    }
    original = {
        "schema":host.TRANSFER_SCHEMA, "action":"deliver",
        **{k:policy[k] for k in (
            "consumer", "purpose", "host_id", "registry_id",
            "scope_id", "installation_id", "state_volume_id",
            "credential_revision", "authority_revision",
            "boot_id", "invocation_id",
        )},
        "request_id":guid(), "delivery_id":guid(),
    }
    auth = {"authorization_id":guid(), "revision":1, "credential_revision":1,
            "status":"approved"}
    plaintext = b"synthetic-original-signed-delivery-bytes"
    delivery = {
        "schema":"zog-credential-delivery-v1",
        "request_id":original["request_id"], "delivery_id":original["delivery_id"],
        "authorization_id":auth["authorization_id"],
        "authorization_revision":auth["revision"],
        "credential_revision":selected["credential_revision"],
        "credential_id":selected["credential_id"],
        "consumer":selected["consumer"], "purpose":selected["purpose"],
        "secret_format":"base64",
        "secret":base64.b64encode(plaintext).decode("ascii"),
    }
    canonical = {k:selected[k] for k in (
        *witness.IDENTITY_FIELDS, "credential_id", "consumer", "purpose",
    )}
    canonical.update({
        "authorization_id":auth["authorization_id"],
        "authorization_revision":auth["revision"],
        "authorization_status":"approved", "credential_revision":1,
        "requests":[{
            "request_id":original["request_id"],
            "delivery_id":original["delivery_id"],
            "credential_revision":1, "authorization_revision":1,
            "status":"delivered",
        }],
    })
    ledger = {
        "canonical":canonical, "phase":"installing", "revoked":False,
        "request_id":original["request_id"], "delivery_id":original["delivery_id"],
    }
    stem=selected["scope_id"]
    def put(ext, raw):
        path=tmp_path/(stem+ext)
        path.write_bytes(raw)
        path.chmod(0o600)
        return path
    record=dict(witness._installed_record(selected, auth, delivery),
                installed_at=1)
    put(".json", witness._canonical(record))
    put(".secret", plaintext)
    fd=os.open(tmp_path, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        args = {
            "policy":policy, "selected":selected,
            "original_transfer":original, "authorization":auth,
            "verified_delivery":delivery, "owner_ledger":ledger,
            "nonce":guid(), "sequence":2, "signing_key":signing_key,
            "independent_pin":hashlib.sha256(raw_key).hexdigest(),
        }
        yield witness,host,fd,args,put,raw_key
    finally:
        os.close(fd)


def _verify(host, ack, policy, original, pubkey):
    return host.verify_native_signed_ack(
        ack,policy=policy,transfer=original,expected_kind=ack["kind"],
        fresh_nonce=ack["fresh_nonce"],minimum_sequence=ack["sequence"],
        attester_public_key=pubkey,
    )


def test_matching_original_installation_ack_is_accepted(synthetic):
    witness,host,fd,args,put,pubkey=synthetic
    signed=witness.attest_installed(fd,**args)
    assert _verify(host,signed,args["policy"],args["original_transfer"],pubkey)=={
        "status":"verified-installed-observation-no-redelivery","sequence":2
    }


@pytest.mark.parametrize("field,value",[
    ("host_id","00000000-0000-4000-8000-000000000001"),
    ("registry_id","foreign-registry"),
    ("credential_revision",9),
])
def test_58_validly_signed_foreign_destination_is_denied(synthetic,field,value):
    witness,host,fd,args,put,pubkey=synthetic
    signed=witness.attest_installed(fd,**args)
    changed={k:v for k,v in signed.items() if k!="signature_ed25519"}
    changed[field]=value
    forged={**changed,"signature_ed25519":base64.b64encode(
        args["signing_key"].sign(host.ACK_DOMAIN+host._canonical(changed))
    ).decode("ascii")}
    # Independently prove the signature is valid; only binding must reject.
    args["signing_key"].public_key().verify(
        base64.b64decode(forged["signature_ed25519"]),
        host.ACK_DOMAIN+host._canonical(changed),
    )
    with pytest.raises(host.ArchiveIpcHold):
        _verify(host,forged,args["policy"],args["original_transfer"],pubkey)


@pytest.mark.xfail(strict=True,reason="host-install #59 conflates historical and current boot/InvocationID")
def test_59_installed_ack_after_restart_reuses_original_transfer(synthetic):
    witness,host,fd,args,put,pubkey=synthetic
    current={**args["policy"],"boot_id":str(uuid.uuid4()),
             "invocation_id":str(uuid.uuid4())}
    signed=witness.attest_installed(fd,**{**args,"policy":current})
    assert signed["request_id"]==args["original_transfer"]["request_id"]
    assert _verify(host,signed,current,args["original_transfer"],pubkey)[
        "status"]=="verified-installed-observation-no-redelivery"


@pytest.mark.xfail(strict=True,reason="host-install #59 conflates original delivery and current signed revocation")
def test_59_revoked_ack_current_authority_after_restart(synthetic):
    witness,host,fd,args,put,pubkey=synthetic
    old=args["original_transfer"]
    current={**args["policy"],"boot_id":str(uuid.uuid4()),
             "invocation_id":str(uuid.uuid4()),"authority_revision":2}
    revocation={**args["authorization"],"status":"revoked","revision":2,
                "revoked_at":2}
    ledger=copy.deepcopy(args["owner_ledger"])
    ledger["phase"]="revoked";ledger["revoked"]=True
    ledger["canonical"]["authorization_status"]="revoked"
    ledger["canonical"]["authorization_revision"]=2
    put(".revoked.json",witness._canonical(
        witness._revoked_record(args["selected"],revocation)
    ))
    signed=witness.attest_revoked(
        fd,policy=current,selected=args["selected"],
        original_transfer=old,signed_revocation_verified=revocation,
        owner_ledger=ledger,nonce=args["nonce"],sequence=3,
        signing_key=args["signing_key"],independent_pin=args["independent_pin"],
    )
    assert signed["authority_revision"]==2
    assert old["authority_revision"]==1
    assert signed["request_id"]==old["request_id"]
    assert _verify(host,signed,current,old,pubkey)[
        "status"]=="verified-revoked-observation-no-redelivery"


def test_59_signer_pin_is_checked_but_custody_is_external(synthetic):
    witness,host,fd,args,put,pubkey=synthetic
    with pytest.raises(witness.WitnessHold):
        witness.attest_installed(fd,**{**args,"independent_pin":"f"*64})
    signed=witness.attest_installed(fd,**args)
    wrong=Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    with pytest.raises(host.ArchiveIpcHold):
        _verify(host,signed,args["policy"],args["original_transfer"],wrong)

@pytest.mark.xfail(strict=True,reason="root-control #59 retags original installed delivery as current approved revision")
def test_59_installed_history_survives_newer_current_approved_authority(synthetic):
    witness,host,fd,args,put,pubkey=synthetic
    # Same original signed delivery, bytes and installed metadata, but a new
    # current signed approval revision. A re-observation must not pretend
    # the original delivery or its application record were created at rev 2.
    original=copy.deepcopy(args["original_transfer"])
    current={**args["policy"],"authority_revision":2}
    auth={**args["authorization"],"revision":2,"status":"approved"}
    owner=copy.deepcopy(args["owner_ledger"])
    owner["canonical"]["authorization_revision"]=2
    owner["canonical"]["authorization_status"]="approved"
    signed=witness.attest_installed(
        fd,policy=current,selected=args["selected"],
        original_transfer=original,authorization=auth,
        verified_delivery=args["verified_delivery"],owner_ledger=owner,
        nonce=args["nonce"],sequence=3,
        signing_key=args["signing_key"],independent_pin=args["independent_pin"],
    )
    assert signed["request_id"]==original["request_id"]
    assert _verify(host,signed,current,original,pubkey)[
        "status"]=="verified-installed-observation-no-redelivery"
