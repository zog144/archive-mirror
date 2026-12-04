"""Descriptor-only recovery of the ORIGINAL archive-provider application publication.

Disabled unless the protected receiving owner supplies its already-held app
directory/lock guard, original signed delivery, request and original receipt.
Never author a new receipt, install a secret, resend an FD, or reopen an app
path. The host-install owner remains responsible for independent custody,
authority, lock ordering, receipt pin, signer and native terminal transition.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import stat
import time

from zog.host_identify import archive_credentials, credential_delivery

from . import provider_credentials as provider

MAX_METADATA = 16384
MAX_SECRET = credential_delivery.MAX_SECRET
NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,190}\Z")


class ApplicationRecoveryHold(ValueError):
    """Fail closed without changing the original application publication."""


def _hold():
    raise ApplicationRecoveryHold("original archive application publication unavailable or uncertain")


def _canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),
                      ensure_ascii=True,allow_nan=False).encode("ascii")


def _unique(pairs):
    out={}
    for k,v in pairs:
        if k in out:_hold()
        out[k]=v
    return out


def _json(raw):
    try:
        value=json.loads(raw,object_pairs_hook=_unique,
                         parse_constant=lambda _: _hold())
        if type(value) is not dict or _canonical(value)!=raw:
            _hold()
        return value
    except (UnicodeError,ValueError,TypeError,OverflowError):
        _hold()


def _validate_guard(guard):
    if (not callable(guard) or not callable(getattr(guard,"verify_app_member",None))
            or type(getattr(guard,"app_directory_fd",None)) is not int):
        _hold()
    directory=guard.app_directory_fd
    # The installer must supply the SAME ALREADY-HELD original app writer
    # lock, not a caller-created file with the same name elsewhere in STATE.
    # This is an explicit host-install StateLockCustody interface obligation.
    lock=getattr(guard,"app_lock_fd",None)
    if type(lock) is not int:
        _hold()
    try:
        st=os.fstat(directory)
        if not stat.S_ISDIR(st.st_mode):
            _hold()
        guard()
        guard.verify_app_member(lock,provider.ORIGINAL_APP_LOCK)
        selected=os.fstat(lock)
        if (not stat.S_ISREG(selected.st_mode) or selected.st_nlink!=1
                or stat.S_IMODE(selected.st_mode)!=0o600
                or selected.st_size!=0):
            _hold()
        guard()
    except OSError:
        _hold()
    return directory


def _member(directory,name,guard,limit,*,optional=False):
    # The selected guard checks exact original named inode/mount/UID/GID while
    # the original app lock is held by host-install. Never follow a path.
    guard()
    try:
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,
                   dir_fd=directory)
    except FileNotFoundError:
        guard()
        if optional:return None
        _hold()
    except OSError:
        _hold()
    try:
        guard.verify_app_member(fd,name)
        before=os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink!=1
                or stat.S_IMODE(before.st_mode)!=0o600
                or not 0<before.st_size<=limit):
            _hold()
        raw=os.pread(fd,limit+1,0)
        os.fsync(fd)
        guard.verify_app_member(fd,name)
        after=os.fstat(fd)
        signature=lambda st:(st.st_dev,st.st_ino,st.st_uid,st.st_gid,
                              st.st_mode,st.st_nlink,st.st_size,
                              st.st_mtime_ns,st.st_ctime_ns)
        if (signature(before)!=signature(after) or
                len(raw)!=before.st_size or
                os.pread(fd,limit+1,0)!=raw):
            _hold()
        return raw
    except OSError:
        _hold()
    finally:
        os.close(fd)


def _absent_or_read(directory,name,guard,limit):
    return _member(directory,name,guard,limit,optional=True)


def _scope_and_original(scope,request,signed_delivery):
    selected=archive_credentials.provider_scope(scope)
    if type(request) is not dict or type(signed_delivery) is not dict:
        _hold()
    delivery=signed_delivery.get("delivery")
    if type(delivery) is not dict:
        _hold()
    binding=archive_credentials.provider_binding(scope)
    try:
        if (credential_delivery.binding(request)!=binding
                or request.get("schema")!=credential_delivery.REQUEST_SCHEMA
                or request.get("action") not in ("deliver","renew")
                or delivery.get("schema")!=credential_delivery.DELIVERY_SCHEMA
                or delivery.get("request_id")!=request.get("request_id")
                or delivery.get("authorization_id")!=request.get("authorization_id")
                or delivery.get("authorization_revision")!=request.get("authorization_revision")
                or delivery.get("credential_revision")!=selected["credential_revision"]
                or delivery.get("credential_id")!=selected["credential_id"]
                or delivery.get("consumer")!=binding["consumer"]
                or delivery.get("purpose")!=binding["purpose"]
                or delivery.get("secret_format")!="base64"):
            _hold()
        secret=credential_delivery.secret_bytes(delivery)
    except (ValueError,TypeError,KeyError):
        _hold()
    if not 1<=len(secret)<=MAX_SECRET:
        _hold()
    return selected,delivery,secret


def _members(selected,receipt_name):
    if (type(receipt_name) is not str or not NAME.fullmatch(receipt_name)):
        _hold()
    secret,record,pending=provider._names(selected)
    tombstone=provider._revocation_name(selected)
    if receipt_name in (secret,record,pending,tombstone):
        _hold()
    return secret,record,pending,tombstone


def _reject_unrecognized_publication(directory,selected,receipt_name,guard):
    # A failed/foreign temporary write is never silently deleted or adopted.
    # Do not reject unrelated scopes in the same application-owned directory.
    stem=selected["scope_id"]
    permitted={*provider._names(selected),provider._revocation_name(selected),
               receipt_name}
    guard()
    try:
        names=os.listdir(directory)
    except OSError:
        _hold()
    for name in names:
        if (name.startswith(stem+".") or name.startswith("."+stem+".")
                or name.startswith("."+receipt_name+".")):
            # Earlier immutable delivery receipts may coexist after a
            # chained revision renewal. They cannot authorize THIS delivery,
            # but are not unidentified partial publication successors.
            prior_receipt=(re.fullmatch(
                re.escape(stem)+r"\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.receipt\.json",
                name,
            ) is not None)
            if name not in permitted and not prior_receipt:
                _hold()
    guard()


def _original_record(selected,delivery,record):
    if (type(record) is not dict
            or type(record.get("installed_at")) is not int
            or record["installed_at"]<=0):
        _hold()
    auth={"authorization_id":delivery["authorization_id"],
          "revision":delivery["authorization_revision"]}
    return provider._installation(selected,auth,delivery,now=record["installed_at"])


def _verify_complete(directory,selected,receipt,request,delivery,secret,
                     receipt_name,guard,*,allow_pending):
    secret_name,record_name,pending_name,tombstone_name=_members(selected,receipt_name)
    if receipt_name!=provider.original_receipt_name(selected,delivery["delivery_id"]):
        _hold()
    _reject_unrecognized_publication(directory,selected,receipt_name,guard)
    tombstone=_absent_or_read(directory,tombstone_name,guard,MAX_METADATA)
    if tombstone is not None:
        # A tombstone is a terminal deny, never an installation receipt.
        _json(tombstone)
        _hold()
    pending_raw=_absent_or_read(directory,pending_name,guard,MAX_METADATA)
    pending=_json(pending_raw) if pending_raw is not None else None
    raw_record=_member(directory,record_name,guard,MAX_METADATA)
    record=_json(raw_record)
    if record!=_original_record(selected,delivery,record):
        _hold()
    raw_secret=_member(directory,secret_name,guard,MAX_SECRET)
    if not hmac.compare_digest(raw_secret,secret):
        _hold()
    original_receipt=_json(_member(directory,receipt_name,guard,MAX_METADATA))
    if original_receipt!=receipt:
        _hold()
    try:
        credential_delivery.validate_receipt(
            original_receipt,request,delivery,now=time.time())
    except (ValueError,TypeError,KeyError):
        _hold()
    if original_receipt["installed_at"]!=record["installed_at"]:
        _hold()
    if pending is not None:
        expected={"schema":provider.PENDING_SCHEMA,
                  "scope_id":selected["scope_id"],
                  "credential_id":selected["credential_id"],
                  "credential_revision":selected["credential_revision"],
                  "delivery_id":delivery["delivery_id"]}
        if pending!=expected or not allow_pending:
            _hold()
    guard()
    os.fsync(directory)
    guard()
    if pending is None:
        return None
    try:
        info=os.stat(pending_name,dir_fd=directory,follow_symlinks=False)
        guard()
        return (info.st_dev,info.st_ino,info.st_uid,info.st_gid,
                info.st_mode,info.st_size,info.st_ctime_ns)
    except OSError:
        _hold()


def verify_original_publication(receipt,request,signed_delivery,guard,*,scope,
                                receipt_name,enabled=False,
                                finalize_exact_pending=False):
    """Host-install verify_application(receipt,request,delivery,guard).

    This function requires the authentic *already held* application lock and
    selected app directory. No new secret, receipt, credential FD or key is
    created. Only a complete already-receipted interrupted installation may
    have its exact pending marker cleared, under the original guard.
    """
    if enabled is not True:
        _hold()
    selected,delivery,secret=_scope_and_original(scope,request,signed_delivery)
    directory=_validate_guard(guard)
    try:
        outstanding=_verify_complete(
            directory,selected,receipt,request,delivery,secret,receipt_name,
            guard,allow_pending=finalize_exact_pending is True)
        if outstanding is not None:
            # Bind deletion to the exact already-authenticated pending inode.
            # Do not adopt an unexpected replacement between readback and
            # retirement, even if it contains identical JSON bytes.
            pending_name=provider._names(selected)[2]
            guard()
            info=os.stat(pending_name,dir_fd=directory,follow_symlinks=False)
            current=(info.st_dev,info.st_ino,info.st_uid,info.st_gid,
                     info.st_mode,info.st_size,info.st_ctime_ns)
            if current!=outstanding:
                _hold()
            pending_raw=_member(directory,pending_name,guard,MAX_METADATA)
            if _json(pending_raw)!={
                "schema":provider.PENDING_SCHEMA,
                "scope_id":selected["scope_id"],
                "credential_id":selected["credential_id"],
                "credential_revision":selected["credential_revision"],
                "delivery_id":delivery["delivery_id"],
            }:
                _hold()
            guard()
            os.unlink(pending_name,dir_fd=directory)
            os.fsync(directory)
            guard()
            _verify_complete(directory,selected,receipt,request,delivery,secret,
                             receipt_name,guard,allow_pending=False)
        else:
            _verify_complete(directory,selected,receipt,request,delivery,secret,
                             receipt_name,guard,allow_pending=False)
        return {"status":"original-application-publication-verified",
                "scope_id":selected["scope_id"],
                "request_id":request["request_id"],
                "delivery_id":delivery["delivery_id"],
                "receipt_id":receipt["receipt_id"],
                "pending_recovered":outstanding is not None,
                "redelivery_authorized":False,"native_accepted":False}
    except (OSError,ValueError,KeyError,TypeError):
        _hold()


def verify_revocation_tombstone(scope,current_authorization,guard,*,enabled=False):
    """Inspect the original durable application tombstone without mutation.

    Signed current authorization and its common-ledger deny must be verified
    independently before invoking this observer; raw secret bytes are not
    opened or copied and retained archives are untouched.
    """
    if enabled is not True:
        _hold()
    selected=archive_credentials.provider_scope(scope)
    binding=archive_credentials.provider_binding(scope)
    if (type(current_authorization) is not dict
            or any(current_authorization.get(k)!=v for k,v in binding.items())
            or current_authorization.get("status")!="revoked"
            or type(current_authorization.get("revision")) is not int
            or type(current_authorization.get("credential_revision")) is not int
            or current_authorization["credential_revision"]<selected["credential_revision"]):
        _hold()
    directory=_validate_guard(guard)
    name=provider._revocation_name(selected)
    raw=_member(directory,name,guard,MAX_METADATA)
    record=_json(raw)
    expected={"schema":provider.REVOCATION_SCHEMA,
              "scope_id":selected["scope_id"],
              **{k:selected[k] for k in provider._IDENTITY_FIELDS},
              "credential_id":selected["credential_id"],
              "credential_revision":current_authorization["credential_revision"],
              "authorization_id":current_authorization["authorization_id"],
              "authorization_revision":current_authorization["revision"],
              "revoked_at":current_authorization["revoked_at"]}
    if record!=expected:
        _hold()
    guard()
    os.fsync(directory)
    if _json(_member(directory,name,guard,MAX_METADATA))!=record:
        _hold()
    return {"status":"original-application-revocation-verified",
            "scope_id":selected["scope_id"],"redelivery_authorized":False,
            "native_accepted":False}
