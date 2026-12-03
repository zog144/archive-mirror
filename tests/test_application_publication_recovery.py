"""Offline original archive publication recovery under the selected app lock."""
import contextlib
import fcntl
import json
import os
import select
import signal
import stat
import time
import uuid
from pathlib import Path
from unittest.mock import patch

from django.test import TestCase
from zog.host_identify import archive_credentials, credential_delivery
from zog.archive_mirror import application_publication_recovery as recovery
from zog.archive_mirror import provider_credentials
from tests import test_provider_credentials as existing


class OriginalGuard:
    """Synthetic only: real installer uses StateLockCustody's selected guard."""
    def __init__(self,directory,app_lock):
        self.path=directory
        self.lock_path=app_lock
        self.app_directory_fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        self.lock_fd=os.open(app_lock,os.O_RDWR|os.O_NOFOLLOW)
        self.app_lock_fd=self.lock_fd
        fcntl.flock(self.lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        self.directory_inode=os.fstat(self.app_directory_fd).st_ino
        self.lock_inode=os.fstat(self.lock_fd).st_ino
        self.calls=[]

    def __call__(self):
        assert os.fstat(self.app_directory_fd).st_ino==self.directory_inode
        assert self.path.stat().st_ino==self.directory_inode
        assert os.fstat(self.lock_fd).st_ino==self.lock_inode
        assert self.lock_path.stat().st_ino==self.lock_inode

    def verify_app_member(self,fd,name):
        self()
        info=os.fstat(fd)
        named=os.stat(name,dir_fd=self.app_directory_fd,follow_symlinks=False)
        assert (info.st_dev,info.st_ino)==(named.st_dev,named.st_ino)
        assert (info.st_uid,info.st_gid)==(os.geteuid(),os.getegid())
        assert stat.S_IMODE(info.st_mode)==0o600
        assert stat.S_ISREG(info.st_mode) and info.st_nlink==1
        self.calls.append(name)

    def close(self):
        os.close(self.lock_fd)
        os.close(self.app_directory_fd)


class OriginalApplicationRecoveryTests(TestCase):
    set_role=existing.ProviderCredentialTests.set_role
    exchange=existing.ProviderCredentialTests.exchange
    install=existing.ProviderCredentialTests.install
    signed_revocation=existing.ProviderCredentialTests.signed_revocation

    def setUp(self):
        existing.ProviderCredentialTests.setUp(self)
        self.authorization,self.request,self.delivery=self.exchange()
        self.signed={"delivery":self.delivery}
        metadata={
            **{k:v for k,v in self.delivery.items()
               if k not in ("secret","secret_format")},
            "schema":"zog-archive-provider-verified-delivery-metadata-v1",
        }
        fd=os.memfd_create("synthetic-original-app-publication",
                           os.MFD_ALLOW_SEALING|os.MFD_CLOEXEC)
        try:
            os.write(fd,b"provider-secret")
            fcntl.fcntl(fd,fcntl.F_ADD_SEALS,
                        fcntl.F_SEAL_WRITE|fcntl.F_SEAL_SHRINK|
                        fcntl.F_SEAL_GROW|fcntl.F_SEAL_SEAL)
            self.result=provider_credentials.install_verified_fd(
                self.scope,self.authorization,self.request,metadata,fd,
                enabled=True,
            )
        finally:
            os.close(fd)
        self.directory=self.root/"provider-credentials"
        self.name=provider_credentials.original_receipt_name(
            archive_credentials.provider_scope(self.scope),self.delivery["delivery_id"],
        )
        self.receipt_path=self.directory/self.name
        # The original FD writer, not this test fixture, must produce
        # the receipt under its selected actual application writer lock.
        self.receipt=json.loads(self.receipt_path.read_bytes())
        self.assertEqual(self.receipt["delivery_id"],self.delivery["delivery_id"])
        self.lock=self.directory/provider_credentials.ORIGINAL_APP_LOCK
        self.assertTrue(self.lock.is_file())
        self.pending=self.directory/(self.result["scope_id"]+".pending.json")
        self.metadata=self.directory/(self.result["scope_id"]+".json")
        self.secret=self.directory/(self.result["scope_id"]+".secret")
        self.tombstone=self.directory/(self.result["scope_id"]+".revoked.json")

    @contextlib.contextmanager
    def original(self):
        guard=OriginalGuard(self.directory,self.lock)
        try:yield guard
        finally:guard.close()

    def recover(self,guard,**overrides):
        params=dict(scope=self.scope,receipt_name=self.name,enabled=True)
        params.update(overrides)
        return recovery.verify_original_publication(
            self.receipt,self.request,self.signed,guard,**params)

    def snapshot(self):
        return {
            str(path): (path.stat().st_ino,path.read_bytes())
            for path in (self.receipt_path,self.metadata,self.secret)
        }

    def test_exact_original_publication_is_secret_free_and_read_only(self):
        before=self.snapshot()
        with self.original() as guard:
            with patch("os.memfd_create",side_effect=AssertionError("redelivery forbidden")):
                result=self.recover(guard)
            self.assertEqual(result["status"],"original-application-publication-verified")
            self.assertFalse(result["pending_recovered"])
            self.assertIs(result["native_accepted"],False)
            self.assertFalse(result["redelivery_authorized"])
            for name in (self.receipt_path.name,self.metadata.name,self.secret.name):
                self.assertIn(name,guard.calls)
        self.assertEqual(self.snapshot(),before)
        self.assertNotIn("provider-secret",json.dumps(result))
        self.assertNotIn(self.delivery["secret"],json.dumps(result))

    def test_recovery_refuses_nonselected_lock_descriptor_even_same_file_name(self):
        with self.original() as guard:
            original=guard.app_lock_fd
            guard.app_lock_fd=guard.app_directory_fd
            try:
                with self.assertRaises((recovery.ApplicationRecoveryHold,AssertionError)):
                    self.recover(guard)
            finally:
                guard.app_lock_fd=original

    def test_recovery_refuses_missing_held_app_lock_descriptor(self):
        with self.original() as guard:
            del guard.app_lock_fd
            with self.assertRaises(recovery.ApplicationRecoveryHold):
                self.recover(guard)

    def test_disabled_and_unheld_guard_fail_closed(self):
        with self.original() as guard:
            with self.assertRaises(recovery.ApplicationRecoveryHold):
                self.recover(guard,enabled=False)
        with self.assertRaises(recovery.ApplicationRecoveryHold):
            recovery.verify_original_publication(
                self.receipt,self.request,self.signed,lambda:None,
                scope=self.scope,receipt_name=self.name,enabled=True,
            )
        self.assertEqual(self.secret.read_bytes(),b"provider-secret")

    def test_exact_original_pending_recovered_once_without_redelivery(self):
        pending={"schema":provider_credentials.PENDING_SCHEMA,
                 "scope_id":self.result["scope_id"],
                 "credential_id":self.result["credential_id"],
                 "credential_revision":self.result["credential_revision"],
                 "delivery_id":self.delivery["delivery_id"]}
        self.pending.write_bytes(credential_delivery.canonical(pending))
        self.pending.chmod(0o600)
        before=self.snapshot()
        with self.original() as guard:
            with self.assertRaises(recovery.ApplicationRecoveryHold):
                self.recover(guard)
            with patch("os.memfd_create",side_effect=AssertionError("FD retransmission")):
                first=self.recover(guard,finalize_exact_pending=True)
                second=self.recover(guard,finalize_exact_pending=True)
            self.assertIn(self.pending.name,guard.calls)
        self.assertTrue(first["pending_recovered"])
        self.assertFalse(second["pending_recovered"])
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.snapshot(),before)

    def test_partial_pending_never_creates_receipt_or_secret(self):
        self.pending.write_bytes(b'{"unexpected":"pending"}')
        self.pending.chmod(0o600)
        self.receipt_path.unlink()
        old=self.secret.read_bytes()
        with self.original() as guard:
            with self.assertRaises(recovery.ApplicationRecoveryHold):
                self.recover(guard,finalize_exact_pending=True)
        self.assertFalse(self.receipt_path.exists())
        self.assertEqual(self.secret.read_bytes(),old)
        self.assertTrue(self.pending.exists())

    def test_foreign_pending_delivery_is_retained(self):
        pending={"schema":provider_credentials.PENDING_SCHEMA,
                 "scope_id":self.result["scope_id"],
                 "credential_id":self.result["credential_id"],
                 "credential_revision":self.result["credential_revision"],
                 "delivery_id":str(uuid.uuid4())}
        self.pending.write_bytes(credential_delivery.canonical(pending))
        self.pending.chmod(0o600)
        with self.original() as guard:
            with self.assertRaises(recovery.ApplicationRecoveryHold):
                self.recover(guard,finalize_exact_pending=True)
        self.assertTrue(self.pending.exists())

    def test_missing_publication_does_not_fabricate_original_receipt(self):
        self.receipt_path.unlink()
        with self.original() as guard:
            with self.assertRaises(recovery.ApplicationRecoveryHold):
                self.recover(guard)
        self.assertFalse(self.receipt_path.exists())

    def test_wrong_original_request_or_delivery_denied(self):
        with self.original() as guard:
            old=self.request
            self.request={**old,"request_id":str(uuid.uuid4())}
            try:
                with self.assertRaises(recovery.ApplicationRecoveryHold):
                    self.recover(guard)
            finally:self.request=old
            old=self.signed
            self.signed={"delivery":{**self.delivery,"delivery_id":str(uuid.uuid4())}}
            try:
                with self.assertRaises(recovery.ApplicationRecoveryHold):
                    self.recover(guard)
            finally:self.signed=old

    def test_wrong_host_collection_and_credential_revision_denied(self):
        with self.original() as guard:
            for change in (
                {"host_id":str(uuid.uuid4())},
                {"collections":["root-filesystems"]},
                {"credential_revision":self.scope["credential_revision"]+1},
                {"state_volume_id":str(uuid.uuid4())},
            ):
                with self.subTest(change=change),self.assertRaises(
                    recovery.ApplicationRecoveryHold):
                    self.recover(guard,scope={**self.scope,**change})

    def test_changed_original_secret_or_metadata_is_denied(self):
        for path,value in (
            (self.secret,b"substituted"),
            (self.metadata,b'{"schema":"wrong"}'),
            (self.receipt_path,b'{"schema":"wrong"}'),
        ):
            with self.subTest(member=path.name):
                before=path.read_bytes();path.write_bytes(value)
                try:
                    with self.original() as guard:
                        with self.assertRaises(recovery.ApplicationRecoveryHold):
                            self.recover(guard)
                finally:path.write_bytes(before)

    def test_symlink_hardlink_and_unsafe_modes_denied(self):
        with self.original() as guard:
            self.secret.chmod(0o644)
            with self.assertRaises((AssertionError,recovery.ApplicationRecoveryHold)):
                self.recover(guard)
            self.secret.chmod(0o600)
        sibling=self.directory/"second-link"
        os.link(self.secret,sibling)
        try:
            with self.original() as guard:
                with self.assertRaises((AssertionError,recovery.ApplicationRecoveryHold)):
                    self.recover(guard)
        finally:sibling.unlink()
        renamed=self.directory/"temporarily-retained"
        self.receipt_path.rename(renamed)
        self.receipt_path.symlink_to(renamed.name)
        try:
            with self.original() as guard:
                with self.assertRaises(recovery.ApplicationRecoveryHold):
                    self.recover(guard)
        finally:
            self.receipt_path.unlink()
            renamed.rename(self.receipt_path)

    def test_unrecognized_temporary_successor_blocks_recovery(self):
        suspicious=self.directory/("."+self.result["scope_id"]+".secret.foreign")
        suspicious.write_bytes(b"synthetic-other-value")
        suspicious.chmod(0o600)
        with self.original() as guard:
            with self.assertRaises(recovery.ApplicationRecoveryHold):
                self.recover(guard)
        self.assertTrue(suspicious.exists())

    def test_signed_revocation_tombstone_refuses_installation_witness(self):
        envelope,key=self.signed_revocation(self.authorization)
        provider_credentials.apply_signed_revocation(
            self.scope,envelope,key,expected_issuer=self.authorization["issuer"],
            now=time.time())
        with self.original() as guard:
            with self.assertRaises(recovery.ApplicationRecoveryHold):
                self.recover(guard)
            result=recovery.verify_revocation_tombstone(
                self.scope,envelope["authorization"],guard,enabled=True)
            self.assertEqual(result["status"],"original-application-revocation-verified")
            self.assertFalse(result["redelivery_authorized"])
            self.assertIn(self.tombstone.name,guard.calls)
        self.assertTrue(self.tombstone.exists())
        self.assertEqual(self.secret.read_bytes(),b"provider-secret")

    def test_revocation_identity_and_missing_tombstone_fail_closed(self):
        revoked={**self.authorization,"revision":3,"status":"revoked",
                 "revoked_at":int(time.time())}
        with self.original() as guard:
            with self.assertRaises(recovery.ApplicationRecoveryHold):
                recovery.verify_revocation_tombstone(
                    self.scope,revoked,guard,enabled=True)
        envelope,key=self.signed_revocation(self.authorization)
        provider_credentials.apply_signed_revocation(
            self.scope,envelope,key,expected_issuer=self.authorization["issuer"],
            now=time.time())
        with self.original() as guard:
            with self.assertRaises(recovery.ApplicationRecoveryHold):
                recovery.verify_revocation_tombstone(
                    self.scope,{**envelope["authorization"],
                                "credential_id":"foreign"},guard,enabled=True)

    def test_lost_reply_after_exact_pending_cleanup_reopens_without_reinstall(self):
        pending={"schema":provider_credentials.PENDING_SCHEMA,
                 "scope_id":self.result["scope_id"],
                 "credential_id":self.result["credential_id"],
                 "credential_revision":self.result["credential_revision"],
                 "delivery_id":self.delivery["delivery_id"]}
        self.pending.write_bytes(credential_delivery.canonical(pending))
        self.pending.chmod(0o600)
        before=self.snapshot()
        with self.original() as guard:
            with patch.object(recovery.os,"fsync",side_effect=OSError("simulated sync loss")):
                with self.assertRaises(recovery.ApplicationRecoveryHold):
                    self.recover(guard,finalize_exact_pending=True)
        # No new installation. Failed fsync before retirement leaves pending,
        # or loss after retirement leaves an already complete publication.
        with self.original() as guard:
            recovered=self.recover(guard,finalize_exact_pending=True)
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.snapshot(),before)
        self.assertFalse(recovered["redelivery_authorized"])

    def test_separate_process_can_inspect_original_publication_read_only(self):
        read,write=os.pipe()
        pid=os.fork()
        if pid==0:
            os.close(read)
            try:
                with self.original() as guard:
                    result=self.recover(guard)
                os.write(write,json.dumps(result).encode("ascii"))
                os._exit(0)
            except BaseException:
                os._exit(1)
        os.close(write)
        data=os.read(read,4096)
        os.close(read)
        _,status=os.waitpid(pid,0)
        self.assertEqual(os.waitstatus_to_exitcode(status),0)
        result=json.loads(data)
        self.assertEqual(result["delivery_id"],self.delivery["delivery_id"])
        self.assertNotIn("provider-secret",data.decode("ascii"))

    def test_substituted_pending_inode_between_readback_and_retirement_holds(self):
        pending={"schema":provider_credentials.PENDING_SCHEMA,
                 "scope_id":self.result["scope_id"],
                 "credential_id":self.result["credential_id"],
                 "credential_revision":self.result["credential_revision"],
                 "delivery_id":self.delivery["delivery_id"]}
        self.pending.write_bytes(credential_delivery.canonical(pending))
        self.pending.chmod(0o600)
        original=recovery._verify_complete
        replaced=[False]
        def substitute(*args,**kwargs):
            result=original(*args,**kwargs)
            if result is not None and not replaced[0]:
                replaced[0]=True
                self.pending.unlink()
                self.pending.write_bytes(credential_delivery.canonical(pending))
                self.pending.chmod(0o600)
            return result
        with self.original() as guard:
            with patch.object(recovery,"_verify_complete",side_effect=substitute):
                with self.assertRaises(recovery.ApplicationRecoveryHold):
                    self.recover(guard,finalize_exact_pending=True)
        self.assertTrue(self.pending.exists())
        self.assertEqual(self.secret.read_bytes(),b"provider-secret")

    def test_lost_fsync_after_pending_unlink_is_inspect_only_on_retry(self):
        pending={"schema":provider_credentials.PENDING_SCHEMA,
                 "scope_id":self.result["scope_id"],
                 "credential_id":self.result["credential_id"],
                 "credential_revision":self.result["credential_revision"],
                 "delivery_id":self.delivery["delivery_id"]}
        self.pending.write_bytes(credential_delivery.canonical(pending))
        self.pending.chmod(0o600)
        before=self.snapshot()
        real_fsync=os.fsync
        with self.original() as guard:
            def lost(fd):
                if fd==guard.app_directory_fd and not self.pending.exists():
                    raise OSError("lost reply after pending unlink")
                return real_fsync(fd)
            with patch.object(recovery.os,"fsync",side_effect=lost):
                with self.assertRaises(recovery.ApplicationRecoveryHold):
                    self.recover(guard,finalize_exact_pending=True)
            self.assertFalse(self.pending.exists())
            resumed=self.recover(guard,finalize_exact_pending=True)
        self.assertFalse(resumed["pending_recovered"])
        self.assertFalse(resumed["redelivery_authorized"])
        self.assertEqual(self.snapshot(),before)

    def _assert_writer_serialized_by_original_lock(self, worker):
        ready_r,ready_w=os.pipe()
        done_r,done_w=os.pipe()
        with self.original() as guard:
            parent=guard.lock_fd
            original_lock_identity=(os.fstat(parent).st_dev,os.fstat(parent).st_ino)
            pid=os.fork()
            if pid==0:
                os.close(ready_r)
                os.close(done_r)
                # Do not accidentally keep the parent's flock OFD alive.
                os.close(guard.lock_fd)
                os.close(guard.app_directory_fd)
                try:
                    os.write(ready_w,b"R")
                    worker()
                    os.write(done_w,b"S")
                    os._exit(0)
                except BaseException:
                    os.write(done_w,b"E")
                    os._exit(1)
            os.close(ready_w)
            os.close(done_w)
            try:
                self.assertEqual(os.read(ready_r,1),b"R")
                # A different lock inode would let the real writer pass
                # while the original host installer still holds this one.
                self.assertEqual(select.select([done_r],[],[],0.25)[0],[])
                self.assertEqual((os.stat(self.lock).st_dev,os.stat(self.lock).st_ino),
                                 original_lock_identity)
            except BaseException:
                os.kill(pid,signal.SIGKILL)
                os.waitpid(pid,0)
                os.close(ready_r)
                os.close(done_r)
                raise
        try:
            self.assertEqual(select.select([done_r],[],[],6)[0],[done_r])
            self.assertEqual(os.read(done_r,1),b"S")
            _,status=os.waitpid(pid,0)
            self.assertEqual(os.waitstatus_to_exitcode(status),0)
        finally:
            os.close(ready_r)
            os.close(done_r)

    def test_fd_renewal_writer_honors_original_held_application_lock(self):
        old_bytes=self.receipt_path.read_bytes()
        old_inode=self.receipt_path.stat().st_ino
        renewed={**self.scope,"credential_revision":self.scope["credential_revision"]+1}
        auth,request,delivery=self.exchange(
            secret=b"synthetic-renewed-original",
            scope=renewed,action="renew",
            previous_delivery_id=self.delivery["delivery_id"],
        )
        metadata={**{k:v for k,v in delivery.items()
                    if k not in ("secret","secret_format")},
                  "schema":"zog-archive-provider-verified-delivery-metadata-v1"}
        def child():
            fd=os.memfd_create("test-renewal",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
            try:
                os.write(fd,b"synthetic-renewed-original")
                fcntl.fcntl(fd,fcntl.F_ADD_SEALS,
                            fcntl.F_SEAL_WRITE|fcntl.F_SEAL_SHRINK|
                            fcntl.F_SEAL_GROW|fcntl.F_SEAL_SEAL)
                provider_credentials.install_verified_fd(
                    renewed,auth,request,metadata,fd,enabled=True)
            finally:os.close(fd)
        self._assert_writer_serialized_by_original_lock(child)
        second=self.directory/provider_credentials.original_receipt_name(
            archive_credentials.provider_scope(renewed),delivery["delivery_id"])
        self.assertTrue(second.is_file())
        self.assertNotEqual(second,self.receipt_path)
        self.assertEqual(self.receipt_path.read_bytes(),old_bytes)
        self.assertEqual(self.receipt_path.stat().st_ino,old_inode)
        self.assertEqual(self.secret.read_bytes(),b"synthetic-renewed-original")

    def test_revocation_writer_honors_original_held_application_lock(self):
        envelope,key=self.signed_revocation(self.authorization)
        secret_before=self.secret.read_bytes()
        receipt_before=self.receipt_path.read_bytes()
        self._assert_writer_serialized_by_original_lock(lambda:
            provider_credentials.apply_signed_revocation(
                self.scope,envelope,key,expected_issuer=self.authorization["issuer"],
                now=time.time()))
        self.assertTrue(self.tombstone.is_file())
        self.assertEqual(self.secret.read_bytes(),secret_before)
        self.assertEqual(self.receipt_path.read_bytes(),receipt_before)

    def _renewal_inputs_and_fd(self):
        rotated={**self.scope,"credential_revision":self.scope["credential_revision"]+1}
        auth,request,delivery=self.exchange(
            secret=b"renewed-interrupted-writer",scope=rotated,action="renew",
            previous_delivery_id=self.delivery["delivery_id"])
        metadata={**{k:v for k,v in delivery.items()
                    if k not in ("secret","secret_format")},
                  "schema":"zog-archive-provider-verified-delivery-metadata-v1"}
        fd=os.memfd_create("synthetic-interrupted-writer",
                           os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
        os.write(fd,b"renewed-interrupted-writer")
        fcntl.fcntl(fd,fcntl.F_ADD_SEALS,
                    fcntl.F_SEAL_WRITE|fcntl.F_SEAL_SHRINK|
                    fcntl.F_SEAL_GROW|fcntl.F_SEAL_SEAL)
        name=provider_credentials.original_receipt_name(
            archive_credentials.provider_scope(rotated),delivery["delivery_id"])
        return rotated,auth,request,delivery,metadata,fd,name

    def test_real_fd_writer_crash_before_receipt_refuses_retrospective_creation(self):
        scope,auth,request,delivery,metadata,fd,name=self._renewal_inputs_and_fd()
        previous=(self.receipt_path.stat().st_ino,self.receipt_path.read_bytes())
        original=provider_credentials._atomic_json
        def interrupt(directory,member,document):
            if member==name:
                raise OSError("simulated loss before original receipt publication")
            return original(directory,member,document)
        try:
            with patch.object(provider_credentials,"_atomic_json",side_effect=interrupt):
                with self.assertRaises(OSError):
                    provider_credentials.install_verified_fd(
                        scope,auth,request,metadata,fd,enabled=True)
            self.assertFalse((self.directory/name).exists())
            self.assertTrue(self.pending.exists())
            self.assertEqual(self.secret.read_bytes(),b"renewed-interrupted-writer")
            # A second invocation with the very same descriptor remains
            # denied because the original pending transfer is uncertain.
            with self.assertRaises(provider_credentials.ProviderCredentialError):
                provider_credentials.install_verified_fd(
                    scope,auth,request,metadata,fd,enabled=True)
            with self.original() as guard:
                with self.assertRaises(recovery.ApplicationRecoveryHold):
                    recovery.verify_original_publication(
                        self.receipt,request,{"delivery":delivery},guard,
                        scope=scope,receipt_name=name,enabled=True,
                        finalize_exact_pending=True)
        finally:os.close(fd)
        self.assertEqual((self.receipt_path.stat().st_ino,
                          self.receipt_path.read_bytes()),previous)

    def test_real_fd_writer_crash_after_receipt_reconciles_original_pending(self):
        scope,auth,request,delivery,metadata,fd,name=self._renewal_inputs_and_fd()
        previous=(self.receipt_path.stat().st_ino,self.receipt_path.read_bytes())
        pending_name=self.pending.name
        unlink=os.unlink
        def interrupt(member,*args,**kwargs):
            if member==pending_name:
                raise OSError("simulated loss after canonical receipt publication")
            return unlink(member,*args,**kwargs)
        try:
            with patch.object(provider_credentials.os,"unlink",side_effect=interrupt):
                with self.assertRaises(OSError):
                    provider_credentials.install_verified_fd(
                        scope,auth,request,metadata,fd,enabled=True)
        finally:os.close(fd)
        new_receipt=json.loads((self.directory/name).read_bytes())
        self.assertEqual(new_receipt["request_id"],request["request_id"])
        self.assertEqual(new_receipt["delivery_id"],delivery["delivery_id"])
        self.assertTrue(self.pending.exists())
        self.assertEqual(self.secret.read_bytes(),b"renewed-interrupted-writer")
        with self.original() as guard:
            result=recovery.verify_original_publication(
                new_receipt,request,{"delivery":delivery},guard,
                scope=scope,receipt_name=name,enabled=True,
                finalize_exact_pending=True)
            again=recovery.verify_original_publication(
                new_receipt,request,{"delivery":delivery},guard,
                scope=scope,receipt_name=name,enabled=True,
                finalize_exact_pending=True)
        self.assertTrue(result["pending_recovered"])
        self.assertFalse(again["pending_recovered"])
        self.assertFalse(result["redelivery_authorized"])
        self.assertFalse(self.pending.exists())
        self.assertEqual((self.receipt_path.stat().st_ino,
                          self.receipt_path.read_bytes()),previous)
