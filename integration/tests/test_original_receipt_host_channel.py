"""Exact host-install original owner channel with the REAL archive app sender.

Disposable root-owned source acceptance only: synthetic policies and STATE,
one sealed SCM_RIGHTS transfer, real nonroot app process, real original socket.
No native signer, installed service, credential authority or production state.
"""
import array
import fcntl
import hashlib
import json
import os
import signal
import socket
import tempfile
from pathlib import Path

import pytest
import django

# This source test directly imports archive-mirror Django model-backed
# credential storage; initialize the app registry before module imports.
django.setup()

from zog.host_identify import archive_credentials as ac, credential_delivery as cd
from zog.host_install import archive_ack_recovery as journal
from zog.host_install import archive_original_receipt_pin as pins
from zog.host_install import archive_provider_protected_ipc as ipc
from zog.host_install import archive_provider_receiver as owner
from zog.archive_mirror import provider_credentials as provider
from zog.archive_mirror import provider_fd_adapter as appfd
from test_archive_ack_recovery import make_target


@pytest.mark.parametrize("boundary",["before-receipt","after-receipt-before-frame",
                                     "after-frame-before-pending","complete"])
def test_real_application_sends_original_receipt_to_owner(boundary):
    assert os.geteuid()==0 and os.getegid()==0
    with tempfile.TemporaryDirectory(dir="/var/lib",prefix="zog-real-original-frame-") as base:
        state=Path(base);state.chmod(0o711)
        app_root=state/"app";app_root.mkdir(mode=0o700);os.chown(app_root,993,993)
        app_dir=app_root/"provider-credentials"
        app_dir.mkdir(mode=0o700);os.chown(app_dir,993,993)
        listener=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        address=str(state/"original.sock")
        listener.bind(address);os.chmod(address,0o666)
        listener.listen(1);listener.settimeout(8)
        info_r,info_w=os.pipe()
        sender_pid=os.getpid()
        pid=os.fork()
        if pid==0:
            os.close(info_w);listener.close()
            try:
                os.setgroups([]);os.setgid(993);os.setuid(993)
                with os.fdopen(info_r,"rb") as stream:
                    info=json.load(stream)
                scope=info["scope"]
                provider.configuration=lambda:{"root":str(app_root),
                                              "collections":scope["collections"]}
                provider.lease=lambda:{"host_id":scope["host_id"],"desired":{
                                     "selected":True,"revision":scope["role_revision"]}}
                if boundary=="before-receipt":
                    provider._publish_original_receipt=lambda *_a,**_k:os._exit(73)
                elif boundary=="after-receipt-before-frame":
                    appfd._send_original_receipt=lambda *_a,**_k:os._exit(73)
                elif boundary=="after-frame-before-pending":
                    original_unlink=os.unlink
                    pending=ac.provider_scope(scope)["scope_id"]+".pending.json"
                    def stop_after_frame(name,*args,**kwargs):
                        if name==pending:os._exit(73)
                        return original_unlink(name,*args,**kwargs)
                    provider.os.unlink=stop_after_frame
                with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as peer:
                    peer.connect(address);peer.settimeout(8)
                    result=appfd.receive_verified_fd(
                        peer,policy=info["policy"],
                        selected_sender=info["sender"],
                        scope=scope,authorization=info["auth"],
                        request=info["request"],delivery_metadata=info["metadata"],
                        handoff_state=info["handoff"],enabled=True,now=info["now"])
                    assert result["status"]=="installed-unattested"
                os._exit(0)
            except BaseException:
                import traceback
                traceback.print_exc()
                os._exit(74)
        os.close(info_r)
        try:
            t=make_target(state,app_pid=pid,begin_handoff=False)
            evidence=json.loads(t.ledger.read_bytes())[
                "original_ack_evidence"][t.req["request_id"]]
            meta={k:v for k,v in t.delivery.items()
                  if k not in ("secret","secret_format")}
            meta["schema"]=appfd.METADATA_SCHEMA
            values=dict(scope=t.opts["authority"]["scope"],auth=t.auth,
                policy=t.opts["policy"],request=t.req,metadata=meta,
                handoff=dict(status="installing",request_id=t.req["request_id"],
                             delivery_id=t.delivery["delivery_id"],revoked=False),
                sender=dict(pid=sender_pid,uid=os.geteuid(),gid=os.getegid()),
                now=t.opts["authority"]["now"])
            with os.fdopen(info_w,"wb") as stream:
                stream.write(ipc._canonical(values))
            sock,_=listener.accept()
            with sock:
                sock.settimeout(8)
                channel=pins.OriginalPublicationChannel(
                    t.r,sock,policy=t.opts["policy"],
                    transfer=evidence["transfer"],request=t.req,
                    signed_delivery=t.signed_delivery)
                secret=cd.secret_bytes(t.delivery)
                fd=os.memfd_create("original-channel-app-test",
                    os.MFD_ALLOW_SEALING|os.MFD_CLOEXEC)
                try:
                    os.write(fd,secret)
                    fcntl.fcntl(fd,fcntl.F_ADD_SEALS,
                        fcntl.F_SEAL_WRITE|fcntl.F_SEAL_SHRINK|
                        fcntl.F_SEAL_GROW|fcntl.F_SEAL_SEAL)
                    channel.dispatch_once(fd)
                    # One original dispatch; never synthesize a fresh channel
                    # or send the FD again after an ambiguous original reply.
                    with pytest.raises(owner.ReceiverHold):
                        channel.dispatch_once(fd)
                finally:os.close(fd)
                with pytest.raises(owner.ReceiverHold):
                    pins.OriginalPublicationChannel(
                        t.r,sock,policy=t.opts["policy"],
                        transfer=evidence["transfer"],request=t.req,
                        signed_delivery=t.signed_delivery)
                selected=ac.provider_scope(t.opts["authority"]["scope"])
                receipt_file=app_dir/provider.original_receipt_name(
                    selected,t.delivery["delivery_id"])
                pending=app_dir/(selected["scope_id"]+".pending.json")
                if boundary.startswith("before-") or boundary=="after-receipt-before-frame":
                    with pytest.raises((owner.ReceiverHold,ValueError,OSError)):
                        channel.retain(now=t.opts["authority"]["now"])
                    assert not (t.path/pins.NAME).exists()
                    assert pending.exists()
                    assert receipt_file.exists()==(boundary!="before-receipt")
                else:
                    original_pin=channel.retain(now=t.opts["authority"]["now"])
                    raw=receipt_file.read_bytes()
                    assert hashlib.sha256(raw).hexdigest()==original_pin["receipt_sha256"]
                    assert original_pin["delivery_id"]==t.delivery["delivery_id"]
                    assert json.loads((t.path/pins.NAME).read_bytes())==original_pin
                    if boundary=="complete":
                        assert not pending.exists()
                    else:assert pending.exists()
                with pytest.raises(owner.ReceiverHold):
                    channel.retain(now=t.opts["authority"]["now"])
            _,status=os.waitpid(pid,0);pid=None
            assert os.waitstatus_to_exitcode(status)==(0 if boundary=="complete" else 73)
            # The original authorized single delivery and dispatch fence must
            # survive all response losses without another credential transfer.
            row=json.loads(t.ledger.read_bytes())
            assert row["phase"]=="installing"
            assert row["request_id"]==t.req["request_id"]
            assert row["delivery_id"]==t.delivery["delivery_id"]
            assert len(row["canonical"]["requests"])==1
            assert row["original_ack_evidence"][t.req["request_id"]]==evidence
            fence=json.loads((t.path/"archive-original-dispatch.json").read_bytes())
            assert fence["delivery_id"]==t.delivery["delivery_id"]
        finally:
            listener.close()
            if pid is not None:
                os.kill(pid,signal.SIGKILL)
                os.waitpid(pid,0)
