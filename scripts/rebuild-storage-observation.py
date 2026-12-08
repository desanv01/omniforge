"""Default-off read-only PR72 hosted storage observation, never a CI/durability pass.

Only --observe-pr72-storage enables the prepared future observation. Main owns
independent exact-head/event/runner release and external ten-second containment.
No write, process, DB/container, device payload, mount or install API exists.
"""
import ast
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import time
import types

HEAD = 'ddafc8b9a4842bfa7f3d499096b78c07032247cf'
PROFILE_SHA = 'c9fe699b475f6775984e9345f79171eddbe2b05160089408223375e05cb48a91'
PROFILE_FILE = 'rebuild/services/api/import_activation.py'
MAX_MOUNT_BYTES, MAX_RECORDS, MAX_CANDIDATES = 1024*1024, 8192, 8
MAX_PATH, MAX_DEPTH = 1024, 32
SECONDS = 5.0
CATEGORIES = ('eligible_read_only','separation_refused','alias_refused','profile_refused',
              'identity_refused','access_refused','backing_refused')
CODES = frozenset(('default_off','arguments_refused','context_refused','source_refused',
    'mount_parse_refused','limit_refused','baseline_refused','mount_snapshot_changed',
    'settlement_unconfirmed','deadline','observation_refused'))


class Refused(ValueError):
    def __init__(self,code='observation_refused'):
        self.code=code if code in CODES else 'observation_refused'
        super().__init__(self.code)


def need(value,code='observation_refused'):
    if not value:raise Refused(code)


def load_profile(raw):
    """Compile exact pinned selected functions, never import the API module.

    SQLAlchemy/settings/config/DB/class/import side effects are not compiled.
    unavailable is replaced by a fixed local error, leaving qualification bodies
    byte-bound and otherwise unchanged. Native functions run only after opt-in.
    """
    need(type(raw)is bytes and 0<len(raw)<=131072 and hashlib.sha256(raw).hexdigest()==PROFILE_SHA,'source_refused')
    names={'parse_mounts','kernel_device','descriptor_mount','open_flags','platform'}
    tree=ast.parse(raw)
    functions=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    need(len(functions)==len(names) and {n.name for n in functions}==names,'source_refused')
    module=types.ModuleType('_pinned_pr72_storage_profile')
    module.__dict__.update(os=os,Path=Path,PurePosixPath=PurePosixPath,re=re,stat=stat,sys=sys,
                          unavailable=lambda:Refused())
    exec(compile(ast.Module(body=functions,type_ignores=[]),'<pinned-pr72-mount-subset>','exec'),module.__dict__)
    return module


def summary(counts,seen):
    return {'status':'observation_only','primary_writable_records':seen,
        'candidate_counts':dict(counts),'durability':'unproven',
        'remaining':'private_workdir_create_test_and_normal_application_proof'}


def blocked(code):
    return {'status':'refused','code':code if code in CODES else 'observation_refused',
            'durability':'unproven'}


def point_ok(point):
    text=str(point)
    return (point.is_absolute() and len(text)<=MAX_PATH and len(point.parts)<=MAX_DEPTH
            and '..' not in point.parts and all(ord(c)>=32 and ord(c)!=127 for c in text))


def admitted_pci_block(device):
    """Pure closed LOCAL topology grammar, not merely a PCI ancestor/name.

    Extra virtio, fabric, USB, virtual or unknown intermediate ancestry cannot
    match. Reject unestablished shapes instead of inferring their backing.
    """
    need(isinstance(device,PurePosixPath) and point_ok(device))
    prefix=re.match(r'^/sys/devices/pci[0-9A-Fa-f]{4}:[0-9A-Fa-f]{2}/'
                    r'(?:[0-9A-Fa-f]{4}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}\.[0-7]/){1,8}',str(device))
    need(prefix is not None)
    tail=str(device)[prefix.end():]
    scsi=re.fullmatch(r'(?:ata[0-9]+/)?host(?P<h>[0-9]+)/target(?P=h):(?P<c>[0-9]+):(?P<t>[0-9]+)/'
                      r'(?P=h):(?P=c):(?P=t):[0-9]+/block/(?P<disk>sd[a-z]+)(?:/(?P=disk)[0-9]+)?',tail)
    nvme=re.fullmatch(r'nvme/nvme(?P<n>[0-9]+)/(?P<disk>nvme(?P=n)n[0-9]+)(?:/(?P=disk)p[0-9]+)?',tail)
    need(scsi is not None or nvme is not None)
    return device.parent if re.fullmatch(r'(?:sd[a-z]+[0-9]+|nvme[0-9]+n[0-9]+p[0-9]+)',device.name) else device


def observe(profile,port,clock=time.monotonic):
    """One snapshot pair, at most8 candidate directory handles, no retry.

    Port is a trusted fake seam, not input/authority supplied by workflow argv.
    A readonly eligibility count never asserts private workdir ownership/durability.
    """
    origin=clock();deadline=origin+SECONDS
    handles=[];failure=None;result=None
    def check():need(clock()<deadline,'deadline')
    def opened(path):
        check();handle=port.open_directory(path);handles.append(handle)
        port.check_directory(handle,path);check();return handle
    try:
        raw=port.mountinfo();check()
        try:records=profile.parse_mounts(raw)
        except BaseException:raise Refused('mount_parse_refused') from None
        need(0<len(records)<=MAX_RECORDS,'limit_refused')
        temporary=port.runner_temp()
        need(point_ok(temporary),'baseline_refused')
        base=opened(temporary)
        try:temp_id,temp_device=port.descriptor_identity(base,records)
        except BaseException:raise Refused('baseline_refused') from None
        candidates=[r for r in records if r['root']=='/' and r['type'] in ('ext4','xfs') and 'rw' in r['options']]
        need(len(candidates)<=MAX_CANDIDATES,'limit_refused')
        counts={name:0 for name in CATEGORIES}
        checked=[]
        for mount in sorted(candidates,key=lambda r:r['id']):
            check()
            if mount['id']==temp_id or mount['device']==temp_device:
                counts['separation_refused']+=1;continue
            # More restrictive than PR72's primary-only alias count: ANY same
            # device mount alias is refused, including bind/subtree aliases.
            if sum(r['device']==mount['device'] for r in records)!=1:
                counts['alias_refused']+=1;continue
            path=mount['point']
            if not point_ok(path):counts['identity_refused']+=1;continue
            handle=None
            try:handle=opened(path)
            except Refused as exc:
                if exc.code in ('deadline','settlement_unconfirmed'):raise
                counts['identity_refused']+=1;continue
            except Exception:
                counts['identity_refused']+=1;continue
            try:
                actual=profile.descriptor_mount(handle,records)
                need(actual==mount['id'])
            except Refused as exc:
                if exc.code=='settlement_unconfirmed':raise
                counts['profile_refused']+=1;continue
            except OSError:raise Refused('settlement_unconfirmed') from None
            check()
            try:
                if not port.effective_owner_capable(handle,path):
                    counts['access_refused']+=1;continue
            except Exception:
                counts['access_refused']+=1;continue
            try:port.direct_backing(handle,mount)
            except Refused:
                counts['backing_refused']+=1;continue
            except OSError:raise Refused('settlement_unconfirmed') from None
            check();port.check_directory(handle,path)
            need(port.descriptor_identity(handle,records)==(mount['id'],mount['device']))
            checked.append((handle,path,mount));counts['eligible_read_only']+=1
        check()
        need(port.mountinfo()==raw,'mount_snapshot_changed')
        port.check_directory(base,temporary)
        need(port.descriptor_identity(base,records)==(temp_id,temp_device),'baseline_refused')
        for handle,path,mount in checked:
            check();port.check_directory(handle,path)
            need(profile.descriptor_mount(handle,records)==mount['id'])
            need(port.effective_owner_capable(handle,path))
            port.direct_backing(handle,mount)
        check();result=summary(counts,len(candidates))
    except BaseException as exc:
        failure=exc.code if isinstance(exc,Refused) else 'observation_refused'
    finally:
        for handle in reversed(handles):
            try:port.close_directory(handle)
            except BaseException:failure='settlement_unconfirmed'
    if failure:return blocked(failure)
    if clock()>=deadline:return blocked('deadline')
    return result


class NativePort:
    """Read-only Linux metadata port. Never instantiated by synthetic tests."""
    def __init__(self,temporary):self.temporary=temporary;self.owned={};self.uncertain=[]
    @staticmethod
    def read_bound(path,cap):
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        try:
            need(stat.S_ISREG(os.fstat(fd).st_mode))
            chunks=[];size=0
            while size<=cap:
                data=os.read(fd,min(65536,cap+1-size))
                if not data:break
                chunks.append(data);size+=len(data)
            need(0<size<=cap)
            return b''.join(chunks)
        finally:
            try:os.close(fd)
            except BaseException:
                error=Refused('settlement_unconfirmed');error.owned_descriptor=fd
                raise error from None
    def mountinfo(self):return self.read_bound('/proc/self/mountinfo',MAX_MOUNT_BYTES)
    def runner_temp(self):return self.temporary
    def open_directory(self,path):
        need(point_ok(path))
        flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
        fd=os.open('/',flags);ancestors=[fd]
        try:
            for part in path.parts[1:]:
                fd=os.open(part,flags,dir_fd=fd);ancestors.append(fd)
            info=os.fstat(fd)
            self.owned[fd]=(tuple(ancestors),self.identity(info))
            return fd
        except BaseException:
            failure=None
            for item in reversed(ancestors):
                try:os.close(item)
                except BaseException as exc:self.uncertain.append(item);failure=exc
            if failure:raise Refused('settlement_unconfirmed') from None
            raise
    @staticmethod
    def identity(info):return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid)
    def check_directory(self,fd,path):
        info=os.fstat(fd);named=os.stat(path,follow_symlinks=False)
        need(stat.S_ISDIR(info.st_mode) and self.identity(info)==self.identity(named)==self.owned[fd][1])
        need(os.readlink(f'/proc/self/fd/{fd}')==str(path))
    def descriptor_identity(self,fd,records):
        raw=self.read_bound(f'/proc/self/fdinfo/{fd}',4096)
        ids=re.findall(rb'^mnt_id:\s*([0-9]+)\s*$',raw,re.M)
        need(len(ids)==1)
        matches=[r for r in records if r['id']==int(ids[0])];need(len(matches)==1)
        info=os.fstat(fd);device=f'{os.major(info.st_dev)}:{os.minor(info.st_dev)}'
        need(device==matches[0]['device'])
        return matches[0]['id'],device
    def effective_owner_capable(self,fd,path):
        self.check_directory(fd,path)
        # Effective W+X allows later creation of an owned private child; this
        # performs no creation/test and does not attest its eventual private ACL.
        return os.access(path,os.W_OK|os.X_OK,effective_ids=True,follow_symlinks=False)
    def direct_backing(self,fd,mount):
        info=os.fstat(fd);major,minor=os.major(info.st_dev),os.minor(info.st_dev)
        device=Path(f'/sys/dev/block/{major}:{minor}').resolve(strict=True)
        block=admitted_pci_block(device)
        # No member/device data: only reject any observed kernel slave entry.
        with os.scandir(block/'slaves') as entries:
            need(next(entries,None) is None)
        need(Path(f'/sys/dev/block/{major}:{minor}').resolve(strict=True)==device)
    def close_directory(self,fd):
        ancestors,_=self.owned[fd];failed=False
        for item in reversed(ancestors):
            try:os.close(item)
            except BaseException:self.uncertain.append(item);failed=True
        # Retain exact failed ownership; never retry possibly recycled fd values.
        if not failed:del self.owned[fd]
        need(not failed,'settlement_unconfirmed')


def hosted_environment(env):
    need(sys.platform=='linux' and env.get('GITHUB_ACTIONS')=='true'
         and env.get('RUNNER_ENVIRONMENT')=='github-hosted' and env.get('RUNNER_OS')=='Linux'
         and env.get('GITHUB_REPOSITORY')=='desanv01/omniforge'
         and env.get('GITHUB_JOB')=='hosted-storage-observation'
         and env.get('GITHUB_EVENT_NAME') in ('pull_request','push','workflow_dispatch'),'context_refused')


def hosted_context(env,event):
    hosted_environment(env)
    if env['GITHUB_EVENT_NAME']=='workflow_dispatch':
        # Genuine auxiliary workflow may be a different revision while checkout
        # remains exact PR72. Main independently records BOTH identities; these
        # inputs alone do not authenticate an event or attest checkout history.
        inputs=event.get('inputs')
        need(type(inputs)is dict and inputs=={'source_head':HEAD,
             'purpose':'OF-P02-HOSTED-STORAGE-OBSERVATION-A'},'context_refused')
        head=inputs['source_head']
    else:
        head=event.get('pull_request',{}).get('head',{}).get('sha') if env['GITHUB_EVENT_NAME']=='pull_request' else event.get('after')
    need(head==HEAD,'context_refused')


def main(args=None):
    args=sys.argv[1:] if args is None else args
    if args!=['--observe-pr72-storage']:
        print(json.dumps(blocked('default_off' if not args else 'arguments_refused'),sort_keys=True));return 2
    try:
        # A genuine event/runner is independently established by Main's hosted
        # run/job provenance. Environment shape alone is not authentication.
        env=os.environ
        hosted_environment(env)
        event=json.loads(NativePort.read_bound(env['GITHUB_EVENT_PATH'],65536))
        hosted_context(env,event)
        raw=NativePort.read_bound(PROFILE_FILE,131072)
        profile=load_profile(raw)
        port=NativePort(PurePosixPath(env['RUNNER_TEMP']))
        result=observe(profile,port)
    except BaseException as exc:
        result=blocked(exc.code if isinstance(exc,Refused) else 'observation_refused')
    print(json.dumps(result,sort_keys=True))
    # Observation exit0 is not the normal app check. No eligible mount is an
    # explicit observation, not a signal to rerun/provision/relax anything.
    return 0 if result['status']=='observation_only' else 2


if __name__=='__main__':raise SystemExit(main())
