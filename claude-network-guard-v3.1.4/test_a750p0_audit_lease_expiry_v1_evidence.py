"""Independent synthetic raw evidence fixtures, not actual Guest observations."""
import base64
import copy
import json
import unittest
import a750p0_audit_lease_expiry_v1_evidence as e

UTC='2026-11-05T00:00:00.0000000Z'
def raw(v):return json.dumps(v,separators=(',',':'),ensure_ascii=False).encode()
def snap(semantic=0,raw_mask=None):
    return dict(ConnectionGuid='0CCE9226-69AE-11D9-BED3-505054503030',ConnectionRaw=semantic if raw_mask is None else raw_mask,ConnectionSemantic=semantic,PacketDropGuid='0CCE9225-69AE-11D9-BED3-505054503030',PacketDropRaw=0,PacketDropSemantic=0,EffectiveRaw=semantic,EffectiveSemantic=semantic,UserSid=e.SID,CapturedUtc=UTC)
def fixture(mode='LeaseExpiryWhileAlive',delta=5000,nonce='a'*32):
    parent=dict(Pid=100,CreatedFileTime='134000000000000000',ImagePath=r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe');wd=dict(parent,Pid=101,CreatedFileTime='134000000000000001')
    sb=dict(HostModuleSha256='E'*64,NativeLibrarySha256=e.NATIVE,RunnerSha256=e.RUNNER,WatchdogSha256='B'*64,GuestScriptSha256='C'*64,SourceClosureSha256='D'*64)
    payload=[dict(Name=n,Bytes=100+i,Sha256=sb[k]) for i,(n,k) in enumerate(zip(e.PAYLOAD_NAMES,('NativeLibrarySha256','RunnerSha256','WatchdogSha256','GuestScriptSha256','HostModuleSha256')))];sb['SourceClosureSha256']=e.sha(('\n'.join(x['Name']+'|'+str(x['Bytes'])+'|'+x['Sha256'] for x in payload)+'\n').encode())
    request=dict(Schema='CNG_AUDIT_LEASE_EXPIRY_V1_GUEST_REQUEST',Nonce=nonce,Mode=mode,ExpectedGuestSid=e.SID,ExpectedBefore=snap(),NativeLibrarySha256=e.NATIVE,WatchdogSha256=sb['WatchdogSha256'],GuestScriptSha256=sb['GuestScriptSha256'],RunnerSha256=e.RUNNER,HostScriptSha256=sb['HostModuleSha256'])
    request_hash=e.sha(raw(request));op=dict(Schema='CNG_CFA1_WATCHDOG_OPERATION_V1',Nonce=nonce,Mode='Rehearsal',ParentPid=parent['Pid'],ParentCreatedFileTime=parent['CreatedFileTime'],ParentImagePath=parent['ImagePath'],StageRoot=r'C:\Users\Kleecat\AppData\Local\CNG-Audit-Lease-Expiry-V1-'+nonce,Before=snap(),LeaseSemantic=2,LeaseMs=5000,NativeLibrarySha256=e.NATIVE,WatchdogSha256=sb['WatchdogSha256'],GuestScriptSha256=sb['GuestScriptSha256'],RunnerSha256=e.RUNNER,ExpectedGuestSid=e.SID);oph=e.sha(raw(op));expiry=mode=='LeaseExpiryWhileAlive'
    def receipt(kind,**kwargs):return dict(Schema='CNG_CFA1_WATCHDOG_'+kind.upper()+'_V1',Nonce=nonce,OperationSha256=oph,WatchdogIdentity=wd,**kwargs)
    p=receipt('prepared',Prepared=True,Before=snap(),LeaseSemantic=2,LeaseMs=5000);m=receipt('mutation',MutationMayHaveHappened=True,LeaseSemantic=2);en=receipt('enabled',Enabled=True,Changed=True,MutationMayHaveHappened=True,Snapshot=snap(2));f=receipt('finished',Success=False,PolicyRestored=True,PacketDropUnchanged=True,Reason='LeaseExpired' if expiry else 'ParentExited',PrimaryError='CFA1_LEASEEXPIRED' if expiry else 'CFA1_PARENTEXITED',CleanupErrors=[],FinalSnapshot=snap(0,4),NativeCompletion='Unverified',Prepared=True,Enabled=True,Changed=True,MutationMayHaveHappened=True,RehearsalRestorationVerified=not expiry,UniversalProcessSurvivalProven=False,OsHardDeadlineProven=False,ProductionReady=False)
    def ctl(kind):return dict(Schema='CNG_CFA1_'+kind.upper()+'_REQUEST_V1',Nonce=nonce,OperationSha256=oph)
    events=[];now=None
    def ev(kind,value=None,name=''):
        nonlocal now
        if kind=='CoreNowMs':now=value
        events.append(dict(Ordinal=len(events)+1,Kind=kind,Utc=UTC,Ticks=len(events)+100,CoreNowMs=now,Data=dict(Name=name,Value=copy.deepcopy(value),Error=None)))
    ev('Identity',wd);ev('OpenParent',parent);ev('ParentAlive',True);ev('Query',snap())
    for c in ('enable','stop','cancel'):ev('ReadControl',None,c)
    ev('CoreNowMs',0);ev('ReceiptPersisted',p,'prepared');ev('CoreNowMs',0);ev('ReadControl',None,'cancel');ev('ParentAlive',True);ev('ReadControl',None,'stop');ev('ReadControl',ctl('enable'),'enable');ev('ParentAlive',True);ev('Query',snap());ev('CoreNowMs',0);ev('ReceiptPersisted',m,'mutation');ev('SetBegin',2);ev('SetEnd');ev('Query',snap(2));ev('ParentAlive',True);ev('ReceiptPersisted',en,'enabled')
    ev('CoreNowMs',delta);ev('ReadControl',None,'cancel');ev('ParentAlive',expiry);ev('ReadControl',None,'cancel');ev('ReceiptPersisted',ctl('cancel'),'cancel');ev('Query',snap(2));ev('SetBegin',0);ev('SetEnd');ev('Query',snap(0,4));ev('BeforeCloseParentAlive',expiry);ev('CloseParent');ev('ReceiptPersisted',f,'finished');ev('ObservationPublicationAttempt')
    o=dict(Schema='CNG_AUDIT_LEASE_EXPIRY_V1_WATCHDOG_OBSERVATION',Nonce=nonce,OperationSha256=oph,CoreSha256=e.CORE,NativeLibrarySha256=e.NATIVE,WatchdogSha256=sb['WatchdogSha256'],GuestScriptSha256=sb['GuestScriptSha256'],RunnerSha256=e.RUNNER,WatchdogIdentity=wd,ParentIdentity=parent,Clock='Stopwatch.GetTimestamp/Frequency',Frequency=10000000,ObservationComplete=True,Dropped=0,Truncated=False,Malformed=False,PrimaryError=None,CleanupErrors=[],LeaseStartCoreNowMs=0,Events=events)
    a=dict(Schema='CNG_AUDIT_LEASE_EXPIRY_V1_COORDINATOR_AFTER_WATCHDOG',Nonce=nonce,OperationSha256=oph,CoordinatorIdentity=parent,WatchdogIdentity=wd,FinishedSha256=e.sha(raw(f)),ObservationSha256=e.sha(raw(o)),Snapshot=snap(),Utc=UTC,Ticks=10000,Frequency=10000000,SelfAlive=True,NativeAttempted=False,StopSent=False,CancellationSent=False)
    result={k:None for k in e.RESULT};result.update(Schema='CNG_AUDIT_LEASE_EXPIRY_V1_COORDINATOR_RESULT',Nonce=nonce,Mode=mode,Success=expiry,SampleAccepted=expiry,LeaseExpiryWhileAliveSampleAccepted=expiry,Classification='FINITE_LEASE_EXPIRY_WHILE_ALIVE_SAMPLE_ACCEPTED' if expiry else 'REHEARSAL_INTENTIONAL_COORDINATOR_EXIT',RequestSha256=request_hash,OperationSha256=oph,Before=snap(),EnabledSnapshot=snap(2),FinalSnapshot=snap() if expiry else None,WatchdogPrepared=True,WatchdogEnabled=True,WatchdogFinished=f if expiry else None,WatchdogObservation=o if expiry else None,CoordinatorAfterWatchdog=a if expiry else None,WatchdogExitCode=0 if expiry else None,WatchdogCompletionVerified=expiry,PolicyObservedOriginal=expiry,PolicyRestored=expiry,PacketDropUnchanged=expiry,AuditPolicyChangedByLease=True,AuditPolicyMutationMayHaveHappened=True,NativeAttempted=False,NativeCompletion='Unverified',CancellationRequested=False,FallbackRestore=None,PrimaryError=None,CleanupErrors=[],UniversalProcessSurvivalProven=False,OsHardDeadlineProven=False,ProductionReady=False)
    docs={'request.json':request,'watchdog-operation.json':op,'watchdog-prepared.json':p,'watchdog-mutation.json':m,'enable.request.json':ctl('enable'),'watchdog-enabled.json':en,'coordinator-enabled.json':dict(Schema='CNG_CFA1_COORDINATOR_ENABLED_V1',Nonce=nonce,OperationSha256=oph,Snapshot=snap(2)),'cancel.request.json':ctl('cancel'),'watchdog-finished.json':f,'watchdog-observation.json':o}
    if expiry:docs.update({'coordinator-after-watchdog.json':a,'result.json':result})
    else:docs['rehearsal-exit.json']=result
    runtime=dict(WindowsVersion='10.0.26200.7171',PowerShellVersion='5.1.26100.7171',PSEdition='Desktop',ImagePath=parent['ImagePath'],ImageBytes=123456,ImageSha256='A'*64,ImageFileVersion='10.0.26100.1',CoordinatorIdentity=parent,WatchdogIdentity=wd)
    mem=dict(Startup=4294967296,Minimum=536870912,Maximum=1099511627776,DynamicMemoryEnabled=False,Buffer=20,Priority=50)
    vm=dict(VmId='4fd64c9b-5e10-401a-a834-d3996200e315',Name='CNG-A7-Disposable-Offline-20261028',State='Off',Adapters=0,Disk=r'D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx',CheckpointId='b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f',OriginalState='Off',OriginalCheckpointId='ab477f2d-9128-49e1-925b-4986a78e5d5b',Utc=UTC)
    v=dict(Schema='CNG_AUDIT_LEASE_EXPIRY_V1_OFFLINE_BUNDLE',Mode=mode,Nonce=nonce,Files=[],Launch=parent,Runtime=runtime,CoordinatorExited=True,CoordinatorExitCode=0 if expiry else 73,WatchdogExited=True,WatchdogExitCode=0,SourceBinding=sb,Payload=payload,VmBefore=vm,VmAfter=copy.deepcopy(vm),RequestSha256=request_hash,HostFinalSnapshot=snap(0,4),HostFallback=dict(Success=True,PrimaryError=None,CleanupErrors=[],PolicyRestored=True,Decision='AlreadyOriginal',SetAttempted=False),VmOffConfirmed=True,MemoryBefore=mem,MemoryRestored=copy.deepcopy(mem),EmergencyVmOff=False,PrimaryError=None,CleanupErrors=[],RehearsalBinding=dict(Nonce='b'*32,SourceBinding=sb,Accepted=True,FinishedSha256='1'*64,ReturnedSha256='2'*64,RequestSha256='3'*64,WatchdogFinishedSha256='4'*64) if expiry else None)
    def refresh():
        if expiry:
            a['FinishedSha256']=e.sha(raw(f));a['ObservationSha256']=e.sha(raw(o));result['WatchdogFinished']=f;result['WatchdogObservation']=o;result['CoordinatorAfterWatchdog']=a
        v['Files']=[dict(Name=k,Bytes=len(raw(val)),Sha256=e.sha(raw(val)),ContentBase64=base64.b64encode(raw(val)).decode()) for k,val in docs.items()]
    if expiry:
        prior,_,_=fixture('RestoreRehearsal',nonce='b'*32);v['RehearsalBinding']['Bundle']=prior;v['RehearsalBinding']['RequestSha256']=prior['RequestSha256']
    refresh();return v,docs,refresh

class EvidenceTests(unittest.TestCase):
    def test_two_modes(self):
        for mode in ('RestoreRehearsal','LeaseExpiryWhileAlive'):
            v,_,_=fixture(mode);self.assertTrue(e.validate_bundle(v)['accepted'])
    def test_exact_5000_and_4999(self):
        v,_,_=fixture(delta=5000);self.assertEqual(e.validate_bundle(v)['observed_lease_ms'],5000)
        v,_,_=fixture(delta=4999)
        with self.assertRaises(e.Rejected):e.validate_bundle(v)
    def test_rehashed_negative_evidence(self):
        for name in ('parent','reason','incomplete','missingintent','nonce','hash','creation','unknown','unknown_event','extra_set','cancel','clock','frequency','ack','source','rawreceipt','core_window','prepared_order','setfalse','native','rehearsal_ticket','fallbackset','memory','emergency','noheld'):
            with self.subTest(name=name):
                v,d,refresh=fixture();o=d['watchdog-observation.json'];events=o['Events']
                if name=='parent':next(x for x in reversed(events) if x['Kind']=='ParentAlive')['Data']['Value']=False
                elif name=='reason':d['watchdog-finished.json']['Reason']='NormalStop'
                elif name=='incomplete':o['ObservationComplete']=False
                elif name=='missingintent':del d['watchdog-mutation.json']
                elif name=='nonce':o['Nonce']='b'*32
                elif name=='hash':o['OperationSha256']='0'*64
                elif name=='creation':o['ParentIdentity']=dict(o['ParentIdentity'],CreatedFileTime='134000000000000002')
                elif name=='unknown':events[0]['Unexpected']=1
                elif name=='unknown_event':events[0]['Kind']='Invented'
                elif name=='extra_set':events[0]['Kind']='SetBegin';events[0]['Data']['Value']=2
                elif name=='cancel':next(x for x in events if x['Kind']=='ReceiptPersisted' and x['Data']['Name']=='cancel')['Data']['Name']='enabled'
                elif name=='clock':events[-1]['Ticks']=0
                elif name=='frequency':o['Frequency']=True
                elif name=='ack':d['coordinator-after-watchdog.json']['Ticks']=0
                elif name=='source':o['WatchdogSha256']='0'*64
                elif name=='rawreceipt':d['watchdog-enabled.json']['Snapshot']['ConnectionRaw']=0
                elif name=='core_window':
                    at=next(i for i,x in enumerate(events) if x['Kind']=='ReceiptPersisted' and x['Data']['Name']=='mutation')+1;events.insert(at,dict(Ordinal=0,Kind='CoreNowMs',Utc=UTC,Ticks=0,CoreNowMs=0,Data=dict(Name='',Value=0,Error=None)))
                    for i,x in enumerate(events):x['Ordinal']=i+1;x['Ticks']=i+100
                elif name=='prepared_order':
                    p=next(x for x in events if x['Kind']=='ReceiptPersisted' and x['Data']['Name']=='prepared');events.remove(p);at=next(i for i,x in enumerate(events) if x['Kind']=='ReceiptPersisted' and x['Data']['Name']=='mutation');events.insert(at+1,p)
                    for i,x in enumerate(events):x['Ordinal']=i+1;x['Ticks']=i+100
                elif name=='setfalse':next(x for x in events if x['Kind']=='SetEnd')['Data']['Value']=False
                elif name=='native':d['result.json']['NativeCompletion']='Verified'
                elif name=='rehearsal_ticket':v['RehearsalBinding']['Nonce']=v['Nonce']
                elif name=='fallbackset':v['HostFallback']['SetAttempted']=True
                elif name=='memory':v['MemoryRestored']['Priority']+=1
                elif name=='emergency':v['EmergencyVmOff']=True
                elif name=='noheld':v['WatchdogExited']=False
                refresh()
                with self.assertRaises((e.Rejected,KeyError)):e.validate_bundle(v)
    def test_rehearsal_closed_partial_result(self):
        for key,value in (('RequestSha256','0'*64),('ProductionReady',True),('NativeCompletion','Verified'),('LeaseExpiryWhileAliveSampleAccepted',True),('FinalSnapshot',snap())):
            with self.subTest(key=key):
                v,d,refresh=fixture('RestoreRehearsal');d['rehearsal-exit.json'][key]=value;refresh()
                with self.assertRaises(e.Rejected):e.validate_bundle(v)
        v,d,refresh=fixture('RestoreRehearsal');event=next(x for x in d['watchdog-observation.json']['Events'][9:] if x['Kind']=='ReadControl' and x['Data']['Name']=='cancel');event['Data']['Value']=d['cancel.request.json'];refresh()
        with self.assertRaises(e.Rejected):e.validate_bundle(v)
    def test_type_strict_nested_copies(self):
        for target in ('Before','Finished','BeforeUtc','EnabledUtc','FinalUtc','WDQueryUtc'):
            v,d,refresh=fixture()
            if target=='Before':d['result.json']['Before']=dict(d['result.json']['Before'],ConnectionRaw=False)
            elif target=='BeforeUtc':d['result.json']['Before']=dict(d['result.json']['Before'],CapturedUtc='2026-11-05T00:00:00.0000001Z')
            elif target=='EnabledUtc':d['result.json']['EnabledSnapshot']['CapturedUtc']='2026-11-05T00:00:00.0000001Z'
            elif target=='FinalUtc':d['result.json']['FinalSnapshot']['CapturedUtc']='2026-11-05T00:00:00.0000001Z'
            elif target=='WDQueryUtc':next(x for x in d['watchdog-observation.json']['Events'] if x['Kind']=='Query')['Data']['Value']['CapturedUtc']='2026-11-05T00:00:00.0000001Z'
            else:
                # Decouple the result copy from the genuine standalone receipt.
                d['result.json']['WatchdogFinished']=copy.deepcopy(d['watchdog-finished.json']);d['result.json']['WatchdogFinished']['FinalSnapshot']['PacketDropRaw']=False
            refresh()
            if target=='Finished':
                result=copy.deepcopy(d['result.json']);result['WatchdogFinished']['FinalSnapshot']['PacketDropRaw']=False
                row=next(x for x in v['Files'] if x['Name']=='result.json');content=raw(result);row.update(Bytes=len(content),Sha256=e.sha(content),ContentBase64=base64.b64encode(content).decode())
            with self.assertRaises(e.Rejected):e.validate_bundle(v)
    def test_claimed_ticket_without_raw_bundle_rejects(self):
        v,_,_=fixture();del v['RehearsalBinding']['Bundle']
        with self.assertRaises(e.Rejected):e.validate_bundle(v)
    def test_independent_baseline_capture_times(self):
        for mode in ('RestoreRehearsal','LeaseExpiryWhileAlive'):
            v,d,refresh=fixture(mode);oldoph=e.sha(raw(d['watchdog-operation.json']))
            def walk(value):
                if type(value) is dict:
                    if set(value)==set(e.SNAP):value['CapturedUtc']='2026-11-05T00:00:00.0000001Z'
                    for item in value.values():walk(item)
                elif type(value) is list:
                    for item in value:walk(item)
            for name,value in d.items():
                if name!='request.json':walk(value)
            newoph=e.sha(raw(d['watchdog-operation.json']))
            def rebind(value):
                if type(value) is dict:
                    for k,item in value.items():
                        if item==oldoph:value[k]=newoph
                        else:rebind(item)
                elif type(value) is list:
                    for item in value:rebind(item)
            for value in d.values():rebind(value)
            refresh();self.assertTrue(e.validate_bundle(v)['accepted'])
    def test_raw_hash_cannot_be_claimed(self):
        v,_,_=fixture();v['Files'][0]['Sha256']='0'*64
        with self.assertRaises(e.Rejected):e.validate_bundle(v)
    def test_duplicate_json_keys(self):
        for val in (b'{"x":1,"x":2}',b'{"x":{"k":1,"\\u006b":2}}'):
            with self.assertRaises(e.Rejected):e.parse(val)
    def test_unrecognized_bundle_fields(self):
        v,_,_=fixture();v['Accepted']=True
        with self.assertRaises(e.Rejected):e.validate_bundle(v)
if __name__=='__main__':unittest.main()
