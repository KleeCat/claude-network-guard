"""Data-only independent replay of one finite audit lease sample.

Only supplied JSON/base64 bytes are read. No process, VM, policy, network,
PowerShell, credential or subprocess API is used. A pass is a finite sample;
production authorization and OS hard deadline proof always remain false.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
from datetime import datetime

SID='S-1-5-21-3004590264-1843702673-2202981626-1001'
NATIVE='F98AE1786C4563023DD26CB4959DD1525363ACA535A421B3CCFE22273B696D97'
RUNNER='7834BC182E2FDF162566F8223466DC436C7E5B73A9DA2E411D522A9090B3BEF5'
CORE='9DAB8719B51E907686B95AE507156528CFC3A26707345ACE2AB2F2E69A13FF00'
FILES=('request.json','watchdog-operation.json','watchdog-prepared.json','watchdog-mutation.json','enable.request.json','watchdog-enabled.json','coordinator-enabled.json','cancel.request.json','watchdog-finished.json','watchdog-observation.json','coordinator-after-watchdog.json','rehearsal-exit.json','result.json')
SNAP=('ConnectionGuid','ConnectionRaw','ConnectionSemantic','PacketDropGuid','PacketDropRaw','PacketDropSemantic','EffectiveRaw','EffectiveSemantic','UserSid','CapturedUtc')
REQUEST=('Schema','Nonce','Mode','ExpectedGuestSid','ExpectedBefore','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','HostScriptSha256')
OP=('Schema','Nonce','Mode','ParentPid','ParentCreatedFileTime','ParentImagePath','StageRoot','Before','LeaseSemantic','LeaseMs','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','ExpectedGuestSid')
OBS=('Schema','Nonce','OperationSha256','CoreSha256','NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','WatchdogIdentity','ParentIdentity','Clock','Frequency','ObservationComplete','Dropped','Truncated','Malformed','PrimaryError','CleanupErrors','LeaseStartCoreNowMs','Events')
ACK=('Schema','Nonce','OperationSha256','CoordinatorIdentity','WatchdogIdentity','FinishedSha256','ObservationSha256','Snapshot','Utc','Ticks','Frequency','SelfAlive','NativeAttempted','StopSent','CancellationSent')
RESULT=('Schema','Nonce','Mode','Success','SampleAccepted','LeaseExpiryWhileAliveSampleAccepted','Classification','RequestSha256','OperationSha256','Before','EnabledSnapshot','FinalSnapshot','WatchdogPrepared','WatchdogEnabled','WatchdogFinished','WatchdogObservation','CoordinatorAfterWatchdog','WatchdogExitCode','WatchdogCompletionVerified','PolicyObservedOriginal','PolicyRestored','PacketDropUnchanged','AuditPolicyChangedByLease','AuditPolicyMutationMayHaveHappened','NativeAttempted','NativeCompletion','CancellationRequested','FallbackRestore','PrimaryError','CleanupErrors','UniversalProcessSurvivalProven','OsHardDeadlineProven','ProductionReady')
REC_BASE=('Schema','Nonce','OperationSha256','WatchdogIdentity')
REC_FIELDS={'prepared':('Prepared','Before','LeaseSemantic','LeaseMs'),'mutation':('MutationMayHaveHappened','LeaseSemantic'),'enabled':('Enabled','Changed','MutationMayHaveHappened','Snapshot'),'finished':('Success','PolicyRestored','PacketDropUnchanged','Reason','PrimaryError','CleanupErrors','FinalSnapshot','NativeCompletion','Prepared','Enabled','Changed','MutationMayHaveHappened','RehearsalRestorationVerified','UniversalProcessSurvivalProven','OsHardDeadlineProven','ProductionReady')}
KINDS=('Identity','OpenParent','ParentAlive','BeforeCloseParentAlive','CloseParent','CoreNowMs','Query','SetBegin','SetEnd','ReadControl','ReceiptPersisted','ObservationPublicationAttempt')
PAYLOAD_NAMES=('A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1','A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1','A750P0-AUDIT-LEASE-EXPIRY-V1-WATCHDOG.ps1','A750P0-AUDIT-LEASE-EXPIRY-V1-GUEST.ps1','A750P0-AUDIT-LEASE-EXPIRY-V1-HOST.ps1')

class Rejected(ValueError): pass

def same(a,b):
    if type(a) is not type(b):return False
    if type(a) is dict:return set(a)==set(b) and all(same(a[k],b[k]) for k in a)
    if type(a) is list:return len(a)==len(b) and all(same(x,y) for x,y in zip(a,b))
    return a==b

def require(ok,label):
    if not ok: raise Rejected(label)
def shape(v,keys,label): require(type(v) is dict and set(v)==set(keys),label+'_SHAPE')
def integer(v,lo=0,hi=2**63-1): return type(v) is int and lo<=v<=hi
def sha(b): return hashlib.sha256(b).hexdigest().upper()
def hashstr(v): return type(v) is str and re.fullmatch('[A-F0-9]{64}',v) is not None
def utc(v):
    require(type(v) is str and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z',v) is not None,'UTC')
    try: datetime.fromisoformat(v.replace('Z','+00:00'))
    except ValueError: raise Rejected('UTC_VALUE')
def identity(v):
    shape(v,('Pid','CreatedFileTime','ImagePath'),'IDENTITY')
    require(integer(v['Pid'],1,2**31-1) and type(v['CreatedFileTime']) is str and re.fullmatch('[1-9][0-9]{0,19}',v['CreatedFileTime']) is not None and v['ImagePath']==r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe','IDENTITY_VALUE')
def snapshot(v):
    shape(v,SNAP,'SNAPSHOT');utc(v['CapturedUtc'])
    require(v['ConnectionGuid']=='0CCE9226-69AE-11D9-BED3-505054503030' and v['PacketDropGuid']=='0CCE9225-69AE-11D9-BED3-505054503030' and v['UserSid']==SID,'SNAPSHOT_ID')
    for p in ('Connection','PacketDrop','Effective'):
        raw,sem=v[p+'Raw'],v[p+'Semantic'];require(integer(raw,0,4) and integer(sem,0,3) and sem==(0 if raw==4 else raw),'SNAPSHOT_MASK')
def baseline(a,b):
    snapshot(a);snapshot(b);return all(same(a[k],b[k]) for k in SNAP if k!='CapturedUtc')
def restored(b,a):
    snapshot(b);snapshot(a)
    return all(a[x]==b[x] for x in ('ConnectionGuid','PacketDropGuid','UserSid','ConnectionSemantic','PacketDropRaw','PacketDropSemantic','EffectiveSemantic'))
def enabled(b,a):
    snapshot(a);require(a['ConnectionSemantic']==2 and a['EffectiveSemantic']==2 and a['PacketDropRaw']==b['PacketDropRaw'] and a['PacketDropSemantic']==b['PacketDropSemantic'],'ENABLED')
def control(v,kind,nonce,oph):
    shape(v,('Schema','Nonce','OperationSha256'),'CONTROL')
    require(v==dict(Schema='CNG_CFA1_'+kind.upper()+'_REQUEST_V1',Nonce=nonce,OperationSha256=oph),'CONTROL_BINDING')
def receipt(v,kind,nonce,oph,wd):
    shape(v,REC_BASE+REC_FIELDS[kind],'RECEIPT_'+kind)
    require(v['Schema']=='CNG_CFA1_WATCHDOG_'+kind.upper()+'_V1' and v['Nonce']==nonce and v['OperationSha256']==oph and same(v['WatchdogIdentity'],wd),'RECEIPT_BINDING_'+kind)
def no_dupes(pairs):
    out={}
    for k,v in pairs:
        require(k not in out,'DUPLICATE_JSON_KEY');out[k]=v
    return out
def parse(raw):
    try: return json.loads(raw.decode('utf-8-sig'),object_pairs_hook=no_dupes,parse_constant=lambda _: (_ for _ in ()).throw(Rejected('JSON_CONSTANT')))
    except (UnicodeError,json.JSONDecodeError) as e: raise Rejected('JSON_ENCODING') from e

def decode_files(rows):
    require(type(rows) is list and len(rows)<=len(FILES),'FILES_ARRAY')
    decoded={};raws={};total=0
    for row in rows:
        shape(row,('Name','Bytes','Sha256','ContentBase64'),'RAW_ROW');n=row['Name']
        require(n in FILES and n not in decoded and integer(row['Bytes'],1,1048576) and hashstr(row['Sha256']) and type(row['ContentBase64']) is str and len(row['ContentBase64'])<=1398104,'RAW_SHAPE')
        try: raw=base64.b64decode(row['ContentBase64'],validate=True)
        except ValueError as e: raise Rejected('BASE64') from e
        total+=len(raw);require(total<=12582912 and len(raw)==row['Bytes'] and sha(raw)==row['Sha256'],'RAW_HASH')
        decoded[n]=parse(raw);raws[n]=raw
    return decoded,raws

def observation(o,op,oph,request,finished,raws,mode):
    shape(o,OBS,'OBS');nonce=request['Nonce'];parent={k:op['Parent'+k] for k in ('Pid','CreatedFileTime','ImagePath')};wd=finished['WatchdogIdentity']
    require(o['Schema']=='CNG_AUDIT_LEASE_EXPIRY_V1_WATCHDOG_OBSERVATION' and o['Nonce']==nonce and o['OperationSha256']==oph and o['CoreSha256']==CORE,'OBS_BINDING')
    for k in ('NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256'):require(o[k]==request[k],'OBS_SOURCE')
    identity(o['WatchdogIdentity']);identity(o['ParentIdentity']);require(same(o['WatchdogIdentity'],wd) and same(o['ParentIdentity'],parent),'OBS_IDENTITY')
    require(o['Clock']=='Stopwatch.GetTimestamp/Frequency' and integer(o['Frequency'],1) and o['ObservationComplete'] is True and o['Dropped']==0 and type(o['Dropped']) is int and o['Truncated'] is False and o['Malformed'] is False and o['PrimaryError'] is None and o['CleanupErrors']==[],'OBS_COMPLETE')
    events=o['Events'];require(type(events) is list and 1<=len(events)<=2048 and len(raws['watchdog-observation.json'])<=1048576,'OBS_BOUND')
    now=None;prev_ticks=-1;last_now=-1;mutation=None;last_parent=None;core_round=[];sets=[];ends=[];queries=[];persist={};closed=[];beforeclose=[];pub=[];identities=[];opens=[]
    for ordinal,e in enumerate(events,1):
        shape(e,('Ordinal','Kind','Utc','Ticks','CoreNowMs','Data'),'EVENT');shape(e['Data'],('Name','Value','Error'),'EVENT_DATA');d=e['Data'];kind=e['Kind'];utc(e['Utc'])
        require(integer(e['Ordinal'],1,2048) and e['Ordinal']==ordinal and kind in KINDS and integer(e['Ticks']) and e['Ticks']>=prev_ticks,'EVENT_ORDER');prev_ticks=e['Ticks']
        require(type(d['Name']) is str and (d['Error'] is None or type(d['Error']) is str and len(d['Error'])<=512),'EVENT_DATA_TYPE');require(d['Error'] is None,'EVENT_FAILED')
        if kind=='CoreNowMs':
            require(integer(d['Value']) and d['Value']>=last_now,'CORE_CLOCK');last_now=now=d['Value'];core_round.append((ordinal,now));last_parent=None
        require(e['CoreNowMs']==now and (now is None or integer(e['CoreNowMs'])),'CORE_CLOCK_CACHE')
        if kind not in ('ReadControl','ReceiptPersisted'):require(d['Name']=='','EVENT_NAME')
        if kind=='ParentAlive':require(type(d['Value']) is bool,'PARENT_BOOL');last_parent=(ordinal,d['Value'],now)
        elif kind=='BeforeCloseParentAlive':require(type(d['Value']) is bool,'PARENT_BOOL');beforeclose.append(e)
        elif kind=='SetBegin':require(integer(d['Value'],0,3),'SET_VALUE');sets.append(e)
        elif kind=='SetEnd':require(d['Value'] is None,'SET_RETURN');ends.append(e)
        elif kind=='Query':snapshot(d['Value']);queries.append(e)
        elif kind=='Identity':identity(d['Value']);require(same(d['Value'],wd),'EVENT_WD_ID');identities.append(e)
        elif kind=='OpenParent':identity(d['Value']);require(same(d['Value'],parent),'EVENT_PARENT_ID');opens.append(e)
        elif kind=='CloseParent':require(d['Value'] is None,'CLOSE_VALUE');closed.append(e)
        elif kind=='ObservationPublicationAttempt':require(d['Value'] is None,'PUBLICATION_VALUE');pub.append(e)
        elif kind=='ReadControl':
            require(d['Name'] in ('enable','stop','cancel'),'CONTROL_NAME')
            if d['Value'] is not None:control(d['Value'],d['Name'],nonce,oph)
            if d['Name']=='stop':require(d['Value'] is None,'NO_STOP')
            if d['Name'] in ('cancel','stop'):require(d['Value'] is None,'COORDINATOR_CANCELLED')
        elif kind=='ReceiptPersisted':
            k=d['Name'];require(k in ('prepared','mutation','enabled','cancel','finished') and k not in persist,'PERSIST_KIND');persist[k]=e
            if k=='cancel':control(d['Value'],'cancel',nonce,oph)
            else:receipt(d['Value'],k,nonce,oph,wd)
            require(same(d['Value'],parse(raws['cancel.request.json' if k=='cancel' else 'watchdog-'+k+'.json'])),'PERSIST_RAW_EQ')
            if k=='mutation':mutation=now
    require(set(persist)=={'prepared','mutation','enabled','cancel','finished'} and len(identities)==len(opens)==len(closed)==len(beforeclose)==len(pub)==1,'OBS_REQUIRED')
    require([e['Data']['Value'] for e in sets]==[2,0] and len(ends)==2 and sets[0]['Ordinal']<ends[0]['Ordinal']<sets[1]['Ordinal']<ends[1]['Ordinal'],'WD_EXACT_TWO_SETS')
    require(persist['prepared']['Ordinal']<persist['mutation']['Ordinal']<sets[0]['Ordinal']<persist['enabled']['Ordinal']<persist['cancel']['Ordinal']<sets[1]['Ordinal'],'OWNERSHIP_CANCEL_ORDER')
    require(integer(mutation) and mutation==o['LeaseStartCoreNowMs'] and integer(o['LeaseStartCoreNowMs']),'EXACT_LEASE_START')
    require(not any(e['Kind']=='CoreNowMs' and persist['mutation']['Ordinal']<e['Ordinal']<sets[0]['Ordinal'] for e in events),'LEASE_CAUSAL_WINDOW')
    require(len(queries)==5 and restored(op['Before'],queries[-1]['Data']['Value']) and ends[1]['Ordinal']<queries[-1]['Ordinal']<beforeclose[0]['Ordinal']<closed[0]['Ordinal']<persist['finished']['Ordinal']<pub[0]['Ordinal'] and pub[0]['Ordinal']==len(events),'RESTORE_CLOSE_ORDER')
    require(same(queries[0]['Data']['Value'],parse(raws['watchdog-prepared.json'])['Before']) and same(queries[2]['Data']['Value'],parse(raws['watchdog-enabled.json'])['Snapshot']) and same(queries[4]['Data']['Value'],finished['FinalSnapshot']),'QUERY_RAW_MIRROR')
    observation_prefix(events,persist['mutation']['Ordinal'],persist['enabled']['Ordinal'],core_round[-1][0],mutation)
    suffix=('CoreNowMs','ReadControl','ParentAlive','ReadControl','ReceiptPersisted','Query','SetBegin','SetEnd','Query','BeforeCloseParentAlive','CloseParent','ReceiptPersisted','ObservationPublicationAttempt')
    lastord=core_round[-1][0];require(tuple(x['Kind'] for x in events[lastord-1:])==suffix,'EXACT_CORE_SUFFIX')
    for offset in (1,3):require(events[lastord-1+offset]['Data']['Name']=='cancel' and events[lastord-1+offset]['Data']['Value'] is None,'SUFFIX_CANCEL')
    enabled(op['Before'],events[lastord+4]['Data']['Value'])
    for q in queries[:2]:require(all(q['Data']['Value'][k]==op['Before'][k] for k in SNAP if k!='CapturedUtc'),'OBS_BEFORE')
    enabled(op['Before'],queries[2]['Data']['Value'])
    if mode=='LeaseExpiryWhileAlive':
        require(core_round and last_parent is not None and last_parent[1] is True and last_parent[2]==core_round[-1][1] and core_round[-1][1]-mutation>=5000 and beforeclose[0]['Data']['Value'] is True,'EXPIRY_ALIVE_5000')
        lastord=core_round[-1][0]
        require(any(e['Kind']=='ReadControl' and e['Data']['Name']=='cancel' and e['Data']['Value'] is None and lastord<e['Ordinal']<last_parent[0] for e in events),'EXPIRY_ROUND_CANCEL_FIRST')
        require(last_parent[0]<persist['cancel']['Ordinal'],'EXPIRY_ROUND_PARENT')
    else: require(last_parent is not None and last_parent[1] is False and beforeclose[0]['Data']['Value'] is False,'REHEARSAL_PARENT_EXIT')
    require(all(x['Data']['Value'] is True for x in events[:core_round[-1][0]-1] if x['Kind']=='ParentAlive'),'PREFIX_PARENT_ALIVE')
    return {'lease_start_core_now_ms':mutation,'last_core_now_ms':last_now,'observed_lease_ms':last_now-mutation,'watchdog_set_semantics':[2,0]}

def validate_raw(rows,mode,nonce,launch,runtime,coordinator_exit,watchdog_exit,source_binding,request_hash):
    require(mode in ('RestoreRehearsal','LeaseExpiryWhileAlive') and type(nonce) is str and re.fullmatch('[a-f0-9]{32}',nonce) is not None,'MODE_NONCE')
    identity(launch);d,raws=decode_files(rows)
    required=set(FILES)-({'coordinator-after-watchdog.json','result.json'} if mode=='RestoreRehearsal' else {'rehearsal-exit.json'})
    require(set(d)==required,'RAW_CLOSED_SET')
    r=d['request.json'];op=d['watchdog-operation.json'];f=d['watchdog-finished.json'];shape(r,REQUEST,'REQUEST');shape(op,OP,'OPERATION')
    require(r['Schema']=='CNG_AUDIT_LEASE_EXPIRY_V1_GUEST_REQUEST' and r['Nonce']==nonce and r['Mode']==mode and r['ExpectedGuestSid']==SID and hashstr(request_hash) and sha(raws['request.json'])==request_hash,'REQUEST_BINDING')
    for k in ('NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256','HostScriptSha256'):require(hashstr(r[k]) and r[k]==source_binding['HostModuleSha256' if k=='HostScriptSha256' else k],'REQUEST_SOURCE')
    require(r['NativeLibrarySha256']==NATIVE and r['RunnerSha256']==RUNNER,'FROZEN_NATIVE_RUNNER')
    b=r['ExpectedBefore'];snapshot(b);require(all(b[x]==0 for x in ('ConnectionSemantic','EffectiveSemantic','PacketDropSemantic')),'ZERO_BASELINE')
    oph=sha(raws['watchdog-operation.json']);require(op['Schema']=='CNG_CFA1_WATCHDOG_OPERATION_V1' and op['Nonce']==nonce and op['Mode']=='Rehearsal' and op['LeaseMs']==5000 and type(op['LeaseMs']) is int and op['LeaseSemantic']==2 and type(op['LeaseSemantic']) is int and baseline(op['Before'],b) and op['ExpectedGuestSid']==SID and op['StageRoot']==r'C:\Users\Kleecat\AppData\Local\CNG-Audit-Lease-Expiry-V1-'+nonce,'OP_BINDING')
    require(same({k:op['Parent'+k] for k in ('Pid','CreatedFileTime','ImagePath')},launch),'PARENT_BINDING')
    for k in ('NativeLibrarySha256','WatchdogSha256','GuestScriptSha256','RunnerSha256'):require(op[k]==r[k],'OP_SOURCE')
    wd=f['WatchdogIdentity'];identity(wd);require(wd['Pid']!=launch['Pid'],'WD_SEPARATE')
    for k in REC_FIELDS:receipt(d['watchdog-'+k+'.json'],k,nonce,oph,wd)
    p,e,m=d['watchdog-prepared.json'],d['watchdog-enabled.json'],d['watchdog-mutation.json']
    require(p['Prepared'] is True and baseline(p['Before'],b) and integer(p['LeaseSemantic'],2,2) and integer(p['LeaseMs'],5000,5000) and m['MutationMayHaveHappened'] is True and integer(m['LeaseSemantic'],2,2),'PREPARED_MUTATION')
    for k in ('Enabled','Changed','MutationMayHaveHappened'):require(e[k] is True,'ENABLED_CLAIM')
    enabled(b,e['Snapshot']);control(d['enable.request.json'],'enable',nonce,oph);control(d['cancel.request.json'],'cancel',nonce,oph)
    ce=d['coordinator-enabled.json'];shape(ce,('Schema','Nonce','OperationSha256','Snapshot'),'COORD_ENABLED');require(ce['Schema']=='CNG_CFA1_COORDINATOR_ENABLED_V1' and ce['Nonce']==nonce and ce['OperationSha256']==oph,'COORD_ENABLED_BINDING');enabled(b,ce['Snapshot'])
    reason='ParentExited' if mode=='RestoreRehearsal' else 'LeaseExpired';primary='CFA1_PARENTEXITED' if mode=='RestoreRehearsal' else 'CFA1_LEASEEXPIRED'
    require(f['Reason']==reason and f['PrimaryError']==primary and f['Success'] is False and f['NativeCompletion']=='Unverified' and f['CleanupErrors']==[] and f['RehearsalRestorationVerified'] is (mode=='RestoreRehearsal'),'ORIGINAL_FINISHED_DISPOSITION')
    for k in ('Prepared','Enabled','Changed','MutationMayHaveHappened','PolicyRestored','PacketDropUnchanged'):require(f[k] is True,'FINISHED_CLAIM')
    for k in ('UniversalProcessSurvivalProven','OsHardDeadlineProven','ProductionReady'):require(f[k] is False,'BROAD_CLAIM')
    require(restored(b,f['FinalSnapshot']),'WD_FINAL');require(type(coordinator_exit) is int and coordinator_exit==(73 if mode=='RestoreRehearsal' else 0) and type(watchdog_exit) is int and watchdog_exit==0,'ACTUAL_EXIT')
    validate_runtime(runtime,launch,wd)
    metrics=observation(d['watchdog-observation.json'],op,oph,r,f,raws,mode)
    if mode=='LeaseExpiryWhileAlive':
        a=d['coordinator-after-watchdog.json'];shape(a,ACK,'ACK');require(a['Schema']=='CNG_AUDIT_LEASE_EXPIRY_V1_COORDINATOR_AFTER_WATCHDOG' and a['Nonce']==nonce and a['OperationSha256']==oph and same(a['CoordinatorIdentity'],launch) and same(a['WatchdogIdentity'],wd) and a['FinishedSha256']==sha(raws['watchdog-finished.json']) and a['ObservationSha256']==sha(raws['watchdog-observation.json']),'ACK_BINDING')
        utc(a['Utc']);require(integer(a['Ticks']) and a['Frequency']==d['watchdog-observation.json']['Frequency'] and integer(a['Frequency'],1) and a['Ticks']>=d['watchdog-observation.json']['Events'][-1]['Ticks'] and a['SelfAlive'] is True and all(a[k] is False for k in ('NativeAttempted','StopSent','CancellationSent')) and restored(b,a['Snapshot']),'ACK_FACTS')
        result=d['result.json'];snapshot(result['Before']);shape(result,RESULT,'RESULT');require(result['Schema']=='CNG_AUDIT_LEASE_EXPIRY_V1_COORDINATOR_RESULT' and result['Nonce']==nonce and result['Mode']==mode and result['RequestSha256']==request_hash and result['OperationSha256']==oph and baseline(result['Before'],b),'RESULT_BINDING')
        for k in ('Success','SampleAccepted','LeaseExpiryWhileAliveSampleAccepted','WatchdogPrepared','WatchdogEnabled','WatchdogCompletionVerified','PolicyObservedOriginal','PolicyRestored','PacketDropUnchanged','AuditPolicyChangedByLease','AuditPolicyMutationMayHaveHappened'):require(result[k] is True,'RESULT_CLAIM')
        for k in ('NativeAttempted','CancellationRequested','UniversalProcessSurvivalProven','OsHardDeadlineProven','ProductionReady'):require(result[k] is False,'RESULT_FALSE_CLAIM')
        require(same(result['Before'],op['Before']) and same(result['EnabledSnapshot'],ce['Snapshot']) and same(result['FinalSnapshot'],a['Snapshot']),'COORDINATOR_SNAPSHOT_MIRRORS')
        enabled(b,result['EnabledSnapshot']);require(result['Classification']=='FINITE_LEASE_EXPIRY_WHILE_ALIVE_SAMPLE_ACCEPTED','TARGET_CLASSIFICATION')
        require(result['WatchdogExitCode']==0 and type(result['WatchdogExitCode']) is int and result['NativeCompletion']=='Unverified' and result['FallbackRestore'] is None and result['PrimaryError'] is None and result['CleanupErrors']==[] and restored(b,result['FinalSnapshot']),'RESULT_DISPOSITION')
        for key,file in (('WatchdogFinished','watchdog-finished.json'),('WatchdogObservation','watchdog-observation.json'),('CoordinatorAfterWatchdog','coordinator-after-watchdog.json')):require(same(result[key],d[file]),'RESULT_RAW_EQ')
    else:
        result=d['rehearsal-exit.json'];shape(result,RESULT,'REHEARSAL_RESULT')
        require(result['Schema']=='CNG_AUDIT_LEASE_EXPIRY_V1_COORDINATOR_RESULT' and result['Nonce']==nonce and result['Mode']==mode and result['RequestSha256']==request_hash and result['OperationSha256']==oph and result['Classification']=='REHEARSAL_INTENTIONAL_COORDINATOR_EXIT' and result['NativeCompletion']=='Unverified' and result['PrimaryError'] is None and result['CleanupErrors']==[],'REHEARSAL_EXIT')
        for key in ('Success','SampleAccepted','LeaseExpiryWhileAliveSampleAccepted','NativeAttempted','CancellationRequested','UniversalProcessSurvivalProven','OsHardDeadlineProven','ProductionReady','WatchdogCompletionVerified','PolicyObservedOriginal','PolicyRestored','PacketDropUnchanged'):require(result[key] is False,'REHEARSAL_FALSE_FLAGS')
        for key in ('WatchdogPrepared','WatchdogEnabled','AuditPolicyChangedByLease','AuditPolicyMutationMayHaveHappened'):require(result[key] is True,'REHEARSAL_TRUE_FLAGS')
        for key in ('WatchdogFinished','WatchdogObservation','CoordinatorAfterWatchdog','WatchdogExitCode','FallbackRestore','FinalSnapshot'):require(result[key] is None,'REHEARSAL_NULL_FIELDS')
        snapshot(result['Before']);require(baseline(result['Before'],b) and same(result['Before'],op['Before']) and same(result['EnabledSnapshot'],ce['Snapshot']),'REHEARSAL_BEFORE');enabled(b,result['EnabledSnapshot'])

    return dict(accepted=True,mode=mode,nonce=nonce,operation_sha256=oph,request_sha256=request_hash,**metrics,production_authorized=False,os_hard_deadline_proved=False)

def validate_runtime(r,launch,wd):
    shape(r,('WindowsVersion','PowerShellVersion','PSEdition','ImagePath','ImageBytes','ImageSha256','ImageFileVersion','CoordinatorIdentity','WatchdogIdentity'),'RUNTIME')
    require(type(r['WindowsVersion']) is str and re.fullmatch(r'10\.0\.\d+(?:\.\d+)?',r['WindowsVersion']) is not None and type(r['PowerShellVersion']) is str and r['PowerShellVersion'].startswith('5.1.') and r['PSEdition']=='Desktop' and r['ImagePath']==launch['ImagePath'] and integer(r['ImageBytes'],1,16777216) and hashstr(r['ImageSha256']) and type(r['ImageFileVersion']) is str and 1<=len(r['ImageFileVersion'])<=128 and same(r['CoordinatorIdentity'],launch) and same(r['WatchdogIdentity'],wd),'RUNTIME_BINDING')

def validate_vm(v):
    shape(v,('VmId','Name','State','Adapters','Disk','CheckpointId','OriginalState','OriginalCheckpointId','Utc'),'VM');utc(v['Utc'])
    require(v['VmId']=='4fd64c9b-5e10-401a-a834-d3996200e315' and v['Name']=='CNG-A7-Disposable-Offline-20261028' and v['State']=='Off' and integer(v['Adapters'],0,0) and type(v['Disk']) is str and v['Disk'].lower()==r'D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'.lower() and v['CheckpointId']=='b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f' and v['OriginalState']=='Off' and v['OriginalCheckpointId']=='ab477f2d-9128-49e1-925b-4986a78e5d5b','VM_EXACT')

def validate_payload(payload,source):
    require(type(payload) is list and len(payload)==5,'PAYLOAD_ARTIFACT')
    source_fields=('NativeLibrarySha256','RunnerSha256','WatchdogSha256','GuestScriptSha256','HostModuleSha256');lines=[]
    for i,row in enumerate(payload):
        shape(row,('Name','Bytes','Sha256'),'PAYLOAD_ROW');require(row['Name']==PAYLOAD_NAMES[i] and integer(row['Bytes'],1,131072) and row['Sha256']==source[source_fields[i]],'PAYLOAD_SOURCE_BINDING');lines.append(row['Name']+'|'+str(row['Bytes'])+'|'+row['Sha256'])
    require(sha(('\n'.join(lines)+'\n').encode())==source['SourceClosureSha256'],'SOURCE_CLOSURE_DIGEST')

def validate_bundle(v,_depth=0):
    require(_depth<=1,'BUNDLE_RECURSION_BOUND')
    shape(v,('Schema','Mode','Nonce','Files','Launch','Runtime','CoordinatorExited','CoordinatorExitCode','WatchdogExited','WatchdogExitCode','SourceBinding','Payload','RequestSha256','VmBefore','VmAfter','HostFinalSnapshot','HostFallback','VmOffConfirmed','MemoryBefore','MemoryRestored','EmergencyVmOff','PrimaryError','CleanupErrors','RehearsalBinding'),'BUNDLE')
    require(v['Schema']=='CNG_AUDIT_LEASE_EXPIRY_V1_OFFLINE_BUNDLE' and v['CoordinatorExited'] is True and v['WatchdogExited'] is True and v['VmOffConfirmed'] is True and v['EmergencyVmOff'] is False and v['PrimaryError'] is None and v['CleanupErrors']==[],'HOST_DISPOSITION')
    validate_vm(v['VmBefore']);validate_vm(v['VmAfter'])
    sb=v['SourceBinding'];shape(sb,('HostModuleSha256','NativeLibrarySha256','RunnerSha256','WatchdogSha256','GuestScriptSha256','SourceClosureSha256'),'SOURCE_BINDING');require(all(hashstr(x) for x in sb.values()),'SOURCE_HASH')
    validate_payload(v['Payload'],sb)
    out=validate_raw(v['Files'],v['Mode'],v['Nonce'],v['Launch'],v['Runtime'],v['CoordinatorExitCode'],v['WatchdogExitCode'],sb,v['RequestSha256'])
    decoded,_=decode_files(v['Files']);require(restored(decoded['request.json']['ExpectedBefore'],v['HostFinalSnapshot']),'HOST_FINAL')
    fallback=v['HostFallback'];shape(fallback,('Success','PrimaryError','CleanupErrors','PolicyRestored','Decision','SetAttempted'),'HOST_FALLBACK');require(same(fallback,dict(Success=True,PrimaryError=None,CleanupErrors=[],PolicyRestored=True,Decision='AlreadyOriginal',SetAttempted=False)),'HOST_FALLBACK_SET')
    for m in (v['MemoryBefore'],v['MemoryRestored']):
        shape(m,('Startup','Minimum','Maximum','DynamicMemoryEnabled','Buffer','Priority'),'MEMORY');require(all(integer(m[k],1) for k in ('Startup','Minimum','Maximum')) and type(m['DynamicMemoryEnabled']) is bool and integer(m['Buffer'],0,100) and integer(m['Priority'],0,100),'MEMORY_TYPES')
    require(v['MemoryBefore']==v['MemoryRestored'] and v['MemoryBefore']['Startup']==4294967296 and v['MemoryBefore']['DynamicMemoryEnabled'] is False,'MEMORY_RESTORE')
    if v['Mode']=='LeaseExpiryWhileAlive':
        ticket=v['RehearsalBinding'];shape(ticket,('Nonce','SourceBinding','Accepted','FinishedSha256','ReturnedSha256','RequestSha256','WatchdogFinishedSha256','Bundle'),'REHEARSAL_BINDING');require(ticket['Nonce']!=v['Nonce'] and re.fullmatch('[a-f0-9]{32}',ticket['Nonce']) is not None and same(ticket['SourceBinding'],sb) and ticket['Accepted'] is True and all(hashstr(ticket[k]) for k in ('FinishedSha256','ReturnedSha256','RequestSha256','WatchdogFinishedSha256')),'SAME_SOURCE_REHEARSAL')
        prior=ticket['Bundle'];require(prior['Mode']=='RestoreRehearsal' and prior['Nonce']==ticket['Nonce'] and same(prior['SourceBinding'],sb) and prior['RequestSha256']==ticket['RequestSha256'],'REHEARSAL_RAW_BUNDLE_BINDING');validate_bundle(prior,_depth+1)
    else:require(v['RehearsalBinding'] is None,'REHEARSAL_BINDING_UNEXPECTED')
    return out

def observation_prefix(events,mutation_ord,enabled_ord,expiry_ord,lease_start):
    prefix=('Identity:','OpenParent:','ParentAlive:','Query:','ReadControl:enable','ReadControl:stop','ReadControl:cancel','CoreNowMs:','ReceiptPersisted:prepared')
    enabling=('CoreNowMs:','ReadControl:cancel','ParentAlive:','ReadControl:stop','ReadControl:enable','ParentAlive:','Query:','CoreNowMs:','ReceiptPersisted:mutation','SetBegin:','SetEnd:','Query:','ParentAlive:','ReceiptPersisted:enabled')
    waiting=('CoreNowMs:','ReadControl:cancel','ParentAlive:','ReadControl:stop','ReadControl:enable')
    armed=('CoreNowMs:','ReadControl:cancel','ParentAlive:','ReadControl:stop')
    enable_index=mutation_ord-9;poll_index=enabled_ord;expiry_index=expiry_ord-1
    require(enable_index>=len(prefix) and (enable_index-len(prefix))%len(waiting)==0 and enabled_ord==enable_index+len(enabling) and expiry_index>=poll_index and (expiry_index-poll_index)%len(armed)==0,'EXACT_CORE_PREFIX')
    def labels(section):return tuple(x['Kind']+':'+x['Data']['Name'] for x in section)
    require(labels(events[:len(prefix)])==prefix,'PREPARE_PREFIX')
    require(all(events[i]['Data']['Value'] is None for i in (4,5,6)),'PRECREATED_CONTROL')
    prepared_now=events[7]['Data']['Value']
    for i in range(len(prefix),enable_index,len(waiting)):
        require(labels(events[i:i+len(waiting)])==waiting and events[i]['Data']['Value']-prepared_now<15000 and events[i+4]['Data']['Value'] is None,'PRE_ENABLE_LOOP')
    require(labels(events[enable_index:enable_index+len(enabling)])==enabling and events[enable_index]['Data']['Value']-prepared_now<15000 and events[enable_index+4]['Data']['Value'] is not None and events[enable_index+7]['Data']['Value']==lease_start,'ENABLING_GRAMMAR')
    for i in range(poll_index,expiry_index,len(armed)):
        require(labels(events[i:i+len(armed)])==armed and events[i]['Data']['Value']-lease_start<5000,'ENABLED_POLL_GRAMMAR')

def local_path(value):
    # WSL reads Windows artifacts without executing or contacting Windows.
    if re.match(r'^\\\\wsl(?:\.localhost|\$)\\[^\\]+\\',str(value),re.I):
        value='/'+str(value).split('\\',4)[4].replace('\\','/')
    if re.match(r'^[A-Za-z]:\\',str(value)):
        value='/mnt/'+str(value)[0].lower()+'/'+str(value)[3:].replace('\\','/')
    return Path(value)

def load_host_bundle(finished_path,operation_path,_depth=0):
    require(_depth<=1,'REHEARSAL_RECURSION_BOUND')
    finished_path=local_path(finished_path);operation_path=local_path(operation_path)
    hraw=finished_path.read_bytes();h=parse(hraw);operation=parse(operation_path.read_bytes())
    shape(h,('Schema','Nonce','Mode','PrimaryError','SourceBinding','CleanupErrors','Recovery','RehearsalAccepted','SampleAccepted','Payload','RequestSha256','ReturnedSha256','WatchdogFinishedSha256','EmergencyVmOff','AutomaticRetry','HostImagesExecuted','HostAuditChanged','ProductionAuthorized','HardDeadlineProved','Utc'),'HOST_FINISHED');utc(h['Utc'])
    shape(operation,('Schema','Nonce','Mode','VmId','ExpectedGuestSid','GuestStageRoot','AutomaticRetry','ProductionAuthorized','Payload','RehearsalReceiptPath','RehearsalReceiptSha256'),'HOST_OPERATION')
    require(operation['Schema']=='CNG_AUDIT_LEASE_EXPIRY_V1_HOST_OPERATION' and operation['VmId']=='4fd64c9b-5e10-401a-a834-d3996200e315' and operation['ExpectedGuestSid']==SID and operation['AutomaticRetry'] is False and operation['ProductionAuthorized'] is False,'HOST_OPERATION_SCOPE')
    nonce=h['Nonce'];mode=h['Mode'];root=finished_path.parent;tag='audit-lease-expiry-v1-'+nonce
    require(finished_path.name==tag+'-finished.json' and operation_path.parent==root and operation_path.name==tag+'-operation.json','HOST_ARTIFACT_PATH')
    require(operation['Nonce']==nonce and operation['Mode']==mode and h['Schema']=='CNG_AUDIT_LEASE_EXPIRY_V1_HOST_FINISHED','HOST_ARTIFACT_BINDING')
    returned_raw=(root/(tag+'-returned.json')).read_bytes();returned=parse(returned_raw)
    envelope_fields=('Nonce','Files','CoordinatorExited','CoordinatorExitCode','WatchdogExited','WatchdogExitCode','CoordinatorIdentity','WatchdogIdentity','Runtime')
    require(type(returned) is dict and set(envelope_fields)<=set(returned)<=set(envelope_fields)|{'PSComputerName','RunspaceId','PSShowComputerName'},'RETURNED_SHAPE')
    returned={k:returned[k] for k in envelope_fields}
    require(returned['Nonce']==nonce and sha(returned_raw)==h['ReturnedSha256'],'RETURNED_RAW_HASH')
    d,raws=decode_files(returned['Files']);request_raw=(root/(tag+'-request.json')).read_bytes();require(sha(request_raw)==h['RequestSha256'] and request_raw==raws['request.json'] and sha(raws['watchdog-finished.json'])==h['WatchdogFinishedSha256'],'HOST_RAW_CLOSURE')
    evidence_root=root/(tag+'-evidence');require(evidence_root.is_dir() and {p.name for p in evidence_root.iterdir()}==set(raws),'EXPORTED_RAW_CLOSED_SET')
    for name,content in raws.items():require((evidence_root/name).is_file() and not (evidence_root/name).is_symlink() and (evidence_root/name).read_bytes()==content,'EXPORTED_RAW_CHANGED')
    policy_before=parse((root/(tag+'-policy-before.json')).read_bytes());snapshot(policy_before);require(same(policy_before,d['request.json']['ExpectedBefore']),'EXPORTED_POLICY_BEFORE_BINDING')
    recovery_raw=(root/(tag+'-recovery-before-off.json')).read_bytes();before_off=parse(recovery_raw);recovery=h['Recovery']
    recovery_fields=('Schema','PrimaryError','CleanupErrors','NativeCompletionVerified','CoordinatorCompletionVerified','WatchdogCompletionVerified','PolicyObservedOriginal','RestoreAttempted','PolicyRestored','IndependentFinalSnapshot','GuestRestoreResult','RecoveryPersisted','VmOffAttempted','VmOffConfirmed','MemoryRestored','Success','ProductionAuthorized','HardDeadlineProved')
    shape(before_off,recovery_fields,'RECOVERY_BEFORE_OFF');shape(recovery,recovery_fields,'HOST_RECOVERY')
    for rec in (before_off,recovery):require(rec['Schema']=='CNG_AUDIT_LEASE_EXPIRY_V1_HOST_RECOVERY' and all(rec[k] is False for k in ('NativeCompletionVerified','ProductionAuthorized','HardDeadlineProved')),'RECOVERY_SCOPE')
    require(before_off['PrimaryError'] is None and type(before_off['CleanupErrors']) is list and before_off['CleanupErrors']==[] and before_off['PolicyObservedOriginal'] is True and before_off['RestoreAttempted'] is True and before_off['PolicyRestored'] is True and before_off['CoordinatorCompletionVerified'] is True and before_off['WatchdogCompletionVerified'] is True and same(before_off['GuestRestoreResult'],recovery['GuestRestoreResult']) and same(before_off['IndependentFinalSnapshot'],recovery['IndependentFinalSnapshot']),'RECOVERY_BEFORE_OFF')
    require(recovery['Success'] is True and recovery['RecoveryPersisted'] is True and recovery['CleanupErrors']==[] and recovery['PrimaryError'] is None,'RECOVERY_DISPOSITION')
    mem_before=parse((root/(tag+'-memory-before.json')).read_bytes());mem_restored=parse((root/(tag+'-memory-restored.json')).read_bytes());require(mem_restored['Restored'] is True,'MEMORY_ARTIFACT')
    vm_before=parse((root/(tag+'-before.json')).read_bytes());require(vm_before['VmId']=='4fd64c9b-5e10-401a-a834-d3996200e315' and vm_before['State']=='Off' and vm_before['Adapters']==0 and vm_before['CheckpointId']=='b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f','VM_ARTIFACT')
    vm_after=parse((root/(tag+'-after.json')).read_bytes());require(vm_after['State']=='Off' and vm_after['Adapters']==0 and all(vm_after[k]==vm_before[k] for k in ('VmId','Name','Disk','CheckpointId','OriginalState','OriginalCheckpointId')),'VM_FINAL_ARTIFACT')
    fallback=recovery['GuestRestoreResult'];require(restored(policy_before,fallback['FinalSnapshot']),'RESTORE_FINAL_SNAPSHOT');fallback_fields=('Success','PrimaryError','CleanupErrors','PolicyRestored','Decision','SetAttempted');require(all(k in fallback for k in fallback_fields),'FALLBACK_RESULT_FIELDS')
    source=h['SourceBinding'];payload=h['Payload'];require(payload==operation['Payload'] and type(payload) is list and len(payload)==5,'PAYLOAD_ARTIFACT')
    source_fields=('NativeLibrarySha256','RunnerSha256','WatchdogSha256','GuestScriptSha256','HostModuleSha256');lines=[]
    for i,row in enumerate(payload):
        shape(row,('Name','Bytes','Sha256'),'PAYLOAD_ROW');require(row['Name']==PAYLOAD_NAMES[i] and integer(row['Bytes'],1,131072) and row['Sha256']==source[source_fields[i]],'PAYLOAD_SOURCE_BINDING');lines.append(row['Name']+'|'+str(row['Bytes'])+'|'+row['Sha256'])
    require(sha(('\n'.join(lines)+'\n').encode())==source['SourceClosureSha256'],'SOURCE_CLOSURE_DIGEST')
    ticket=None
    if mode=='LeaseExpiryWhileAlive':
        require(h['SampleAccepted'] is True and h['RehearsalAccepted'] is False,'HOST_TARGET_ACCEPTED')
        previous=local_path(operation['RehearsalReceiptPath']);require(previous.parent==root and sha(previous.read_bytes())==operation['RehearsalReceiptSha256'],'REHEARSAL_RAW_RECEIPT')
        prior=load_host_bundle(previous,root/(previous.name.replace('-finished.json','-operation.json')),_depth+1)
        prior_result=validate_bundle(prior);require(prior_result['accepted'] is True and prior['Mode']=='RestoreRehearsal' and same(prior['SourceBinding'],source) and prior['Nonce']!=nonce,'REHEARSAL_INDEPENDENT_REPLAY')
        old=parse(previous.read_bytes());ticket=dict(Nonce=prior['Nonce'],SourceBinding=source,Accepted=True,FinishedSha256=sha(previous.read_bytes()),ReturnedSha256=old['ReturnedSha256'],RequestSha256=old['RequestSha256'],WatchdogFinishedSha256=old['WatchdogFinishedSha256'],Bundle=prior)
    else:require(h['RehearsalAccepted'] is True and h['SampleAccepted'] is False and operation['RehearsalReceiptPath']=='' and operation['RehearsalReceiptSha256']=='','HOST_REHEARSAL_ACCEPTED')
    require(h['HostImagesExecuted'] is False and h['HostAuditChanged'] is False and h['ProductionAuthorized'] is False and h['HardDeadlineProved'] is False and h['AutomaticRetry'] is False,'HOST_SCOPE_CLAIMS')
    return dict(Schema='CNG_AUDIT_LEASE_EXPIRY_V1_OFFLINE_BUNDLE',Mode=mode,Nonce=nonce,Files=returned['Files'],Launch=returned['CoordinatorIdentity'],Runtime=returned['Runtime'],CoordinatorExited=returned['CoordinatorExited'],CoordinatorExitCode=returned['CoordinatorExitCode'],WatchdogExited=returned['WatchdogExited'],WatchdogExitCode=returned['WatchdogExitCode'],SourceBinding=source,Payload=payload,VmBefore=vm_before,VmAfter=vm_after,RequestSha256=h['RequestSha256'],HostFinalSnapshot=recovery['IndependentFinalSnapshot'],HostFallback={k:fallback[k] for k in fallback_fields},VmOffConfirmed=recovery['VmOffConfirmed'],MemoryBefore=mem_before,MemoryRestored=mem_restored['Memory'],EmergencyVmOff=h['EmergencyVmOff'],PrimaryError=h['PrimaryError'],CleanupErrors=h['CleanupErrors'],RehearsalBinding=ticket)

def main():
    p=argparse.ArgumentParser(description=__doc__);choice=p.add_mutually_exclusive_group(required=True);choice.add_argument('--bundle',type=Path);choice.add_argument('--host-finished',type=Path);p.add_argument('--host-operation',type=Path);a=p.parse_args()
    try:
        if a.bundle:v=parse(a.bundle.read_bytes())
        else:
            require(a.host_operation is not None,'HOST_OPERATION_ARGUMENT');v=load_host_bundle(a.host_finished,a.host_operation)
        out=validate_bundle(v)
    except (Rejected,OSError,KeyError,TypeError) as ex:out={'accepted':False,'error':str(ex),'production_authorized':False,'os_hard_deadline_proved':False}
    print(json.dumps(out,sort_keys=True));raise SystemExit(not out['accepted'])
if __name__=='__main__':main()
