"""Independent read-only closed source gate for finite audit lease expiry.

Pinned historical files remain independent of mutable legacy manifest imports.
This module never imports PowerShell or calls policy/VM/process/network APIs.
A source pass supplies no actual sample or production/deadline proof.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
from typing import Mapping
ROOT=Path(__file__).resolve().parent
PREFIX='wfp_lab/A750P0-AUDIT-LEASE-EXPIRY-V1-'
WATCHDOG,GUEST,HOST=(PREFIX+x+'.ps1' for x in ('WATCHDOG','GUEST','HOST'))
NEW_SCRIPTS=(WATCHDOG,GUEST,HOST)
FROZEN_SHA256={'a732_wfp_guest_approval_manifest.json': '2A870581C44C2C86ACE1318EFF9B5E72CBC7F8147097719A1CADA1DCEA28ED34',
 'a750p0_connection_failure_audit_v1_scope.py': '7381966DAE56F7966C37B8F45B58611D3B353FDA9BA6909F1B729F861A3D6BC7',
 'a750p0_diagnostic_experiment.hpp': '3D1F94A7C1E519638F2866B6C64A1D52F84E21F914DE667B4AA4209F7535C82B',
 'a750p0_diagnostic_source_review.json': '8EC9A7578CB9645FEE57FCC45E9C94A87F807B087C097D437E7823CBE58D1223',
 'a750p0_diagnostic_v4_compile_review.py': 'D8C4BFC6EDBA1869413AD5D2D7869774E4D0D4F83B7A9730FB3453DD5B969B6A',
 'a750p0_endpoint_drain.hpp': '0D8C3020DAA8A939C11DF138050B5CE7BB816780A664FE28480D3681C5DD798E',
 'a750p0_endpoint_snapshot_v1.hpp': 'CDE21C7860107ED97DC2969EE71E83426EA254FF212FE7A0763A572A2E48E19B',
 'a750p0_endpoint_snapshot_v1_windows.hpp': '63BD42E4ACF2175C83CC94CD2222C2978984CF27754FA0C3F4C74C3982FC3B75',
 'a750p0_event_attribution.hpp': 'EDD3440ACB7D5A11044F86BAAAD0077FE5511889A75FAD63E02C61776F3945C5',
 'a750p0_event_attribution_windows.hpp': '8C2E0E6A833B06FAEF394341269C1B5F42706EDD86FECC0B20EC5281A2075483',
 'a750p0_matrix.hpp': '4FC07B9D4039A1250E2123D85B9BAE027C320643A0A49CD9D2F5D1E739786D32',
 'a750p0_owned_listener_windows.hpp': '8B949E7E174DBBAB6F3E5EDD69F799AEA80C9408DCC0774024CAB4E2DD1F0DB2',
 'a750p0_probe_diagnostics_v2.hpp': 'B68B8F4D1116C41F76404C3DB85572C03DC4A72D4947FDC16665FA28030701FB',
 'a750p0_security5157_correlation.py': 'BE6C00C9E49185E6ABDB141322EF407DC552742212DA62B78C0F3BE455DF2FE7',
 'a750p0_shared_core_manifest.json': '8B009503F8346547BC8B563B5F8D7B1419FEA3A0925E7D4F783EA23363281F79',
 'a750p0_sixkey_recovery.hpp': 'A9508D0D72AA0D1BB89FCC32D5D5692A606A8F7A896A543F9F92D2C199C8AE6A',
 'a750p0_sixkey_recovery_windows.hpp': '64F613B49200C3BA747C62C4D955871038F69C8C4F32698A780E224CA21C5C83',
 'a750p0_source_only_listener_health_oracle.py': '2E87DD4ED42A1DDDDC6FF63170557887AF346DA70185BCBA2A75CF3AF3BF3573',
 'a750p0_source_only_probe_output_oracle.py': 'F010ECFE33246EBAE33AFC79536BA9A37BBFF61B264CE2FAC60E08853A203FD6',
 'a750p0_supervised_worker_windows.hpp': 'D7D474DE74A512DAFDCB7498AB2556723FED1428E8442F92504730C608A1C475',
 'a750p0_tcp_tuple_audit_v1_scope.py': '985E77C5090660EB3DC0482C0F62ECA0ED204CCA1C84E167AA7BA6E686E79795',
 'a750p0g4_proposed_audit_change_scope.json': 'C23345B3B8708B371F83ADD54490CFE2285AE3246B134F8FCCEE56B3D3694BEB',
 'test_a750p0_connection_failure_audit_v1_guest.ps1': '3AAECC1ADF4D66431AAEE0154EBB874CAF1C8308DEFDB01F4B4F9A716478936A',
 'test_a750p0_connection_failure_audit_v1_host.ps1': '1633B8E45AB591F993348A84003F2E35811B3CBB3DB79C1EEF97D554804464A4',
 'test_a750p0_connection_failure_audit_v1_host_action.ps1': '5DB065B3A27BB384D9F9FF865A0580146BAD38ED0B791FAB0D04096A86FD94FA',
 'test_a750p0_connection_failure_audit_v1_scope.py': 'DDE9D68AB9C21D3DFED059C13BA1356DC5A2850B620A0DC54B1D97C904192DFD',
 'test_a750p0_connection_failure_audit_v1_watchdog.ps1': '128BF544C7685AE0057689E09B0C09ABFD4BD31A3EBCC8134D01A99722024483',
 'test_a750p0_tcp_tuple_audit_v1_fixtures.ps1': '71A7D62BEE659DBBDB651AD99F2A33CF32C5EFE43B98930B1DDC7BA0C98DAA56',
 'test_a750p0_tcp_tuple_audit_v1_guest.ps1': '68BAA1B46BD476304FFDC8586BF1DDF8D137C06FD34DE80F960626665D851FB0',
 'test_a750p0_tcp_tuple_audit_v1_host.ps1': 'FF28A4B237A1090EA9733489A1073AD9DADC2A85DACAD1BD9E6EBB65DFF84DFB',
 'test_a750p0_tcp_tuple_audit_v1_host_action.ps1': 'F283ACAB084522D11958FE285AD64BC37A7238505308BB92F5CFC7BF96AA7713',
 'test_a750p0_tcp_tuple_audit_v1_scope.py': 'CAD0890176336261A596D7800533EF271417B5CBDB4A45BF1B0FCFEBF4F65C5A',
 'test_a750p0_tcp_tuple_audit_v1_watchdog.ps1': '2455A773CC764A79D01EAA809F316437E80FD2DC56ABF6C2DAD61EA618DD8522',
 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-GUEST.ps1': '1EE3FCFFB8F5BFE3FD75253D06CB839DF8A18A598F6428A8C3929A977E96BDF3',
 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-HOST.ps1': 'A668660D770C906EE8AB09125D12565E7F9BE8F69D636430BB0EECE8C67A634D',
 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1': 'F98AE1786C4563023DD26CB4959DD1525363ACA535A421B3CCFE22273B696D97',
 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1': '7834BC182E2FDF162566F8223466DC436C7E5B73A9DA2E411D522A9090B3BEF5',
 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-WATCHDOG.ps1': 'E9605F353F6E154E774026A550A0EEE9868C613D4479AF150FE8C20E7BB2699E',
 'wfp_lab/A750P0-DIAGNOSTIC-GUEST-BUILD.ps1': '41B50D685BCBA64CB2B039140D9395E940EA34D1308BA518CEFDE8C706B86568',
 'wfp_lab/A750P0-DIAGNOSTIC-SECURITY5157-READ.ps1': 'CE39C36D19855F9D85665CCBA215C6E04EBA1DBD3AC876F7C6891532E32DF79C',
 'wfp_lab/A750P0-DIAGNOSTIC-V4-GUEST.ps1': 'D3C0CC9C4844EE6A52D9AB89EEA50991276E809CB983D3019808F46C3263F643',
 'wfp_lab/A750P0-TCP-TUPLE-AUDIT-V1-GUEST.ps1': '3C0D8B3806738BF80EF61EA868275024E230B7DD55518458DD5B2EF1C541E175',
 'wfp_lab/A750P0-TCP-TUPLE-AUDIT-V1-HOST.ps1': 'E6E1B186D66E92CFBC106C8C015405F7BA97EE8C4A750851C98395DEBE4860AE',
 'wfp_lab/A750P0-TCP-TUPLE-AUDIT-V1-WATCHDOG.ps1': '1B7B3BD04237663113E39CB7C08FC02890B438C4F9A6EAFEC9ED2A8DF6568D6F',
 'wfp_lab/A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1': '848EEDDE13FD1EF6ADC26AA5A64FDC9E0D3A36BBC576CD5BEA3724D8308F7131',
 'wfp_lab/CNG-WfpLab-A750P0-Diagnostic-V4.cpp': 'D0A3E4522C8212E863B2F9A75386BBD09A8A81D9C160DDCC83DF1A7569E75DAA'}
REVIEWED_SCRIPT_SHA256={'wfp_lab/A750P0-AUDIT-LEASE-EXPIRY-V1-GUEST.ps1': '111E53009702E3517BA4E578472ECCF3C23621CAF9721E598AF82E6BF877C53B',
 'wfp_lab/A750P0-AUDIT-LEASE-EXPIRY-V1-HOST.ps1': 'F8CCD19153DB51A849EDD7E14F08C2674F9A8ABC4B9781068F389439CCFB3C07',
 'wfp_lab/A750P0-AUDIT-LEASE-EXPIRY-V1-WATCHDOG.ps1': '70DE593B4EBAEC20B7A692E676ECDE4043ED40389D35C591C257394F741D4A60'}
CORE_SHA256='9DAB8719B51E907686B95AE507156528CFC3A26707345ACE2AB2F2E69A13FF00'
OLD_WD='wfp_lab/A750P0-TCP-TUPLE-AUDIT-V1-WATCHDOG.ps1'
OLD_HOST='wfp_lab/A750P0-TCP-TUPLE-AUDIT-V1-HOST.ps1'
FORBIDDEN={
 'NETWORK_OR_PROXY_MUTATION':re.compile(r'(?:Set|New|Remove|Enable|Disable)-(?:NetAdapter|NetIPAddress|NetRoute|NetFirewall\w*|NetIPInterface|DnsClientServerAddress)|(?:Add|Remove|Connect|Disconnect|Set)-VMNetworkAdapter|(?:New|Set|Remove)-VMSwitch|netsh\s+(?:advfirewall|interface|winhttp)|(?:Restart|Stop|Start)-Service[^\r\n]*(?:clash|mihomo)',re.I),
 'ALTERNATE_POLICY_WRITE':re.compile(r'\bauditpol(?:\.exe)?\b|AuditSetPerUserPolicy|AuditSetGlobalSacl|AuditSetSecurity|LsaSetInformationPolicy|secedit(?:\.exe)?',re.I),
 'WFP_OR_EVENT_API':re.compile(r'Fwpm\w+|Get-WinEvent|EvtQuery|EvtNext|EvtClearLog|Clear-EventLog|wevtutil',re.I),
 'LEGACY_TRAFFIC_PAYLOAD':re.compile(r'A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST|A750P0-DIAGNOSTIC-SECURITY5157-READ|tcp-tuple-static-receipt',re.I),
 'DYNAMIC_COMMAND_EVALUATION':re.compile(r'\b(?:Invoke-Expression|iex)\b',re.I),
 'NEW_NATIVE_OR_TRAFFIC':re.compile(r'\.cpp\b|RunNative|Invoke-CFA1NativeRunner|TcpClient|TcpListener|UdpClient|Socket\s*\(',re.I),
 'BROAD_TRUE_CLAIM':re.compile(r'(?:ProductionReady|ProductionAuthorized|OsHardDeadlineProven|OsHardDeadlineProved|UniversalProcessSurvivalProven)\s*=\s*\$true',re.I),
}
def digest(raw):return hashlib.sha256(raw).hexdigest().upper()
def executable(source):return '\n'.join(x for x in re.sub(r'(?s)<#.*?#>','',source).splitlines() if not re.match(r'^\s*#',x))
def function_source(source,name):
    entries=list(re.finditer(r'(?im)^function\s+([\w-]+)\b',source))
    for i,v in enumerate(entries):
        if v.group(1).lower()==name.lower():
            text=source[v.start():entries[i+1].start() if i+1<len(entries) else len(source)]
            # Function bodies precede only another function in these pinned
            # sources. .rstrip() matches PowerShell's function Extent.Text.
            return text.rstrip()
    return ''
def audit(sources:Mapping[str,bytes]):
    findings=[];texts={}
    for n,h in FROZEN_SHA256.items():
        if type(sources.get(n)) is not bytes or digest(sources[n])!=h:findings.append('FROZEN_SOURCE_CHANGED:'+n)
    for n in NEW_SCRIPTS:
        raw=sources.get(n)
        if type(raw) is not bytes:findings.append('SOURCE_MISSING:'+n);continue
        try:texts[n]=raw.decode('utf-8-sig')
        except UnicodeError:findings.append('SOURCE_ENCODING:'+n);continue
        if digest(raw)!=REVIEWED_SCRIPT_SHA256.get(n):findings.append('UNREVIEWED_SOURCE_BYTES:'+n)
        for label,pattern in FORBIDDEN.items():
            if pattern.search(executable(texts[n])):findings.append(label+':'+n)
    if set(texts)!=set(NEW_SCRIPTS):return tuple(findings)
    wd,guest,host=(texts[n] for n in NEW_SCRIPTS);old=sources.get(OLD_WD,b'').decode('utf-8-sig')
    core=function_source(wd,'Invoke-CFA1WatchdogCore');oldcore=function_source(old,'Invoke-CFA1WatchdogCore')
    if core!=oldcore or digest(core.encode())!=CORE_SHA256:findings.append('ORIGINAL_WATCHDOG_CORE_CHANGED')
    for name in ('Assert-CFA1Control','Assert-CFA1SameBaseline','Assert-CFA1NativeCompletion','New-CFA1Receipt'):
        if function_source(wd,name)!=function_source(old,name):findings.append('ORIGINAL_WATCHDOG_HELPER_CHANGED:'+name)
    for name in ('Assert-CFA1HostExactVm','Invoke-CFA1HostBoundedCommand','Write-CFA1HostNewBytes','Get-CFA1HostSha256'):
        if executable(function_source(host,name)).strip()!=executable(function_source(sources.get(OLD_HOST,b'').decode('utf-8-sig'),name)).strip():findings.append('HOST_FROZEN_CORE_CHANGED:'+name)
    for n,t in texts.items():
        if 'CNG-TcpTuple-Audit-V1-' in executable(t) or 'CNG-Connection-Failure-Audit-V1-' in executable(t):findings.append('OLD_STAGE_SCOPE_REUSED:'+n)
        if re.search(r'^\s*\.\s*.*RUNNER\.ps1',executable(t),re.M):findings.append('PASSIVE_RUNNER_IMPORTED:'+n)
    for marker in ('New-CngAleObservationBackend','ObservationPublicationAttempt','LeaseStartCoreNowMs','BeforeCloseParentAlive','ObservationComplete','2048','1048576'):
        if marker not in wd:findings.append('WATCHDOG_OBSERVER_CONTRACT_MISSING:'+marker)
    for marker in ('RestoreRehearsal','LeaseExpiryWhileAlive','HostScriptSha256','RequestSha256','SettleWatchdog','ReadMutationIntent','CFA1_LEASEEXPIRED','LeaseMs=5000','Mode=\'Rehearsal\''):
        if marker not in guest:findings.append('GUEST_CONTRACT_MISSING:'+marker)
    for marker in ('ALE_WRITERS_UNSETTLED_NO_FALLBACK','SourceClosureSha256','ALE_HOST_ACTUAL_MODULE_HASH','ALE_REHEARSAL_RAW_BINDING','ALE_REHEARSAL_FINISHED_RAW_BINDING','CNG_AUDIT_LEASE_EXPIRY_V1_HOST_OPERATION','CNG_AUDIT_LEASE_EXPIRY_V1_HOST_FINISHED','ALE_HOST_RECEIPT_RAW_EVENT_MISMATCH','ALE_HOST_LEASE_START_CAUSAL_WINDOW','ALE_HOST_PREPARED_BEFORE_MUTATION','ALE_HOST_HELD_COMPLETION','ALE_HOST_DUPLICATE_JSON_KEY','Assert-CngAleRecoveryIntent','Assert-CngAleUploadName','Assert-CngAleStageEntries','ALE_HOST_ORIGINAL_RAW_MISSING_NO_BACKFILL','Assert-CngAleRehearsalHostOriginals','Test-CngAleEvidencePublicationReady','AlreadyOriginal','WatchdogExitCode','ImageBytes','ImageSha256','ImageFileVersion'):
        if marker not in host:findings.append('HOST_CONTRACT_MISSING:'+marker)
    recovery=function_source(host,'Invoke-CFA1HostRecoveryBeforeOff')
    required=('ALE_WRITERS_UNSETTLED_NO_FALLBACK','$record.RestoreAttempted=$true','$restore=& $Actions.RestoreGuestPolicy','$after=& $Actions.QueryGuestPolicy','& $Actions.PersistRecovery','& $Actions.StopVm','& $Actions.RestoreMemory')
    pos=[recovery.find(x) for x in required]
    if any(x<0 for x in pos) or pos!=sorted(pos):findings.append('HOST_RECOVERY_WRITER_RESTORE_OFF_ORDER')
    # H is definitions-only: the fixed action has no top-level call. Runtime
    # WD/G use closed argv-only entry guards; they expose no backend argv.
    if re.search(r'(?m)^\s*Invoke-CFA1HostAction\s',host):findings.append('HOST_IMPORT_HAS_ENTRY_ACTION')
    for n,t in ((WATCHDOG,wd),(GUEST,guest)):
        pre=t[:t.find('function ')]
        if re.search(r'\[scriptblock\]|LeaseMs|PolicyGuid',pre,re.I):findings.append('UNSAFE_ENTRY_PARAMETER:'+n)
    return tuple(findings)
def load(root=ROOT):return {n:(Path(root)/n).read_bytes() for n in (*FROZEN_SHA256,*NEW_SCRIPTS)}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',type=Path,default=ROOT);p.add_argument('--check-source',action='store_true',required=True);a=p.parse_args()
    findings=audit(load(a.root));print(json.dumps(dict(schema='CNG_AUDIT_LEASE_EXPIRY_V1_SOURCE_REVIEW',passed=not findings,findings=findings,actual_sample_proved=False,os_hard_deadline_proved=False,production_authorized=False),sort_keys=True));raise SystemExit(bool(findings))
if __name__=='__main__':main()
