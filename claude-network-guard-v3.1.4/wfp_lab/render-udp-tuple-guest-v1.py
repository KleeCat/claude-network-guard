"""Render a fixed UDP12 Guest build driver and watchdog from reviewed sources."""
from __future__ import annotations

import argparse
from hashlib import sha256
from pathlib import Path


DRIVER_SHA256 = "848eedde13fd1ef6adc26aa5a64fdc9e0d3a36bbc576cd5bea3724d8308f7131"
WATCHDOG_SHA256 = "1b7b3bd04237663113e39cb7c08fc02890b438c4f9a6eafec9ed2a8df6568d6f"
GUEST_SHA256 = "3c0d8b3806738bf80ef61ea868275024e230b7dd55518458dd5b2ef1c541e175"
HOST_SHA256 = "e6e1b186d66e92cfbc106c8c015405f7ba97ee8c4a750851c98395debe4860ae"
FROZEN_READER_SHA256 = "8589DC80DA007F625C46B5EAD9FFB8F5C85601A80FBA7777191D86B51EA2AD9E"
WINDOW_FILE = "A750P0-UDP-TUPLE-AUDIT-V1-WINDOW.ps1"
READER_FILE = "A750P0-UDP-TUPLE-AUDIT-V1-SECURITY5157.ps1"
CORE_FILE = "A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-GUEST.ps1"
SOURCE_NAMES = (
    "wfp_lab/CNG-WfpLab-A750P0-UdpTuple-Diagnostic-V1.cpp",
    "wfp_lab/CNG-UdpTupleProbe-Diagnostic-V1.cpp",
    "wfp_lab/a750p0_udp_tuple_writer_worker_v1.hpp",
    "a750p0_udp_tuple_evidence_v1.hpp",
    "a750p0_udp_tuple_listener_v1.hpp",
    "a750p0_udp_tuple_listener_windows_v1.hpp",
    "a750p0_udp_tuple_probe_v1.hpp",
    "a750p0_udp_tuple_receiver_session_v1_windows.hpp",
    "a750p0_udp_tuple_sequence_v1.hpp",
    "a750p0_udp_tuple_wfp_v1.hpp",
    "a750p0_udp_tuple_wire_v1.hpp",
    "wfp_lab/CNG-WfpLab-A750P0-Diagnostic-V4.cpp",
    "a750p0_diagnostic_experiment.hpp",
    "a750p0_endpoint_drain.hpp",
    "a750p0_matrix.hpp",
    "a750p0_probe_diagnostics_v2.hpp",
    "a750p0_sixkey_recovery.hpp",
    "a750p0_endpoint_snapshot_v1_windows.hpp",
    "a750p0_endpoint_snapshot_v1.hpp",
    "a750p0_sixkey_recovery_windows.hpp",
    "a750p0_supervised_worker_windows.hpp",
    "a750p0_owned_listener_windows.hpp",
    "a750p0_event_attribution_windows.hpp",
    "a750p0_event_attribution.hpp",
)


def read_frozen(path: Path, expected: str) -> str:
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != expected:
        raise ValueError(f"Frozen template changed: {path.name}")
    return raw.decode("utf-8")


def replace_exact(text: str, before: str, after: str, count: int = 1) -> str:
    if text.count(before) != count:
        raise ValueError(f"Template marker count changed: {before}")
    return text.replace(before, after)


def specialize_names(text: str) -> str:
    for before, after in (
        ("TcpTuple", "UdpTuple"),
        ("TCP_TUPLE", "UDP_TUPLE"),
        ("TCP-TUPLE", "UDP-TUPLE"),
        ("tcp-tuple", "udp-tuple"),
        ("TCP TUPLE", "UDP TUPLE"),
        ("TCP tuple", "UDP tuple"),
    ):
        text = text.replace(before, after)
    return text


def render_driver(path: Path) -> bytes:
    source = read_frozen(path, DRIVER_SHA256)
    start = source.index("function Get-TcpTupleSourceNames {\n")
    end = source.index("function Assert-TcpTupleRequestValue {\n", start)
    names = ",\n".join(f"        '{name}'" for name in SOURCE_NAMES)
    source = source[:start] + f"function Get-TcpTupleSourceNames {{\n    return @(\n{names}\n    )\n}}\n" + source[end:]
    source = specialize_names(source)
    source = replace_exact(source, "BEHAVIOR_MATCHED_INCONCLUSIVE", "OBSERVATIONS_COMPLETE_REQUIRES_OFFLINE_CORRELATION")
    source = replace_exact(source, "$limit=2097152;$nonce=$ExecNonce", "$nonce=$ExecNonce")
    source = replace_exact(source, "if($MyInvocation.InvocationName -cne '.') {",
                           "if($MyInvocation.InvocationName -cne '.' -and $Mode) {")
    return source.encode("utf-8")


def render_watchdog(path: Path) -> bytes:
    return specialize_names(read_frozen(path, WATCHDOG_SHA256)).encode("utf-8")


def replace_definition(text: str, name: str, next_name: str, content: str) -> str:
    start = text.index(f"function {name} {{\n")
    end = text.index(f"function {next_name} {{\n", start)
    return text[:start] + content.rstrip() + "\n" + text[end:]


def coordinator_common(source: str, driver_hash: str, binder_hash: str, reader_hash: str) -> str:
    source = specialize_names(source)
    source = replace_exact(source, "848EEDDE13FD1EF6ADC26AA5A64FDC9E0D3A36BBC576CD5BEA3724D8308F7131", driver_hash)
    source = replace_exact(source, "CE39C36D19855F9D85665CCBA215C6E04EBA1DBD3AC876F7C6891532E32DF79C", reader_hash)
    source = replace_exact(source, f"$Value.ReaderSha256 -cne '{reader_hash}')",
                           f"$Value.ReaderSha256 -cne '{reader_hash}' -or\n       $Value.WindowSha256 -cne '{binder_hash}')")
    source = replace_exact(source, "'ReaderSha256','StaticReceiptSha256'", "'ReaderSha256','WindowSha256','StaticReceiptSha256'", 2)
    source = replace_exact(source, "$Receipt.sources.Count -ne 19", f"$Receipt.sources.Count -ne {len(SOURCE_NAMES)}")
    return source


def render_guest(path: Path, bridge: str, driver_hash: str, binder_hash: str, reader_hash: str) -> bytes:
    source = coordinator_common(read_frozen(path, GUEST_SHA256), driver_hash, binder_hash, reader_hash)
    source = replace_definition(source, "Get-CFA1NativeActiveWindow", "Invoke-CFA1CoordinatorCore", bridge)
    source = replace_exact(source, """        $result.ActiveWindow=Get-CFA1NativeActiveWindow $result.Native
        $null=& $Backend.DeliveryWait
        $result.Security5157=& $Backend.ReadSecurity $result.ActiveWindow""",
                           """        $result.ActiveWindow=& $Backend.BindActiveWindow $result.Native.RawTextEvidence $Request.Nonce
        $result.Security5157=& $Backend.ReadSecurity $result $held $Request""")
    source = replace_exact(source, """        DeliveryWait={Start-Sleep -Milliseconds 2000}
        ReadSecurity={param($Window);Invoke-ExistingSecurity5157Read $Window.StartFileTime $Window.EndFileTime}""",
                           """        BindActiveWindow={param($Evidence,$Nonce);Get-CngUdpTupleV1ActiveWindow $Evidence $Nonce}
        ReadSecurity={param($Result,$Held,$Request);Invoke-CFA1UdpTuplePostRestoreSecurity $Result $Held $Request}""")
    source = replace_exact(source, "    Import-CFA1PinnedFunctions (Join-Path $Root 'A750P0-DIAGNOSTIC-SECURITY5157-READ.ps1') $v.ReaderSha256",
                           f"""    Import-CFA1PinnedFunctions (Join-Path $Root '{WINDOW_FILE}') $v.WindowSha256
    Import-CFA1PinnedFunctions (Join-Path $Root '{READER_FILE}') $v.ReaderSha256""")
    source = replace_exact(source, """    $queries=New-Object 'Collections.Generic.List[object]'
    Assert-UdpTupleToolAppIds $old.Tools $queries
    # All native compilation and actual-tool verification precede arming.
    Initialize-CFA1NativeRunner""",
                           """    if($Request.Mode -ceq 'Execute'){
        $queries=New-Object 'Collections.Generic.List[object]'
        Assert-UdpTupleToolAppIds $old.Tools $queries
        # Runtime preflight is complete before arming.
        Initialize-CFA1NativeRunner
    }""")
    source = replace_exact(source, "            @('A750P0-DIAGNOSTIC-SECURITY5157-READ.ps1',$request.UdpTupleV1.ReaderSha256),",
                           f"""            @('{WINDOW_FILE}',$request.UdpTupleV1.WindowSha256),
            @('{READER_FILE}',$request.UdpTupleV1.ReaderSha256),
            @('{CORE_FILE}','{FROZEN_READER_SHA256}'),""")
    source = replace_exact(source, "'rehearsal-exit.json','result.json'))",
                           """'rehearsal-exit.json','result.json','security-read-ready.json','security-read-ready.json.pending',
        'security-host-restored.json','security-host-restored.json.pending','security5157'))""")
    return source.encode("utf-8")


def render_host(path: Path, bridge: str, driver_hash: str, binder_hash: str, reader_hash: str) -> bytes:
    source = coordinator_common(read_frozen(path, HOST_SHA256), driver_hash, binder_hash, reader_hash)
    anchor = "function Invoke-CFA1HostAction {\n"
    source = replace_exact(source, anchor, bridge.rstrip() + "\n\n" + anchor)
    source = replace_exact(source, "'A750P0-DIAGNOSTIC-SECURITY5157-READ.ps1','udp-tuple-static-receipt.json')",
                           f"'{WINDOW_FILE}','{READER_FILE}',\n            '{CORE_FILE}','udp-tuple-static-receipt.json')")
    source = replace_exact(source, "            @('A750P0-DIAGNOSTIC-SECURITY5157-READ.ps1',$operation.UdpTupleV1.ReaderSha256),",
                           f"""            @('{WINDOW_FILE}',$operation.UdpTupleV1.WindowSha256),
            @('{READER_FILE}',$operation.UdpTupleV1.ReaderSha256),
            @('{CORE_FILE}','{FROZEN_READER_SHA256}'),""")
    source = replace_exact(source, r"A750P0-DIAGNOSTIC-SECURITY5157-READ\.ps1",
                           r"A750P0-UDP-TUPLE-AUDIT-V1-(?:WINDOW|SECURITY5157)\.ps1|A750P0-SECURITY5157-READER-DIAGNOSTIC-V2-GUEST\.ps1")
    source = replace_exact(source, "            DriverSha256=$operation.UdpTupleV1.DriverSha256",
                           f"""            DriverSha256=$operation.UdpTupleV1.DriverSha256
            WindowSha256=$operation.UdpTupleV1.WindowSha256
            ReaderSha256=$operation.UdpTupleV1.ReaderSha256
            ReaderCoreSha256=$sourceHashes['{CORE_FILE}']""")
    source = replace_exact(source, "        $done=$false;$earlyCoordinatorFailure=$false",
                           "        $done=$false;$earlyCoordinatorFailure=$false;$readReleaseSha256=$null")
    source = replace_exact(source, "                    ResultWritten=(Test-Path -LiteralPath (Join-Path $Root 'result.json') -PathType Leaf)}",
                           """                    ResultWritten=(Test-Path -LiteralPath (Join-Path $Root 'result.json') -PathType Leaf);
                    SecurityReady=(Test-Path -LiteralPath (Join-Path $Root 'security-read-ready.json') -PathType Leaf)}""")
    source = replace_exact(source, "            # A failed coordinator can exit before any watchdog is created.",
                           """            if($operation.Mode -ceq 'Execute' -and $null -eq $readReleaseSha256 -and
               $status.SecurityReady -is [bool] -and $status.SecurityReady -and -not $state.CoordinatorCompletionVerified){
                $readReleaseSha256=Publish-CFA1UdpTupleHostRestore $session $remoteJobs $cleanup $operation $before $policyScript $nativeHash (Join-Path $ControlRoot ($tag+'-pre-security-policy-restored.json'))
            }
            # A failed coordinator can exit before any watchdog is created.""")
    source = replace_exact(source, "'coordinator.stdout.txt','coordinator.stderr.txt')",
                           "'coordinator.stdout.txt','coordinator.stderr.txt','security-read-ready.json','security-host-restored.json')", 2)
    source = replace_exact(source, "$Decoded.Contains('native-completion.json') -or $Decoded.Contains('result.json'))",
                           """$Decoded.Contains('native-completion.json') -or $Decoded.Contains('result.json') -or
           $Decoded.Contains('security-read-ready.json') -or $Decoded.Contains('security-host-restored.json'))""")
    source = replace_exact(source, """            if($guestResult.Success -isnot [bool] -or -not $guestResult.Success -or $null -ne $guestResult.PrimaryError -or @($guestResult.CleanupErrors).Count){throw 'CFA1_HOST_GUEST_RESULT_REQUIRES_REVIEW'}""",
                           """            if($guestResult.Success -isnot [bool] -or -not $guestResult.Success -or $null -ne $guestResult.PrimaryError -or @($guestResult.CleanupErrors).Count){throw 'CFA1_HOST_GUEST_RESULT_REQUIRES_REVIEW'}
            if($readReleaseSha256 -cnotmatch '^[A-F0-9]{64}$' -or -not $decoded.Contains('security-host-restored.json') -or
               -not $decoded.Contains('security-read-ready.json') -or
               (Get-FileHash -LiteralPath (Join-Path $outputRoot 'security-host-restored.json') -Algorithm SHA256).Hash -cne $readReleaseSha256){
                throw 'UDP_TUPLE_HOST_READ_RELEASE_NOT_BOUND'
            }
            $readReady=$decoded['security-read-ready.json'];$readAck=$decoded['security-host-restored.json']
            if($readAck.ReadySha256 -cne (Get-FileHash -LiteralPath (Join-Path $outputRoot 'security-read-ready.json') -Algorithm SHA256).Hash -or
               $readAck.OperationSha256 -cne $opHash -or $readReady.OperationSha256 -cne $opHash -or
               $readReady.StartFileTime -cne $guestResult.ActiveWindow.StartFileTime -or
               $readReady.EndFileTime -cne $guestResult.ActiveWindow.EndFileTime -or
               $readReady.RawStdoutSha256 -cne $guestResult.ActiveWindow.RawStdoutSha256){
                throw 'UDP_TUPLE_HOST_READ_WINDOW_NOT_BOUND'
            }""")
    return source.encode("utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo_lab", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--reader", type=Path, help="Render the audit coordinators using this independently reviewed reader.")
    args = parser.parse_args()
    outputs = {
        "A750P0-UDP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1": render_driver(
            args.repo_lab / "A750P0-TCP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1"),
        "A750P0-UDP-TUPLE-AUDIT-V1-WATCHDOG.ps1": render_watchdog(
            args.repo_lab / "A750P0-TCP-TUPLE-AUDIT-V1-WATCHDOG.ps1"),
    }
    if args.reader is not None:
        binder_hash = sha256((args.repo_lab / WINDOW_FILE).read_bytes()).hexdigest().upper()
        reader_hash = sha256(args.reader.read_bytes()).hexdigest().upper()
        driver_hash = sha256(outputs["A750P0-UDP-TUPLE-DIAGNOSTIC-V1-GUEST.ps1"]).hexdigest().upper()
        helpers = Path(__file__).resolve().parent
        outputs["A750P0-UDP-TUPLE-AUDIT-V1-GUEST.ps1"] = render_guest(
            args.repo_lab / "A750P0-TCP-TUPLE-AUDIT-V1-GUEST.ps1",
            (helpers / "guest-security-bridge.ps1").read_text(encoding="utf-8"),
            driver_hash, binder_hash, reader_hash)
        outputs["A750P0-UDP-TUPLE-AUDIT-V1-HOST.ps1"] = render_host(
            args.repo_lab / "A750P0-TCP-TUPLE-AUDIT-V1-HOST.ps1",
            (helpers / "host-security-bridge.ps1").read_text(encoding="utf-8"),
            driver_hash, binder_hash, reader_hash)
    args.output.mkdir(exist_ok=False)
    for name, data in outputs.items():
        (args.output / name).write_bytes(data)
        print(f"{sha256(data).hexdigest()} {len(data)} {name}")


if __name__ == "__main__":
    main()
