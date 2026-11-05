"""Lazy, read-only source boundary for the independent UDP tail experiment.

Default CLI output is deliberately unpassed and performs no source reads.
Only --check-source reads the exact named files. Scope/test/workflow identities
must be supplied by the outer reviewed artifact; they are never self-hashed
into a recursively defined manifest. Pending pins never produce a pass.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import stat

ROOT = Path(__file__).absolute().parent
SCHEMA = "CNG_A750P0_UDP_TAIL_SOURCE_SCOPE_V1"
FROZEN_SHA256 = {'wfp_lab/CNG-WfpLab-A750P0-Diagnostic-V4.cpp': 'D0A3E4522C8212E863B2F9A75386BBD09A8A81D9C160DDCC83DF1A7569E75DAA',
 'a750p0_diagnostic_experiment.hpp': '3D1F94A7C1E519638F2866B6C64A1D52F84E21F914DE667B4AA4209F7535C82B',
 'a750p0_endpoint_drain.hpp': '0D8C3020DAA8A939C11DF138050B5CE7BB816780A664FE28480D3681C5DD798E',
 'a750p0_matrix.hpp': '4FC07B9D4039A1250E2123D85B9BAE027C320643A0A49CD9D2F5D1E739786D32',
 'a750p0_probe_diagnostics_v2.hpp': 'B68B8F4D1116C41F76404C3DB85572C03DC4A72D4947FDC16665FA28030701FB',
 'a750p0_sixkey_recovery.hpp': 'A9508D0D72AA0D1BB89FCC32D5D5692A606A8F7A896A543F9F92D2C199C8AE6A',
 'a750p0_endpoint_snapshot_v1_windows.hpp': '63BD42E4ACF2175C83CC94CD2222C2978984CF27754FA0C3F4C74C3982FC3B75',
 'a750p0_endpoint_snapshot_v1.hpp': 'CDE21C7860107ED97DC2969EE71E83426EA254FF212FE7A0763A572A2E48E19B',
 'a750p0_sixkey_recovery_windows.hpp': '64F613B49200C3BA747C62C4D955871038F69C8C4F32698A780E224CA21C5C83',
 'a750p0_supervised_worker_windows.hpp': 'D7D474DE74A512DAFDCB7498AB2556723FED1428E8442F92504730C608A1C475',
 'a750p0_owned_listener_windows.hpp': '8B949E7E174DBBAB6F3E5EDD69F799AEA80C9408DCC0774024CAB4E2DD1F0DB2',
 'a750p0_event_attribution_windows.hpp': '8C2E0E6A833B06FAEF394341269C1B5F42706EDD86FECC0B20EC5281A2075483',
 'a750p0_event_attribution.hpp': 'EDD3440ACB7D5A11044F86BAAAD0077FE5511889A75FAD63E02C61776F3945C5',
 'wfp_lab/A750P0-DIAGNOSTIC-V4-GUEST.ps1': 'D3C0CC9C4844EE6A52D9AB89EEA50991276E809CB983D3019808F46C3263F643',
 'wfp_lab/A750P0-DIAGNOSTIC-GUEST-BUILD.ps1': '41B50D685BCBA64CB2B039140D9395E940EA34D1308BA518CEFDE8C706B86568',
 'wfp_lab/A750P0-DIAGNOSTIC-SECURITY5157-READ.ps1': 'CE39C36D19855F9D85665CCBA215C6E04EBA1DBD3AC876F7C6891532E32DF79C',
 'a750p0_security5157_correlation.py': 'BE6C00C9E49185E6ABDB141322EF407DC552742212DA62B78C0F3BE455DF2FE7',
 'a750p0g4_proposed_audit_change_scope.json': 'C23345B3B8708B371F83ADD54490CFE2285AE3246B134F8FCCEE56B3D3694BEB',
 'a732_wfp_guest_approval_manifest.json': '2A870581C44C2C86ACE1318EFF9B5E72CBC7F8147097719A1CADA1DCEA28ED34',
 'a750p0_source_only_probe_output_oracle.py': 'F010ECFE33246EBAE33AFC79536BA9A37BBFF61B264CE2FAC60E08853A203FD6',
 'a750p0_source_only_listener_health_oracle.py': '2E87DD4ED42A1DDDDC6FF63170557887AF346DA70185BCBA2A75CF3AF3BF3573',
 'a750p0_diagnostic_source_review.json': '8EC9A7578CB9645FEE57FCC45E9C94A87F807B087C097D437E7823CBE58D1223',
 'a750p0_diagnostic_v4_compile_review.py': 'D8C4BFC6EDBA1869413AD5D2D7869774E4D0D4F83B7A9730FB3453DD5B969B6A',
 'a750p0_shared_core_manifest.json': '8B009503F8346547BC8B563B5F8D7B1419FEA3A0925E7D4F783EA23363281F79',
 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-NATIVE.ps1': 'F98AE1786C4563023DD26CB4959DD1525363ACA535A421B3CCFE22273B696D97',
 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-WATCHDOG.ps1': 'E9605F353F6E154E774026A550A0EEE9868C613D4479AF150FE8C20E7BB2699E',
 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-GUEST.ps1': '1EE3FCFFB8F5BFE3FD75253D06CB839DF8A18A598F6428A8C3929A977E96BDF3',
 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-RUNNER.ps1': '7834BC182E2FDF162566F8223466DC436C7E5B73A9DA2E411D522A9090B3BEF5',
 'wfp_lab/A750P0-CONNECTION-FAILURE-AUDIT-V1-HOST.ps1': 'A668660D770C906EE8AB09125D12565E7F9BE8F69D636430BB0EECE8C67A634D'}
# Literal reviewed new-source pins are finalized once their owners finish.
# Root integration replaces PENDING; reading moving files cannot establish pins.
NEW_SHA256 = {
    "wfp_lab/CNG-LabProbe-UdpTail-Diagnostic-V1.cpp": "3BC03E23E0270C37E948783E4BFAC2F4DBE3D26660593EACEF66DE6B4BB52759",
    "a750p0_udp_tail_v1.hpp": "62AC8BF943C13682B8BB98EC8BC674CCE00C6ED69D98DF42D850A8A184FA1E34",
    "a750p0_udp_tail_v1_test.cpp": "AD403996F4EEED3558432A7CDC50FF41DE98452B7746D89404868AFF6BD39B36",
    "wfp_lab/A750P0-UDP-TAIL-DIAGNOSTIC-V1-GUEST.ps1": "140771EBE4B166CB7023232F40683AE974207B2C60FAFEEE7842D279EF669E26",
    "test_a750p0_udp_tail_guest.ps1": "90CC6ADE7A2C2A50E0DA45402A50B05405F7331177056DE1EA85EB7B98DF2D78",
    "a750p0_udp_tail_review.py": "469B2A157E81581A2B0F2EDF4347BD6FC79CEA2DD073DC41EAB8044B67343DB4",
    "test_a750p0_udp_tail_review.py": "77C64F3E62B394209526A7B72BE191564AB4C4256F06AA37C44A1195D587D3FD",
}
OUTER_PIN_FILES = (
    "a750p0_udp_tail_scope.py", "test_a750p0_udp_tail_scope.py",
    "../.github/workflows/cng-v314-a750p0-candidate-source-contract.yml",
)
# The endpoint and original Probe are outside the historical 29-file scope.
SUPPORT_SHA256 = {'wfp_lab/A750P0-DIAGNOSTIC-GUEST-APPID.ps1': 'D108DB0AAF3447D3553F719A0896F6F6CBFAEA09A5BF4654B7872F9E5B11286B',
 'wfp_lab/CNG-LabProbe-Diagnostic-V2.cpp': '0E88DDF30E424624807107153D5A80EB50B4CC3BE674AB54C3D7990561E63318',
 'wfp_lab/CNG-EndpointSnapshot-Diagnostic-V1.cpp': 'DDDFCC0BACD44095128EF61714B63BD074FF9F817F8B2C32A6D0D0AFC47511AA',
 'a750p0_diagnostic_coff_review.py': 'F40938C1D4BADA46F0C76CFD7E521434BFE42731972E319839AA3F30629AEA94',
 'a750p0_diagnostic_source_review.py': '0825290116614D8F7EE106D2CEEB561DFF1023379ECF4ED73F162AAC49F41280',
 'a750p0_diagnostic_v4_stack_review.py': 'D751D70A7DB21BFEE43F4BF04541E6F070476FAB8ED5D6371267518768179FDE',
 'a750p0_v3_link_review.py': '622FA3E1F672528FFDFFB9A5F223B78E8B4193902F935A9F56D85562755D8683',
 'a750p0_v3_compile_review.py': 'B7DC98DC009F75F5D1CC52B79A978CCC3AAB82F7E8FD54458432BC00F097A6B4'}


def digest(raw):
    return hashlib.sha256(raw).hexdigest().upper()


def ordinary(path):
    path = Path(path)
    for component in (path, *path.parents):
        info = component.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("UDP_TAIL_REPARSE:" + str(component))
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("UDP_TAIL_REGULAR_FILE_REQUIRED")
    return path


def read(path, maximum=1048576):
    path = ordinary(path)
    if path.stat().st_size > maximum:
        raise ValueError("UDP_TAIL_SOURCE_SIZE")
    raw = path.read_bytes()
    if len(raw) > maximum:
        raise ValueError("UDP_TAIL_SOURCE_SIZE")
    return raw


def audit_bytes(files, *, outer_pins=None):
    findings = []
    expected = {**FROZEN_SHA256, **SUPPORT_SHA256, **NEW_SHA256}
    for name, pin in expected.items():
        if not re.fullmatch(r"[A-F0-9]{64}", pin):
            findings.append("PIN_PENDING:" + name)
        elif type(files.get(name)) is not bytes:
            findings.append("SOURCE_MISSING:" + name)
        elif digest(files[name]) != pin:
            findings.append("SOURCE_CHANGED:" + name)
    if type(outer_pins) is not dict or set(outer_pins) != set(OUTER_PIN_FILES):
        findings.append("OUTER_PINS_REQUIRED")
    else:
        for name, pin in outer_pins.items():
            if type(pin) is not str or not re.fullmatch(r"[A-F0-9]{64}", pin):
                findings.append("OUTER_PIN_INVALID:" + name)
            elif type(files.get(name)) is not bytes or digest(files[name]) != pin:
                findings.append("OUTER_PIN_CHANGED:" + name)
    return tuple(findings)


def report(*, check_source=False, root=ROOT, outer_pins=None):
    result = {"schema": SCHEMA, "source_checked": check_source is True,
              "passed": False, "historical_frozen_count": len(FROZEN_SHA256),
              "new_source_names": sorted(NEW_SHA256), "outer_pin_names": list(OUTER_PIN_FILES),
              "files_read": 0, "findings": [], "images_executed": False,
              "guest_accessed": False, "wfp_or_audit_changed": False,
              "production_authorized": False}
    if check_source is not True:
        return result
    files = {}
    for name in (*FROZEN_SHA256, *SUPPORT_SHA256, *NEW_SHA256, *OUTER_PIN_FILES):
        try:
            files[name] = read(Path(root) / name)
        except (OSError, ValueError) as error:
            result["findings"].append("SOURCE_READ_FAILED:" + name + ":" + str(error))
    result["files_read"] = len(files)
    result["findings"].extend(audit_bytes(files, outer_pins=outer_pins))
    result["passed"] = not result["findings"]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-source", action="store_true")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--outer-pins", type=Path)
    args = parser.parse_args()
    pins = None
    if args.check_source and args.outer_pins:
        def unique(pairs):
            value = {}
            for key, item in pairs:
                if key in value:
                    raise ValueError("UDP_TAIL_DUPLICATE_JSON_KEY")
                value[key] = item
            return value
        pins = json.loads(read(args.outer_pins, 16384), object_pairs_hook=unique)
    value = report(check_source=args.check_source, root=args.root, outer_pins=pins)
    print(json.dumps(value, sort_keys=True))
    if args.check_source and not value["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
