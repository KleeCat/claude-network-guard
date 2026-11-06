# A750 P0 UDP tail diagnostic v1 source preparation — 2026-11-05

This independent diagnostic adds an observed `SO_ERROR` value after the existing
UDP exchange. It preserves the frozen V4 Writer, its 30-call plan, five listeners,
original Probe packet format and strict assessment. The new Probe adapter emits a
separate bounded record for each of the twelve UDP invocations. An unavailable or
malformed tail observation cannot replace a primary socket error or improve the
original verdict.

Recorded initial source: `fe0f23f6503136d43282654f18fc9fbf7a9d9bf8` passed
[CI #144](https://github.com/KleeCat/claude-network-guard/actions/runs/42002001691),
all 25 executions. Tools058 and Writer060 were built in the designated Guest
and their actual compiled artifacts were independently reviewed. Execute061
completed the original thirty calls with strict 28/30 but its tail capture was
rejected: no captured files or accepted capture receipt. Later read-only064
observed twelve nonempty `.txt.tmp` metadata rows; it read no contents. Host-only
file experiments support preparing a native same-directory rename candidate
without broadening directory sharing. See the [complete actual record](A750P0-UDP-TAIL-DIAGNOSTIC-V1-FIRST-ACTUAL-RESULT-2026-11-05.md).
The initial source identities below retain their preparation-stage context.
The later native publication repair, source
`e092dd941665175b9dd5175546c3282d6c093174`, has now passed
[CI #145](https://github.com/KleeCat/claude-network-guard/actions/runs/42023542401),
all 25 executions, followed by actual Tools067 and Writer068 builds and the
[new Execute070 capture](A750P0-UDP-TAIL-DIAGNOSTIC-V1-NATIVE-PUBLICATION-RESULT-2026-11-05.md).
All twelve tail queries returned success with length four and measured value
zero, including the two original RECV10060 failures. The strict result remains
28/30; successful evidence publication does not change the original verdict.

The subsequent publication repair now uses an explicit `ntdll.lib` /
`NtSetInformationFile` import, native class10 and a canonical simple leaf with
NULL root. Original directory share-read pins, source exclusivity, bounded
write/flush/reduced-duplicate/close-writer order and no-replace behavior remain.
Only exact terminal status zero is success. An unexpected pending request owns
all buffers and dependent handles before the call and retains them until its
dedicated short-lived Probe exits; this strategy must not be reused in a
long-lived service. Native capability, DLL origin and pending-ownership source
checks are explicit, and no frozen Writer or Endpoint gate is broadened.

Integrated local checks passed 44 Python methods, the strict GCC publication
and protocol test including 31,564 new construction/lifetime assertions, and
252 pure Guest assertions on each of PowerShell5.1 and7.6.9. These are finite
synthetic checks. Exact-source cloud and actual Guest PE/COFF/import reviews
subsequently passed. Execute070 accepted twelve correctly bound raw files,
37,802 bytes in total; Root's 108 Host/file checks and an independent 23,812
finite assertions / 113 input pins replayed the complete capture. Immediate
listener endpoint release remains false, Native remains exit2, and actual
pending behavior and the broader production properties remain unproved.

## Why this observation is necessary

The original records contain a `so_error` scalar initialized to zero, but their
`so_error` stage was not attempted. That zero is not a socket-option observation.
In the previously retained V4 run, the blocked-phase target UDP invocations 14
and 18 retained receive error `10060`. The original strict result remains 28/30.
Those artifacts are preserved as historical evidence.

The adapter calls `getsockopt(SOL_SOCKET, SO_ERROR)` exactly once after the frozen
`Exchange` has returned and saved its immediate API error. It records that call
before the original local-tuple capture and socket close. Reading `SO_ERROR` can
clear a pending socket error, so the diagnostic does not read it before the
original receive, repeat it, or add another send or receive. Windows documents
the per-socket option separately from thread-local `WSAGetLastError`.
[Microsoft getsockopt documentation](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-getsockopt)

The existing thirty invocations are retained to minimize changes to the policy,
listener and recovery pipeline. The eighteen TCP invocations use the frozen
Probe path and produce no tail file. A separate twelve-call Native implementation
was considered during planning but is not part of this diagnostic.

## Evidence and assessment

Each UDP process produces one `CNG_UDP_TAIL_V1` record with the execution nonce,
PID and process creation time, role, endpoint, raw socket identity, and exact
canonical LF representation of its final original Probe packet. Tick and UTC
FILETIME observations bracket the exchange, tail query and close. The raw API
return, immediate error on API failure, option length and option value are kept
separately. The initialized option value is `-2147483647`; it cannot masquerade
as an observed zero.

The record parser retains anomalous scalars for diagnosis. Capture completeness,
option-value availability and option-value validity have separate meanings:

- A successful API call with output length four makes its raw option value
  available. Zero is then a measured value.
- An API failure can be a complete observation of that failure while no option
  value is available.
- A sentinel, negative or out-of-range option value remains in the evidence and
  does not become a valid Winsock error value.
- Missing calls, duplicate queries, invalid lengths or API shapes, and invalid
  temporal ordering prevent complete capture.

The offline reviewer derives the original thirty invocations from retained
Native output and held Probe PID/creation-time records. It requires exactly one
tail record for each of `{4,5,8,9,14,15,18,19,24,25,28,29}` and none for TCP. It
compares each nested packet to the frozen parser's canonical output and keeps a
separate hash for raw captured Windows stdout. Canonical LF and captured CRLF
bytes are not interchangeable.

A tail value of `10013` is additional socket-option evidence. It cannot rewrite
an original receive error of `10060`, prove which kernel operation dropped a
packet, or turn the unchanged strict result into a pass. The Guest envelope
marks values as awaiting offline review; it does not assert that association
merely because twelve files were read.

## File publication and collection

The Guest provides a fresh, initially empty directory. The Probe accepts
ordinary paths on a fixed local drive, pins each directory ancestor, and rejects
reparse points and unsafe path syntax, and rechecks the held directory identities. Each process creates a new temporary file,
writes and flushes its bounded record, closes its writable handle after
duplicating reduced rights, and publishes through a rename of that held file
object without replacement. Failures do not trigger overwrite, retry or cleanup
that could hide a partial file.

The Guest requires an initially empty tail directory and collects records only
after the original Native job has known containment, an empty job and complete
stdout/stderr EOF. Unknown containment requires the existing exact-VM emergency
path and prevents tail reads. Missing, extra, temporary, duplicate or malformed
files prevent complete capture. Each file is limited to 12,288 bytes and all
twelve to 147,456 bytes. These checks establish a controlled-directory evidence
boundary; they do not claim resistance to an arbitrary administrator or kernel.

The original child-environment builder has an explicit whitelist. The new Guest
adapter preserves that block byte for byte and appends only the validated
`CNG_UDP_TAIL_STAGE` and `CNG_UDP_TAIL_NONCE` pairs for the exact execution command.
Build-only work does not inject them. No user, machine or process-wide
environment setting is changed.

## Build and execution requirements

Tools must be compiled anew from the UDP adapter's complete source closure.
Compatible tool basenames allow the frozen V4 Writer to consume their actual
paths, hashes and AppID bytes, but the new images must have their own build
receipt. An old nine-file tool package or a previously built Probe is not an
acceptable substitute. Writer compilation uses the frozen thirteen-file V4
closure with a newly generated binding header from the reviewed tool receipt.

Before a real action, the committed source must pass the complete existing
manual workflow plus the new source, two PowerShell-shell and MSVC checks. The
new checks run fabricated fixtures and temporary ordinary-file operations;
they do not execute the Probe, Endpoint or Writer images. On Windows, static
object, PE, import and source-closure checks precede fixture execution. The
Linux fixture runs after source checks and strict GCC compilation.

Every subsequent real action needs a fresh nonce and unused action identifier,
an exact committed source/CI binding, review of its concrete transport package,
and a current host-memory and in-memory credential admission check. Tool build,
Writer build, rehearsal and policy execution are separate steps. A failed step
is retained and diagnosed before any new attempt is prepared.

Only the already designated disposable VM is eligible. Its zero network
adapters, disk, checkpoint and original VM isolation must match. Normal cleanup
must reach Off before restoring and verifying all six original memory settings.
The original Guest policy and cleanup evidence remains authoritative. This
diagnostic adds no audit-policy or Security-log reader operation.

Production authorization, a strict-verdict improvement, an OS hard deadline,
and exact process/drop attribution remain unproved. The PR remains a draft;
source preparation does not authorize a production deployment or main-branch
merge.


## Local validation and independent review

The source scope checks 47 files: 29 frozen historical files, eight fixed support
files, seven new source/test files, and three outer-pinned files. The scope and
its test plus the complete workflow are supplied as explicit outer pins; the
source closure does not attempt a recursive self hash. The default source-scope
entry remains inert and unpassed until explicit checking.

Root's final local Python run passed 42 test methods with no skips, including
strict GCC comparisons to the frozen C++ Packet parser, assessment and format.
The separately compiled portable publication/protocol test passed under strict
GCC warnings. Its ordinary Linux temporary-file backend and Windows in-memory
fixture do not execute the Windows publication backend or real sockets.

The independently reviewed Probe adapter and header retain the frozen primary
result while adding one post-exchange query. The independent portable harness
passed 48 synthetic observation combinations, 302 malformed inputs and 5,000
single-byte mutations; the 26 mutations that remained valid roundtripped exactly.
It also passed AddressSanitizer and UndefinedBehaviorSanitizer. These are
synthetic inputs and assertions, not network cases or Windows API executions.

Both Windows PowerShell 5.1.26100.9711 and PowerShell 7.6.9 passed the Guest's
246 pure assertions. Separate independent harnesses passed 30 import/receipt/
coordinator assertions and 99 environment/collection/hash assertions per shell,
with zero prohibited calls. Exact old environment pairs, twelve ordinary files,
raw CRLF versus canonical LF packet hashes, original Native failure semantics
and saved-versus-returned identities were checked using controlled fixtures.

The complete existing 21 cloud executions are retained byte for byte in the
workflow prefix. New source, two-shell and MSVC jobs bring the required total
to 25. Independent staging verification passed 55 fabricated-filesystem checks,
including an interrupted copy, partial output, unexpected directories, linked
inputs, ownership and cleanup. The owner record is saved before source copying;
a failure persisting that owner can still leave an unowned retained directory.
The exact workflow has not yet run for this new source at this recorded stage.

The independent offline review found result-envelope consistency gaps in the
initial candidate. Root added exact frozen Native field sets, operation flags,
false proof/authorization/audit flags and zero retries in both Native modes.
Writer-build review also checks before/after Guest identity, separate Native
saved-build identity and request/approval bindings. The
original thirty packet records now also determine every phase's completed and
primary-label fields, the first latched pipeline primary error, the unique raw
behavior summary and eligibility for behavior-matched exit 3. A retained strict
28/30 result cannot be accepted as behavior-matched; exit 2 remains eligible as
contained diagnostic data. The independent repair replay rejected 42 contradictory inputs and preserved
valid 27/30, 28/30, 29/30 and 30/30 capture forms with their original Native
records. A separately written frozen C++ oracle matched Python Parse/Assess/Format
on 280 LF/CRLF Packet forms. These checks validate consistency, not real socket
outcomes or the accuracy of unobserved OS facts.

The preparation helper was separately checked with 106 synthetic assertions and
preserves the exact original VM guard, memory handling and compiler lock/cleanup
sections. It only writes a fresh immutable ToolsBuildOnly package after explicit
preparation; it neither publishes a request nor executes a tool. The prior
three-hour broker session ended at 2026-11-05T08:40:49.7557338Z with
CredentialDisposed=true and no outstanding actions. New live credential, RAM,
exact-source CI and concrete-package admission remain required.

All these results are source, portable, mock or local ordinary-file checks.
They do not stand in for fresh Guest-built PE/COFF/import evidence or an actual
thirty-invocation UDP-tail observation. Historical 037 strict 28/30 and its old
reader/correlator failures remain unchanged.


## Initial reviewed source identities (fe0f23f)

These are the fixed bytes used for the local validation and final independent
source review. The later action must obtain its own exact committed-source/CI
and concrete-package bindings.

| File | Bytes | SHA256 |
|---|---:|---|
| `wfp_lab/CNG-LabProbe-UdpTail-Diagnostic-V1.cpp` | 14080 | `3BC03E23E0270C37E948783E4BFAC2F4DBE3D26660593EACEF66DE6B4BB52759` |
| `a750p0_udp_tail_v1.hpp` | 10900 | `62AC8BF943C13682B8BB98EC8BC674CCE00C6ED69D98DF42D850A8A184FA1E34` |
| `a750p0_udp_tail_v1_test.cpp` | 16638 | `AD403996F4EEED3558432A7CDC50FF41DE98452B7746D89404868AFF6BD39B36` |
| `wfp_lab/A750P0-UDP-TAIL-DIAGNOSTIC-V1-GUEST.ps1` | 48514 | `140771EBE4B166CB7023232F40683AE974207B2C60FAFEEE7842D279EF669E26` |
| `test_a750p0_udp_tail_guest.ps1` | 30965 | `90CC6ADE7A2C2A50E0DA45402A50B05405F7331177056DE1EA85EB7B98DF2D78` |
| `a750p0_udp_tail_review.py` | 84504 | `469B2A157E81581A2B0F2EDF4347BD6FC79CEA2DD073DC41EAB8044B67343DB4` |
| `test_a750p0_udp_tail_review.py` | 46469 | `77C64F3E62B394209526A7B72BE191564AB4C4256F06AA37C44A1195D587D3FD` |
| `a750p0_udp_tail_scope.py` | 9515 | `667EA6229E6C0DE024F250FE5969DE3923C42C4F40E9F82F016B9F07907D596C` |
| `test_a750p0_udp_tail_scope.py` | 4338 | `C1A195BC28F6E051C28F178590B0A32C27AA048BBB648EDB3653AD7ECFD474E0` |

Independent final reports are retained as external review evidence, under
`\\wsl.localhost\Ubuntu-24.04\tmp`:

| Report | Bytes | SHA256 |
|---|---:|---|
| `udp-tail-probe-independent-v1-report.md` | 6431 | `3B83FA5F2AC0A3F57090D3641DA384A40FD0424AF2794CCFFC9D7B20BD957D78` |
| `udp-tail-guest-independent-v1-report.txt` | 3346 | `5BA233FB7ABF78B65C5B02F0E0925B5EEDC88608F33C03904B3899C1E17020AB` |
| `udp-tail-ci-independent-v1-report.md` | 8373 | `EF1C10F7649636365FBC4359F724CEADBEE55BC558527F527B19B38BB3210D00` |
| `udp-tail-offline-independent-v1-report.txt` | 5686 | `14B33E6BB3730BA926E87D629777ADBB3D9ED13D2C0EE04B2AB3F5A799688163` |
| `udp-tail-host-tools-independent-v1-report.md` | 8361 | `A166487E14B92D82B53C23047C270D7D0C60A125DBE8BF91067553D50687AD82` |

The fixed CI integration report reviewed the earlier in-progress prose; the
validation/status and identity sections above were completed afterward by Root.
The workflow bytes did not change after that report. Independent report counts
are kept separate because their synthetic inputs and assertions overlap; they
are not added as a count of independent real experiments.
