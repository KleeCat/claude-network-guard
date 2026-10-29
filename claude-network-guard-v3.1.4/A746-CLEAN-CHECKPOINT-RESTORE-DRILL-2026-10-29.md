# A.7.46 — Clean Windows 11 checkpoint restore drill (offline disposable VM)

**2026-10-29 JST; baseline checkpoint verified; RESTORE DRILL PASS (marker absent after restore); VM currently Running and zero-NIC; WFP NOT RUN; production NO-GO.**

## Verified baseline

User HOST readback confirms exact VM CNG-A7-Disposable-Offline-20261028, ID 4fd64c9b-5e10-401a-a834-d3996200e315, Off, zero VM NICs, one existing disk path ending _6F17507F-43A8-4458-A9BB-A94A253932AA.avhdx, DVD present but Path empty, exactly one Standard checkpoint A7-Clean-Win11-Offline-Baseline ID b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f. Secure Boot On, vTPM True, fixed 4 GiB, no automatic checkpoints. Original CNG-WFP-Lab Off, its Before-WFP-Lab ID remains ab477f2d-9128-49e1-925b-4986a78e5d5b, no connected switch.

## Purpose and safety

The test should prove that a post-checkpoint harmless marker disappears after restoring the baseline. Do not remove the checkpoint, merge or delete AVHDX files, alter BitLocker/vTPM/Secure Boot, attach a vSwitch, or run any WFP writer. This is a disposable isolated test VM; do not store secrets. The VM BitLocker readback is FullyEncrypted, ProtectionStatus=Off, Unlocked, 100%, XtsAes128, with no reported key protectors; do not change that configuration in this drill.

## Phase 1 — start the exact VM and create a post-checkpoint marker (not yet executed)

The HOST script must first read back the checkpoint ID and all isolation invariants; only then start the VM. It should wait for Windows to boot, establish PowerShell Direct using the user's local account (credentials typed only into Get-Credential, never logged), ensure the unique marker path does not already exist, create a harmless text file under the account's LOCALAPPDATA, and read back its path/hash. It must leave the checkpoint untouched. If PowerShell Direct fails, leave VM Running and do not rerun the full block blindly; first inspect current VM state and marker existence.

## Phase 2 — stop normally and restore baseline (not yet executed)

Only after the marker's existence/hash is proven, request graceful guest shutdown; verify VM Off and zero NICs. Read back exact checkpoint name/ID again, then restore that checkpoint once. Do not run Checkpoint-VM again. After restore, verify VM Off, exact baseline checkpoint still present, zero NICs, DVD empty, original Lab unchanged. Start VM from its existing virtual disk, wait for PowerShell Direct, and verify the same marker path is absent. Also re-read guest OS identity and guest physical NIC count=0. If restore command errors or state is ambiguous, stop and perform read-only inventory; never manually delete AVHDX.

## Acceptance

Only real HOST output proving marker created after checkpoint and absent after restore counts as restore PASS. Checkpoint existence alone is not proof. No network, WFP or production protection is authorized by this drill.


## Phase 1 actual HOST result — post-checkpoint marker created (2026-10-29 JST)

User executed the phase-1 script on the real Hyper-V HOST. The exact preflight passed; VM started and PowerShell Direct successfully created/read back a harmless marker. Original checkpoint was unchanged and the original Lab remained isolated.

Observed output:

\`\`\`text
A746_PREFLIGHT_PASSED=True
A746_MARKER_CREATED=True
A746_MARKER_PATH=C:\Users\Kleecat\AppData\Local\A7-Restore-Drill-PostCheckpoint-00b3167604db43fca00f9959451b5d4f.txt
A746_MARKER_SHA256=A072B05708CE86676452499BEEC3E8CA4FEC5D8580D8D840616F370656BD72F8
A746_WINDOWS_EDITION=Microsoft Windows 11 专业版
A746_WINDOWS_BUILD=26300
A746_GUEST_PHYSICAL_ADAPTERS=0
A746_HOST_VM_ADAPTERS=0
A746_CHECKPOINT_UNCHANGED=True
A746_ORIGINAL_LAB_UNCHANGED=True
\`\`\`

Exact VM ID: \`4fd64c9b-5e10-401a-a834-d3996200e315\`; baseline checkpoint name/ID: \`A7-Clean-Win11-Offline-Baseline\` / \`b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f\`. Marker was created after the checkpoint and is the sole harmless payload for the restore test.

**Phase 1 PASS; restore not yet run.** Next phase must validate marker existence and exact SHA through PowerShell Direct, request graceful shutdown, verify Off and zero NICs, verify baseline checkpoint ID still matches, call \`Restore-VMSnapshot\` exactly once, read back Off/zero NIC/checkpoint identity, then start and verify the exact marker path is absent. Do not delete/rename AVHDX, recreate the checkpoint, or alter BitLocker/vTPM/Secure Boot/network. Any error after restore begins requires read-only inventory, not blind retry.



## Phase 1 actual result — marker created and independently read back

User HOST output confirms the Phase 1 script passed all preflight checks, started the exact VM, created a harmless marker through PowerShell Direct, and independently read back the marker's existence and SHA-256.

\`\`\`text
A746_PREFLIGHT_PASSED=True
A746_MARKER_CREATED=True
A746_MARKER_PATH=C:\Users\Kleecat\AppData\Local\A7-Restore-Drill-PostCheckpoint-00b3167604db43fca00f9959451b5d4f.txt
A746_MARKER_SHA256=A072B05708CE86676452499BEEC3E8CA4FEC5D8580D8D840616F370656BD72F8
A746_WINDOWS_EDITION=Microsoft Windows 11 专业版
A746_WINDOWS_BUILD=26300
A746_GUEST_PHYSICAL_ADAPTERS=0
A746_HOST_VM_ADAPTERS=0
A746_CHECKPOINT_UNCHANGED=True
A746_ORIGINAL_LAB_UNCHANGED=True
\`\`\`

Exact VM UUID: \`4fd64c9b-5e10-401a-a834-d3996200e315\`; baseline checkpoint: \`A7-Clean-Win11-Offline-Baseline\`, ID \`b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f\`. The marker path and SHA-256 above are the pre-restore reference. Guest physical NICs and host VM NICs both read 0. Original \`CNG-WFP-Lab\` remained Off and its checkpoint ID unchanged.

**Phase 1 is PASS. Restore has NOT been executed yet.** Next step is a separate gated command: validate marker exists with exact hash via PowerShell Direct; gracefully shut down; restore the exact checkpoint ID once; verify VM Off/zero NIC/checkpoint ID/DVD empty and original Lab unchanged. After this succeeds, a separate command will start the VM and verify the same marker path no longer exists. Never rerun the restore command if it errors; use read-only inventory first.

## Phase 2 actual result — baseline checkpoint restore applied and host readback passed

User HOST PowerShell output confirms:

```text
A746R_MARKER_VERIFIED_BEFORE_RESTORE=True
A746R_SHUTDOWN_VERIFIED=True
A746R_RESTORE_APPLIED_VERIFIED=True
A746R_CHECKPOINT_ID=b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f
A746R_VM_STATE=Off
A746R_CURRENT_DISK=D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx
A746R_NETWORK_ADAPTERS=0
A746R_DVD_EMPTY=True
A746R_ORIGINAL_LAB_UNCHANGED=True
```

This is actual user HOST evidence that Restore-VMSnapshot applied the expected baseline checkpoint, returned the VM to Off, retained zero VM network adapters, retained an empty DVD device, and left the original Lab unchanged. The restored active disk path now ends `_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx`; do not manually delete or rename it.

**Phase 2 host-side restore application PASS. Overall restore drill still PENDING:** must now start the same exact VM from the restored virtual disk and use PowerShell Direct to confirm the exact marker path `C:\Users\Kleecat\AppData\Local\A7-Restore-Drill-PostCheckpoint-00b3167604db43fca00f9959451b5d4f.txt` is absent, Guest build remains 26300, Guest physical adapter count=0, host VM adapters=0, checkpoint ID unchanged, and original Lab still Off with checkpoint ID `ab477f2d-9128-49e1-925b-4986a78e5d5b`. Do not create a new checkpoint or repeat Restore-VMSnapshot. If PowerShell Direct cannot connect after startup, preserve the Running state and perform read-only status checks rather than blindly re-running the whole script.

Current: `RESTORE_APPLIED_HOST_VERIFIED=True`; `MARKER_ABSENCE_NOT_YET_VERIFIED`; `WFP_NOT_RUN`; `PRODUCTION_NO_GO`.

## Phase 3 actual result — marker absent after restore; end-to-end restore drill PASS

User's actual HOST PowerShell Direct readback after restoring checkpoint:

```text
A746V_PREFLIGHT_PASSED=True
A746V_GUEST_READBACK_BEGIN
{
  "MarkerPath": "C:\\Users\\Kleecat\\AppData\\Local\\A7-Restore-Drill-PostCheckpoint-00b3167604db43fca00f9959451b5d4f.txt",
  "MarkerExists": false,
  "MarkerSHA256": "",
  "WindowsEdition": "Microsoft Windows 11 专业版",
  "EditionID": "Professional",
  "BuildNumber": "26300",
  "GuestPhysicalAdapterCount": 0
}
A746V_GUEST_READBACK_END
A746V_MARKER_ABSENT_AFTER_RESTORE=True
A746V_WINDOWS_BUILD_26300_VERIFIED=True
A746V_GUEST_PHYSICAL_ADAPTERS=0
A746V_HOST_VM_ADAPTERS=0
A746V_CHECKPOINT_ID_UNCHANGED=True
A746V_ORIGINAL_LAB_UNCHANGED=True
A746V_RESTORE_DRILL_VERIFIED=True
A746V_WFP_NOT_RUN=True
```

**End-to-end checkpoint restore drill PASS.** The exact marker file was present before restore with SHA-256 `A072B05708CE86676452499BEEC3E8CA4FEC5D8580D8D840616F370656BD72F8`, then absent at the same path after restoring checkpoint `A7-Clean-Win11-Offline-Baseline` / `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f`. Guest remains Windows 11 Pro build 26300, Guest physical adapters=0, Hyper-V VM adapters=0, checkpoint ID unchanged, original `CNG-WFP-Lab` Off and its `Before-WFP-Lab` ID unchanged. The VM is Running after the final verification script; do not infer it is Off.

**Next gate:** before any WFP-specific test, independently review/approve A7-01 scope, exact disposable-guest-only writer, filter ownership/cleanup, event attribution, rollback, and acceptance evidence. The existing docs explicitly say the WFP writer is NOT authorized; this restore PASS does not grant permission to execute it. Do not change host networking, real Claude/Clash/WSL, or the original Lab.
