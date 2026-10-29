# A.7.46 — Clean Windows 11 checkpoint restore drill (offline disposable VM)

**2026-10-29 JST; baseline checkpoint independently verified; restore drill PREPARED / NOT EXECUTED; WFP NOT RUN; production NO-GO.**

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
