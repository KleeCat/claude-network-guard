"""A.7.33 fail-closed *static* tests; do not execute the PowerShell script."""
import unittest
import a733_offline_vm_creation_scope_audit as gate

class A733OfflineVMCreationScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw=gate.SOURCE.read_bytes()
        cls.source=cls.raw.decode("ascii")

    def test_exact_sha256(self):
        gate.audit(self.raw)

    def test_any_byte_change_denied(self):
        with self.assertRaisesRegex(ValueError,"PINNED_PS1_SHA256_CHANGED"):
            gate.audit(self.raw+b"x")

    def test_default_read_only_preview(self):
        self.assertIn("if (-not $Create)",self.source)
        self.assertIn("A733_PREVIEW_ONLY=True",self.source)

    def test_removing_explicit_create_guard_rejected(self):
        bad=self.source.replace("if (-not $Create)","if ($false)",1)
        with self.assertRaisesRegex(ValueError,"REQUIRED_SAFETY_GATE_MISSING"):
            gate.verify_scope(bad)

    def test_real_shouldprocess_confirmation(self):
        self.assertIn("ConfirmImpact = 'High'",self.source)
        self.assertIn("$PSCmdlet.ShouldProcess($NewVMName",self.source)

    def test_removed_confirmation_rejected(self):
        bad=self.source.replace("$PSCmdlet.ShouldProcess($NewVMName","$true",1)
        with self.assertRaisesRegex(ValueError,"REQUIRED_SAFETY_GATE_MISSING"):
            gate.verify_scope(bad)

    def test_old_lab_id_snapshot_and_power_state_preserved(self):
        for key in ("CNG-WFP-Lab","Before-WFP-Lab","OLD_LAB_MUST_REMAIN_OFF",
                    "OLD_LAB_CHECKPOINT_NOT_UNCHANGED"):
            self.assertIn(key,self.source)

    def test_old_vm_before_and_after_checked(self):
        self.assertEqual(
            self.source.count("CheckOldLab -ExpectedVMId $oldId -ExpectedSnapshotId $oldSnapshotId"),2)

    def test_old_lab_never_mutated(self):
        self.assertNotIn("Set-VM -Name $OldVMName",self.source)
        self.assertNotIn("Stop-VM",self.source)
        self.assertNotIn("Restore-VMSnapshot",self.source)

    def test_new_vm_distinct_and_no_overwrite(self):
        self.assertIn("CNG-A7-Disposable-Offline-20261028",self.source)
        self.assertIn("NEW_VM_NAME_ALREADY_EXISTS_NO_OVERWRITE",self.source)
        self.assertIn("TARGET_FOLDER_OR_VHDX_EXISTS_NO_OVERWRITE",self.source)

    def test_storage_is_local_fixed_with_space(self):
        self.assertIn("STORAGE_DRIVE_MUST_BE_LOCAL_FIXED_DISK",self.source)
        self.assertIn("$MinimumFreeBytes = 80GB",self.source)

    def test_host_ram_minimum(self):
        self.assertIn("$MinimumHostRAMBytes = 8GB",self.source)

    def test_gen2_config_two_cpus_and_new_vhdx(self):
        for key in ("Generation = 2","$MemoryBytes = 4GB",
                    "$DiskBytes = 64GB","NewVHDPath = $newDiskPath",
                    "NewVHDSizeBytes = $DiskBytes","-ProcessorCount 2"):
            with self.subTest(key=key):
                self.assertIn(key,self.source)

    def test_vm_not_started_or_iso_attached(self):
        for key in ("Start-VM","Add-VMDvdDrive","Set-VMDvdDrive"):
            with self.subTest(key=key):
                self.assertNotIn(key,self.source)

    def test_no_virtual_switch_created_or_attached(self):
        for key in ("New-VMSwitch","Connect-VMNetworkAdapter",
                    "Add-VMNetworkAdapter","-SwitchName "):
            with self.subTest(key=key):
                self.assertNotIn(key,self.source)

    def test_only_newly_created_vm_adapters_removed(self):
        self.assertIn("Get-VMNetworkAdapter -VM $created",self.source)
        self.assertIn("$newAdapters | Remove-VMNetworkAdapter -Confirm:$false",self.source)
        self.assertIn("$verifiedAdapters.Count -ne 0",self.source)

    def test_new_vm_is_off_no_auto_start(self):
        self.assertIn("[string] $verified.State -ne 'Off'",self.source)
        self.assertIn("-AutomaticStartAction Nothing",self.source)

    def test_automatic_checkpoints_are_off(self):
        self.assertIn("-AutomaticCheckpointsEnabled $false",self.source)

    def test_no_vm_delete_or_global_reset(self):
        for key in ("Remove-VM -","Remove-Item","netsh "):
            with self.subTest(key=key):
                with self.assertRaisesRegex(ValueError,"FORBIDDEN_VM_NETWORK_HOST_WFP_ACTION"):
                    gate.verify_scope(self.source+"\n"+key)

    def test_injected_network_action_rejected(self):
        with self.assertRaisesRegex(ValueError,"FORBIDDEN_VM_NETWORK_HOST_WFP_ACTION"):
            gate.verify_scope(self.source+"\nNew-VMSwitch")

    def test_injected_wfp_writer_rejected(self):
        with self.assertRaisesRegex(ValueError,"FORBIDDEN_VM_NETWORK_HOST_WFP_ACTION"):
            gate.verify_scope(self.source+"\nFwpm")

    def test_unreviewed_second_vm_creation_rejected(self):
        with self.assertRaisesRegex(ValueError,"UNREVIEWED_VM_COMMAND_SITE"):
            gate.verify_scope(self.source+"\nNew-VM @vmParams")

    def test_no_os_or_wfp_approval_automatically_claimed(self):
        self.assertIn("A733_GUEST_WINDOWS_NOT_INSTALLED_YET=True",self.source)
        self.assertIn("A733_WFP_EXECUTION_AUTHORIZED=False",self.source)
        self.assertIn("A733_PRODUCTION_AUTHORIZED=False",self.source)

    def test_source_order_and_scope_consistency(self):
        gate.verify_scope(self.source)

if __name__=="__main__":
    unittest.main()
