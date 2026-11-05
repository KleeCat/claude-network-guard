"""Adversarial source-scope mutations; no Windows policy or VM execution."""
import contextlib
import io
import json
import unittest

import a750p0_connection_failure_audit_v1_scope as scope


class ConnectionFailureAuditScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = scope.read_sources()

    def mutate(self, name, old, new):
        self.assertTrue(old in self.sources[name],
                        "mutation target missing in concrete production script: " + name + " " + repr(old))
        changed = dict(self.sources)
        changed[name] = changed[name].replace(old, new, 1)
        return changed

    def assert_finding(self, sources, expected):
        findings = scope.audit_sources(sources)
        self.assertTrue(any(item == expected or item.startswith(expected + ":") for item in findings),
                        (expected, findings))

    def test_reviewed_actual_sources_pass(self):
        self.assertEqual(scope.audit_sources(self.sources), ())

    def test_every_frozen_source_and_historical_authorization_is_pinned(self):
        for name in scope.FROZEN_SHA256:
            with self.subTest(name=name):
                changed = dict(self.sources)
                changed[name] += b"\n# attempted change\n"
                self.assertIn("FROZEN_SOURCE_CHANGED:" + name, scope.audit_frozen(changed))
                del changed[name]
                self.assertIn("FROZEN_SOURCE_MISSING:" + name, scope.audit_frozen(changed))

    def test_missing_invalid_and_non_utf8_scripts_fail_closed(self):
        for name in scope.NEW_SCRIPTS:
            for replacement, expected in ((None, "SOURCE_MISSING"),
                                           ("text", "SOURCE_NOT_BYTES"),
                                           (b"\xff", "SOURCE_NOT_UTF8")):
                with self.subTest(name=name, expected=expected):
                    changed = dict(self.sources)
                    if replacement is None:
                        del changed[name]
                    else:
                        changed[name] = replacement
                    self.assert_finding(changed, expected)

    def test_global_policy_log_clear_host_network_and_proxy_paths_are_rejected(self):
        attempts = {
            "GLOBAL_OR_ALTERNATE_AUDIT_WRITE": (
                b"auditpol.exe /set /subcategory:* /failure:enable",
                b"auditpol /restore /file:saved.csv", b"AuditSetPerUserPolicy()",
                b"AuditSetGlobalSacl()", b"LsaSetInformationPolicy()"),
            "SECURITY_LOG_CLEAR": (b"Clear-EventLog Security", b"wevtutil cl Security", b"EvtClearLog()"),
            "RAW_SECURITY_LOG_EXPORT": (b"wevtutil epl Security evidence.evtx", b"EvtExportLog()"),
            "NETWORK_OR_PROXY_MUTATION": (
                b"Set-NetFirewallProfile -Enabled False", b"Disable-NetAdapter -Name Ethernet",
                b"Connect-VMNetworkAdapter -SwitchName Internet", b"New-VMSwitch -Name leaked",
                b"netsh winhttp set proxy proxy.example:8080", b"Restart-Service mihomo",
                b"Set-ItemProperty 'HKCU:\\Internet Settings' ProxyEnable 1",
                b"Set-Content C:\\Clash\\profile.yaml 'mode: direct'",
                b"[IO.File]::WriteAllText('C:\\mihomo\\config.yaml','mode: direct')"),
            "DYNAMIC_COMMAND_EVALUATION": (b"Invoke-Expression $request.Command", b"iex $request.Command"),
        }
        for expected, payloads in attempts.items():
            for payload in payloads:
                with self.subTest(payload=payload):
                    changed = dict(self.sources)
                    changed[scope.HOST] += b"\n" + payload + b"\n"
                    self.assert_finding(changed, expected)

    def test_count_widening_second_write_and_packetdrop_target_are_rejected(self):
        changed = self.mutate(scope.NATIVE, b"AuditSetSystemPolicy(ref policy, 1)",
                             b"AuditSetSystemPolicy(ref policy, 2)")
        self.assert_finding(changed, "NARROW_SET_COUNT1_REQUIRED")
        changed = dict(self.sources)
        changed[scope.NATIVE] += b"\nAuditSetSystemPolicy(ref anotherPolicy, 1);\n"
        self.assert_finding(changed, "NARROW_SET_COUNT1_REQUIRED")
        changed = self.mutate(scope.NATIVE, b"Subcategory = Connection,", b"Subcategory = PacketDrop,")
        self.assert_finding(changed, "SET_GUID_WIDENED")
        self.assert_finding(changed, "FIXED_CONNECTION_SUCCESS_AND_NONE4_REQUIRED")

    def test_arbitrary_guid_parameter_and_native_write_outside_backend_are_rejected(self):
        changed = self.mutate(scope.NATIVE, b"[int]$Semantic)", b"[int]$Semantic,[guid]$Guid)")
        self.assert_finding(changed, "PUBLIC_SETTER_SCOPE_WIDENED")
        for name in (scope.GUEST, scope.WATCHDOG, scope.RUNNER, scope.HOST):
            with self.subTest(name=name):
                changed = dict(self.sources)
                changed[name] += b"\nAuditSetSystemPolicy(ref row, 1);\n"
                self.assert_finding(changed, "POLICY_WRITE_OUTSIDE_NATIVE")

    def test_success_bit_cannot_be_enabled_cleared_or_ignored(self):
        changed = self.mutate(scope.NATIVE, b"Snapshot.ConnectionSemantic -bor 2", b"Snapshot.ConnectionSemantic -bor 3")
        self.assert_finding(changed, "LEASE_MUST_PRESERVE_SUCCESS")
        changed = self.mutate(scope.NATIVE, b"(current & 1) != ((uint)semantic & 1)", b"false")
        self.assert_finding(changed, "FIXED_CONNECTION_SUCCESS_AND_NONE4_REQUIRED")

    def test_disabled_restore_cannot_use_unchanged_zero(self):
        changed = self.mutate(scope.NATIVE, b"semantic == 0 ? 4u : (uint)semantic",
                             b"semantic == 0 ? 0u : (uint)semantic")
        self.assert_finding(changed, "FIXED_CONNECTION_SUCCESS_AND_NONE4_REQUIRED")

    def test_unknown_masks_wrong_guid_and_missing_effective_policy_are_rejected(self):
        mutations = (
            (b"if (raw > 4)", b"if (raw > 7)"),
            (b"Validate(raw) == 4 ? 0 : raw", b"raw & 3"),
            (b"row.Subcategory != id", b"false"),
            (b"Query(Connection, token, true)", b"Query(Connection, token, false)"),
            (b"Query(PacketDrop, token, false)", b"Query(Connection, token, false)"),
        )
        for old, new in mutations:
            with self.subTest(old=old):
                self.assert_finding(self.mutate(scope.NATIVE, old, new), "NATIVE_SNAPSHOT_AND_EFFECTIVE_SCOPE_REQUIRED")

    def test_restore_external_drift_cannot_be_overwritten(self):
        changed = self.mutate(scope.NATIVE, b"return 'ExternalDrift'", b"return 'RestoreLease'")
        self.assert_finding(changed, "CONDITIONAL_RESTORE_REQUIRED")
        changed = self.mutate(scope.NATIVE, b"if ($decision -ceq 'RestoreLease')", b"if ($true)")
        self.assert_finding(changed, "RESTORE_INDEPENDENT_CONFIRM_AND_ERRORS_REQUIRED")

    def test_failed_set_or_query_cannot_become_success_and_cleanup_errors_survive(self):
        mutations = (
            (b"$final=& $Query", b"$final=$Before"),
            (b"$final.ConnectionSemantic -eq $Before.ConnectionSemantic", b"$true"),
            (b"$final.PacketDropRaw -eq $Before.PacketDropRaw", b"$true"),
            (b"$final.EffectiveSemantic -eq $Before.EffectiveSemantic", b"$true"),
            (b"$restored -and $errors.Count -eq 0", b"$true"),
            (b"CleanupErrors=@($errors.ToArray())", b"DiscardedErrors=@($errors.ToArray())"),
        )
        for old, new in mutations:
            with self.subTest(old=old):
                self.assert_finding(self.mutate(scope.NATIVE, old, new), "RESTORE_INDEPENDENT_CONFIRM_AND_ERRORS_REQUIRED")

    def test_watchdog_must_be_outside_job_before_resume_and_after_empty(self):
        changed = self.mutate(scope.RUNNER, b"WatchdogOutsideJobBeforeResume=true", b"WatchdogOutsideJobBeforeResume=false")
        self.assert_finding(changed, "RUNNER_ASSIGN_AND_WATCHDOG_BEFORE_RESUME_REQUIRED")
        changed = self.mutate(scope.RUNNER, b"WatchdogOutsideJobAfterEmpty=true", b"WatchdogOutsideJobAfterEmpty=false")
        self.assert_finding(changed, "RUNNER_WATCHDOG_AFTER_EMPTY_REQUIRED")
        changed = self.mutate(scope.RUNNER, b"IsProcessInJob(held,job,out inside)", b"IsProcessInJob(IntPtr.Zero,job,out inside)")
        self.assert_finding(changed, "RUNNER_WATCHDOG_CANCEL_AND_CONTAINMENT_REQUIRED")

    def test_watchdog_rejects_early_or_additional_enable_write(self):
        changed = self.mutate(scope.WATCHDOG, b"$prepared=$true", b"& $Backend.Set 2\n        $prepared=$true")
        self.assert_finding(changed, "WATCHDOG_SOLE_ENABLE_SET_REQUIRED")
        changed = self.mutate(scope.WATCHDOG, b"& $Backend.WriteReceipt 'prepared'", b"& $Backend.WriteReceipt 'unprepared'")
        self.assert_finding(changed, "WATCHDOG_PREPARE_AND_PERSIST_BEFORE_SET_REQUIRED")

    def test_prepared_failure_cannot_restore_an_unowned_colliding_lease(self):
        changed = self.mutate(scope.WATCHDOG, b"-AllowSet:$mutationMayHaveHappened", b"-AllowSet:$true")
        self.assert_finding(changed, "WATCHDOG_UNOWNED_PREPARE_FAILURE_MUST_NOT_SET")
        changed = self.mutate(scope.NATIVE, b"if (-not $AllowSet) { throw 'CFA1_RESTORE_LEASE_NOT_OWNED' }", b"# assume ownership")
        self.assert_finding(changed, "RESTORE_INDEPENDENT_CONFIRM_AND_ERRORS_REQUIRED")
        changed = self.mutate(scope.WATCHDOG, b"$mutationMayHaveHappened=$true", b"$mutationMayHaveHappened=$false")
        self.assert_finding(changed, "WATCHDOG_PREPARE_AND_PERSIST_BEFORE_SET_REQUIRED")

    def test_watchdog_requires_nonce_operation_baseline_and_bounded_lease(self):
        for old, new, finding in (
            (b"$Operation.Nonce -cne $Nonce", b"$false", "WATCHDOG_OPERATION_SCOPE_AND_LEASE_REQUIRED"),
            (b"$expectedMs=5000", b"$expectedMs=50000", "WATCHDOG_OPERATION_SCOPE_AND_LEASE_REQUIRED"),
            (b"$Value.Nonce -cne $Operation.Nonce", b"$false", "WATCHDOG_STRICT_CONTROL_IDENTITY_REQUIRED"),
            (b"$Value.OperationSha256 -cne $OperationSha256", b"$false", "WATCHDOG_STRICT_CONTROL_IDENTITY_REQUIRED"),
        ):
            with self.subTest(old=old):
                self.assert_finding(self.mutate(scope.WATCHDOG, old, new), finding)

    def test_watchdog_readback_failure_and_packetdrop_drift_cannot_be_accepted(self):
        for old, new in (
            (b"$readback.ConnectionSemantic -ne $Operation.LeaseSemantic", b"$false"),
            (b"($readback.EffectiveSemantic -band 2) -ne 2", b"$false"),
            (b"$readback.PacketDropRaw -ne $Operation.Before.PacketDropRaw", b"$false"),
            (b"CFA1_ENABLE_SET_RETURNED_FALSE", b"IGNORED_FAILED_SET"),
        ):
            with self.subTest(old=old):
                self.assert_finding(self.mutate(scope.WATCHDOG, old, new), "WATCHDOG_READBACK_AND_FAIL_CLOSED_REQUIRED")

    def test_watchdog_exceptional_restore_requires_prior_cancellation(self):
        changed = self.mutate(scope.WATCHDOG, b"& $Backend.WriteReceipt 'cancel'", b"& $Backend.WriteReceipt 'uncancelled'")
        self.assert_finding(changed, "WATCHDOG_CANCEL_BEFORE_RESTORE_REQUIRED")

    def test_watchdog_requires_pinned_sources_and_completion_evidence(self):
        for marker in (b"CFA1_WATCHDOG_SOURCE_HASH", b"CFA1_SOURCE_PIN_CHANGED", b"CFA1_NATIVE_COMPLETION_HASH"):
            with self.subTest(marker=marker):
                changed = self.mutate(scope.WATCHDOG, marker, b"UNVERIFIED")
                self.assert_finding(changed, "WATCHDOG_ENTRY_SOURCE_PINNING_REQUIRED")

    def test_guest_cannot_enable_without_ready_receipt_or_start_before_effective_readback(self):
        for old, new in ((b"& $Backend.WaitReceipt 'PREPARED'", b"& $Backend.WaitReceipt 'UNPREPARED'"),
                         (b"$result.EnabledSnapshot=& $Backend.Query", b"$result.EnabledSnapshot=$Request.ExpectedBefore"),
                         (b"$armed=$true", b"$armed=$false")):
            with self.subTest(old=old):
                self.assert_finding(self.mutate(scope.GUEST, old, new), "GUEST_PREPARE_READBACK_BEFORE_NATIVE_REQUIRED")

    def test_guest_must_restore_before_log_wait_and_reader(self):
        changed = self.mutate(scope.GUEST, b"Assert-CFA1GuestRestoredSnapshot $result.FinalSnapshot $result.Before",
                             b"$null=& $Backend.DeliveryWait")
        self.assert_finding(changed, "GUEST_STOP_RESTORE_BEFORE_BOUNDED_EVENT_READ_REQUIRED")

    def test_guest_real_backend_cannot_skip_compile_or_retry_frozen_v4(self):
        changed = self.mutate(scope.GUEST, b"Initialize-CFA1NativeRunner", b"Skip-NativeCompile")
        self.assert_finding(changed, "GUEST_NATIVE_COMPILE_AND_FROZEN_PREFLIGHT_REQUIRED")
        changed = self.mutate(scope.GUEST, b"CFA1_FROZEN_V4_ONCE_ONLY", b"RETRY_ALLOWED")
        self.assert_finding(changed, "GUEST_REAL_BACKEND_ONCE_ONLY_AND_BOUNDED_READER_REQUIRED")
        changed = self.mutate(scope.GUEST, b"Invoke-ExistingSecurity5157Read $Window.StartFileTime $Window.EndFileTime",
                             b"Invoke-ExistingSecurity5157Read 1 999999999999999999")
        self.assert_finding(changed, "GUEST_REAL_BACKEND_ONCE_ONLY_AND_BOUNDED_READER_REQUIRED")

    def test_guest_rehearsal_cannot_reach_native_and_fallback_cannot_skip_cancel(self):
        changed = self.mutate(scope.GUEST, b"throw 'CFA1_REHEARSAL_ABRUPT_EXIT_RETURNED'", b"Write-Output 'continue'")
        self.assert_finding(changed, "REHEARSAL_MUST_EXIT_BEFORE_TRAFFIC")
        changed = self.mutate(scope.GUEST, b"& $Backend.WriteControl 'CANCEL'", b"& $Backend.WriteControl 'STOP'")
        self.assert_finding(changed, "GUEST_CANCEL_STOP_BEFORE_FALLBACK_RESTORE_REQUIRED")

    def test_guest_keeps_wrapper_policy_delta_distinct_and_frozen_binary_identity_fixed(self):
        changed = self.mutate(scope.GUEST, b"AuditPolicyChangedByLease=($enabled.Changed -eq $true)", b"AuditPolicyChangedByLease=$false")
        self.assert_finding(changed, "GUEST_FAIL_CLOSED_AND_SEPARATE_POLICY_DELTA_REQUIRED")
        changed = self.mutate(scope.GUEST, b"D15B4C64A36FA0AA02D78C3416471A88C37A34178750D37323C561310E72751C", b"0" * 64)
        self.assert_finding(changed, "GUEST_TYPED_REQUEST_AND_FROZEN_PINS_REQUIRED")

    def test_native_timeout_watchdog_loss_and_cancel_cannot_be_disabled(self):
        for old, new in ((b"timeoutMs!=180000", b"timeoutMs!=360000"),
                         (b"CFA1_WATCHDOG_LOST", b"IGNORED_WATCHDOG_EXIT"),
                         (b"CFA1_CANCELLATION_OBSERVED", b"IGNORED_CANCELLATION"),
                         (b"TerminateJobObject(job,124)", b"PretendTermination(job,124)")):
            with self.subTest(old=old):
                self.assert_finding(self.mutate(scope.RUNNER, old, new), "RUNNER_WATCHDOG_CANCEL_AND_CONTAINMENT_REQUIRED")

    def test_host_recovery_must_cancel_restore_and_independently_query_before_off(self):
        for old in (b"& $Actions.CancelNativeAndWait", b"& $Actions.RestoreGuestPolicy",
                    b"& $Actions.QueryGuestPolicy", b"& $Actions.PersistRecovery"):
            with self.subTest(old=old):
                changed = self.mutate(scope.HOST, old, b"& $Actions.StopVm")
                self.assert_finding(changed, "HOST_RECOVER_AND_QUERY_BEFORE_VM_OFF_REQUIRED")

    def test_host_cannot_restore_policy_in_its_own_process(self):
        changed = self.mutate(scope.HOST, b"$errors=New-Object 'Collections.Generic.List[string]'",
                             b"Initialize-CFA1Native\n    $errors=New-Object 'Collections.Generic.List[string]'")
        self.assert_finding(changed, "HOST_NATIVE_POLICY_IMPORT_OR_WRITE")

    def test_host_launch_must_export_baseline_and_track_possible_mutation_first(self):
        for old, new in ((b"$state.BeforeExported=$true", b"$state.BeforeExported=$false"),
                         (b"$state.MutationPossible=$true", b"$state.MutationPossible=$false"),
                         (b"$state.NativeRequested=($operation.Mode -ceq 'Execute')", b"$state.NativeRequested=$false"),
                         (b"$state.VmStartAttempted=$true", b"$state.VmStartAttempted=$false")):
            with self.subTest(old=old):
                self.assert_finding(self.mutate(scope.HOST, old, new), "HOST_PIN_EXPORT_AND_TRACK_BEFORE_GUEST_LAUNCH_REQUIRED")

    def test_host_actual_rehearsal_and_result_admission_cannot_be_skipped(self):
        for marker in (b"CFA1_HOST_REHEARSAL_PREREQUISITE_HASH", b"CFA1_HOST_REHEARSAL_NOT_ESTABLISHED",
                       b"CFA1_HOST_GUEST_RESULT_BINDING", b"CFA1_HOST_GUEST_RESULT_REQUIRES_REVIEW"):
            with self.subTest(marker=marker):
                self.assert_finding(self.mutate(scope.HOST, marker, b"SKIP_ADMISSION"), "HOST_ACTION_STRICT_ADMISSION_AND_RECOVERY_REQUIRED")

    def test_host_request_bound_recovery_cannot_claim_an_unowned_lease(self):
        for old, new in ((b"$allowSet=$false", b"$allowSet=$true"),
                         (b"$mutation.OperationSha256 -cne $opHash", b"$false"),
                         (b"$wdOperation.RunnerSha256 -cne $operation.RunnerSha256", b"$false"),
                         (b"$wdOperation.LeaseSemantic -ne $lease", b"$false"),
                         (b"-AllowSet:$allowSet", b"-AllowSet:$true")):
            with self.subTest(old=old):
                self.assert_finding(self.mutate(scope.HOST, old, new), "HOST_GUEST_RECOVERY_PINNING_REQUIRED")

    def test_production_identity_or_strict_oracle_success_cannot_be_introduced(self):
        for name in scope.FALSE_CLAIMS:
            for value in (b"$true", b"True", b"1"):
                with self.subTest(name=name, value=value):
                    changed = dict(self.sources)
                    changed[scope.GUEST] += b"\n" + name.encode() + b"=" + value + b"\n"
                    self.assert_finding(changed, "BROAD_CLAIM_TRUE")
        for name in (b"production_authorized", b"strict_verdict_changed", b"process_identity_proved"):
            with self.subTest(name=name):
                changed = dict(self.sources)
                changed[scope.GUEST] += b"\n" + name + b"=$true\n"
                self.assert_finding(changed, "BROAD_CLAIM_TRUE")

    def test_guest_fallback_cannot_assume_a_matching_lease_is_owned(self):
        for old, new in ((b"$allowSet=$false", b"$allowSet=$true"),
                         (b"Assert-CFA1GuestMutationIntent $mutation $held $result.Before", b"Write-Output $mutation")):
            with self.subTest(old=old):
                self.assert_finding(self.mutate(scope.GUEST, old, new), "GUEST_OWN_MUTATION_INTENT_BEFORE_RESTORE_WRITE_REQUIRED")
        changed = self.mutate(scope.GUEST, b"-AllowSet:$AllowSet", b"-AllowSet:$true")
        self.assert_finding(changed, "GUEST_EXPLICIT_RESTORE_OWNERSHIP_REQUIRED")

    def test_observed_original_cannot_hide_an_unsettled_policy_writer(self):
        changed = self.mutate(scope.GUEST, b"CFA1_WATCHDOG_MAY_STILL_WRITE", b"IGNORE_LIVE_WATCHDOG")
        self.assert_finding(changed, "GUEST_SETTLED_WATCHDOG_BEFORE_RESTORED_REQUIRED")
        changed = self.mutate(scope.HOST, b"CFA1_HOST_COORDINATOR_OR_WATCHDOG_MAY_STILL_ARM", b"IGNORE_LIVE_WRITERS")
        self.assert_finding(changed, "HOST_SETTLED_WRITERS_BEFORE_RESTORED_REQUIRED")

    def test_remote_software_wait_and_strict_exit_dispositions_are_required(self):
        changed = self.mutate(scope.HOST, b"-ArgumentList $ArgumentList -AsJob", b"-ArgumentList $ArgumentList")
        self.assert_finding(changed, "HOST_BOUNDED_REMOTE_WAIT_REQUIRED")
        for old in (b"CFA1_HOST_COORDINATOR_EXIT_TYPE", b"CFA1_HOST_NATIVE_COMPLETION_BINDING", b"CFA1_HOST_RUNNER_ERROR"):
            with self.subTest(old=old):
                self.assert_finding(self.mutate(scope.HOST, old, b"BYPASS_RECEIPT"), "HOST_STRICT_EXECUTE_AND_REHEARSAL_RECEIPTS_REQUIRED")

    def test_cli_never_claims_actual_execution_from_static_checks(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = scope.main([])
        result = json.loads(output.getvalue())
        self.assertEqual(status, 0)
        self.assertTrue(result["passed"])
        for name in ("actual_restore_rehearsal_proved", "actual_traffic_proved",
                     "independent_5157_attribution_proved", "process_identity_proved",
                     "strict_verdict_changed", "os_hard_deadline_proved",
                     "production_authorized", "main_merge_authorized"):
            with self.subTest(name=name):
                self.assertIs(result[name], False)


if __name__ == "__main__":
    unittest.main()
