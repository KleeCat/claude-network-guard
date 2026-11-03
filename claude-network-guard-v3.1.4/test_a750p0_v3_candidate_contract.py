"""V3 source integration contracts. They NEVER compile an enabled Writer."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "wfp_lab/CNG-WfpLab-A750P0-CorrectedCandidate-NotReady-V3.cpp"


class V3CandidateContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.content = SOURCE.read_bytes()
        cls.source = cls.content.decode("utf-8")

    def test_exact_v3_identity_is_review_bound(self):
        record = json.loads((ROOT / "a750p0_shared_core_manifest.json").read_text())["v3_candidate"]
        self.assertEqual(record, {"sha256": hashlib.sha256(self.content).hexdigest().upper(),
                                  "bytes": len(self.content)})

    def test_v1_and_v2_are_unchanged(self):
        for name, expected in {
            "CNG-WfpLab-A750P0-CorrectedCandidate-NotReady.cpp": "375F6EFFF5352F1C0DC7F1307221E29A673B3184C9A955D20C896F0C30888288",
            "CNG-WfpLab-A750P0-CorrectedCandidate-NotReady-V2.cpp": "C252B6726A15A3485F1EEA56CC2985A3ADE2B629760AC296FE88B87D7C41942C",
        }.items():
            self.assertEqual(hashlib.sha256((ROOT / "wfp_lab" / name).read_bytes()).hexdigest().upper(), expected)

    def test_writer_barrier_is_unconditional_for_enabled_build(self):
        self.assertIn("#if defined(CNG_ENABLE_LAB_APPLY)\n#error CNG_A750P0_WRITER_NOT_READY:", self.source)
        self.assertLess(self.source.index("#error CNG_A750P0_WRITER_NOT_READY"), self.source.index("namespace {"))
        self.assertNotRegex(self.source, r"#\s*(?:undef|define)\s+CNG_ENABLE_LAB_APPLY")
        self.assertIn("APPLY_DISABLED_IN_BUILD: no WFP write path exists.", self.source)

    def test_shared_modules_drive_real_candidate_call_sites(self):
        for marker in ("cng::p0::native::Dispatch<V3Payload>", "cng::p0::native::Run(kV3Settings, initial)",
                       "cng::p0::RunThreePhases(backend)", "cng::p0::ObserveSixKeys()",
                       "cng::p0::kPlan[offset + i]", "cng::p0::EvaluateProbe(planned",
                       "cng::p0::ProbeBudget(context.started"):
            self.assertIn(marker, self.source)
        self.assertNotIn("ApplyTemporaryFilters(", self.source)

    def test_single_close_attempt_and_primary_cleanup_fields(self):
        close = self.source[self.source.index("DWORD CloseEngine()"):self.source.index("~Session()")]
        self.assertLess(close.index("engine = nullptr"), close.index("FwpmEngineClose0(exact)"))
        worker = self.source[self.source.index("int V3Worker("):self.source.index("class V3Backend")]
        self.assertLess(worker.index("catch (const std::exception& primary)"), worker.index("session.CloseEngine()"))
        self.assertLess(worker.index("session.CloseEngine()"), worker.index("report.close_completed = true"))
        self.assertIn("abortStatus = {true, code};", self.source)
        self.assertIn("if (report.primary_label[0]) return;", self.source)

    def test_only_parent_prompts_and_every_worker_repins_files(self):
        self.assertIn("bool requireOperator = true", self.source)
        self.assertIn("if (requireOperator) {", self.source)
        self.assertIn("VerifyLabOnlyPreconditions(path, nonTarget, targetPinned, nonTargetPinned, false);", self.source)
        self.assertIn("VerifyLabOnlyPreconditions(target, nonTarget, targetPinned, nonTargetPinned);", self.source)

    def test_probe_budget_covers_creation_io_and_cleanup(self):
        probe = self.source[self.source.index("ProbeResult RunPinnedProbe("):self.source.index("void InstallTemporaryFilters(")]
        self.assertLess(probe.index("const ULONGLONG started = GetTickCount64()"), probe.index("CreateProcessW("))
        self.assertIn("EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | DETACHED_PROCESS", probe)
        self.assertIn("A750P0_PROBE_AND_CLEANUP_BUDGET_EXCEEDED", probe)
        self.assertNotIn("CREATE_NO_WINDOW", probe)
        self.assertIn("PROC_THREAD_ATTRIBUTE_HANDLE_LIST", probe)

    def test_probe_job_is_observed_before_close(self):
        cleanup = self.source[self.source.index("struct ScopedPinnedJob"):self.source.index("void FinalizePinnedProbe")]
        self.assertLess(cleanup.index("QueryInformationJobObject"), cleanup.index("CloseHandle(owned)"))
        self.assertIn("treeQueryError = WAIT_TIMEOUT", cleanup)
        self.assertIn("(job.jobPresent && !job.treeEmpty)", self.source)

    def test_inconclusive_result_cannot_claim_attribution_or_production(self):
        for marker in ("ATTRIBUTION_PROVED=False", "LISTENER_IDENTITY_PROVED=False",
                       "HARD_DEADLINE_PROVED=False", "PRODUCTION_AUTHORIZED=False"):
            self.assertIn(marker, self.source)
        self.assertIn("return report.behavior_matrix_matched ? 3 : 2;", self.source)
        manifest = json.loads((ROOT / "a732_wfp_guest_approval_manifest.json").read_text())
        self.assertEqual(manifest["authorization"]["state"], "NOT_GRANTED")

    def test_actual_adapter_preserves_partial_stable_evidence_and_both_snapshots(self):
        self.assertIn("return cng::p0::BindPhaseEvidence(phase, observed, expectedControlExit);", self.source)
        self.assertIn("return cng::p0::BindRecoveryEvidence(observed, expectedControlExit);", self.source)
        self.assertNotIn("A750P0_PHASE_PAYLOAD_NOT_STABLE_AFTER_EXIT", self.source)
        self.assertIn('PrintRecoveryEvidence("initial", report.initial_absence);', self.source)
        self.assertIn('PrintRecoveryEvidence("final", report.final_absence);', self.source)

    def test_owned_listener_gates_write_and_every_probe_and_has_explicit_cleanup(self):
        worker = self.source[self.source.index("int V3Worker("):self.source.index("class V3Backend")]
        self.assertLess(worker.index("VerifyOwnedListener(payload.listener"), worker.index("InstallTemporaryFilters("))
        matrix = self.source[self.source.index("void RunWorkerMatrix("):self.source.index("int V3Worker(")]
        self.assertEqual(matrix.count("VerifyOwnedListener("), 2)
        self.assertLess(matrix.index("VerifyOwnedListener("), matrix.index("RunPinnedProbe("))
        self.assertGreater(matrix.rindex("VerifyOwnedListener("), matrix.index("RunPinnedProbe("))
        self.assertIn("void VerifyListeners() const { listeners.Verify(); }", self.source)
        self.assertIn("const auto cleanup = backend.StopListeners();", self.source)
        self.assertIn("if (!cleanup.Succeeded()) return 2;", self.source)

    def test_existing_events_read_only_after_pipeline_and_listener_cleanup(self):
        main = self.source[self.source.index("        V3Backend backend;"):]
        self.assertLess(main.index("RunThreePhases(backend)"), main.index("backend.ObserveEvents("))
        self.assertLess(main.index("backend.StopListeners()"), main.index("backend.ObserveEvents("))
        self.assertIn("cng::p0::events::ObserveExistingEvents(target.c_str(),", self.source)
        self.assertIn("cng::p0::CorrelateBlockedTargetDrops(report.phases[1], events)", self.source)
        self.assertIn("EVENT_PROCESS_IDENTITY_PROVED=False", self.source)
        self.assertIn("A750P0_V3_EVENT_RECORD index=", self.source)
        self.assertIn("PrintEventAppId(report.target_app_id)", self.source)
        self.assertIn("PrintEventAppId(event.app_id)", self.source)


if __name__ == "__main__":
    unittest.main()
