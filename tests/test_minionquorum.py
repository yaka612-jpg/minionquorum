"""Unit & end-to-end OpenMinion 0.1.26 integration tests for MinionQuorum."""
from __future__ import annotations

import json
import threading
import unittest
import urllib.request

from minionquorum.agent import run_quorum_audit, scan_cortensor_repo
from minionquorum.poi_quorum import evaluate_poi_quorum
from minionquorum.sdk_probes import run_all_sdk_probes
from minionquorum.web import create_web_server


class TestMinionQuorum(unittest.TestCase):
    def test_poi_quorum_modes_and_byzantine_isolation(self) -> None:
        healthy = evaluate_poi_quorum("Audit sample app", mode="healthy_3")
        self.assertTrue(healthy.quorum_reached)
        self.assertEqual(healthy.quorum_ratio, "3/3")
        self.assertIsNone(healthy.outlier_miner)
        self.assertGreater(healthy.quorum_confidence, 0.62)

        byz = evaluate_poi_quorum("Audit sample app", mode="byzantine_1")
        self.assertTrue(byz.quorum_reached)
        self.assertEqual(byz.quorum_ratio, "2/3")
        self.assertEqual(byz.outlier_miner, "cortensor-miner-03")
        self.assertEqual(len(byz.poi_sha256), 64)

        split = evaluate_poi_quorum("Audit sample app", mode="split_fail")
        self.assertFalse(split.quorum_reached)
        self.assertEqual(split.policy_gate_recommendation, "BLOCK_ALL_WRITES")

    def test_workspace_hygiene_scanner_detects_hazards(self) -> None:
        res = json.loads(scan_cortensor_repo("fixtures/sample_cortensor_app"))
        self.assertTrue(res["ok"])
        codes = {f["code"] for f in res["findings"]}
        self.assertIn("INLINE_API_KEY", codes)
        self.assertIn("DEFAULT_SESSION_ID_COLLISION", codes)
        self.assertIn("ACTION_POLICY_PERMISSIVE", codes)

    def test_openminion_action_policy_deny_vs_approve_and_resume(self) -> None:
        denied = run_quorum_audit(
            "fixtures/sample_cortensor_app",
            mode="byzantine_1",
            approve_writes=False,
            request_write=True,
            test_resume=True,
        )
        self.assertTrue(denied["ok"])
        self.assertFalse(denied["attestation_written"])
        self.assertTrue(denied["resume_continuity"]["resume_preserved_thread"])
        self.assertTrue(denied["resume_continuity"]["fresh_created_new_thread"])

        approved = run_quorum_audit(
            "fixtures/sample_cortensor_app",
            mode="byzantine_1",
            approve_writes=True,
            request_write=True,
            test_resume=False,
        )
        self.assertTrue(approved["ok"])
        self.assertTrue(approved["attestation_written"])
        self.assertIn("Attestation SHA-256", approved["attestation_preview"])

        # Even if operator approves, split Byzantine drift must still block writes!
        blocked_by_drift = run_quorum_audit(
            "fixtures/sample_cortensor_app",
            mode="split_fail",
            approve_writes=True,
            request_write=True,
            test_resume=False,
        )
        self.assertFalse(blocked_by_drift["attestation_written"])
        self.assertFalse(blocked_by_drift["quorum"]["quorum_reached"])

    def test_all_six_empirical_sdk_probes_pass(self) -> None:
        report = run_all_sdk_probes("fixtures/sample_cortensor_app")
        self.assertEqual(report["total_probes"], 6)
        self.assertEqual(report["passed"], 6)

    def test_web_console_http_endpoints(self) -> None:
        srv = create_web_server("127.0.0.1", 0, "fixtures/sample_cortensor_app")
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            health = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=10).read().decode())
            self.assertTrue(health["ok"])
            self.assertEqual(health["openminion_version"], "0.1.26")

            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/quorum-run",
                data=json.dumps({"mode": "healthy_3", "approve_writes": True}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            res = json.loads(urllib.request.urlopen(req, timeout=20).read().decode())
            self.assertTrue(res["attestation_written"])
            self.assertEqual(res["quorum"]["quorum_ratio"], "3/3")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
