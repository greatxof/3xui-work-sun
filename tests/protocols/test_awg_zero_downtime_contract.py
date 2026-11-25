"""Static & source contract tests for H01 AWG 3.1 zero-downtime implementation."""
from pathlib import Path
import unittest


REPO = Path(__file__).resolve().parents[2]
PANEL = REPO / 'panel-src'


class AWGZeroDowntimeContractTests(unittest.TestCase):
    def test_hot_diff_routes_amneziawg_relay_without_restart(self):
        hot_diff = (PANEL / 'internal' / 'xray' / 'hot_diff.go').read_text(encoding='utf-8')
        inbound_go = (PANEL / 'internal' / 'xray' / 'inbound.go').read_text(encoding='utf-8')
        self.assertIn('AmneziaWGRelayChanges', hot_diff)
        self.assertIn('AmneziaWGRelay', inbound_go)
        self.assertIn('!oldIb.AmneziaWGRelay', hot_diff)

    def test_local_runtime_uses_request_reconcile_for_amneziawg(self):
        local_go = (PANEL / 'internal' / 'web' / 'runtime' / 'local.go').read_text(encoding='utf-8')
        job_go = (PANEL / 'internal' / 'web' / 'job' / 'amneziawg_job.go').read_text(encoding='utf-8')
        self.assertNotIn('j.xrayService.SetToNeedRestart()', job_go)
        self.assertIn('j.xrayService.SetToNeedReconcile()', job_go)
        self.assertIn('ib.Protocol == model.TUIC || ib.Protocol == model.AmneziaWG', local_go)

    def test_embedded_manager_supports_incremental_peer_delta_and_session_revocation(self):
        dev_go = (PANEL / 'internal' / 'amneziawgnet' / 'device.go').read_text(encoding='utf-8')
        mgr_go = (PANEL / 'internal' / 'amneziawgnet' / 'manager.go').read_text(encoding='utf-8')
        relay_go = (PANEL / 'internal' / 'amneziawgnet' / 'relay.go').read_text(encoding='utf-8')
        self.assertIn('buildIncrementalPeerDeltaUAPI', dev_go)
        self.assertIn('replace_allowed_ips=true', dev_go)
        self.assertIn('revokePeerSessions', mgr_go)
        self.assertIn('ClosePeer', relay_go)
        self.assertIn('r.Gate.acquire', relay_go)


if __name__ == '__main__':
    unittest.main()
