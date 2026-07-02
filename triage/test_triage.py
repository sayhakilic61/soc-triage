# SOC Alarm Triyaj Konsolu — © 2026 Sayha Kılıç. Tüm hakları saklıdır.
# İzinsiz kopyalanamaz, değiştirilemez veya dağıtılamaz. Ayrıntı: LICENSE.
"""
SOC triyaj motoru birim testleri.
    python3 -m unittest triage.test_triage -v
"""
import unittest
import time

from triage.alerts import Alert, asset_tier, is_known_bad
from triage.rules import triage, P1, P2, P3, P4


def alert(**kw):
    d = dict(id="a1", ts=time.time(), source="AUTH", signature="test", severity=3,
             technique="T1110", host="ws-hr-27", src_ip="10.0.0.1", confidence=70)
    d.update(kw)
    return Alert(**d)


class TestAssetsIntel(unittest.TestCase):
    def test_asset_tiers(self):
        self.assertEqual(asset_tier("srv-core-db-01"), "crown")
        self.assertEqual(asset_tier("srv-app-02"), "server")
        self.assertEqual(asset_tier("bilinmeyen-host"), "workstation")

    def test_threat_intel(self):
        self.assertTrue(is_known_bad("203.0.113.66"))
        self.assertFalse(is_known_bad("10.20.0.5"))


class TestTriage(unittest.TestCase):
    def test_low_priority_p4(self):
        a = alert(severity=1, technique="T1110", host="ws-hr-27", confidence=55, outcome="fail")
        r = triage(a, asset_tier(a.host), ti_hit=False, recent_count=1)
        self.assertEqual(r.priority, P4)

    def test_bruteforce_success_crown_p1(self):
        a = alert(severity=3, technique="T1110", host="srv-core-db-01",
                  src_ip="203.0.113.66", confidence=90, outcome="success", count=42)
        r = triage(a, asset_tier(a.host), ti_hit=is_known_bad(a.src_ip), recent_count=1)
        self.assertEqual(r.priority, P1)
        codes = {f["code"] for f in r.factors}
        self.assertIn("ti", codes); self.assertIn("success", codes); self.assertIn("asset", codes)

    def test_exfiltration_p1(self):
        a = alert(source="FW", severity=4, technique="T1041", host="srv-app-02",
                  dst_ip="198.51.100.23", confidence=88)
        r = triage(a, asset_tier(a.host), ti_hit=is_known_bad(a.dst_ip), recent_count=1)
        self.assertEqual(r.priority, P1)
        self.assertEqual(r.tactic, "Sızdırma (Exfiltration)")

    def test_ransomware_p1(self):
        a = alert(source="EDR", severity=4, technique="T1486", host="srv-core-db-01", confidence=92)
        r = triage(a, asset_tier(a.host), ti_hit=False, recent_count=1)
        self.assertEqual(r.priority, P1)

    def test_portscan_p3(self):
        a = alert(source="IDS", severity=2, technique="T1046", host="srv-web-03",
                  src_ip="203.0.113.66", confidence=70)
        r = triage(a, asset_tier(a.host), ti_hit=is_known_bad(a.src_ip), recent_count=1)
        self.assertEqual(r.priority, P3)

    def test_correlation_raises_score(self):
        a = alert(severity=3, technique="T1021.002", host="srv-app-02", confidence=80)
        low = triage(a, asset_tier(a.host), ti_hit=False, recent_count=1)
        high = triage(a, asset_tier(a.host), ti_hit=False, recent_count=5)
        self.assertGreater(high.score, low.score)
        self.assertTrue(any(f["code"] == "correlation" for f in high.factors))

    def test_mitre_mapping_present(self):
        a = alert(technique="T1059.001")
        r = triage(a, asset_tier(a.host))
        self.assertIn("T1059.001", r.techniqueLabel)
        self.assertEqual(r.tactic, "Yürütme")

    def test_score_capped(self):
        a = alert(severity=4, technique="T1486", host="srv-core-db-01",
                  src_ip="203.0.113.66", confidence=100, outcome="success")
        r = triage(a, asset_tier(a.host), ti_hit=True, recent_count=5)
        self.assertLessEqual(r.score, 100)
        self.assertEqual(r.priority, P1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
