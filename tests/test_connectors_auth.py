# Author: Victor Ibhafidon in collaboration with Muse
import os
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import auth  # noqa: E402
import connectors  # noqa: E402
import engine  # noqa: E402


class TestConnectors(unittest.TestCase):
    def test_cbom_roundtrip_import(self):
        assets = [{"id": 1, "name": "TLS", "algorithm": "X25519", "system": "Web",
                   "vendor": "CDN", "protocol": "TLS", "protocol_version": "1.3",
                   "status": "planned", "owner": "Platform", "criticality": "high"}]
        imported = connectors.parse_cbom(engine.cbom(assets))
        self.assertEqual(len(imported), 1)
        self.assertEqual(imported[0]["algorithm"], "X25519")

    def test_csv_import(self):
        rows = connectors.parse_csv_inventory(
            "name,algorithm,owner\nVPN,DH-2048,Network\n,,\n")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["owner"], "Network")

    def test_tickets_and_letters(self):
        scored = [{"name": "VPN", "algorithm": "DH-2048", "system": "Network",
                   "owner": "Network", "vendor": "Palo Alto", "status": "planned",
                   "risk": engine.score_asset(
                       {"algorithm": "DH-2048", "criticality": "high",
                        "exposure": "internet", "shelf_life_years": 10,
                        "migration_years": 1, "status": "planned",
                        "harvest_now_decrypt_later": 1})}]
        self.assertEqual(len(connectors.remediation_tickets(scored, "jira")), 1)
        self.assertEqual(len(connectors.remediation_tickets(scored, "servicenow")), 1)
        letters = connectors.vendor_letters(scored)
        self.assertEqual(letters[0]["vendor"], "Palo Alto")
        self.assertIn("2028", letters[0]["letter"])


class TestAuth(unittest.TestCase):
    def test_login_and_roles(self):
        conn = sqlite3.connect(":memory:")
        auth.init_auth(conn)
        token = auth.login(conn, "admin@localhost", "change-me-on-first-login")
        self.assertIsNotNone(token)
        user = auth.user_for_token(conn, token)
        self.assertEqual(user["role"], "admin")
        self.assertIsNone(auth.login(conn, "admin@localhost", "wrong"))


if __name__ == "__main__":
    unittest.main()
