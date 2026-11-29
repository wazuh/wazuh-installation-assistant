"""mig_helper.py: the setup-status gate (C1), R2's address and FIPS fixes, rule 8's in-force wait, F7's impostor rule in
the reconcile, F10's PENDING history lines, S5's dashboard fixes, the group-stamp registry."""
import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

import helpers

H = helpers.load(os.path.join(helpers.SRC, "mig_helper.py"), "mig_helper_merged")


def quiet(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        r = fn(*a, **k)
    return r, buf.getvalue()




class R2Fixes(unittest.TestCase):
    def test_indexer_address_from_its_configuration(self):
        for text, want in (("network.host: 10.0.0.5\n", "10.0.0.5"), ('network.host: "0.0.0.0"\n', "127.0.0.1"),
                           ("network.host: _local_\n", "127.0.0.1"), ("cluster.name: x\n", "127.0.0.1")):
            with mock.patch("builtins.open", mock.mock_open(read_data=text)):
                self.assertEqual(H.idx_host(), want, text)





class _FakeApi:
    def __init__(self, agents, groups):
        self.agents, self.groups, self.calls = agents, groups, []

    def get(self, path):
        return [{"name": g} for g in self.groups] if path.startswith("/groups") else self.agents

    def call(self, method, path, body=None, headers=None):
        self.calls.append((method, path))
        return 200, {}








class SavedObjectsS5(unittest.TestCase):
    NDJSON = "\n".join(json.dumps(o) for o in [
        {"type": "index-pattern", "id": "wazuh-alerts-*", "attributes": {"title": "wazuh-alerts-*", "timeFieldName": "timestamp"}},
        {"type": "search", "id": "s1", "attributes": {"title": "high", "columns": ["rule.level"], "sort": [["timestamp", "desc"]],
                                                       "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                                                           {"query": {"query": "rule.level >= 10 and agent.name:web", "language": "kuery"}})}}},
    ]) + "\n"

    def _run(self, aliases, fields=5):
        sent = {}

        def fake_idx(method, path, pw, body=None, **k):
            return (200, aliases) if path.startswith("/_cat/aliases") else (404, {})

        def fake_http(method, url, **k):
            if "_import" in url:
                sent["payload"] = k.get("body", b"")
                return 200, json.dumps({"success": True}).encode()
            if "_fields_for_wildcard" in url:
                sent["fields_url"] = url
                return 200, json.dumps({"fields": [{"name": "x"}] * fields}).encode()
            return 404, b"{}"
        with tempfile.NamedTemporaryFile("w", suffix=".ndjson", delete=False) as f:
            f.write(self.NDJSON)
        try:
            with mock.patch.object(H, "idx", fake_idx), mock.patch.object(H, "http", fake_http), \
                    mock.patch.object(H, "idx_password5", lambda: "x"), mock.patch.object(H, "saved_objects", lambda *a: []):
                r, out = quiet(H.import_saved_objects, f.name)
        finally:
            os.unlink(f.name)
        return r, out, sent

    def test_imported_while_no_history_alias_exists(self):
        """E14 gap 4 (B2): the dashboards no longer wait for the old alerts; they read them once those are on."""
        r, out, sent = self._run([])
        self.assertEqual(r, 0, out)
        self.assertIn("payload", sent)
        self.assertNotIn("fields_url", sent)
        self.assertIn("the old alerts are not on yet", out)

    def test_one_wildcard_over_the_aliases_kql_range_and_sort_rewritten(self):
        r, out, sent = self._run([{"alias": "wazuh-findings-v5-legacy-4x", "index": "wazuh-legacy-4x-alerts-2026.11"}])
        self.assertEqual(r, 0, out)
        p = sent["payload"].decode()
        self.assertIn("wazuh-findings-v5*-legacy-4x", p)
        self.assertIn("legacy.alert.rule.level >= 10", p)           # S5: KQL range on the preserved field
        self.assertIn('[\\"legacy.alert.timestamp\\", \\"desc\\"]', json.dumps(p)[0:0] + p.replace('"', '\\"'))
        self.assertIn("pattern=wazuh-findings-v5%2A-legacy-4x", sent["fields_url"])

    def test_an_import_whose_pattern_has_no_fields_fails(self):
        r, out, sent = self._run([{"alias": "wazuh-findings-v5-legacy-4x", "index": "i"}], fields=0)
        self.assertEqual(r, 1)



class FeedRule14(unittest.TestCase):
    LINES = ["2026/11/23 15:58:01 wazuh-manager-modulesd:content-updater: INFO: IndexerDownloader: Consumer 'cti:catalog:consumer:vulnerabilities' in index '.wazuh-cti-consumers' is ready. Starting feed download.",
             "2026/11/23 16:15:32 wazuh-manager-modulesd:content-updater: INFO: IndexerDownloader: Slice 0 (1/2) in progress \u2014 203900 documents so far, cursor '1321088', 1050s elapsed"]

    def test_a_load_in_progress_is_seen_and_quiet_after(self):
        import time as _t
        t = _t.mktime(_t.strptime("2026/11/23 16:15:32", "%Y/%m/%d %H:%M:%S"))
        self.assertEqual(H.feed_load_state(self.LINES, t + 60)[0], "loading")
        self.assertEqual(H.feed_load_state(self.LINES, t + 600)[0], "quiet")
        self.assertEqual(H.feed_load_state(["2026/11/23 16:00:00 other: INFO: x"], t)[0], "unknown")

if __name__ == "__main__":
    unittest.main()
