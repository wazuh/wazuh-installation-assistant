"""The fold of the three E3 end-to-end runs (E3-deb, E3-rpm, E3-cluster) into src/: the runs' own fixes and the tool bugs they found."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import time
import types
import unittest
from unittest import mock

import helpers
from test_e2_cluster import NodeSteps, tgz, write as cwrite

SRC = helpers.SRC
MIGRATE = os.path.join(SRC, 'migrate.sh')

H = helpers.load(os.path.join(SRC, "mig_helper.py"), "e3_mig_helper")
BS = helpers.load(os.path.join(SRC, "bundle_secrets.py"), "e3_bundle_secrets")

KEY = "0123456789abcdef0123456789abcdef01234567"
CLUSTER_KEY = "2123456789abcdef0123456789abcdef"


def quiet(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        r = fn(*a, **k)
    return r, buf.getvalue()


def write(p, content):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb" if isinstance(content, bytes) else "w") as f:
        f.write(content)
    return p


class _Node(unittest.TestCase):
    def node(self, tree=SRC):
        n = NodeSteps(tree)
        self.addCleanup(n.close)
        return n

    def cluster_bundle(self, n):
        """A cluster manager bundle whose rollback archive carries an agent key and the 4.x cluster key."""
        tgz(os.path.join(n.bundle, "v4", "rollback", "var-ossec.tar.gz"),
            {"var/ossec/etc/client.keys": ("002 ag1 any %s\n" % KEY).encode(),
             "var/ossec/etc/ossec.conf": ("<ossec_config><cluster><key>%s</key></cluster></ossec_config>" % CLUSTER_KEY).encode()})


# ------------------------------------------------------------------------------------------------ 1. cluster fix 01


# ------------------------------------------------------------------------------------------------ 2. cluster fix 02


# ------------------------------------------------------------------------------------------------ 3. cluster fix 03
class LoosePrivateKeyIsNamedCluster03(unittest.TestCase):
    """-g on indexer node-1 leaves the 5.0 CA key in the work directory; the sweep failed every cluster finish there."""
    PEM = b"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----\n"

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t, True)
        self.b = os.path.join(self.t, "bundle")
        write(os.path.join(self.b, "v4", "etc", "client.keys"), "001 ag1 any %s\n" % KEY)
        os.makedirs(os.path.join(self.b, "state"))
        self.work = os.path.join(self.t, "work")
        write(os.path.join(self.work, "v5", "wazuh-ca", "root-ca.key"), self.PEM)

    def test_a_loose_key_is_named_not_a_failure(self):
        rc, out = quiet(BS.sweep, self.b, [self.work], (), False, [self.t])
        self.assertEqual(rc, 0, out)
        self.assertIn("wazuh-ca/root-ca.key (a private key, not a value this file carried", out)     # B3 words

    def test_a_carried_value_beside_the_key_still_fails(self):
        write(os.path.join(self.work, "v5", "wazuh-ca", "root-ca.key"), self.PEM + ("agent %s\n" % KEY).encode())
        rc, out = quiet(BS.sweep, self.b, [self.work], (), False, [self.t])
        self.assertEqual(rc, 1, out)
        self.assertIn("key of agent 001 in", out)

    def test_a_key_inside_the_bundle_still_fails(self):
        write(os.path.join(self.b, "logs", "leak.pem"), self.PEM)
        rc, out = quiet(BS.sweep, self.b, [self.work], (), False, [self.t])
        self.assertEqual(rc, 1, out)



# ------------------------------------------------------------------------------------------------ 4. cluster fix 04 = deb N7
def _ts(s):
    return time.mktime(time.strptime(s, "%Y/%m/%d %H:%M:%S"))


CU = "wazuh-manager-modulesd:content-updater: INFO: IndexerDownloader: "
VS = "wazuh-manager-modulesd:vulnerability-scanner: INFO: "
START = CU + "Consumer 'cti:catalog:consumer:vulnerabilities' in index '.wazuh-cti-consumers' is ready. Starting feed download."
# E3-deb 30-bundle-b/22 and E3-cluster 10-run/64c (lines as logged): the first load, then a restart after it
FIRST_LOAD = ["2026/11/24 18:16:55 " + VS + "The local feed database is incomplete at startup: required global maps are missing. Clearing updater state to force a clean rebuild.",
              "2026/11/24 18:16:55 " + VS + "CVE feed not yet available — per-agent scans deferred until initial load completes.",
              "2026/11/24 18:23:55 " + START,
              "2026/11/24 18:27:00 " + CU + "Slice 0 (1/2) in progress — 204800 documents so far, cursor '1324739', 424s elapsed",
              "2026/11/24 18:31:28 " + CU + "Initial load download phase complete — 424972 documents, cursor: '1346239'",
              "2026/11/24 18:31:29 " + VS + "Feed update process completed (changed=true).",
              "2026/11/24 18:31:29 " + VS + "CVE feed fully loaded — per-agent scans unblocked."]
RESTART = ["2026/11/24 19:19:07 " + VS + "Started (pid: 289262).",
           "2026/11/24 19:19:07 " + START,
           "2026/11/24 19:19:07 " + CU + "Starting incremental update from offset 1346239",
           "2026/11/24 19:19:07 " + CU + "Incremental update download phase complete — 0 documents, new cursor: '1346239'",
           "2026/11/24 19:19:07 " + VS + "Feed update process completed (changed=false)."]
# E3-cluster 10-run/64c: three restarts interrupted the first load, the fourth completed it
INTERRUPTED = ["2026/11/24 17:31:34 " + START,
               "2026/11/24 17:31:38 " + CU + "Initial load interrupted by stop request — cursor not persisted, 8400 documents processed this cycle will be re-fetched",
               "2026/11/24 17:31:38 " + CU + "Initial load download phase interrupted — 8400 documents, cursor: ''",
               "2026/11/24 17:31:44 " + VS + "The local feed database is incomplete at startup: required global maps are missing. Clearing updater state to force a clean rebuild.",
               "2026/11/24 17:31:44 " + START]


class FeedCompleteAfterARestartCluster04DebN7(unittest.TestCase):
    """A restart after a complete load logs an incremental update and 'Feed update process completed', never 'CVE feed
    fully loaded' again: the wait failed on a loaded feed (feed-wait NOT LOADED, cluster legacy-close, deb agents/finish
    reruns). A first load still running must never read as loaded."""

    def test_a_restart_after_a_complete_load_is_complete(self):
        self.assertEqual(H.feed_load_state(FIRST_LOAD + RESTART, _ts("2026/11/24 19:21:36")), ("complete", "2026/11/24 19:19:07"))


    def test_the_first_load_completes_on_either_line(self):
        self.assertEqual(H.feed_load_state(FIRST_LOAD, _ts("2026/11/24 18:40:00")), ("complete", "2026/11/24 18:31:29"))
        no_fully = [l for l in FIRST_LOAD if "fully loaded" not in l]
        self.assertEqual(H.feed_load_state(no_fully, _ts("2026/11/24 18:40:00")), ("complete", "2026/11/24 18:31:29"))

    def test_a_first_load_still_running_is_never_loaded(self):
        running = FIRST_LOAD[:4]
        self.assertEqual(H.feed_load_state(running, _ts("2026/11/24 18:28:00"))[0], "loading")
        self.assertEqual(H.feed_load_state(running, _ts("2026/11/24 19:00:00"))[0], "quiet")
        self.assertEqual(H.feed_load_state(INTERRUPTED, _ts("2026/11/24 17:32:00"))[0], "loading")

    def test_a_completion_line_inside_a_full_load_does_not_count(self):
        """Only a load that is incremental, or whose initial download completed, ends on 'Feed update process completed'.
        The run's own fix (a second alternative in the completion regex) would take this as loaded."""
        odd = INTERRUPTED + ["2026/11/24 17:31:50 " + VS + "Feed update process completed (changed=false)."]
        self.assertEqual(H.feed_load_state(odd, _ts("2026/11/24 17:32:00"))[0], "loading")
        self.assertEqual(H.feed_load_state(odd, _ts("2026/11/24 18:00:00"))[0], "quiet")

    def test_a_feed_removed_after_a_complete_load_loads_again(self):
        """E3-cluster 64d: the local feed removed, the manager started: a full load in progress after an earlier complete."""
        again = FIRST_LOAD + RESTART + [
            "2026/11/24 19:57:18 " + VS + "No existing local vulnerability feed detected at startup. A full feed will be downloaded.",
            "2026/11/24 19:57:18 " + START]
        self.assertEqual(H.feed_load_state(again, _ts("2026/11/24 19:58:00"))[0], "loading")

    def test_feed_wait_returns_on_the_restart_lines(self):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        log = write(os.path.join(t, "wazuh-manager.log"), "\n".join(FIRST_LOAD + RESTART) + "\n")
        clock = [_ts("2026/11/24 19:21:36")]
        r, out = quiet(H.feed_wait, log, "60", "", "30", lambda: clock[0], lambda s: clock.__setitem__(0, clock[0] + s))
        self.assertEqual(r, 0, out)
        self.assertIn("load is complete", out)
        clock = [_ts("2026/11/24 19:21:36")]


# ------------------------------------------------------------------------------------------------ 5. cluster fix 00


# ------------------------------------------------------------------------------------------------ 6. rpm fix 01


# ------------------------------------------------------------------------------------------------ 7. deb N6
import test_of1  # noqa: E402  (its one-file history bundle and fake indexer)

HL = helpers.load(os.path.join(SRC, "history_load.py"), "e3_history_load", extra_path=SRC)


def restarting_indexer(down_breaker, down_bulk):
    """test_of1's fake indexer, refusing the connection to the first down_breaker breaker reads and down_bulk bulks."""
    base = test_of1.FakeIndexer

    class Restarting(base):
        def __call__(self, method, path, body=None, timeout=600):
            kind = "breaker" if path.startswith("/_nodes/stats") else "bulk" if "/_bulk" in path else None
            left = {"breaker": down_breaker, "bulk": down_bulk}
            n = sum(1 for e in self.log if e[0] == "refused-" + str(kind))
            if kind and n < left[kind]:
                self.log.append(("refused-" + kind, self.clock.t))
                raise ConnectionRefusedError(111, "Connection refused")
            return base.__call__(self, method, path, body, timeout)
    return Restarting


class LoaderWaitsForARestartingIndexerDebN6(test_of1._LoaderBundle):
    """An indexer restart during the history load: the guard's breaker read raised ConnectionRefusedError and the load
    ended with a traceback (E3-deb 30-bundle-b/11). It is 'indexer not ready': wait and retry, same stop time."""

    def run_load(self, mod, down_breaker, down_bulk, wait_max=1800):
        fake_cls = restarting_indexer(down_breaker, down_bulk)
        with mock.patch("test_of1.FakeIndexer", fake_cls):
            try:
                return self.load(mod, [0.10], [], breaker_max=0.85, breaker_wait_max=wait_max)
            except ConnectionRefusedError as e:
                return e, None, None, ""

    def test_a_refused_breaker_read_waits_then_goes_on(self):
        stats, fake, clock, out = self.run_load(HL, 3, 0)
        self.assertNotIsInstance(stats, Exception, out)
        self.assertEqual(len(fake.created), 5)
        self.assertIn("indexer not ready (ConnectionRefusedError", out)
        self.assertEqual(stats["not_ready_s"], 2.0 + 4.0 + 8.0)

    def test_a_refused_bulk_is_sent_again(self):
        stats, fake, clock, out = self.run_load(HL, 0, 2)
        self.assertNotIsInstance(stats, Exception, out)
        self.assertEqual(len(fake.created), 5)
        self.assertEqual(len([e for e in fake.log if e[0] == "refused-bulk"]), 2)

    def test_an_indexer_that_never_comes_back_stops_the_load_resumable(self):
        stats, fake, clock, out = self.run_load(HL, 10 ** 6, 0, wait_max=120)
        self.assertIsInstance(stats, RuntimeError, out)
        self.assertIn("did not answer for 120 s", str(stats))
        self.assertIn("resumes with the same command", str(stats))
        self.assertFalse(fake.created)



# ------------------------------------------------------------------------------------------------ 8. deb N4
class FakeISM:
    """The 4.x indexer's ISM API as mig_helper.idx sees it: policies by id, the policy attached to each alert index."""

    def __init__(self, policies, attached, indices):
        self.pol, self.att, self.indices, self.calls = dict(policies), dict(attached), set(indices), []

    def __call__(self, method, path, password, body=None, **k):
        self.calls.append((method, path.split("?")[0]))
        p = path.split("?")[0]
        if p == "/_plugins/_ism/policies":
            if not self.pol:
                return 404, {"error": "no such index [.opendistro-ism-config]"}
            return 200, {"policies": [{"_id": i, "_seq_no": 3, "_primary_term": 1,
                                       "policy": dict(b, policy_id=i, last_updated_time=1, schema_version=21)} for i, b in self.pol.items()]}
        if p.startswith("/_plugins/_ism/policies/"):
            pid = urllib_unquote(p.rsplit("/", 1)[1])
            if method == "GET":
                return (200, {"_id": pid}) if pid in self.pol else (404, {})
            assert set(body) == {"policy"} and "policy_id" not in body["policy"] and "last_updated_time" not in body["policy"], body
            self.pol[pid] = body["policy"]
            return 201, {"_id": pid}
        if p.startswith("/_plugins/_ism/explain/"):
            r = {i: {"index.plugins.index_state_management.policy_id": self.att.get(i)} for i in sorted(self.indices)}
            r["total_managed_indices"] = len(self.att)
            return 200, r
        if p.startswith("/_plugins/_ism/add/"):
            got = p.rsplit("/", 1)[1].split(",")
            for i in got:
                self.att[i] = body["policy_id"]
            return 200, {"updated_indices": len(got), "failures": False, "failed_indices": []}
        return 404, {}


def urllib_unquote(x):
    import urllib.parse
    return urllib.parse.unquote(x)


DAYS = ["wazuh-alerts-4.x-2026.07.%02d" % d for d in range(1, 4)] + ["wazuh-alerts-4.x-2026.08.25", "wazuh-alerts-4.x-2026.10.30"]
DELETE_90 = {"default_state": "hot", "states": test_of1.HOT_DELETE("90d"), "ism_template": [{"index_patterns": ["wazuh-alerts-*"], "last_updated_time": 5}]}
HOLD_60 = {"default_state": "hot", "states": test_of1.HOT_DELETE("60d")}




# ------------------------------------------------------------------------------------------------ 9. deb N3


# ------------------------------------------------------------------------------------------------ 10. deb N5
FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "e3_fleet_upgrade")




# ------------------------------------------------------------------------------------------------ 11. secrets sweep


# ------------------------------------------------------------------------------------------------ 12. deb N1
IS = helpers.load(os.path.join(SRC, "identity_stage.py"), "e3_identity_stage")
EQUAL = {k: [] for k in ("groups_missing", "conf_differs", "policies_missing", "agents_missing", "membership_differs",
                         "renamed", "keys_differ", "agents_extra")}


class IdentityStageRestartsOnlyAfterAWriteDebN1(unittest.TestCase):
    """The hand repair changed nothing and still restarted the manager ("apply nothing", 7.9 s), dropping every agent
    (E3-deb 10-bundle-a/09); on the cluster master three identity-stage restarts each threw away the feed's first load."""

    def run_stage(self, mod, writes=(), pending=None):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        json.dump({"agents": [{"id": 1, "name": "ag1", "key": "K1", "groups": ["default"]}], "groups": []},
                  open(os.path.join(d, "manifest.json"), "w"))
        stdir = os.path.join(d, "st")
        if pending:
            os.makedirs(stdir)
            json.dump({"runs": [], "steps": {}, "restart_pending": pending}, open(os.path.join(stdir, "state.json"), "w"))
        args = types.SimpleNamespace(state=stdir, bundle=d, limit_mode="stock", raised_value=0, workers=1, chunk=500,
                                     max_passes=1, cooldown_wait=0, stop_after=None, with_password=False, with_rbac=False,
                                     expected_conf=None)
        ran = []

        def fake_groups(api, st, *a, **k):
            for w in writes:
                if hasattr(mod, "will_write"):
                    mod.will_write(st, w)
            return 0, 0

        def up(*a, **k):
            import urllib.error
            raise urllib.error.HTTPError("https://localhost:55000/", 401, "unauthorized", {}, None)
        patches = [mock.patch.object(mod, "read_api_yaml_limit", lambda: (300, None)),
                   mock.patch.object(mod, "Api", lambda *a, **k: types.SimpleNamespace(stats={}, set_budget=lambda v: None)),
                   mock.patch.object(mod, "preflight", lambda *a, **k: {"blockers": [], "conf_refused": []}),
                   mock.patch.object(mod, "read_registry", lambda api: ({"001": {"name": "ag1", "groups": ["default"]}}, {"default"})),
                   mock.patch.object(mod, "registry_keys", lambda path=None: {"001": ("ag1", "K1")}),
                   mock.patch.object(mod, "do_groups", fake_groups),
                   mock.patch.object(mod, "do_inserts", lambda *a, **k: 0),
                   mock.patch.object(mod, "do_memberships", lambda *a, **k: 0),
                   mock.patch.object(mod, "compare", lambda *a, **k: (dict(EQUAL), {}, set())),
                   mock.patch.object(mod, "restart_cmd", lambda: ["systemctl", "restart", "wazuh-manager"]),
                   mock.patch.object(mod.subprocess, "run", lambda cmd, **k: ran.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", "")),
                   mock.patch.object(mod.urllib.request, "urlopen", up)]
        with contextlib.ExitStack() as es:
            for x in patches:
                es.enter_context(x)
            r, out = quiet(mod.cmd_run, args)
        state = json.load(open(os.path.join(stdir, "state.json")))
        return r, out, [c for c in ran if "restart" in c], state

    def test_a_run_that_wrote_nothing_does_not_restart(self):
        r, out, restarts, st = self.run_stage(IS)
        self.assertEqual(r, 0, out)
        self.assertEqual(restarts, [], out)
        self.assertIn("manager restart skipped", out)
        self.assertIn("GATE PASS", out)


    def test_a_write_still_gets_its_restart(self):
        r, out, restarts, st = self.run_stage(IS, writes=["agent.conf of acme-audit"])
        self.assertEqual(len(restarts), 1, out)
        self.assertIn("apply agent.conf of acme-audit", out)
        self.assertNotIn("restart_pending", st)

    def test_a_killed_runs_writes_are_restarted_for_by_the_rerun(self):
        r, out, restarts, st = self.run_stage(IS, pending="agent 002")
        self.assertEqual(len(restarts), 1, out)
        self.assertNotIn("restart_pending", st)


# ------------------------------------------------------------------------------------------------ 13. cluster gaps 1 and 6


# ------------------------------------------------------------------------------------------------ 14. cluster gap 5


# ------------------------------------------------------------------------------------------------ 15. cluster gap 2


# ------------------------------------------------------------------------------------------------ 16. rpm 4


# ------------------------------------------------------------------------------------------------ 17. rpm 2, rpm 6, the sweep
SS = helpers.load(os.path.join(SRC, "settings_stage.py"), "e3_settings_stage")




if __name__ == "__main__":
    unittest.main()
