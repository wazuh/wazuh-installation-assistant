"""E16 fold (B4, 2026-11-27): the findings of E16-aio-same, E16-cluster-deb, E16-cluster-rpm and E16-stock, each with a
case that fails on the tree before the fold unless marked
guard. The real loaders (history_load.py, load_unchanged.py) and fleet-upgrade.py run in-process against a stand-in of
the indexer's ISM API and of the 5.x Server API; migrate.sh runs on the fake hosts (tests/fakehost.py)."""
import contextlib
import io
import json
import os
import re
import shutil
import sqlite3
import tempfile
import time
import types
import unittest
from unittest import mock

import helpers
import fakehost
import test_e14_fold as E14

SRC = helpers.SRC
_Lab = E14._Lab
HL = helpers.load(os.path.join(SRC, "history_load.py"), "e16_history_load", extra_path=SRC)
LU = helpers.load(os.path.join(SRC, "load_unchanged.py"), "e16_load_unchanged", extra_path=SRC)
DAY = 86400000


def quiet(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        r = fn(*a, **k)
    return r, buf.getvalue()


class FakeISM:
    """The indexer's ISM API as the lab showed it: each managed index keeps the policy version (seq_no) it was attached
    with; change_policy moves it to the current one."""

    def __init__(self, policy, seq, indices):
        self.policy, self.seq, self.idx, self.calls = policy, seq, dict(indices), []    # name -> {"seq", "cd"}

    def __call__(self, method, path, body=None, **k):
        self.calls.append((method, path, body))
        p = path.split("?")[0]
        if p.startswith("/_cat/indices/"):
            pats = [x.rstrip("*") for x in p[len("/_cat/indices/"):].split(",")]
            return 200, [{"index": n, "docs.count": "1", "status": "open"} for n in sorted(self.idx) if any(n.startswith(x) for x in pats)]
        if p.startswith("/_plugins/_ism/explain/"):
            n = p.rsplit("/", 1)[1]
            e = self.idx.get(n)
            if not e:
                return 200, {n: {"index.plugins.index_state_management.policy_id": None}}
            return 200, {n: {"index.plugins.index_state_management.policy_id": self.policy if e.get("seq") is not None else None,
                             "policy_seq_no": e.get("seq"), "state": {"name": "keep"}}}
        if p.startswith("/_plugins/_ism/change_policy/"):
            n = p.rsplit("/", 1)[1]
            self.idx[n]["seq"] = self.seq
            return 200, {"updated_indices": 1, "failures": False, "failed_indices": []}
        if p.startswith("/_plugins/_ism/add/"):
            n = p.rsplit("/", 1)[1]
            if self.idx[n].get("seq") is not None:     # E17: as the real ISM, an index that has a policy is refused
                return 200, {"updated_indices": 0, "failures": True, "failed_indices": [
                    {"index_name": n, "reason": "This index already has a policy, use the update policy API to update index policies"}]}
            self.idx[n]["seq"] = self.seq
            return 200, {"updated_indices": 1, "failures": False}
        if p.endswith("/_settings/index.creation_date"):
            return 200, {n: {"settings": {"index": {"creation_date": str(e["cd"])}}} for n, e in self.idx.items()}
        if method == "PUT" and p.endswith("/_settings"):
            return 200, {"acknowledged": True}
        return 404, {}


# ================================================================================================ item 1 (A1)
class RetentionAppliesToEveryOldIndexItem1(unittest.TestCase):
    """E16-aio-same: each old-alerts index kept the policy version of its first load; --alerts-retention 400d said
    "kept 400 days" while August to November stayed on 90 days, and a later plain run put the policy back to 90 days."""

    def test_every_old_alerts_index_moves_to_the_retention_of_this_run(self):
        now = int(time.time() * 1000)
        ism = FakeISM(HL.POLICY, 7, {"wazuh-legacy-4x-alerts-2026.07": {"seq": 7, "cd": now - 120 * DAY},    # this run's
                                     "wazuh-legacy-4x-alerts-2026.08": {"seq": 2, "cd": now - 90 * DAY},     # this file, earlier run
                                     "wazuh-legacy-4x-alerts-2026.09": {"seq": 2, "cd": now - 60 * DAY}})    # another file's
        a = types.SimpleNamespace(retention="400d", policy_seq=7, forcemerge=False)
        b = types.SimpleNamespace(months={"2026.08": {"cd": now - 90 * DAY}})
        d = tempfile.mkdtemp(prefix="e16-")
        self.addCleanup(shutil.rmtree, d, True)
        j = HL.Journal(os.path.join(d, "journal.json"))
        j.month("2026.08").update({"status": "loaded", "expires_ms": now + DAY, "targets": {"wazuh-legacy-4x-alerts-2026.08": {"x": 1}}})
        _, out = quiet(HL.retention_everywhere, ism, a, b, j, ["2026.08"], HL.retention_ms("400d"))
        self.assertEqual({n: e["seq"] for n, e in ism.idx.items()}, dict.fromkeys(ism.idx, 7))
        self.assertEqual(j.month("2026.08")["expires_ms"], now - 90 * DAY + 400 * DAY)
        want = time.strftime("%Y-%m-%d", time.gmtime((now - 120 * DAY + 400 * DAY) / 1000))
        self.assertIn("OLDEST %s 2026.07" % want, out)

    def test_every_archives_index_moves_too(self):
        now = int(time.time() * 1000)
        ism = FakeISM("wazuh-legacy-4x-archives-retention", 9, {"wazuh-legacy-4x-archives-2026.10": {"seq": 3, "cd": now - 40 * DAY},
                                                                "wazuh-legacy-4x-archives-2026.11": {"seq": None, "cd": now - 5 * DAY}})

        class C:
            def request(self, method, path, body=None, ok=(200,), **k):
                if path.startswith("/_plugins/_ism/policies/"):
                    return (200, {"_seq_no": 9, "_primary_term": 1}) if method == "PUT" else (404, {})
                return ism(method, path, body)
        a = types.SimpleNamespace(retention="400d", retention_policy="wazuh-legacy-4x-archives-retention")
        _, out = quiet(LU.retention, C(), a, ["wazuh-legacy-4x-archives-2026.11"])
        self.assertEqual({n: e["seq"] for n, e in ism.idx.items()}, dict.fromkeys(ism.idx, 9))
        self.assertIn("OLDEST", out)


class RetentionChosenIsKeptItem1(_Lab):
    def test_a_later_run_without_the_option_keeps_the_retention_the_person_chose(self):
        f, _ = self.export()
        rc, out = self.import_(f, "--alerts-retention", "400d")
        self.assertIn("kept 400 days from the newest day of each month, as you set it; the oldest month, 2026-10, is deleted on 2027-", out)
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("e16-new"))
        f2, _ = self.export()
        rc, out = self.import_(f2)       # B10: the long output (the short screen leaves the part's words to the report)
        self.assertEqual(self.v5()["alerts_retention"], "400d")
        self.assertIn("kept 400 days from the newest day of each month, as you set it", out)
        self.assertNotIn("kept 90 days", out)


# ================================================================================================ item 2 (D2, D3)
import fakecluster                                       # noqa: E402
import test_b2_cluster as B2                             # noqa: E402


class IndexPatternsOnAClusterItem2(B2._C):
    """E16-cluster-deb: "the dashboard did not answer the saved objects list (HTTP 401)" for both patterns in both
    imports: the calls did not pass the indexer password, which a 5.x master with no indexer has no file of."""

    def test_both_patterns_are_made_on_a_cluster(self):
        f, _ = self.export()
        out = self.import_ok(f)
        pats = self.v5().get("index_patterns") or {}
        self.assertIn("wazuh-legacy-4x-archives-*", pats)
        self.assertIn("wazuh-findings-v5*-legacy-4x", pats)
        self.assertNotIn("the dashboard did not take it", out)


class NeverSaysToAddAPatternThatExistsItem2(_Lab):
    """E16-cluster-deb D3: the screen said to add wazuh-findings-v5*-legacy-4x by hand though the dashboards part had
    loaded it (the 4.x alerts pattern, retitled)."""

    def test_the_pattern_the_dashboards_part_loaded_is_not_said_missing(self):
        self.lab.set_world(lambda w: w["v4"]["saved_objects"].append(
            {"type": "index-pattern", "id": "wazuh-alerts", "attributes": {"title": "wazuh-alerts-*"}}))
        f, _ = self.export()
        rc, out = self.import_(f, FAKE_NO_DASHBOARD="1")     # B10: the long output (and the report)
        self.assertIn("Old alerts: Discover, index pattern wazuh-findings-v5*-legacy-4x.", out)
        self.assertNotIn("wazuh-findings-v5*-legacy-4x (the dashboard did not take it", out)


# ================================================================================================ item 3 (D1, A2, R4, D8)
IS = helpers.load(os.path.join(SRC, "identity_stage.py"), "e16_identity_stage", extra_path=SRC)


class NoRestartForUnchangedAgentsItem3(unittest.TestCase):
    """E16 (all three labs): a second import restarted the 5.x manager twice in the agents part (the API limit raised
    and put back) although every agent was already registered as in the file."""

    def run_stage(self, missing):
        d = tempfile.mkdtemp(prefix="e16-is-")
        self.addCleanup(shutil.rmtree, d, True)
        calls = []
        diff = {k: [] for k in ("groups_missing", "conf_differs", "policies_missing", "agents_missing", "agents_extra", "renamed",
                                "keys_differ", "membership_differs", "conf_cleaned")}
        d0 = dict(diff, agents_missing=list(missing))
        seq = [d0, dict(diff), dict(diff)]

        class Api:
            stats = {}

            def __init__(self, *a):
                pass

            def set_budget(self, *a):
                calls.append("budget")
        args = types.SimpleNamespace(state=d, limit_mode="raise", raised_value=0, workers=1, with_password=False, with_rbac=False,
                                     bundle=d, expected_conf=None, keep_others=True, chunk=500, max_passes=1, cooldown_wait=0)
        p = [mock.patch.object(IS, "Api", Api), mock.patch.object(IS, "read_api_yaml_limit", lambda: (300, None)),
             mock.patch.object(IS, "load_bundle", lambda b: ({"groups": []}, {"001": []}, {"001": {"name": "a", "key": "k"}})),
             mock.patch.object(IS, "preflight", lambda *a: {"blockers": [], "conf_refused": []}),
             mock.patch.object(IS, "raise_limit", lambda *a: calls.append("raise")),
             mock.patch.object(IS, "restart_manager", lambda st, why: calls.append("restart " + why)),
             mock.patch.object(IS, "read_registry", lambda api: ({}, set())), mock.patch.object(IS, "registry_keys", lambda: {}),
             mock.patch.object(IS, "cut_import_check", lambda *a: (["001"], [], [], [])),
             mock.patch.object(IS, "compare", lambda *a, **k: (seq.pop(0) if seq else dict(diff), {}, set())),
             mock.patch.object(IS, "do_groups", lambda *a, **k: (0, 0)), mock.patch.object(IS, "do_inserts", lambda *a, **k: 0),
             mock.patch.object(IS, "do_memberships", lambda *a, **k: 0), mock.patch.object(IS, "plan_memberships", lambda *a: {}),
             mock.patch.object(IS, "put_back_yaml", lambda st: False)]
        for x in p:
            x.start()
            self.addCleanup(x.stop)
        _, out = quiet(IS.cmd_run, args)
        return calls, out

    def test_an_unchanged_registry_raises_no_limit_and_restarts_nothing(self):
        calls, out = self.run_stage([])
        self.assertNotIn("raise", calls)
        self.assertFalse([c for c in calls if c.startswith("restart")], out)

    def test_many_agents_to_add_still_raise_the_limit(self):         # guard: the raise stays for a big first import
        calls, _ = self.run_stage(["%03d" % i for i in range(1, 200)])
        self.assertIn("raise", calls)


def rbac_touch(lab):
    """What a running 4.x does to its security database between two exports: a revoked token written (the users,
    roles and policies unchanged), so the file's copy differs byte for byte."""
    db = os.path.join(lab.v4root, "var", "ossec", "api", "configuration", "security", "rbac.db")
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE IF NOT EXISTS user_token_blacklist(user_id INTEGER, nbf_invalid_until INTEGER)")
    c.execute("INSERT INTO user_token_blacklist VALUES (100, ?)", (int(time.time()),))
    c.commit()
    c.close()


class SecondImportRestartsNothingItem3(_Lab):
    def test_a_newer_file_with_nothing_changed_restarts_no_manager_and_says_no_applied(self):
        f, _ = self.export()
        self.import_(f)
        rbac_touch(self.lab)
        f2, _ = self.export()
        calls = os.path.join(self.lab.v5root, "fake", "calls.log")
        open(calls, "w").close()
        rc, out = self.import_(f2, "--quiet")
        self.assertNotIn("restart wazuh-manager", open(calls).read())
        for x in ("Server API users and roles created", "Settings converted and applied", "Agents registered with their IDs and keys"):
            self.assertNotIn(x, out)
        # B10 (J-C): the short screen's part lines claim no work that was not done; the report has the part's words
        for x in ("  Agents        unchanged (3)", "  Users         unchanged", "  Settings      unchanged"):
            self.assertIn(x, out)
        self.assertIn("already registered as in the file: nothing written",
                      open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read())

    def test_the_first_import_says_the_restart_in_one_line(self):
        f, _ = self.export()
        rc, out = self.import_(f)      # B10: the long output (and the report)
        self.assertIn("the manager restarted once to take them (connected agents reconnect within seconds)", out)


# ================================================================================================ item 4 (D7, A5)
class LastLinesSayWhereTheAgentsAreItem4(_Lab):
    """E16-cluster-deb D7, E16-aio-same A5: a later import ended with "They show as disconnected until they reach this
    manager" and "Next: once your agents show as connected, upgrade them" with every agent connected and on 5.x."""

    def test_agents_connected_and_upgraded_are_said_so_and_no_upgrade_is_proposed(self):
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.import_("--upgrade-agents", "--quiet", FAKE_NEVER="003")
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("e16-a5"))
        f2, _ = self.export()
        rc, out = self.import_(f2, FAKE_NEVER="003")      # B10: the long output (and the report)
        self.assertIn("Agents: Agents management > Summary. 2 are connected and on Wazuh 5.x; 1 never connected.", out)
        for x in ("show as disconnected", "Next: once your agents", "upgrade them to Wazuh 5.x", "Until then they keep working"):
            self.assertNotIn(x, out)

    def test_connected_4x_agents_get_the_upgrade_line(self):
        f, _ = self.export()
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001"]))
        rc, out = self.import_(f)       # B10: the long output; the To do list says it in its own line
        self.assertIn("1 connected, still on Wazuh 4.x; 2 disconnected until they reach this manager", out)
        self.assertRegex(out, r"  \d\. Point the 2 agents not connected yet to this machine[^,]*, then run: sudo \S+ import --upgrade-agents "
                              r"\(it upgrades the connected ones too\)")
        self.assertIn("Next: upgrade the connected agents to Wazuh 5.x: sudo", out)


# ================================================================================================ item 5 (R1, R2, R3)
FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "e16_fleet_upgrade", extra_path=SRC)


class AgentsOnANameItem5(unittest.TestCase):
    """E16-cluster-rpm: R1 the name line led with a certificate change no README step covers on an installed 5.x, and
    listed 127.0.0.1, ::1 and localhost; R2 --agents-moved requested an agent still dialling the name, which failed with
    "error 2" 14 minutes later."""

    def preflight(self, dials_now, allow=False):
        mf = {"version": "v5.0.0", "nodes": {"node01": {
            "type": "master", "ip": "198.51.100.17", "poll_interval": 900, "task_manager": {},
            "remote": {"legacy": {"enabled": True}, "https": {"bind_addr": "0.0.0.0", "port": 1517, "verification_mode": "none"}},
            "tls": {"available": True, "listener": {"sans": ["127.0.0.1", "198.51.100.17", "::1", "ip-198-51-100-17", "localhost"],
                                                    "seconds_until_expiry": 10 ** 9},
                    "ca_bundle": {"chain_valid": True, "matches_active_leaf": True}}}}}
        ka = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        agents = [{"id": "004", "name": "acme-w-02", "version": "Wazuh v4.14.11", "status": "active", "lastKeepAlive": ka,
                   "os": {"platform": "rhel", "arch": "x86_64", "major": "9", "name": "Red Hat", "version": "9.4"}}]
        facts = {"004": {"dialed": ["mgr2.acme.lab"], "openssl": "3.0", "curl": "8.0"}}
        a = types.SimpleNamespace(target="v5.0.0", poll_interval=None, wpk_repo="repo", step_wpk_repo=None, agents=None, groups=None,
                                  package_type=None, step_version=None, include_stale=False, include_disconnected=False,
                                  allow_cert_mismatch=allow, listener_host="h", api="https://localhost:55000", canary_key="platform",
                                  batch_size=50, macos_anchor_placed=False, node_address=None)

        class Api:   # E17-cluster-rpm: as the real 5.x, GET /agents/{id}/config/... answers 404 (dials_now is not used)
            def call(self, method, path, *x, **k):
                return 404, {"title": "Not Found", "detail": "404: Not Found"}
        with mock.patch.dict(os.environ, {"FLEET_LOCAL_ADDRESSES": "198.51.100.17"}), \
                mock.patch.object(FU, "manager_facts", lambda api: mf), mock.patch.object(FU, "fleet", lambda api, *x: agents), \
                mock.patch.object(FU, "repo_has", lambda *x, **k: (True, "")), mock.patch.object(FU, "probe_listener", lambda *x: (True, "ok", "TLSv1.3")), \
                mock.patch.object(FU, "socket", types.SimpleNamespace(getaddrinfo=lambda *x: [], create_connection=None, gethostname=lambda: "n")):
            return FU.preflight(Api(), a, facts)["plan"]["004"]

    def test_the_line_leads_with_the_address_change_and_names_no_loopback(self):
        e = self.preflight(None)
        self.assertIn("change its manager address to 198.51.100.17", e["skip"])     # E17: the words of B5
        self.assertIn("--agents-moved", e["skip"])
        for x in ("127.0.0.1", "::1", "localhost", "add the name to"):
            self.assertNotIn(x, e["skip"])
        self.assertLess(len(e["skip"]), 330)

    def test_an_agent_still_on_the_name_is_not_requested_even_with_agents_moved(self):
        e = self.preflight(["mgr2.acme.lab"], allow=True)
        self.assertIsNotNone(e["skip"])        # E17: what it dials cannot be read on 5.x: never requested on a bare option


class ImportDuringTheUpgradeItem5(_Lab):
    """E16-cluster-rpm R3: "[time] REFUSED: another run of this tool (pid 39455) is working in /root/wazuh-migrate/import:
    wait for it to end" while the agent upgrade waited (six hours at most)."""

    def test_the_refusal_names_the_agent_upgrade_its_limit_and_what_to_do(self):
        import subprocess
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001"]))
        p = subprocess.Popen(["bash", os.path.join(SRC, "migrate.sh"), "import", "--upgrade-agents", "--quiet"],
                             env=self.lab.env(self.lab.v5root, FAKE_UPGRADE_SLEEP="25"), stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=self.lab.tmp)
        self.addCleanup(p.wait)
        time.sleep(8)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, "--quiet")
        self.assertEqual(rc, 2, out)
        self.assertRegex(out, r"Not started: the agent upgrade \(\S+ import --upgrade-agents\) is still running\. It waits for "
                              r"agents to check in, until (tomorrow at )?\d\d:\d\d UTC at the latest\.")   # E17: UTC, and the day
        self.assertIn("stop it with Ctrl-C in its terminal", out)
        self.assertNotIn("pid", out)


# ================================================================================================ item 6 (D5, R5) and D8
class NoKeptCopyHoldsTheClusterKeyItem6(B2._C):
    """E16-cluster-deb D5, E16-cluster-rpm R5: import/settings-installed/<manager>/wazuh-manager.conf kept the 5.x
    cluster key (root only, named nowhere; the README says no unencrypted secret stays). D8: "Settings converted and
    applied (0 s)" for a master whose settings were not applied again."""

    def kept(self):
        d = os.path.join(self.lab.home(self.lab.v5root), "import", "settings-installed")
        return [os.path.join(r, f) for r, _, fs in os.walk(d) for f in fs]

    def test_the_kept_copies_hold_no_key_and_later_conversions_keep_the_real_one(self):
        f, _ = self.export()
        self.import_ok(f)
        self.assertTrue(self.kept())
        for p in self.kept():
            self.assertNotIn(fakecluster.CLUSTER_KEY5, open(p).read(), p)
        w4 = self.lab.roots[("4", "worker-4")]
        c = os.path.join(w4, "var", "ossec", "etc", "ossec.conf")
        t = open(c).read()
        open(c, "w").write(re.sub(r"<agents_disconnection_time>[^<]*<", "<agents_disconnection_time>25m<", t, count=1))
        f2, _ = self.export()
        out = self.import_ok(f2, "--quiet")
        w5 = self.lab.roots[("5", "worker-5")]
        conf = open(os.path.join(w5, "etc", "wazuh-manager", "wazuh-manager.conf")).read()
        self.assertIn("25m", conf)
        self.assertIn("<key>%s</key>" % fakecluster.CLUSTER_KEY5, conf)          # the conversion took the real key back
        for p in self.kept():
            self.assertNotIn(fakecluster.CLUSTER_KEY5, open(p).read(), p)
        self.assertNotIn("Settings converted and applied", out)                   # D8: the master was not applied again


# ================================================================================================ item 7 (A3)
class CtrlCDuringAnImportItem7(_Lab):
    """E16-aio-same A3: Ctrl-C during the alert load ended with exit 130 and no line on what was loaded, that the data
    is safe, or that the same command goes on."""

    def test_ctrl_c_says_what_is_loaded_and_the_command_to_go_on(self):
        f, _ = self.export()
        self.import_(f, "--only", "agents,users,settings,ruleset")
        rc, screen = self.lab.tty(self.lab.v5root, ["import", f, "--passphrase-file", self.pf],
                                  [(r"  Your rules    done", "\x03")], FAKE_HISTORY_SLEEP="40")   # B10: the short screen's part line
        self.assertEqual(rc, 130, screen)
        self.assertRegex(screen, r"Stopped \(Ctrl-C\)\. Loaded from this file: agents, users, settings, your rules[^.]*\. Not loaded yet: "
                                 r"[^.]*old alerts, archives\. Nothing is lost: to go on, run the same command again: sudo \S+ import \S+")


# ================================================================================================ item 8 (A6)
NF = helpers.load(os.path.join(SRC, "next_flow.py"), "e16_next_flow", extra_path=SRC)


class NoLeftoversOfAnEarlierRunItem8(_Lab):
    """E16-aio-same A6: after a stop, the next run's summary had no Settings line (the earlier run found them
    unchanged), kept an earlier tool's "Not needed: list etc/lists/amazon/aws-sources (... 5.0 ...)"."""

    def test_after_a_stop_the_rerun_still_says_the_settings(self):
        import test_e15_fold as E15
        f, _ = self.export()
        self.import_(f)
        E15.newer_4x(self.lab, "e16-a6")
        f2, _ = self.export()
        rc, out = self.import_(f2, "--quiet", ok=False, FAKE_RMIG_REFUSE="1")
        self.assertEqual(rc, 4, out)
        rc, out = self.import_(f2, "--quiet")
        self.assertIn("\n  Settings      unchanged\n", out)        # B10 (J-C): the short screen's part line

    def test_an_earlier_review_naming_a_stock_list_is_not_repeated(self):
        d = tempfile.mkdtemp(prefix="e16-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "decisions.json")
        json.dump({"ruleset-hints": {"review": {"not_applicable_items": [
            "list etc/lists/amazon/aws-sources (nothing in it changes how 5.0 works)",
            "rule 100200 (it only groups other rules, which keep its conditions)"]}}}, open(p, "w"))
        _, out = quiet(NF.cmd_finish_notes, p)
        self.assertIn("Not needed on Wazuh 5.x: rule 100200", out)
        self.assertNotIn("aws-sources", out)


# ================================================================================================ item 9 (S2, A4, D9)
BS = helpers.load(os.path.join(SRC, "bundle_secrets.py"), "e16_bundle_secrets", extra_path=SRC)


class TheEndOfARunIsNotSilentItem9(unittest.TestCase):
    """E16: 25 s (export, 22 MB) to 70 s (import, 206 MB) with no line at the end of every run: the deletion of the
    unencrypted copy, file by file with shred, each file and each of its renames synced."""

    def test_the_old_alerts_are_zeroed_with_one_sync_and_no_shred_per_file(self):
        d = tempfile.mkdtemp(prefix="e16-")
        self.addCleanup(shutil.rmtree, d, True)
        for i in range(30):
            p = os.path.join(d, "data", "i%02d" % i)
            os.makedirs(p)
            open(os.path.join(p, "r001-0.ndjson.gz"), "wb").write(b"secret" * 1000)
        runs, syncs, fsyncs = [], [], []
        with mock.patch.object(BS.subprocess, "run", lambda *a, **k: runs.append(a)), \
                mock.patch.object(BS.os, "sync", lambda: syncs.append(1), create=True), \
                mock.patch.object(BS.os, "fsync", lambda fd: fsyncs.append(fd)), \
                mock.patch.object(BS.os, "fdatasync", lambda fd: fsyncs.append(fd)):
            BS.shred(os.path.join(d, "data"), bulk=True)
        self.assertFalse(os.path.exists(os.path.join(d, "data")))
        # B5 (E17 S6/C7): one fdatasync per file, this copy's data only, in place of a sync of everything
        self.assertEqual((len(runs), len(syncs), len(fsyncs)), (0, 0, 30))

    def test_a_line_at_least_every_20_seconds(self):
        self.assertIn("every=${WM_PROGRESS_S:-20}", open(os.path.join(SRC, "migrate.sh")).read())


# ================================================================================================ item 10 (words)
class OneCountAndWhyItWaitsItem10(unittest.TestCase):
    """E16-cluster-deb D4/D10, E16-aio-same A7: "Agents upgraded: 1 of 2" then "2 of 3" in the same second, "waiting
    for 003 (until 22:45 at most)" every minute for 14 minutes with no reason, a six-hour limit read as an estimate."""

    def test_the_count_is_the_runs_plan_and_the_wait_says_why(self):
        import subprocess
        import sys
        lines = ["wait limit: 22:45 (--max-wait 21600s)", "upgrade plan: 2 agent(s) to upgrade in this run",
                 "  wave 0 (one canary per operating system): 004", "  wave 1: 003",
                 "2026-11-27T16:47:00Z waiting for 2 agent(s): 003 (ag2) requested, due by 2026-11-27T17:02:00Z; 004 (w) requested, "
                 "due by 2026-11-27T17:02:00Z; the manager offers an upgrade to a 4.x agent on its poll, every 900s",
                 "2026-11-27T16:48:00Z [004] upgraded: reports v5.0.0, active", "  wave 2: 005",
                 "2026-11-27T17:00:00Z [003] upgraded: reports v5.0.0, active"]
        d = tempfile.mkdtemp(prefix="e16-con-")
        self.addCleanup(shutil.rmtree, d, True)
        p = subprocess.run([sys.executable, os.path.join(SRC, "console.py"), os.path.join(d, "run.log")], input="\n".join(lines) + "\n",
                           stdout=subprocess.PIPE, universal_newlines=True)
        out = [re.sub(r"^\d\d:\d\d:\d\d ", "", l) for l in p.stdout.splitlines()]
        self.assertEqual(out, ["   Agents upgraded: 0 of 2; waiting for 003, 004: a Wazuh "
                               "4.x agent gets its upgrade when it next checks in, every 15 min; this run stops waiting at 22:45 at the latest",
                               "   Agents upgraded: 1 of 2", "   Agents upgraded: 2 of 2"])


class TheEndCountLeavesOutNeverConnectedItem10(_Lab):
    def test_the_last_line_counts_the_agents_that_can_upgrade(self):
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.import_("--upgrade-agents", "--quiet", FAKE_NEVER="003")
        self.assertIn("Agent upgrade finished: 2 of 2 agent(s) upgraded.", out)
        self.assertNotIn("of 3", out)


class PlainWordsItem10(_Lab):
    """D6/R6: the settings report's table in developer words; A8: question 2 ("builds on the 4.x rule 5716 that Wazuh
    ships", "completes it in the decisions file")."""

    def test_the_settings_report_reads_plainly(self):
        f, _ = self.export()
        self.import_(f)
        t = open(os.path.join(self.lab.home(self.lab.v5root), "import", "reports", "settings-report.md")).read()
        self.assertIn("| 4.x setting | What happened | What to do |", t)
        for x in ("carried_with_change", "carried_as_is", "dropped_", "Guide section", "Option id", "rmig", ".md#",
                  "Generated configs retain", "ossec_config[1]"):
            self.assertNotIn(x, t)

    def test_question_2_in_plain_words(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("e16_ask", os.path.join(SRC, "ask_terminal.py"))
        A = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(A)
        q = A.stock_q({}, "rule:5716", {"used_by": ["rule:100300"]}, {"groups_4x": ["authentication_failed", "sshd"], "proposal": None}, "")
        text = q.title + "\n" + "\n".join("%s: %s" % f for f in q.facts) + "\n" + "\n".join(c["label"] for c in q.choices)
        self.assertIn("one of your rules depends on a Wazuh 4.x rule that Wazuh 5.x does not have", text)
        self.assertIn("100300 adds to the Wazuh 4.x rule 5716 (events of authentication failed)", text)   # E17: no "sshd, syslog"
        for x in ("that Wazuh ships", "decisions file", "builds on", "Proposal"):
            self.assertNotIn(x, text)
