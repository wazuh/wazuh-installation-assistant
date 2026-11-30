"""E15-aio-same fold (B3, 2026-11-27): the same-machine lab's findings, each with a case on the fake hosts.

The fake 5.x content manager (tests/fakehost.py RMIG_MAIN) now keeps its spaces as the real one does (draft, test and
custom are copies; the tool's detector reads its rules of custom) and refuses, with the real message, a promotion that
would leave a detector with no enabled rule: the stop a second import met every time in the lab.
"""
import json
import os
import re

import fakehost
import test_e14_fold as E14

_Lab = E14._Lab


def rmig_server(lab):
    return json.load(open(os.path.join(lab.rmig, "server.json")))


def newer_4x(lab, tag):
    """What happens on 4.x between two exports: a new alert, and a rule's text changed (the same rule id)."""
    o = os.path.join(lab.v4root, "var", "ossec")
    with open(os.path.join(o, "logs", "alerts", "alerts.json"), "a") as f:
        f.write(json.dumps({"rule": {"id": "100100"}, "id": tag}) + "\n")
    p = os.path.join(o, "etc", "rules", "local_rules.xml")
    t = open(p).read()
    open(p, "w").write(t.replace("<description>x</description>", "<description>x %s</description>" % tag))
    lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append(tag))


# ================================================================================================ blockers
class SecondImportKeepsTheRulesActiveItem1(_Lab):
    """A second import of a newer file found the rules the first one activated and stopped at "ruleset: activate" on
    every run (the earlier rules were rolled back from test and loaded again under new ids, and the promotion would
    have left the first import's detector with no rule). Now the earlier rules are updated in place."""

    def assert_active(self):
        v = rmig_server(self.lab)
        self.assertEqual(sorted(v["custom"].values()), ["rule-100100"])
        self.assertEqual(v["detectors"]["wazuh4-local-1"], sorted(v["custom"]))

    def test_a_second_import_of_a_newer_file_goes_through_with_the_rules_still_active(self):
        f, _ = self.export()
        self.import_(f)
        self.assert_active()
        first = dict(rmig_server(self.lab)["custom"])
        newer_4x(self.lab, "e15a")
        f2, _ = self.export()
        rc, out = self.import_(f2)
        self.assertNotIn("Stopped", out)
        self.assert_active()
        self.assertEqual(rmig_server(self.lab)["custom"], first)        # the same rules, updated in place
        rc, out = self.import_(f2, "--alerts-retention", "400d")        # the screen's own advice: no stop either
        self.assert_active()

    def test_the_same_file_again_goes_through(self):
        f, _ = self.export()
        self.import_(f)
        rc, out = self.import_(f)
        self.assertNotIn("Stopped", out)
        self.assert_active()

    def test_rules_stuck_by_an_earlier_tool_are_replaced_and_active_again(self):
        """The lab's own state, left by the tool before this fix: the earlier rules rolled back from test but still in
        custom with their detector, the new ones in test under new ids. The import replaces them (one clean reload)."""
        f, _ = self.export()
        self.import_(f)
        newer_4x(self.lab, "e15b")
        f2, _ = self.export()
        w = os.path.join(self.lab.home(self.lab.v5root), "import", "work", "ruleset-migration")
        e = dict(self.lab.env(self.lab.v5root))
        import subprocess, sys
        run = lambda *a: subprocess.run([sys.executable, "-m", "rmig"] + list(a), cwd=self.lab.rmig, env=e,
                                        stdout=subprocess.DEVNULL, check=False)
        run("rollback", "--workdir", w)                                 # what the earlier tool did, then a new apply
        run("apply", "--workdir", w)
        rc, out = self.import_(f2)
        self.assertNotIn("Stopped", out)
        self.assert_active()


class TheStopSaysWhatThisFileLoadedItems2and3(_Lab):
    """After a stop the summary said "Loaded: agents, users, settings, ruleset, dashboards, alerts, archives. Not loaded
    yet: none." because an earlier file had loaded them; and it proposed a rerun that met the same refusal."""

    def test_a_stop_in_a_newer_file_names_only_what_this_file_put_in_and_what_helps(self):
        f, _ = self.export()
        self.import_(f)
        newer_4x(self.lab, "e15c")
        f2, _ = self.export()
        rc, out = self.import_(f2, "--quiet", ok=False, FAKE_RMIG_REFUSE="1")
        self.assertEqual(rc, 4, out)
        self.assertNotIn("Not loaded yet: none", out)
        self.assertRegex(out, r"Loaded from this file: agents, users, settings[^.]*\. Not loaded yet: your rules, dashboards, old alerts, archives\.")
        # a refusal a rerun meets again: no rerun proposed, what helps instead; the request stays in the log only
        self.assertNotIn("Run the same command again: it goes on", out)
        self.assertIn("Wazuh 5.x refused to switch on your rules", out)
        self.assertIn("--only dashboards,alerts,archives", out)
        self.assertNotIn("/_plugins/", out)
        self.assertIn("/_plugins/_content_manager/promote", open(os.path.join(self.lab.home(self.lab.v5root), "import", "results", "ruleset.activate.log")).read())

    def test_a_stop_of_an_unknown_kind_still_proposes_the_rerun(self):
        f, _ = self.export()
        rc, out = self.import_(f, "--quiet", ok=False, FAKE_HISTORY_FAIL="1")
        self.assertIn("Run the same command again", out)
        self.assertRegex(out, r"Loaded from this file: agents, users, settings, your rules, dashboards\. Not loaded yet: old alerts, archives\.")


class IndexPatternsAsTheDashboardShowsThemItems4and5(_Lab):
    def test_the_summary_names_the_patterns_as_shown_and_the_archives_one_is_made(self):
        f, _ = self.export()
        rc, out = self.import_(f)      # B10 (J-C): the long output (the short screen leaves these words to the report)
        self.assertIn("Old alerts: Discover, index pattern wazuh-findings-v5*-legacy-4x.", out)
        self.assertNotIn("wazuh-findings-v5-legacy-4x (and", out)
        self.assertIn("Archives: Discover, index pattern wazuh-legacy-4x-archives-*.", out)
        self.assertNotIn("after you add an index pattern", out)
        pats = self.v5()["index_patterns"]
        self.assertEqual(pats["wazuh-legacy-4x-archives-*"]["time"], "timestamp")
        self.assertIn("wazuh-findings-v5*-legacy-4x", pats)

    def test_a_dashboard_that_does_not_take_it_is_said_in_one_line(self):
        f, _ = self.export()
        rc, out = self.import_(f, FAKE_NO_DASHBOARD="1")      # B10 (J-C): the long output (the short screen leaves these words to the report)
        self.assertIn("Archives: Discover, index pattern wazuh-legacy-4x-archives-* (the dashboard did not take it: add it in "
                      "Dashboards Management > Index patterns, time field timestamp).", out)


class TheSweepIsShortAndSaysWhatItDoesItem6(_Lab):
    """Every import ended with 60-80 s of secret sweep, even a 13 s run: the old alerts got shred's three random passes
    and every file of the work folder was searched again on every run."""

    def test_a_rerun_searches_only_what_it_wrote_and_still_finds_a_copy_it_wrote(self):
        f, _ = self.export()
        self.import_(f)
        imp = os.path.join(self.lab.home(self.lab.v5root), "import")
        old = os.path.join(imp, "logs", "old-note.txt")                 # written before this run, checked back then
        open(old, "w").write("nothing secret\n")
        os.utime(old, (1000000000, 1000000000))
        rc, out = self.import_(f)      # B10 (J-C): the long output (the short screen leaves these words to the report)
        self.assertIn("Checking the ", out)
        self.assertIn("file(s) this run wrote for a copy of a secret.", out)
        log = open(sorted(os.path.join(imp, "logs", x) for x in os.listdir(os.path.join(imp, "logs")) if re.match(r"run-\d+\.log$", x))[-1]).read()
        self.assertRegex(log, r"searched: \d+ file\(s\) this run wrote; [1-9]\d* older file\(s\)")
        # a copy of a carried secret written now is still found (the search covers what this run wrote)
        leak = os.path.join(imp, "logs", "leak.txt")
        open(leak, "w").write(self.lab.authd + "\n")
        os.utime(leak, (4000000000, 4000000000))
        rc, out = self.import_(f, ok=False)
        self.assertIn("a copy of a secret was found", out)
        os.unlink(leak)

    def test_the_old_alerts_get_one_pass_of_zeros(self):
        import subprocess, tempfile, shutil
        bs = fakehost.helpers.load(os.path.join(fakehost.SRC, "bundle_secrets.py"), "e15_bs")
        d = tempfile.mkdtemp(prefix="e15-")
        self.addCleanup(shutil.rmtree, d, True)
        for x in ("history/data/a.ndjson.gz", "identity/authd.pass"):
            os.makedirs(os.path.dirname(os.path.join(d, x)), exist_ok=True)
            open(os.path.join(d, x), "w").write("x" * 100)
        calls = []
        real = bs.subprocess.run
        bs.subprocess.run = lambda a, **k: (calls.append(a), real(a, **k))[1]
        try:
            bs.shred(os.path.join(d, "history", "data"), bulk=True)
            bs.shred(os.path.join(d, "identity"))
        finally:
            bs.subprocess.run = real
        if not shutil.which("shred"):
            self.skipTest("no shred here")
        # B4 (E16 S2/A4/D9): the old alerts get their pass of zeros in one go, no shred per file. B5 (E17 S6/C7): the
        # secret parts too (shred's passes and renames cost about 15 syncs per file)
        self.assertEqual(calls, [])
        self.assertFalse(os.path.exists(os.path.join(d, "identity")))
        self.assertFalse(os.path.exists(os.path.join(d, "history", "data")))
        self.assertIn("history/data", bs.BULK)


# ================================================================================================ E15-cluster-rpm
FU = fakehost.helpers.load(os.path.join(fakehost.SRC, "fleet-upgrade.py"), "e15_fu")


import types
import time
import unittest
from unittest import mock


class AgentAddressesItems10and12(unittest.TestCase):
    """The 4.x address an agent dialled is not in the 5.x certificate. A connected agent that dialled an IP address
    of another host was moved: requested with no option. One that dials a name pointed to 5.x keeps dialling it: the
    certificate must carry it, said in plain words, and --agents-moved is not offered as the way for that."""

    def preflight(self, dialed, status="active", allow=False, local="198.51.100.7"):
        mf = {"version": "v5.0.0", "nodes": {"node01": {
            "type": "master", "ip": "198.51.100.7", "poll_interval": 900, "task_manager": {},
            "remote": {"legacy": {"enabled": True}, "https": {"bind_addr": "0.0.0.0", "port": 1517, "verification_mode": "none"}},
            "tls": {"available": True, "listener": {"sans": ["new5", "198.51.100.7"], "seconds_until_expiry": 10 ** 9},
                    "ca_bundle": {"chain_valid": True, "matches_active_leaf": True}}}}}
        ka = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        agents = [{"id": "003", "name": "ag2", "version": "Wazuh v4.14.11", "status": status, "lastKeepAlive": ka,
                   "os": {"platform": "rhel", "arch": "x86_64", "major": "9", "name": "Red Hat", "version": "9.4"}}]
        facts = {"003": {"dialed": [dialed], "openssl": "3.0", "curl": "8.0"}}
        a = types.SimpleNamespace(target="v5.0.0", poll_interval=None, wpk_repo="repo", step_wpk_repo=None, agents=None, groups=None,
                                  package_type=None, step_version=None, include_stale=False, include_disconnected=status != "active",
                                  allow_cert_mismatch=allow, listener_host="h", api="https://localhost:55000", canary_key="platform",
                                  batch_size=50, macos_anchor_placed=False, node_address=None)
        with mock.patch.dict(os.environ, {"FLEET_LOCAL_ADDRESSES": local}), \
                mock.patch.object(FU, "manager_facts", lambda api: mf), mock.patch.object(FU, "fleet", lambda api, *x: agents), \
                mock.patch.object(FU, "repo_has", lambda *x, **k: (True, "")), mock.patch.object(FU, "probe_listener", lambda *x: (True, "ok", "TLSv1.3")), \
                mock.patch.object(FU, "socket", types.SimpleNamespace(getaddrinfo=lambda *x: [], create_connection=None, gethostname=lambda: "new5")):
            return FU.preflight(None, a, facts)["plan"]["003"]

    def test_a_connected_agent_that_dialled_another_hosts_address_needs_no_option(self):
        e = self.preflight("203.0.113.40")
        self.assertIsNone(e["skip"])
        self.assertTrue(any("connected to Wazuh 5.x" in w for w in e["warn"]))

    def test_a_name_pointed_to_5x_must_be_in_the_certificate_and_says_how(self):
        e = self.preflight("mgr2.acme.example")
        # B4 (E16-cluster-rpm R1, R6): the way that works on an installed 5.x leads, with one or two usable addresses
        self.assertIn("(mgr2.acme.example is not in the certificate)", e["skip"])   # B8 words (E20 J1: shorter)
        self.assertIn("change its manager address to 198.51.100.7 and run again with --agents-moved 003", e["skip"])

    def test_an_address_of_this_host_the_certificate_lacks_is_refused_even_with_the_option(self):
        e = self.preflight("192.0.2.9", allow=True, local="192.0.2.9 198.51.100.7")
        self.assertIn("it reaches this manager at 192.0.2.9", e["skip"])
        self.assertNotIn("--agents-moved", e["skip"])


class FailedAgentsAreVerdictsItem11(_Lab):
    def test_a_failed_agent_ends_with_one_line_per_agent_and_no_source(self):
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.import_("--upgrade-agents", FAKE_UPGRADE_FAIL="002", FAKE_NEVER="003")      # B10 (J-C): the long output (the short screen leaves these words to the report)
        self.assertEqual(rc, 1, out)
        self.assertIn("001 (web-01): upgraded to Wazuh 5.x", out)
        self.assertIn("002 (db-01): not upgraded, still on Wazuh 4.x: its installer stopped;", out)   # B6 words (E18 R2)
        self.assertIn("003 (never-01): never connected, so there is nothing to upgrade", out)    # item 9
        self.assertIn("Agent upgrade finished: 1 of 2 agent(s) upgraded, 1 failed", out)     # B4 (E16 D10): 003 never connected, not counted
        for x in ("Stopped: something went wrong", "sys.exit", "print(", "Its last lines", "its own report says so", "skipped, still on 4.x"):
            self.assertNotIn(x, out)

    def test_a_failing_step_never_shows_program_source(self):
        text = open(os.path.join(fakehost.SRC, "migrate.sh")).read()
        self.assertIn("${BASH_COMMAND%%$", text)
        self.assertIn("^Traceback |^  File ", text)


class LateAlertsAreAlwaysSaidItem13(_Lab):
    def test_an_index_still_written_is_said_even_when_none_was_counted_after_the_copy(self):
        f, out = self.export(FAKE_LIVE="late")      # B10 (J-C): the long output (the short screen leaves these words to the report)
        self.assertIn("alerts written after 2025-11-27 09:40 UTC are not in the file", out)
        f, out = self.export(FAKE_LIVE="1")
        self.assertIn("alerts written after 2025-11-27 09:40 UTC (about 2) are not in the file", out)
        f, out = self.export()                            # a quiet 4.x: nothing said
        self.assertNotIn("written after", out)


class WordsAndSmallItems14to18(_Lab):
    def test_the_settings_report_says_they_were_applied(self):
        f, _ = self.export()
        self.import_(f)
        t = open(os.path.join(self.lab.home(self.lab.v5root), "import", "reports", "settings-report.md")).read()
        self.assertNotIn("candidate_requires_lab_validation", t)
        self.assertNotIn("No runtime validation was run", t)
        self.assertIn("Your settings were converted, checked by Wazuh 5.x and applied", t)
        self.assertNotIn(" lab", t)          # item 38: no notes to the converter's developers

    def test_a_refused_export_says_nothing_about_deleting(self):
        import fakecluster
        c = fakecluster.ClusterLab()
        self.addCleanup(c.close)
        conf = os.path.join(c.v4root, "var/ossec/etc/ossec.conf")
        t = open(conf).read()
        open(conf, "w").write(t.replace("<node_type>master</node_type>", "<node_type>worker</node_type>"))
        rc, out = c.export("--quiet", "--passphrase-file", c.passfile())
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: this is a worker", out)
        self.assertNotIn("Deleting the unencrypted copy", out)

    def test_archiving_every_event_is_said_on_screen_when_4x_did(self):
        c = os.path.join(self.lab.v4root, "var", "ossec", "etc", "ossec.conf")
        t = open(c).read()
        open(c, "w").write(t.replace("<logall_json>no</logall_json>", "<logall_json>yes</logall_json>"))
        f, _ = self.export()
        rc, out = self.import_(f)      # B10 (J-C): the long output (the short screen leaves these words to the report)
        self.assertIn("Wazuh 4.x kept a copy of every event (archives); Wazuh 5.x has no setting for that, so new events are not archived", out)
        # B11 (E23-cluster-deb D5): nothing to do, so not in the To do list; the report's settings line says it
        self.assertNotRegex(out, r"  \d\. New events are not archived")
        rep = open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read()
        self.assertIn("new events are not archived", rep)


# ================================================================================================ E15-cluster-deb
import test_b2_cluster as B2
_CL = B2._C


class EveryManagerGetsThePackageRepositoryItem27(_CL):
    def test_the_worker_gets_it_too_and_keeps_no_folder(self):
        f, _ = self.export()
        self.import_ok(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.run(self.lab.v5root, "import", "--upgrade-agents", "--packages", "https://packages.example/wpk/")
        self.assertEqual(rc, 0, out)
        w5 = self.lab.roots[("5", "worker-5")]
        for root in (self.lab.v5root, w5):
            conf = open(os.path.join(root, "etc", "wazuh-manager", "wazuh-manager.conf")).read()
            self.assertIn("packages.example/wpk/", conf, root)
            self.assertFalse(os.path.exists(os.path.join(root, "etc", "wazuh-manager", "wazuh-manager.conf.pre-wpk")))
        self.assertFalse(os.path.exists(os.path.join(w5, "root", "wazuh-migrate")))     # item 35


class UnchangedIsNotLoadedAgainItem30(_CL):
    def test_a_worker_change_leaves_the_master_and_the_rules_alone(self):
        f, _ = self.export()
        self.import_ok(f)
        w4 = self.lab.roots[("4", "worker-4")]
        c = os.path.join(w4, "var", "ossec", "etc", "ossec.conf")
        t = open(c).read()
        self.assertIn("<agents_disconnection_time>", t)
        open(c, "w").write(re.sub(r"<agents_disconnection_time>[^<]*<", "<agents_disconnection_time>25m<", t, count=1))
        with open(os.path.join(self.lab.v4root, "var", "ossec", "logs", "alerts", "alerts.json"), "a") as a:
            a.write(json.dumps({"rule": {"id": "100100"}, "id": "e15-30"}) + "\n")      # new alerts only: the rules are the same
        calls = os.path.join(self.lab.v5root, "fake", "calls.log")
        before = open(calls).read().count("systemctl restart wazuh-manager")
        f2, _ = self.export()
        out = self.import_ok(f2)
        self.assertEqual(open(calls).read().count("systemctl restart wazuh-manager"), before)     # the master: no restart
        self.assertIn("unchanged, not applied again", out)
        w5 = self.lab.roots[("5", "worker-5")]
        self.assertIn("25m", open(os.path.join(w5, "etc", "wazuh-manager", "wazuh-manager.conf")).read())
        rmig = open(os.path.join(self.lab.home(self.lab.v5root), "import", "logs", "rmig-commands.log")).read()
        self.assertEqual(rmig.count("rmig apply --workdir"), 2, rmig)     # first import only (a dry run and the apply)


class The5xDashboardIsFoundAndKeptItem28(_CL):
    def test_found_in_the_5x_install_files_and_kept_for_the_next_run(self):
        import subprocess, tempfile
        f, _ = self.export()
        self.lab.world_set("v5", "dashboard_addr", "198.51.100.99")
        d = tempfile.mkdtemp(dir=self.lab.tmp)
        os.makedirs(os.path.join(d, "wazuh-install-files"))
        open(os.path.join(d, "wazuh-install-files", "config.yml"), "w").write(
            "nodes:\n  indexer:\n    - name: idx-5a\n      ip: \"198.51.100.21\"\n  server:\n    - name: master-5\n      ip: \"198.51.100.10\"\n"
            "  dashboard:\n    - name: dash-5\n      ip: \"198.51.100.99\"\n")
        subprocess.run(["tar", "-cf", os.path.join(self.lab.v5root, "root", "wazuh-install-files.tar"), "-C", d, "wazuh-install-files"], check=True)
        out = self.import_ok(f)
        self.assertIn("Dashboards: 2 dashboard(s)", out)
        self.assertNotIn("dashboard not known", out)
        os.unlink(os.path.join(self.lab.v5root, "root", "wazuh-install-files.tar"))     # the next run: the kept address
        out = self.import_ok(f, "--only", "dashboards")
        self.assertNotIn("dashboard not known", out)


# ================================================================================================ V1-matrix
class StockRolesByMeaningItem19(unittest.TestCase):
    def test_a_role_as_roles_yml_wrote_it_is_stock(self):
        IS = fakehost.helpers.load(os.path.join(fakehost.SRC, "indexer_stage.py"), "e15_is", extra_path=fakehost.SRC)
        raw = {"reserved": True, "cluster_permissions": ["cluster:admin/opendistro/alerting/alerts/*",
               "cluster:admin/opendistro/alerting/chained_alerts/*", "cluster:admin/opendistro/alerting/workflow_alerts/*"]}
        served = dict(raw, hidden=False, static=False, index_permissions=[], tenant_permissions=[])
        sec = {t: {} for t in IS.OBJ_TYPES}
        for form in (raw, served):
            sec["roles"] = {"alerting_ack_alerts": form}
            res, _ = IS.classify_security(sec, {})
            self.assertEqual(res["roles"]["alerting_ack_alerts"][0], "stock", form)
        sec["roles"] = {"alerting_ack_alerts": dict(raw, cluster_permissions=["*"])}    # a real change is still seen
        self.assertEqual(IS.classify_security(sec, {})[0]["roles"]["alerting_ack_alerts"][0], "stock-modified")


class PackageExamplesAndStockListsItems8_22_23_24(_Lab):
    def setUp(self):
        super().setUp()
        o = os.path.join(self.lab.v4root, "var", "ossec", "etc")
        ref = os.path.join(fakehost.SRC, "converter", "refs", "stock-local")
        import shutil
        shutil.copy(os.path.join(ref, "local_decoder.xml"), os.path.join(o, "decoders", "local_decoder.xml"))
        self.rules = os.path.join(o, "rules", "local_rules.xml")

    def test_the_package_example_alone_is_not_counted_nor_migrated(self):
        import shutil
        shutil.copy(os.path.join(fakehost.SRC, "converter", "refs", "stock-local", "local_rules.xml"), self.rules)
        f, out = self.export()      # B10 (J-C): the long output (the short screen leaves these words to the report)
        self.assertIn("Your rules: 1 file(s) of your own rules", out)          # my-list only: the two package files are not yours
        rc, out = self.import_(f, "--quiet")
        log = open(os.path.join(self.lab.home(self.lab.v5root), "import", "results", "plan.ruleset.log")).read()
        self.assertIn("stock example left out: rules/local_rules.xml (as the package wrote it)", log)
        self.assertIn("stock example left out: decoders/local_decoder.xml (as the package wrote it)", log)

    def test_the_example_inside_a_file_with_your_rules_is_cut_out(self):
        stock = open(os.path.join(fakehost.SRC, "converter", "refs", "stock-local", "local_rules.xml")).read()
        open(self.rules, "w").write(stock + '<group name="local,"><rule id="100100" level="5"><if_sid>5716</if_sid><description>x</description></rule></group>\n')
        f, _ = self.export()
        self.import_(f)
        src = os.path.join(self.lab.home(self.lab.v5root), "import", "work", "ruleset-build", "out", "local-ids.json")
        self.assertEqual(json.load(open(src)), ["rule-100100"])                 # 100001 never reached the ruleset tool

    def test_stock_lists_are_not_named_as_yours_and_words_say_5x(self):
        H = fakehost.helpers.load(os.path.join(fakehost.SRC, "mig_helper.py"), "e15_mh", extra_path=fakehost.SRC)
        import tempfile, shutil
        d = tempfile.mkdtemp(prefix="e15-")
        self.addCleanup(shutil.rmtree, d, True)
        json.dump({"items": [{"state": "NOT_APPLICABLE", "kind": "list", "ref": "list:etc/lists/amazon/aws-sources"},
                             {"state": "NOT_APPLICABLE", "kind": "rule", "ref": "rule:100200", "codes": [{"code": "RM-R-GROUPING-ONLY"}]}]},
                  open(os.path.join(d, "report.json"), "w"))
        open(os.path.join(d, "report.md"), "w").write("| not applicable | 2 |\n| migrate | 1 |\n")
        s = H.review_summary(d)
        self.assertEqual(s["not_applicable_items"], ["rule 100200 (it only groups other rules, which keep its conditions)"])
        self.assertEqual(s["not_applicable"], 1)
        text = "".join(open(os.path.join(fakehost.SRC, x)).read() for x in ("next_flow.py", "mig_helper.py", "ask_terminal.py"))
        for gone in ("Not needed on Wazuh 5.0", "which Wazuh 5.0 does not have", "how 5.0 works", '"it is called %s"'):
            self.assertNotIn(gone, text)


class NothingMigratedSaysSoItem23(_Lab):
    def test_no_rule_migrated_is_said_in_one_line(self):
        f, _ = self.export()
        rc, out = self.import_(f, FAKE_RMIG_NONE="1")      # B10 (J-C): the long output (the short screen leaves these words to the report)
        self.assertIn("Your rules: no rule of yours needed migrating", out)
        self.assertNotIn("reproduced every checked alert", out)


class AgentWithoutGroupItem7(_Lab):
    def test_an_agent_with_no_group_on_4x_is_said_in_one_line(self):
        f, _ = self.export()
        rc, out = self.import_(f)      # B10 (J-C): the long output (the short screen leaves these words to the report)
        self.assertIn('003 had no group on Wazuh 4.x: Wazuh 5.x puts every agent in a group, so it is in the group default', out)


class TheWaitSaysTheRealLimitItems29and37(unittest.TestCase):
    def test_the_limit_is_the_runs_own_and_the_count_does_not_change(self):
        import subprocess, sys, tempfile, shutil
        lines = ["wait limit: 19:30 (--max-wait 21600s)", "  wave 0 (one canary per operating system): 002", "  wave 1: 003, 004",
                 "2026-11-27T13:34:25Z waiting for 2 agent(s): 003 (a) requested, due by 2026-11-27T13:46:11Z; 004 (b) requested, "
                 "due by 2026-11-27T13:46:11Z; the manager offers an upgrade to a 4.x agent on its poll, every 900s",
                 "2026-11-27T13:35:00Z [002] upgraded: reports v5.0.0, active"]
        d = tempfile.mkdtemp(prefix="e15-con-")
        self.addCleanup(shutil.rmtree, d, True)
        p = subprocess.run([sys.executable, os.path.join(fakehost.SRC, "console.py"), os.path.join(d, "run.log")], input="\n".join(lines) + "\n",
                           stdout=subprocess.PIPE, universal_newlines=True)
        out = [re.sub(r"^\d\d:\d\d:\d\d ", "", l) for l in p.stdout.splitlines()]
        self.assertEqual(out, ["   Agents upgraded: 0 of 3; waiting for 003, 004: a Wazuh 4.x "
                               "agent gets its upgrade when it next checks in, every 15 min; this run stops waiting at 19:30 at the latest",   # B4
                               "   Agents upgraded: 1 of 3"])


class OnlyListsWhatMattersItem31(_Lab):
    def test_parts_an_earlier_run_loaded_are_not_listed_as_not_loaded(self):
        f, _ = self.export()
        self.import_(f)
        newer_4x(self.lab, "e15-31")
        f2, _ = self.export()
        rc, out = self.import_(f2, "--quiet", "--only", "alerts")
        self.assertNotIn("not asked for", out)
        self.assertNotIn("Agents:", out.split("Where to look")[0].split("Loaded:")[-1])


class CtrlCDuringTheUpgradeItem32(_Lab):
    def test_ctrl_c_says_where_the_agents_are_and_what_to_run(self):
        import subprocess, signal, time
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001"]))
        p = subprocess.Popen(["bash", os.path.join(fakehost.SRC, "migrate.sh"), "import", "--upgrade-agents", "--quiet"],
                             env=self.lab.env(self.lab.v5root, FAKE_UPGRADE_SLEEP="30"), stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True, cwd=self.lab.tmp)
        log = os.path.join(self.lab.home(self.lab.v5root), "import", "fleet")
        for _ in range(100):
            time.sleep(0.3)
            if os.path.isfile(os.path.join(self.lab.v5root, "fake", "calls.log")) and "upgrade" in open(os.path.join(self.lab.v5root, "fake", "calls.log")).read() or _ > 40:
                break
        time.sleep(2)
        os.killpg(p.pid, signal.SIGINT)
        out = p.communicate(timeout=120)[0].decode(errors="replace")
        self.assertEqual(p.returncode, 130, out)
        self.assertIn("Stopped (Ctrl-C). Agents already upgraded stay on Wazuh 5.x", out)
        self.assertIn("import --upgrade-agents", out.split("Stopped (Ctrl-C)")[-1])


class TheDecisionsFileForgetsTheRefusedKeyItem36(_CL):
    def test_after_the_right_key_works_no_did_not_work_note_is_left(self):
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.lab.ssh_answer(self.lab.v4root, key=self.lab.wrong_key)
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 3, out)
        self.lab.ssh_answer(self.lab.v4root)
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 0, out)
        dec = open(os.path.join(self.lab.home(self.lab.v4root), "export-decisions.json")).read()
        self.assertNotIn("did not work", dec)
        self.assertNotIn('"refused"', dec)


class NoBrokenPipeInTheRetentionB3(unittest.TestCase):
    """Found by the B3 suite under load: `retention_of … | head -n1` under pipefail ended the alerts load with exit 141
    when head closed the pipe before the second line was written (a race)."""

    def test_the_retention_is_read_without_closing_the_pipe_early(self):
        text = open(os.path.join(fakehost.SRC, "migrate.sh")).read()
        self.assertNotRegex(text, r"retention_of [^|\n]*\| head -n1")
        import subprocess
        lib = text.split("\nretention_of() {", 1)[1].split("\nhistory_retention()", 1)[0]
        for _ in range(200):     # the race, as often as it takes to show
            p = subprocess.run(["bash", "-c", "set -Eeuo pipefail\nretention_of() {" + lib + "\nretention_of x 400d | sed -n 1p"],
                               stdout=subprocess.PIPE, universal_newlines=True)
            self.assertEqual((p.returncode, p.stdout), (0, "400d\n"))
