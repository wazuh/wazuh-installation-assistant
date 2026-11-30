"""E14-same fold into B2 (2026-11-27): the same-machine path (export, remove 4.x, install 5.x, import) in the lab.

Each finding has a case: on the fake hosts (tests/fakehost.py, whose stand-ins now behave as the real programs did in
the lab: a live index refused unless settled, a document read twice, the indexer users refused without the record of
the first import, the dashboards imported before the old alerts are on, the agent packages missing for a 5.x that is
no published release, a month past the retention), and in-process for mig_helper.py bundle-settle.
"""
import gzip
import json
import os
import re
import shutil
import tempfile
import unittest

import helpers
import fakehost

SRC = helpers.SRC
H = helpers.load(os.path.join(SRC, "mig_helper.py"), "e14_helper", extra_path=SRC)
PASS = fakehost.PASS


def answer_all(lab):
    dec = os.path.join(lab.home(lab.v5root), "import", "decisions.json")
    d = json.load(open(dec))
    for e in (d.get("settings") or {}).values():
        if isinstance(e, dict) and e.get("action") is None:
            e["action"] = "omit"
    for ent in (d.get("groups-pre-upgrade") or {}).values():
        for e in (ent or {}).values():
            if isinstance(e, dict) and e.get("action") is None:
                e["action"] = "omit"
    if isinstance(d.get("ruleset"), dict):
        d["ruleset"]["review"] = "accepted"
    json.dump(d, open(dec, "w"))


class _Lab(unittest.TestCase):
    def setUp(self):
        if not os.path.isfile(fakehost.IDENTITY):
            self.skipTest("needs the identity tool wazuh-migrate-identity.py: set MIG_TEST_IDENTITY_TOOL")
        self.lab = fakehost.Lab()
        self.addCleanup(self.lab.close)
        self.pf = self.lab.passfile()

    def export(self, *args, **env):
        rc, out = self.lab.export("--passphrase-file", self.pf, *args, **env)
        self.assertEqual(rc, 0, out)
        return self.lab.export_file(out), out

    def import_(self, f, *args, ok=True, **env):
        outs = []
        for _ in range(4):
            rc, out = self.lab.import_(f, "--passphrase-file", self.pf, *args, **env)
            outs.append(out)
            if rc != 3:
                break
            answer_all(self.lab)
        if ok:
            self.assertEqual(rc, 0, out)
        return rc, "\n".join(outs)

    def v5(self):
        return self.lab.world_()["v5"]


# ================================================================================================ blockers
class LiveIndexAndCountsGaps1and2(_Lab):
    """A live export marks today's index as still written and may hold a document twice: the export settles the file
    (the files' own documents counted, the cut said), the import loads it, and the count proof passes."""

    def test_a_live_export_loads_on_the_same_machine_and_says_what_it_left_out(self):
        f, out = self.export(FAKE_LIVE="1")
        self.assertIn("Old alerts: 5 alert(s) in 2 daily index(es), with their retention; alerts written after 2025-11-27 09:40 UTC "
                      "(about 2) are not in the file", out)
        rc, out = self.import_(f)
        self.assertEqual(sum(len(t["docs"]) for t in self.v5()["history"].values()), 5)     # the duplicate landed once
        self.assertTrue(self.v5()["alias"])
        self.assertIn("Old alerts: 5 alert(s), kept 90 days", out)

    def test_without_the_settle_the_import_stops_forever(self):
        """The cause, as the lab saw it: an unsettled live index is refused (real history_load verify), every run."""
        b = tempfile.mkdtemp(prefix="e14-")
        self.addCleanup(shutil.rmtree, b, True)
        os.makedirs(os.path.join(b, "data", "i"))
        os.makedirs(os.path.join(b, "runs"))
        with gzip.open(os.path.join(b, "data", "i", "r001-0.ndjson.gz"), "wb") as g:
            for d in ("a", "b", "a"):
                g.write(json.dumps({"_id": d}).encode() + b"\n{}\n")
        json.dump({"run": 1, "started": 1764236400, "done": True}, open(os.path.join(b, "runs", "run-001.json"), "w"))
        json.dump({"indices": {"i": {"docs_expected": 5, "complete": False, "files": [{"file": "data/i/r001-0.ndjson.gz"}]}}},
                  open(os.path.join(b, "manifest.json"), "w"))
        import contextlib, io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            H.bundle_settle(b)
        e = json.load(open(os.path.join(b, "manifest.json")))["indices"]["i"]
        self.assertEqual((e["docs_expected"], e["complete"], e["cut"]["after"], e["docs_counted_end"]), (2, True, 3, 5))
        self.assertIn("CUT 2025-11-27T09:40:00Z 3", out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()):
            H.bundle_settle(b)                                      # a second settle (the import's) changes nothing
        self.assertEqual(json.load(open(os.path.join(b, "manifest.json")))["indices"]["i"], e)


class SecondImportKeepsItsUsersGap3(_Lab):
    def test_a_second_import_does_not_refuse_the_users_the_first_one_created(self):
        f, _ = self.export()
        self.import_(f)
        st = os.path.join(self.lab.home(self.lab.v5root), "import", "indexer-import-state.json")
        self.assertTrue(os.path.isfile(st))                         # the record outlives the file's content
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("b3"))
        f2, _ = self.export()
        rc, out = self.import_(f2)
        self.assertNotIn("refused          ", out)
        self.assertIn("indexer stage import: 1 user(s), 0 refused", open(os.path.join(self.lab.home(self.lab.v5root), "import", "logs", "indexer-stage-import.log")).read())
        os.unlink(st)                                               # without the record: refused, as in the lab
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("b4"))
        f3, _ = self.export()
        rc, out = self.import_(f3, ok=False)
        self.assertNotEqual(rc, 0)
        self.assertIn("refused          internalusers/analyst", out)


class DashboardsDoNotWaitForTheAlertsGap4(_Lab):
    def test_the_dashboards_are_loaded_when_the_alerts_part_fails(self):
        f, _ = self.export()
        rc, out = self.import_(f, ok=False, FAKE_HISTORY_FAIL="1")
        self.assertNotEqual(rc, 0)
        self.assertIn('Stopped: something went wrong in "alerts: load"', out)
        self.assertEqual(sorted(self.v5()["saved_objects"]), ["d-1", "v-1"])
        rc, out = self.import_(f)                                    # the rerun finishes the alerts; dashboards not again
        self.assertTrue(self.v5()["alias"])
        self.assertEqual(sorted(self.v5()["saved_objects"]), ["d-1", "v-1"])


class AnHonestAgentUpgradeGap5(_Lab):
    def setUp(self):
        super().setUp()
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))

    def test_no_package_asks_where_they_are_once_and_then_upgrades(self):
        """E14-new I: the packages' place is asked once in plain words (no URL, no hidden variable); answered, it runs."""
        rc, out = self.lab.import_("--upgrade-agents", FAKE_NO_PACKAGES="1")
        self.assertEqual(rc, 3, out)
        self.assertNotIn("Agents upgraded", out)
        self.assertNotIn("HTTP 403", out)
        self.assertIn("The Wazuh 5.x agent packages could not be downloaded from packages.wazuh.com", out)
        self.assertIn('section "agent-packages", "packages"', out)
        self.assertEqual(self.v5()["agents"]["001"][2], "4.14.11")
        dec = os.path.join(self.lab.home(self.lab.v5root), "import", "decisions.json")
        d = json.load(open(dec))
        d["agent-packages"][0]["location"] = "https://packages-dev.example/wpk/"
        json.dump(d, open(dec, "w"))
        rc, out = self.lab.import_("--upgrade-agents", FAKE_NO_PACKAGES="1")
        self.assertEqual(rc, 0, out)
        self.assertIn("Agent upgrade finished: 2 of 3 agent(s) upgraded.", out)

    def test_no_agent_upgraded_is_never_a_success(self):
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", []))
        rc, out = self.lab.import_("--upgrade-agents")
        self.assertEqual(rc, 1, out)
        self.assertIn("No agent was upgraded (3 agent(s) checked)", out)

    def test_packages_given_or_found_upgrade_and_leave_no_copy_of_the_configuration(self):
        rc, out = self.lab.import_("--upgrade-agents", "--packages", "https://packages-dev.example/wpk/", FAKE_NO_PACKAGES="1")
        self.assertEqual(rc, 0, out)
        self.assertIn("The agent packages: https://packages-dev.example/wpk/.", out)
        self.assertIn("Agent upgrade finished: 2 of 3 agent(s) upgraded.", out)
        self.assertFalse(os.path.exists(os.path.join(self.lab.v5root, "etc/wazuh-manager/wazuh-manager.conf.pre-wpk")))
        self.assertIn("<wpk_repository>https://packages-dev.example/wpk/</wpk_repository>",
                      open(os.path.join(self.lab.v5root, "etc/wazuh-manager/wazuh-manager.conf")).read())

    def test_an_artifact_urls_file_in_root_is_found(self):
        fakehost.write(os.path.join(self.lab.v5root, "root", "artifact_urls.yaml"),
                       'wazuh_wpk_deb_amd64: "https://packages-dev.example/x/wpk/linux/deb/amd64/a.wpk"\n'
                       'wazuh_wpk_windows: "https://packages-dev.example/x/wpk/windows/b.wpk"\n')
        rc, out = self.lab.import_("--upgrade-agents", FAKE_NO_PACKAGES="1")
        self.assertEqual(rc, 0, out)
        self.assertIn("The agent packages: packages-dev.example/x/wpk/ (read from", out)


# ================================================================================================ important and small
class RetentionSaidWithARealOptionGap6(_Lab):
    def test_a_month_past_the_retention_is_said_and_a_longer_retention_loads_it(self):
        f, _ = self.export()
        rc, out = self.import_(f, FAKE_EXPIRED_MONTH="2026.10")
        # B4 (E16 A1): the deletion date of the oldest month loaded comes after "as on Wazuh 4.x"
        self.assertRegex(out, r"Old alerts: 2 alert\(s\), kept 90 days from the newest day of each month, as on Wazuh 4\.x; the oldest "
                              r"month, 2026-11, is deleted on \d{4}-\d\d-\d\d; not loaded: 3 alert\(s\) of 2026\.10, older than the retention "
                              r"4\.x had: to load them, run the same command again with --alerts-retention and a longer time, for example "
                              r"--alerts-retention 400d")
        self.assertEqual(sum(len(t["docs"]) for t in self.v5()["history"].values()), 2)
        rc, out = self.import_(f, "--alerts-retention", "400d", FAKE_EXPIRED_MONTH="2026.10")
        self.assertIn("Old alerts: 5 alert(s), kept 400 days", out)
        self.assertEqual(sum(len(t["docs"]) for t in self.v5()["history"].values()), 5)
        p = os.path.join(SRC, "migrate.sh")
        import subprocess
        h = subprocess.run(["bash", p, "--help"], stdout=subprocess.PIPE, timeout=60).stdout.decode()
        for x in ("--alerts-retention TIME", "--archives-retention TIME", "--packages LOCATION"):
            self.assertIn(x, h)


class NoSilenceAtTheEndGap9(_Lab):
    def test_the_end_of_the_export_and_import_says_what_it_does(self):
        f, out = self.export()
        self.assertIn("Deleting the unencrypted copy of the file", out)      # E15: each thing it does, as it starts it
        text = open(os.path.join(SRC, "migrate.sh")).read()
        self.assertIn('say "   Still: ${cur:-deleting the unencrypted copy and checking for secrets}', text)
        self.assertNotIn("sweep_bundle >> ", text.split("swept() {", 1)[0])    # every sweep goes through swept()


class PlainWordsGap11(unittest.TestCase):
    def test_the_words_the_lab_could_not_follow_are_gone(self):
        text = "".join(open(os.path.join(SRC, f)).read() for f in ("migrate.sh", "ask_terminal.py", "next_flow.py", "history_load.py", "console.py"))
        for w in ("take the final delta after the write stop", "Rerun apply: it resumes", "documents in the target, the bundle has",
                  "trust from the agent's own report", "made its own private copy", "test space", "called an integration",
                  "a manager setting 5.0 cannot"):
            self.assertNotIn(w, text, w)
        self.assertNotRegex(open(os.path.join(SRC, "ask_terminal.py")).read(), r"(?<![\w.])5\.0(?![.\d])")

    def test_a_stock_list_is_not_counted_among_your_rules(self):
        self.assertIn("audit-keys|security-eventchannel|amazon/aws-(eventnames|sources)", open(os.path.join(SRC, "migrate.sh")).read())


class StockListNotCounted(_Lab):
    def test_the_4x_package_lists_are_carried_but_not_counted(self):
        o = os.path.join(self.lab.v4root, "var", "ossec", "etc", "lists")
        fakehost.write(os.path.join(o, "audit-keys"), "a:b\n")
        fakehost.write(os.path.join(o, "amazon", "aws-sources"), "a:b\n")
        f, out = self.export()
        self.assertIn("Your rules: 3 file(s) of your own rules, decoders and lists", out)


class WrongPassphraseAskedAgainGap13(_Lab):
    def test_three_tries_at_the_terminal(self):
        f, _ = self.export()
        rc, out = self.lab.tty(self.lab.v5root, ["import", f, "--only", "agents"],
                               [(r"Passphrase of the export file: ", "not the passphrase at all"),
                                (r"Passphrase of the export file: ", PASS)])
        self.assertEqual(rc, 0, out)
        self.assertIn("That passphrase does not open this file: try again (1 of 3 tries used).", out)
        self.assertEqual(out.count("Passphrase of the export file:"), 2)
        rc, out = self.lab.tty(self.lab.v5root, ["import", f, "--only", "agents"], [(r"Passphrase of the export file: ", PASS)])
        # B10 (J-C): the explanation left the short screen for the report (and the long output, --verbose)
        self.assertNotIn("The passphrase is asked on every run", out)
        self.assertIn("The passphrase is asked on every run: the file's content is never kept unencrypted between runs",
                      open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read())
        rc, out = self.lab.tty(self.lab.v5root, ["import", f, "--only", "agents", "--verbose"], [(r"Passphrase of the export file: ", PASS)])
        self.assertIn("The passphrase is asked on every run: the file's content is never kept unencrypted between runs", out)


class NothingWrittenUnderVarOssecGap16(_Lab):
    def test_no_python_cache_file_appears_under_4x(self):
        f, out = self.export()
        caches = [r for r, ds, _ in os.walk(os.path.join(self.lab.v4root, "var", "ossec")) if os.path.basename(r) == "__pycache__"]
        self.assertEqual(caches, [])
        self.assertIn("export PYTHONDONTWRITEBYTECODE=1", open(os.path.join(SRC, "migrate.sh")).read())



# ================================================================================================ E14-old (4.14.0)
FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "e14_fleet", extra_path=SRC)


class UpgradeWordsAndArchitectureE14oldAB(unittest.TestCase):
    def test_a_windows_agent_without_architecture_gets_the_one_windows_package(self):
        self.assertEqual(FU.no_arch("windows"), (None, "x86_64"))
        why, arch = FU.no_arch("ubuntu")
        self.assertEqual(arch, "")
        self.assertIn("upgrade it by hand", why)

    def test_the_moved_address_is_said_in_plain_words_with_a_documented_option(self):
        text = open(os.path.join(SRC, "fleet-upgrade.py")).read()
        self.assertIn("which the Wazuh 5.x certificate does not carry", text)     # B3: words per case (moved, name, here)
        self.assertIn("--agents-moved", text)
        m = open(os.path.join(SRC, "migrate.sh")).read()
        self.assertIn("--agents-moved)", m)      # E17: with the IDs of the agents moved (--moved), not --allow-cert-mismatch
        import subprocess
        h = subprocess.run(["bash", os.path.join(SRC, "migrate.sh"), "--help"], stdout=subprocess.PIPE, timeout=60).stdout.decode()
        self.assertIn("--agents-moved", h)


class StockReferenceByVersionE14oldC(_Lab):
    def test_the_reference_says_what_it_was_made_for_and_internal_options_are_the_managers_own(self):
        json.dump({"wazuh-manager": "4.14.0-1", "wazuh-indexer": "4.14.0-1", "wazuh-dashboard": "4.14.0-1"},
                  open(os.path.join(self.lab.v4root, "fake", "packages.json"), "w"))
        io_ = os.path.join(self.lab.v4root, "var", "ossec", "etc", "internal_options.conf")
        open(io_, "a").write("auth.timeout_seconds=1\nauth.timeout_microseconds=0\n")     # 4.14.0's own stock lines
        f, out = self.export()
        into = os.path.join(self.lab.tmp, "open")
        import contextlib, io
        EF = helpers.load(os.path.join(SRC, "export_file.py"), "e14_ef", extra_path=SRC)
        with contextlib.redirect_stdout(io.StringIO()):
            EF.open_file(f, into, None, self.pf)
        src = open(os.path.join(into, "v4", "config", "stock", "SOURCE")).read()
        # B3 (V1-matrix): one reference per 4.14.x, captured on a real all-in-one: 4.14.0 has its own
        self.assertIn("stock reference: stock-4.14.0-ubuntu24, made for this release (4.14.0) and system (ubuntu24)", src)
        self.assertIn("internal_options.conf: this manager's own (Wazuh 4.14.0's", src)
        self.assertEqual(open(os.path.join(into, "v4", "config", "stock", "internal_options.conf")).read(), open(io_).read())
        rc, out = self.import_(f)
        rep = open(os.path.join(self.lab.home(self.lab.v5root), "import", "reports", "settings-report.md")).read()
        row = [l for l in rep.splitlines() if "auth.timeout_seconds" in l]
        # not carried as the site's own; B4 (E16 D6): the Wazuh 4.x defaults are counted once, not listed one by one
        self.assertEqual(row, [])
        self.assertRegex(rep, r"\d+ other setting\(s\) had their Wazuh 4\.x default value, which Wazuh 5\.x does not need: nothing to do")   # E18 A3 words


class ExitCodesMatchTheReadmeE14oldD(_Lab):
    def test_a_part_way_stop_exits_4_and_names_what_is_loaded(self):
        f, _ = self.export()
        rc, out = self.import_(f, ok=False, FAKE_HISTORY_FAIL="1")
        self.assertEqual(rc, 4, out)
        self.assertIn("Loaded from this file: agents, users, settings, your rules, dashboards. Not loaded yet: old alerts, archives.", out)   # B3 words
        self.assertIn("Run the same command again: it goes on from the part that failed", out)


class ArchivesRetentionSaidE14oldE(_Lab):
    def test_archives_4x_never_deleted_are_said_with_how_to_keep_them_longer(self):
        self.lab.set_world(lambda w: w["v4"]["retention"].__setitem__("archives", None))
        f, _ = self.export()
        rc, out = self.import_(f)
        self.assertIn("Archives: 4 archived event(s), kept 365 days (Wazuh 4.x deleted none; Wazuh 5.x deletes them after that: to "
                      "keep them longer, run the same command again with --archives-retention", out)


class OneWordForActivationE14oldG(unittest.TestCase):
    def test_the_review_does_not_promise_an_activation_the_tool_may_ask_about(self):
        t = open(os.path.join(SRC, "ask_terminal.py")).read()
        self.assertNotIn("then activated", t)
        self.assertIn("the tool activates them when every check passes, else it asks you", t)



# ================================================================================================ E14-new
class SummaryCoversEarlierRunsE14newJ(_Lab):
    def test_a_resumed_import_still_lists_every_part(self):
        f, _ = self.export()
        rc, out = self.import_(f, ok=False, FAKE_HISTORY_FAIL="1")
        self.assertEqual(rc, 4, out)
        rc, out = self.import_(f)
        last = out.split("Opening the export file")[-1]
        for line in ("Agents: 3 agents with their IDs and keys", "Users: Server API users and roles", "Settings: the manager configuration",
                     "Your rules: converted", "Dashboards: 2 dashboard(s)", "Old alerts: 5 alert(s)", "Archives: 4 archived event(s)"):
            self.assertIn(line, last)


class TimeLeftAndNoLongSilenceE14newKL(unittest.TestCase):
    def test_the_load_line_says_the_time_left_and_the_wait_shows_it(self):
        C = helpers.load(os.path.join(SRC, "console.py"), "e14_console", extra_path=SRC)
        said = []
        scr = type("S", (), {"say": lambda self, t, *a, **k: said.append(t), "last": 0})()
        p = C.Progress(scr)
        p.start(40, "load", "alerts.load")
        p.t0 -= 100
        for _ in range(4):
            p.item()
        self.assertRegex(said[-1], r"^   Loading your old alerts: 10 %, about \d+ min( \d+ s)? left$")
        w = C.Waits(scr, C.Words(), p)
        w.started("alerts: load")
        w.tick()
        self.assertRegex(said[-1], r"^   Loading your old alerts: 10 %, about ")
        self.assertLessEqual(C.Waits.WAIT + 5, 60)


class KeptCopiesNamedE14newM(_Lab):
    def test_the_copies_the_import_kept_are_named_and_root_only(self):
        f, _ = self.export()
        rc, out = self.import_(f)
        self.assertIn("Kept to go back, root only: /var/wazuh-manager/api/configuration/security/rbac.db.pre-migration", out)
        self.assertEqual(os.stat(os.path.join(self.lab.v5root, "var/wazuh-manager/api/configuration/security/rbac.db.pre-migration")).st_mode & 0o777, 0o600)


class PlainUpgradeWordsE14newI(unittest.TestCase):
    def test_no_address_or_http_code_in_the_reason_on_screen(self):
        t = open(os.path.join(SRC, "fleet-upgrade.py")).read()
        self.assertIn('e["skip"] = f"could not download the Wazuh {target} agent package for {platform}/{arch}"', t)


if __name__ == "__main__":
    unittest.main()
