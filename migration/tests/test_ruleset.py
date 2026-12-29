"""The user's rules: the ruleset tool's run at import, the review and activation questions, the wait for the rules' sync
before the agents, the stock lists and examples, and the ruleset report."""
from unittest import mock
import fakehost
import glob
import gzip
import helpers
import io
import json
import contextlib
import os
import pty
import re
import shutil
import subprocess
import sys
import tempfile
import cases
import time
import unittest
import unittest.mock

from cases import (_Ruleset, RMIG, STOCK_2, _ScreensLab, _Lab, answer_all, CONSOLE, DEFAULT, LAB_REPORT, MH, MH_2, newer_4x, NF_8 as NF, quiet, quiet_2,
    rmig_server, SHORT, SRC, SYNC_LINE, DOCS)


class EveryRulesetFolderIsCarried(_Lab):
    """QA: rules and decoders in extra folders the 4.x <ruleset> declares (<rule_dir>etc/rules-extra</rule_dir>,
    <decoder_dir>etc/decoders-extra</decoder_dir>) were not exported and never named: the export copied etc/rules,
    etc/decoders and etc/lists only. Every folder, list and include the 4.x <ruleset> declares under /var/ossec/etc is
    carried at the same place (where the ruleset tool reads it), and what cannot be carried is in the To do list."""

    def test_the_extra_folders_are_in_the_file_and_the_rest_is_said(self):
        o = os.path.join(self.lab.v4root, "var", "ossec")
        conf = os.path.join(o, "etc", "ossec.conf")
        text = open(conf).read()
        extra = ("    <decoder_dir>etc/decoders-extra</decoder_dir>\n    <rule_dir>etc/rules-extra</rule_dir>\n"
                 "    <rule_include>etc/one-rule/r.xml</rule_include>\n    <list>etc/lists-extra/bad-hosts</list>\n"
                 "    <rule_dir>/opt/rules-elsewhere</rule_dir>\n    <decoder_dir>etc/decoders-gone</decoder_dir>\n")
        with open(conf, "w") as f:
            f.write(text.replace("    <!-- User-defined ruleset -->\n", "    <!-- User-defined ruleset -->\n" + extra, 1))
        files = {"etc/decoders-extra/d.xml": "<decoder name=\"x\"><prematch>x</prematch></decoder>\n",
                 "etc/rules-extra/r1.xml": "<group name=\"x,\"><rule id=\"100601\" level=\"5\"><decoded_as>x</decoded_as><description>x</description></rule></group>\n",
                 "etc/rules-extra/r2.xml": "<group name=\"x,\"><rule id=\"100602\" level=\"5\"><if_sid>100601</if_sid><description>y</description></rule></group>\n",
                 "etc/one-rule/r.xml": "<group name=\"z,\"></group>\n", "etc/lists-extra/bad-hosts": "a:b\n",
                 "etc/lists-extra/bad-hosts.cdb": "cdb\n"}
        for rel, body in files.items():
            os.makedirs(os.path.dirname(os.path.join(o, rel)), exist_ok=True)
            with open(os.path.join(o, rel), "w") as f:
                f.write(body)
        f, out = self.export("--only", "ruleset")
        self.assertIn("PART Your rules: done (", out)
        into = os.path.join(self.lab.tmp, "open")
        EF = helpers.load(os.path.join(SRC, "export_file.py"), "b20_ef", extra_path=SRC)
        with contextlib.redirect_stdout(io.StringIO()):
            EF.open_file(f, into, None, self.pf)
        for rel in files:
            self.assertTrue(os.path.isfile(os.path.join(into, "ruleset-src", rel)), rel)
        sums = open(os.path.join(into, "ruleset-src", "custom-content.sha256")).read()
        self.assertIn("etc/rules-extra/r1.xml", sums)
        for line in ("The rule_dir /opt/rules-elsewhere in the 4.x <ruleset> is outside /var/ossec/etc, so it was not copied",
                     "The decoder_dir etc/decoders-gone in the 4.x <ruleset> does not exist on Wazuh 4.x"):
            self.assertIn(line, out)
        self.assertIn("To do:", out)


class RulesKeptOffByTheToolAreNotAsYouChose(unittest.TestCase):
    """E31-ansible: ruleset-report.md said "not switched on, as you chose" when nobody was asked (the default run takes
    the tool's recommended answer); report.md said "as the tool recommends". Both say who decided now."""

    def report(self, decided_by):
        t = tempfile.mkdtemp(prefix="b20-rules-")
        self.addCleanup(shutil.rmtree, t, True)
        with open(os.path.join(t, "report.md"), "w") as f:
            f.write("## Review before activate\n\n| Kind | Rules |\n| --- | --- |\n| migrate | 5 |\n")
        dec = os.path.join(t, "decisions.json")
        e = {"id": "activate", "action": "test"}
        if decided_by:
            e["decided_by"] = decided_by
        with open(dec, "w") as f:
            json.dump({"ruleset-activate": [e]}, f)
        mh = helpers.load(os.path.join(SRC, "mig_helper.py"), "b20_mh_rules", extra_path=SRC)
        with contextlib.redirect_stdout(io.StringIO()):
            p = mh.person_report(t, dec, "off")
        return open(p).read()

    def test_the_tools_answer_is_said_as_the_tools(self):
        r = self.report("tool-recommended")
        self.assertIn("not switched on, as the tool recommends", r)
        self.assertNotIn("as you chose", r)

    def test_a_persons_answer_stays_as_they_chose(self):
        """guard"""
        self.assertIn("not switched on, as you chose", self.report(None))


class StockListNotCounted(_Lab):
    def test_the_4x_package_lists_are_carried_but_not_counted(self):
        o = os.path.join(self.lab.v4root, "var", "ossec", "etc", "lists")
        fakehost.write(os.path.join(o, "audit-keys"), "a:b\n")
        fakehost.write(os.path.join(o, "amazon", "aws-sources"), "a:b\n")
        f, out = self.export()
        self.assertIn("Your rules: 3 file(s) of your own rules, decoders and lists", out)


class OneWordForActivation(unittest.TestCase):
    def test_the_review_does_not_promise_an_activation_the_tool_may_ask_about(self):
        t = open(os.path.join(SRC, "ask_terminal.py")).read()
        self.assertNotIn("then activated", t)
        self.assertIn("the tool activates them when every check passes, else it asks you", t)


class TheRulesetReportNamesTheRulesTheCheckDidNotReproduce(unittest.TestCase):
    """RC 3 user test: verification left the rules off and To do later said to read reports/ruleset-report.md, but only
    work/ruleset-migration/verification.md named the rule (100100), its samples (10 of 20) and the reason. The plain
    report names each rule the check did not reproduce, with its samples and the reason."""
    VER = {"version": 1, "summary": {"REPRODUCED": 1, "NOT_REPRODUCED": 1, "NOT_SILENCED": 1}, "rules": [
        {"rule_id_4x": "100100", "result": "NOT_REPRODUCED", "samples": 20, "matched": 10,
         "not_met": ["data.srcuser: expected 'admin', the event has 'root'"]},
        {"rule_id_4x": "100101", "result": "REPRODUCED", "samples": 5, "matched": 5, "not_met": []},
        {"rule_id_4x": "100110", "result": "NOT_SILENCED", "samples": 3, "matched": 0,
         "not_met": ["rule(s) 100111 still fire on the silencer's samples"]},
        {"rule_id_4x": "100120", "result": "NO_SAMPLE", "samples": 0, "matched": 0, "not_met": ["no 4.14 alert"]}]}

    def report(self, ver):
        mh = helpers.load(os.path.join(SRC, "mig_helper.py"), "b43_mig_helper_ver", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="b43-ver-")
        self.addCleanup(shutil.rmtree, d, True)
        open(os.path.join(d, "report.md"), "w").write(LAB_REPORT.replace("{D}", d))
        if ver is not None:
            json.dump(ver, open(os.path.join(d, "verification.json"), "w"))
        with mock.patch.object(mh, "ruleset_kinds", lambda w: {"covered": {}}):
            return open(mh.person_report(d, None, "off")).read()

    def test_each_rule_with_its_samples_and_reason(self):
        t = self.report(self.VER)
        self.assertIn("## Rules that did not give the same alerts as on Wazuh 4.x", t)
        self.assertIn("- Rule 100100: 10 of 20 of its old alerts gave its finding on Wazuh 5.0.4. Why not the others: "
                      "data.srcuser: expected 'admin', the event has 'root'.", t)
        self.assertIn("- Rule 100110 (it silences other rules): on Wazuh 5.0.4 the rules it silences still give findings", t)
        self.assertNotIn("Rule 100101", t)            # reproduced
        self.assertNotIn("Rule 100120", t)            # no sample: not a failed check

    def test_nothing_when_every_rule_gave_the_same_alerts(self):
        ok = {"rules": [dict(self.VER["rules"][1])]}
        self.assertNotIn("did not give the same alerts", self.report(ok))
        self.assertNotIn("did not give the same alerts", self.report(None))


class TheRulesetReportIsPlain(unittest.TestCase):
    """The plain report still told the person to edit the decisions file ("set action to migrate",
    "review ... accepted in the decisions file"), listed "Waiting for an answer: 1" after the question was answered, and
    gave a doubled path (".../ruleset-migration//root/.../out/recipes"); words: silencer, stock, MITRE, tuning."""

    def report(self):
        mh = helpers.load(os.path.join(SRC, "mig_helper.py"), "e18_mig_helper_a2", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="e18-a2-")
        self.addCleanup(shutil.rmtree, d, True)
        open(os.path.join(d, "report.md"), "w").write(LAB_REPORT.replace("{D}", d))        # the lab's report names an absolute path
        json.dump({"items": [{"kind": "rule", "ref": "rule:100200", "state": "NOT_APPLICABLE", "codes": [{"code": "RM-R-GROUPING-ONLY"}]}]},
                  open(os.path.join(d, "report.json"), "w"))
        with mock.patch.object(mh, "ruleset_kinds", lambda w: {"covered": {}}):
            return d, open(mh.person_report(d)).read()

    def test_it_never_asks_to_edit_a_file_nor_says_waiting(self):
        d, text = self.report()
        for x in ("decisions", "set \"action\"", "Waiting", "run plan", "silencer", "stock", "MITRE", "tuning", "RM-", "`"):
            self.assertNotIn(x, text)
        self.assertIn("| Your answers | 1 | Your answers in the terminal decide what happens to them. |", text)   # the plain words

    def test_no_path_is_doubled(self):
        d, text = self.report()
        self.assertNotIn("//", text)
        self.assertEqual(text.count(d + "/out/recipes"), 1, text)
        self.assertIn("the ruleset tool's full report: %s" % os.path.join(d, "report.md"), text)


class TheReviewQuestionNamesThePlainReport(unittest.TestCase):
    """The review question named work/ruleset-build/report-for-you.md; the plain
    import/reports/ruleset-report.md was not named."""

    def test_the_review_hint_is_the_report_in_import_reports(self):
        mh = helpers.load(os.path.join(SRC, "mig_helper.py"), "e18_mig_helper_r4", extra_path=SRC)
        t = tempfile.mkdtemp(prefix="e18-r4-")
        self.addCleanup(shutil.rmtree, t, True)
        rwork = os.path.join(t, "import", "work", "ruleset-build")
        os.makedirs(rwork)
        open(os.path.join(rwork, "report.md"), "w").write(LAB_REPORT.replace("{D}", rwork))
        json.dump({"items": []}, open(os.path.join(rwork, "report.json"), "w"))
        flow = os.path.join(t, "import", "decisions.json")
        json.dump({}, open(flow, "w"))
        with mock.patch.object(mh, "ruleset_kinds", lambda w: {"covered": {}, "telemetry": [], "untagged": []}):
            quiet(mh.ruleset_review_show, rwork, flow)
        rep = json.load(open(flow))["ruleset-hints"]["review"]["report"]
        self.assertEqual(rep, os.path.join(t, "import", "reports", "ruleset-report.md"))
        text = open(rep).read()
        self.assertIn(os.path.join(t, "import", "reports", "ruleset-report-full.md"), text)
        self.assertNotIn("decisions", text)


class TheRulesetFolderOthersCanChangeIsNotRun(_ScreensLab):
    """A ruleset tool folder other users could change was copied and the copy run as root (a note in the log said so):
    another user could change it before the copy. The import does not run it: it stops before loading anything, with the
    reason and the way past."""

    def test_the_import_stops_with_the_way_past(self):
        f, _ = self.export()
        os.chmod(self.lab.rmig, os.stat(self.lab.rmig).st_mode | 0o002)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 3, out)
        self.assertIn("The tool runs it as root, and the one at %s can be changed by another user" % self.lab.rmig, out)
        self.assertNotIn("uses a copy of it", out)
        self.assertFalse(os.path.exists(os.path.join(self.lab.home(self.lab.v5root), "inputs", "RMIG_DIR")))


class ARuleTheToolLeftOutIsTheTools(unittest.TestCase):
    """Ruleset-report.md said "Left out, as you chose" for rule 100300, which nobody was asked about; its decisions
    entry had no decided_by."""

    def setUp(self):
        self.AT = helpers.load(os.path.join(SRC, "ask_terminal.py"), "b11_at", extra_path=SRC)
        self.MH = helpers.load(os.path.join(SRC, "mig_helper.py"), "b11_mh", extra_path=SRC)
        self.t = tempfile.mkdtemp(prefix="b11-f1-")
        self.addCleanup(shutil.rmtree, self.t, True)

    def test_the_tool_marks_its_answer(self):
        f = os.path.join(self.t, "decisions.json")
        json.dump({"ruleset": {"stock": {"rule:5716": {"used_by": ["rule:100300"]}}}}, open(f, "w"))
        rc = self.AT.run("sudo ./wazuh-migrate.sh import F", [f], inp=lambda: "\n", out=io.StringIO(), auto=True, can_ask=False)
        self.assertEqual(rc, 0)
        e = json.load(open(f))["ruleset"]["stock"]["rule:5716"]
        self.assertEqual((e.get("leave_out"), e.get("decided_by")), (True, "tool-recommended"))

    def test_the_report_says_the_tool_left_it_out(self):
        d = self.t
        open(os.path.join(d, "report.md"), "w").write(LAB_REPORT.replace("{D}", d))
        json.dump({"items": [{"kind": "rule", "ref": "rule:100300", "state": "DECISION"}]}, open(os.path.join(d, "report.json"), "w"))
        flow = os.path.join(d, "answers.json")
        json.dump({"ruleset": {"stock": {"rule:5716": {"leave_out": True, "used_by": ["rule:100300"], "decided_by": "tool-recommended"}}}},
                  open(flow, "w"))
        from unittest import mock
        with mock.patch.object(self.MH, "ruleset_kinds", lambda w: {"covered": {}}):
            t = open(self.MH.person_report(d, flow)).read()
        self.assertIn("| Left out by the tool (recommended) | 1 | Each builds on a Wazuh 4.x rule or group that Wazuh 5.0.4 does not have: rule "
                      "100300 (on the 4.x rule 5716).", t)
        self.assertNotIn("as you chose", t)


class TheRulesWaitBeforeTheAgents(_ScreensLab):
    """The engine uses the rules switched on only once it synchronized them (about 2 min later): the import
    waits for the manager's line, with one line on the screen, and goes on with a note when it never comes."""

    def test_the_wait_never_hangs_and_the_report_says_the_rules_may_start_late(self):
        f, _ = self.export()
        t0 = time.time()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_NO_SYNC="1", SYNC_WAIT_MAX="3", SYNC_WAIT_STEP="0",
                                   WM_CONSOLE_WAIT_S="1", WM_CONSOLE_SYNC_AFTER="0", **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertLess(time.time() - t0, 200)
        waits = [l for l in out.splitlines() if "Waiting until Wazuh 5.0.4 uses your rules" in l]
        self.assertEqual(len(waits), 1, out)
        # the wait has its one line, never a "Still ..." one (another step, slow on a loaded machine, may say Still)
        self.assertNotRegex(out, r"(?m)^ *Still waiting until Wazuh 5\.0\.\d+ uses your rules")
        self.assertNotIn("start a few minutes late", out)              # not on the short screen: the report says it
        rep = open(self.home5("report.md")).read()
        self.assertIn("Your rules may start a few minutes late", rep)
        self.assertLess(out.index("Your rules"), out.index("  Agents"))   # the agents' line after the rules'

    def test_the_wait_ends_when_the_manager_says_it_uses_the_rules(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, SYNC_WAIT_MAX="600", **DEFAULT)
        self.assertEqual(rc, 0, out)
        log = open(os.path.join(self.home5("results"), "ruleset.sync.log")).read()
        self.assertIn("the manager uses your rules", log)
        self.assertNotIn("Your rules may start a few minutes late", open(self.home5("report.md")).read())

    def test_without_the_agents_no_wait(self):        # guard: only an import that lets agents in waits
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, "--only", "ruleset", FAKE_NO_SYNC="1", SYNC_WAIT_MAX="30",
                                   **DEFAULT)
        self.assertEqual(rc, 0, out)
        self.assertFalse(os.path.exists(os.path.join(self.home5("results"), "ruleset.sync.log")))


class TheSyncLineIsReadThroughARotation(unittest.TestCase):
    """The manager log rotates (daily or by size): the line written just before a rotation is in the rotated copy."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="b12-log-")
        self.log = os.path.join(self.d, "wazuh-manager.log")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.d, ignore_errors=True)

    def stamp(self, t):
        return time.strftime("%Y/%m/%d %H:%M:%S", time.localtime(t))

    def test_unit_a_line_before_the_switch_does_not_count(self):
        now = int(time.time())
        open(self.log, "w").write(SYNC_LINE % self.stamp(now - 120))
        self.assertIsNone(MH.rules_synced(self.log, now))
        open(self.log, "a").write(SYNC_LINE % self.stamp(now + 3))
        self.assertEqual(MH.rules_synced(self.log, now), self.stamp(now + 3))

    def test_unit_the_line_in_a_rotated_copy(self):
        now = int(time.time())
        rot = os.path.join(self.d, "wazuh-manager", "2026", "Nov")
        os.makedirs(rot)
        with gzip.open(os.path.join(rot, "wazuh-manager-30.log.gz"), "wt") as g:
            g.write("2026/11/30 00:00:01 wazuh-manager-remoted: INFO: something\n" + SYNC_LINE % self.stamp(now + 1))
        open(self.log, "w").write("")                       # the new log, empty since the rotation
        self.assertEqual(MH.rules_synced(self.log, now), self.stamp(now + 1))
        rc = subprocess.run([sys.executable, os.path.join(SRC, "mig_helper.py"), "sync-seen", self.log, str(now)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(rc.returncode, 0, rc.stdout)


class TheSyncWaitIsOneLine(unittest.TestCase):
    """The console: one wait line (in place in a terminal, cleared at the wait's end), no "Still ..." lines meanwhile."""

    def run_console(self, tty):
        d = tempfile.mkdtemp(prefix="b12-console-")
        log = os.path.join(d, "run.log")
        e = dict(os.environ, WM_CONSOLE_WAIT_S="1", WM_CONSOLE_SYNC_AFTER="1")
        if tty:
            m, s = pty.openpty()
            p = subprocess.Popen([sys.executable, CONSOLE, log, "--short"], stdin=subprocess.PIPE, stdout=s, env=e)
            os.close(s)
        else:
            p = subprocess.Popen([sys.executable, CONSOLE, log, "--short"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=e)
        for l in ("[t]   step  ruleset: wait until the manager uses your rules",
                  "ruleset sync: waiting up to 240 s until the manager uses your rules (switched on at 04:02:22 UTC)"):
            p.stdin.write((l + "\n").encode()); p.stdin.flush()
        time.sleep(4.5)
        p.stdin.write(b"[t]   done  ruleset: wait until the manager uses your rules (4 s)\n"); p.stdin.flush()
        p.stdin.write(b"PART Agents: done (3)\n"); p.stdin.close()
        raw = b""
        if tty:
            import select
            while True:
                r, _, _ = select.select([m], [], [], 5)
                if not r:
                    break
                try:
                    c = os.read(m, 65536)
                except OSError:
                    break
                if not c:
                    break
                raw += c
            p.wait()
        else:
            raw = p.stdout.read(); p.wait()
        return raw.decode(errors="replace"), open(log).read()

    def test_in_a_terminal_one_line_in_place_then_cleared(self):
        raw, log = self.run_console(True)
        self.assertNotIn("Still", raw)
        self.assertIn("Waiting until Wazuh 5.0.4 uses your rules, before your agents come in (at most 4 min)", raw)
        seen = [l.split("\r")[-1].replace("\x1b[K", "") for l in raw.replace("\r\n", "\n").split("\n")]
        self.assertEqual([l for l in seen if l.strip()], ["  Agents        done (3)"], raw)
        self.assertIn("Waiting until Wazuh 5.0.4 uses your rules", log)

    def test_without_a_terminal_one_line(self):
        raw, _ = self.run_console(False)
        self.assertNotIn("Still", raw)
        self.assertEqual(raw.count("Waiting until Wazuh 5.0.4 uses your rules"), 1, raw)


class SecondImportKeepsTheRulesActive(_Lab):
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


class PackageExamplesAndStockLists(_Lab):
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
        f, out = self.export()      # The long output (the short screen leaves these words to the report)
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
        # "Wazuh 5.0" alone was the old wording; the target is now named Wazuh 5.0.4
        for gone in (r"Not needed on Wazuh 5\.0(?!\.\d)", r"which Wazuh 5\.0 does not have", r"how 5\.0 works", r'"it is called %s"'):
            self.assertNotRegex(text, gone)


class Question2SaysWhatTheRulesDo(unittest.TestCase):
    """Question 2 said "(events of authentication failed, sshd, syslog)" and never what the person's rule
    100300 does."""

    def test_both_rules_in_their_own_words(self):
        mh = helpers.load(os.path.join(SRC, "mig_helper.py"), "e17_mig_helper", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="e17-q2-")
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "ruleset", "rules"))
        os.makedirs(os.path.join(d, "etc", "rules"))
        open(os.path.join(d, "ruleset", "rules", "0095-sshd_rules.xml"), "w").write(
            '<group name="syslog,sshd,">\n  <rule id="5716" level="5">\n    <if_sid>5700</if_sid>\n    <match>Failed password</match>\n'
            '    <description>sshd: authentication failed.</description>\n    <group>authentication_failed,</group>\n  </rule>\n</group>\n')
        open(os.path.join(d, "etc", "rules", "local_rules.xml"), "w").write(
            '<group name="local,">\n  <rule id="100300" level="10">\n    <if_sid>5716</if_sid>\n    <srcip>10.0.0.0/8</srcip>\n'
            '    <description>ACME: failed SSH login from the office network.</description>\n  </rule>\n</group>\n')
        flow = os.path.join(d, "decisions.json")
        json.dump({"ruleset": {"stock": {"rule:5716": {"used_by": ["rule:100300"]}}}}, open(flow, "w"))
        quiet(mh.ruleset_hints, flow, d, os.path.join(d, "no-rmig"))
        h = json.load(open(flow))["ruleset-hints"]["stock/rule:5716"]
        A = helpers.load(os.path.join(SRC, "ask_terminal.py"), "e17_ask", extra_path=SRC)
        q = A.stock_q({}, "rule:5716", {"used_by": ["rule:100300"]}, h, "")
        text = "\n".join("%s: %s" % f for f in q.facts)
        self.assertIn('100300 ("ACME: failed SSH login from the office network") adds to the Wazuh 4.x rule 5716 '
                      '("sshd: authentication failed")', text)
        self.assertNotIn("syslog", text)


class TheRulesetReportReadsPlainly(unittest.TestCase):
    """The report the review question points to said "`activate` stops (`RM-P-REVIEW-PENDING`) until
    decisions.json has ...", "rmig"."""

    def test_the_review_points_to_a_report_in_plain_words(self):
        mh = helpers.load(os.path.join(SRC, "mig_helper.py"), "e17_mig_helper_c8", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="e17-c8-")
        self.addCleanup(shutil.rmtree, d, True)
        open(os.path.join(d, "report.md"), "w").write(
            "# Ruleset migration report\n\nSource: `etc`. Tool: rmig 0.1.0.\n\n## Review before activate (mandatory)\n\n"
            "Most detection of the usual sources is already in the 5.0 stock content. The review is mandatory: `activate` stops "
            "(`RM-P-REVIEW-PENDING`) until decisions.json has `\"review\": \"accepted\"`\n\n| Custom rules | Count | Recommendation |\n"
            "|---|---:|---|\n| Migrate | 5 | Built in out/ (a silencer as part of the rule it silences). Apply, verify, then activate. |\n"
            "| Needs your decision | 1 | Answer the entries of decisions.json, then run plan again. |\n\n## Summary\n\n| `AUTO` | 15 |\n")
        json.dump({"items": []}, open(os.path.join(d, "report.json"), "w"))
        with mock.patch.object(mh, "ruleset_kinds", lambda w: {"covered": {}}):
            s = mh.review_summary(d)
        text = open(s["report"]).read()
        for x in ("RM-P-REVIEW-PENDING", "decisions.json", "rmig", "`"):
            self.assertNotIn(x, text)
        self.assertNotRegex(text, r"(?<![\d.])5\.0(?!\.\d)")      # the ruleset tool's "5.0": the report says Wazuh 5.0.4
        self.assertIn("| Migrated | 5 |", text)
        self.assertIn("the ruleset tool's full report: %s" % os.path.join(d, "report.md"), text)


class TheRulesetReportNamesTheRules(unittest.TestCase):
    """The plain report did not name the rules (100203 to set up by hand, 100300 left out), and "Your
    answers: 1 ... the import asks you about these" stayed after the question was answered."""

    def report(self, answered):
        d = tempfile.mkdtemp(prefix="e19-a5-")
        self.addCleanup(shutil.rmtree, d, True)
        open(os.path.join(d, "report.md"), "w").write(LAB_REPORT.replace("{D}", d))
        json.dump({"items": [{"kind": "rule", "ref": "rule:100300", "state": "DECISION"},
                             {"kind": "rule", "ref": "rule:100203", "state": "RECIPE"},
                             {"kind": "rule", "ref": "rule:100200", "state": "NOT_APPLICABLE", "codes": [{"code": "RM-R-GROUPING-ONLY"}]}]},
                  open(os.path.join(d, "report.json"), "w"))
        flow = os.path.join(d, "answers.json")
        json.dump({"ruleset": {"stock": {"rule:5716": {"leave_out": answered, "used_by": ["rule:100300"]}}}}, open(flow, "w"))
        with mock.patch.object(MH_2, "ruleset_kinds", lambda w: {"covered": {}}):
            return open(MH_2.person_report(d, flow)).read()

    def test_the_rules_are_named_and_an_answer_is_said_as_given(self):
        t = self.report(True)
        self.assertIn("rule 100203", t)
        self.assertIn("| Left out, as you chose | 1 | Each builds on a Wazuh 4.x rule or group that Wazuh 5.0.4 does not have: rule 100300 "
                      "(on the 4.x rule 5716).", t)
        self.assertNotIn("asks you about these", t)
        for x in ("decisions", "stock", "Waiting", "`"):
            self.assertNotIn(x, t)

    def test_before_the_answer_it_names_the_rule_it_asks_about(self):
        t = self.report(False)
        self.assertIn("| Your answers | 1 | Your answers in the terminal decide these: rule 100300. |", t)   # the plain words


class TheToDoNamesTheRulesToSetUpByHand(_ScreensLab):
    """QA (E32): "To do later" said "2 of your rules cannot be written as Wazuh 5.0.4 rules" without saying which; only
    the ruleset report named them (100203, 100603). The To do line names them now."""

    def test_the_import_names_the_rule_on_screen_and_in_the_report(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_RMIG_RECIPE="1", NX_PROMPT="", NX_QUIET="1")
        self.assertEqual(rc, 0, out)
        line = ("1 of your rules cannot be written as Wazuh 5.0.4 rules (rule 100203): set it up by hand with the written "
                "steps in %s." % self.home5("reports", "recipes"))
        self.assertIn(line, open(self.home5("report.md")).read())
        self.assertRegex(out, r"(?m)^  \d\. Set up 1 rule by hand\. The report has the steps \(report\.md, item \d\)$")   # J1: short

    def test_a_decoder_set_up_by_hand_says_its_events_are_not_stored(self):
        """QA: the events of a source whose decoder became written steps were stored nowhere on Wazuh 5.0.4, and the To do
        line said only "set them up by hand"."""
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_RMIG_RECIPE="decoder", NX_PROMPT="", NX_QUIET="1")
        self.assertEqual(rc, 0, out)
        line = ("2 of your rules cannot be written as Wazuh 5.0.4 rules (rule 100203, decoder migtest): set them up by hand with "
                "the written steps in %s. Wazuh 5.0.4 does not store the events of the source your decoder migtest read until "
                "it is set up again." % self.home5("reports", "recipes"))
        self.assertIn(line, open(self.home5("report.md")).read())
        self.assertRegex(out, r"(?m)^  \d\. Set up 1 rule and 1 decoder by hand; the decoder's events are lost until then "
                              r"\(report\.md, item \d\)$")                                  # J1: the short screen
        R = helpers.load(os.path.join(SRC, "report.py"), "b25_report_recipes", extra_path=SRC)
        self.assertEqual(R.decoders_unread(["rule 1", "decoder a", "decoder b"]),
                         " Wazuh 5.0.4 does not store the events of the sources your decoders a, b read until they are set up again.")
        self.assertEqual(R.decoders_unread(["rule 1"]), "")

    def test_two_rules_are_named_and_none_named_says_nothing_more(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "b21_report_recipes", extra_path=SRC)
        self.assertEqual(R.named_items(["rule 100203", "rule 100603"]), " (rules 100203, 100603)")
        self.assertEqual(R.named_items(["rule 100203"]), " (rule 100203)")
        self.assertEqual(R.named_items(["decoder acme", "rule 1"]), " (decoder acme, rule 1)")
        self.assertEqual(R.named_items(None), "")
        MH_ = helpers.load(os.path.join(SRC, "mig_helper.py"), "b21_mh_recipes", extra_path=SRC)
        w = tempfile.mkdtemp(prefix="b21-recipes-")
        self.addCleanup(shutil.rmtree, w, True)
        with open(os.path.join(w, "report.json"), "w") as h:
            json.dump({"items": [{"kind": "rule", "ref": "rule:100203", "state": "RECIPE"},
                                 {"kind": "rule", "ref": "rule:100603", "state": "RECIPE"},
                                 {"kind": "rule", "ref": "rule:100601", "state": "MIGRATE"}]}, h)
        self.assertEqual(MH_.review_summary(w)["recipe_items"], ["rule 100203", "rule 100603"])


class OneRecipesFolder(_Lab):
    """The review question named work/ruleset-build/out/recipes, the report
    work/ruleset-migration/out/recipes."""

    def test_the_question_and_the_report_name_one_folder(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_RMIG_RECIPE="1")
        self.assertEqual(rc, 3, out)
        home = os.path.join(self.lab.home(self.lab.v5root), "import")
        want = os.path.join(home, "reports", "recipes")
        d = json.load(open(os.path.join(home, "decisions.json")))
        self.assertEqual(d["ruleset-hints"]["review"]["recipes"], want)
        self.assertTrue(os.path.isfile(os.path.join(want, "rule-100203.md")))
        answer_all(self.lab)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_RMIG_RECIPE="1", FAKE_RMIG_REPRODUCED="1", FAKE_RMIG_NO_SAMPLE="1")
        self.assertEqual(rc, 3, out)
        t = open(os.path.join(home, "reports", "ruleset-report.md")).read()
        self.assertIn("the written steps for each one are in %s." % want, t)
        self.assertNotIn("/work/ruleset-", t)
        self.assertTrue(os.path.isfile(os.path.join(want, "rule-100203.md")))


class SwitchedOnIfYouSayYes(_Lab):
    """At the activation question the report's Migrated row already said the import "switches them on"."""

    def report(self, home):
        return open(os.path.join(home, "reports", "ruleset-report.md")).read()

    def at_the_question(self):
        f, _ = self.export()
        self.lab.import_(f, "--passphrase-file", self.pf)
        answer_all(self.lab)
        env = dict(FAKE_RMIG_REPRODUCED="1", FAKE_RMIG_NO_SAMPLE="1")
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **env)
        self.assertEqual(rc, 3, out)
        return f, env, os.path.join(self.lab.home(self.lab.v5root), "import")

    def answer(self, home, action):
        dec = os.path.join(home, "decisions.json")
        d = json.load(open(dec))
        for e in d["ruleset-activate"]:
            e["action"] = action
        json.dump(d, open(dec, "w"))

    def test_until_the_answer_then_the_result(self):
        f, env, home = self.at_the_question()
        t = self.report(home)
        self.assertIn("switched on if you say yes", t)
        self.assertNotIn("switches them on", t)
        self.answer(home, "test")
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **env)
        self.assertEqual(rc, 0, out)
        t = self.report(home)
        self.assertIn("not switched on, as you chose", t)
        self.assertNotIn("if you say yes", t)

    def test_switched_on_after_yes(self):
        f, env, home = self.at_the_question()
        self.answer(home, "activate")
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **env)
        self.assertEqual(rc, 0, out)
        t = self.report(home)
        self.assertIn("checked against your old alerts and switched on.", t)
        self.assertNotIn("if you say yes", t)


class TheReviewTimeReport(_Lab):
    def test_the_report_the_review_question_names(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 3, out)
        t = open(os.path.join(self.lab.home(self.lab.v5root), "import", "reports", "ruleset-report.md")).read()
        self.assertIn("then switches them on if every check passes, or asks you first.", t)
        self.assertNotIn("switches them on.", t)


class VersionNamesTheEmbeddedRulesetTool(unittest.TestCase):
    """--version said "the run asks for RMIG_DIR", an environment variable the person never sets; it names the ruleset
    tool the file carries."""

    def test_version(self):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        out = os.path.join(t, "wazuh-migrate.sh")
        p = subprocess.run(["bash", os.path.join(SRC, "build-wazuh-migrate.sh"), "--out", out], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(p.returncode, 0, p.stdout.decode())
        v = subprocess.run(["bash", out, "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.decode()
        self.assertRegex(v, r"ruleset tool .* at commit \S+ \(.*\): embedded")
        self.assertNotIn("RMIG_DIR", v)
        self.assertNotIn("IDENTITY_TOOL", v)


class TheInputQuestionNamesNoVariable(unittest.TestCase):
    """The question for a missing input said "(or set RMIG_DIR in the environment)": the decisions file is the answer."""

    def test_input_question(self):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        dec = os.path.join(t, "decisions.json")
        rc, _ = quiet_2(NF.cmd_inputs, dec, "RMIG_DIR=" + os.path.join(t, "nowhere"))
        self.assertEqual(rc, 3)
        e = NF.flow_entry(NF.load(dec), "inputs", "RMIG_DIR")
        self.assertNotIn("RMIG_DIR", e["answer"] + e["question"])


# ------------------------------------------------------------------------------------------------ the one-file build carries the ruleset tool; the guide; the parallel runner
_COMMIT = "0123abcd" * 5


class RulesLeftOffKeepTheirRulesetTool(unittest.TestCase):
    """With the file's own ruleset tool (removed when the run ends), rules loaded but not switched on are switched on
    later with the tool's own command (import --rules-on; a copy of the ruleset tool was kept for that before); both
    reports name the tool fingerprint and the ruleset tool commit."""

    def test_the_copy_and_the_tools_line(self):
        import fakehost
        if not os.path.isfile(fakehost.IDENTITY):
            self.skipTest("needs the identity tool wazuh-migrate-identity.py: set MIG_TEST_IDENTITY_TOOL")
        lab = fakehost.Lab()
        self.addCleanup(lab.close)
        pf = lab.passfile()
        rc, out = lab.export("--passphrase-file", pf)
        self.assertEqual(rc, 0, out)
        f = lab.export_file(out)
        own = {"RMIG_DIR": "", "WM_RMIG_DIR": lab.rmig, "WM_RMIG_COMMIT": _COMMIT, "FAKE_RMIG_REPRODUCED": "1", "FAKE_RMIG_NO_SAMPLE": "1"}
        rc, out = lab.import_(f, "--passphrase-file", pf, **own)
        answer_all(lab)
        rc, out = lab.import_(f, "--passphrase-file", pf, **own)
        self.assertEqual(rc, 3, out)
        home = lab.home(lab.v5root)
        dec = os.path.join(home, "import", "decisions.json")
        d = json.load(open(dec))
        d["ruleset-activate"][0]["action"] = "test"
        json.dump(d, open(dec, "w"))
        rc, out = lab.import_(f, "--passphrase-file", pf, **own)
        self.assertEqual(rc, 0, out)
        self.assertIn("Your rules: loaded but not active (as you chose)", out)
        # RC3: no copy of the ruleset tool is kept to switch them on by hand: the tool's own command does it
        self.assertFalse(os.path.exists(os.path.join(home, "import", "ruleset-tool")))
        logs = "".join(open(os.path.join(r, x), errors="replace").read() for r, _, fs in os.walk(home) for x in fs if x.endswith(".log"))
        self.assertIn("to switch them on later: sudo %s import --rules-on" % os.path.join(SRC, "migrate.sh"), logs)
        self.assertNotIn("python3 -m rmig activate", logs)
        rep = open(os.path.join(home, "import", "report.md")).read()
        self.assertRegex(rep, r"Tools: wazuh-migrate [0-9a-f]{16}, with the ruleset tool \(version unknown\) at commit %s, not the "
                              r"pinned version\." % _COMMIT)
        exp = [os.path.join(r, x) for r, _, fs in os.walk(lab.home(lab.v4root)) for x in fs if x == "report.md"]
        self.assertTrue(exp)
        self.assertRegex(open(exp[0]).read(), r"Tools: wazuh-migrate [0-9a-f]{16}, with ")


if __name__ == "__main__":
    unittest.main()


class TheReviewIsNotCalledMandatory(unittest.TestCase):
    """Experience Quality: the ruleset report called the review "mandatory" (the ruleset tool's words, "`activate`
    stops until decisions.json has ...") while the import's default run accepts it without asking, as the tool
    recommends. The plain report, the review shown and the full report kept beside them now say how it is accepted."""
    FULL = ("# Ruleset migration report\n\n## Review before activate (mandatory)\n\nMost detection is in stock. The review is "
            "mandatory: `activate` stops (`RM-P-REVIEW-PENDING`) until decisions.json has `\"review\": \"accepted\"`.\n\n"
            "| Custom rules | Count | Recommendation |\n|---|---:|---|\n| Migrate | 2 | Apply, verify, then activate. |\n\n## Summary\n")

    def setUp(self):
        self.mh = helpers.load(os.path.join(SRC, "mig_helper.py"), "b22_mig_helper_review", extra_path=SRC)
        self.d = tempfile.mkdtemp(prefix="b22-review-")
        self.addCleanup(shutil.rmtree, self.d, True)
        open(os.path.join(self.d, "report.md"), "w").write(self.FULL)
        json.dump({"items": []}, open(os.path.join(self.d, "report.json"), "w"))

    def test_the_reports_say_how_the_review_is_accepted(self):
        reports = os.path.join(self.d, "reports")
        with mock.patch.object(self.mh, "ruleset_kinds", lambda w: {"covered": {}}):
            out = self.mh.publish_person_report(self.d, reports)
        plain = open(out).read()
        self.assertIn("It loads them once this review is accepted: the default run accepts it, as the tool recommends; a run "
                      "with --ask asks you first.", plain)
        self.assertNotIn("after you accept", plain)
        full = open(os.path.join(reports, "ruleset-report-full.md")).read()
        self.assertNotIn("mandatory", full)
        self.assertIn("The migrated rules are activated only once this review is accepted: the import's default run accepts it",
                      full)
        self.assertIn("| Migrate | 2 | Apply, verify, then activate. |", full)       # the rest as the ruleset tool wrote it

    def test_the_review_shown_says_it_too(self):
        text = self.mh.review_customer(self.FULL.split("## Summary")[0], self.d)
        self.assertNotIn("mandatory", text)
        self.assertIn("the default run accepts it, as the tool recommends; a run with --ask asks you first", text)


class OneToDoLinePerRuleLeftOut(unittest.TestCase):
    """QA: one custom rule with <if_level> builds on 212 Wazuh 4.x stock rules and gave 212 "To do later" lines (one per
    stock rule), burying the agents' line. One line per custom rule now, the stock rules named in short."""

    def test_one_line_per_rule_and_the_stock_rules_in_short(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "b25_report_rules_left", extra_path=SRC)
        stock = {"rule:%d" % k: {"leave_out": True, "used_by": ["rule:100514"]} for k in range(5701, 5913)}
        stock["rule:5716"] = {"leave_out": True, "used_by": ["rule:100300", "rule:100301", "rule:100514"]}
        stock["rule:5402"] = {"leave_out": False, "integration": "x", "used_by": ["rule:100600"]}
        stock["decoder:sshd"] = {"leave_out": True, "used_by": ["rule:100700"]}
        lines = R.rules_left({"ruleset": {"stock": stock}})
        self.assertEqual(lines, [
            "Rule 100300, rule 100301 were not migrated: they build on the Wazuh 4.x rule 5716, which Wazuh 5.0.4 does not have. "
            "Set them up again in Wazuh 5.0.4 if you need them.",
            "Rule 100514 was not migrated: it builds on 212 Wazuh 4.x stock rules (rule 5701, rule 5702, rule 5703 and 209 more), "
            "which Wazuh 5.0.4 does not have. Set it up again in Wazuh 5.0.4 if you need it.",
            "Rule 100700 was not migrated: it builds on the Wazuh 4.x decoder sshd, which Wazuh 5.0.4 does not have. Set it up "
            "again in Wazuh 5.0.4 if you need it."])


class WhatTheRulesDoDifferentlyIsSaid(_ScreensLab):
    """Experience: two rules could give a finding for one event (12 events, 20 findings) while the import said "2
    rule(s) gave the same alerts as on 4.x"; a decoder's own fields were not kept. Only the ruleset tool's full report
    said either. Now the check counts a rule whose events also gave another
    rule's finding apart, and the plain report and To do later say both, with what to do; a field mapped in the decisions
    file afterwards is converted and loaded by the next run of the same file. The conversion is the ruleset tool's."""
    FAKE = {"FAKE_RMIG_SHADOW": "1", "FAKE_RMIG_NOTSTORED": "1", "NX_PROMPT": "", "NX_QUIET": "1"}

    def test_the_words_the_report_and_the_todo(self):
        os.makedirs(os.path.join(self.lab.rmig, "rmig", "data"), exist_ok=True)
        with open(os.path.join(self.lab.rmig, "rmig", "data", "wcs-fields.csv"), "w") as h:
            h.write("ECS_Version,Indexed,Field_Set,Field,Type\n9,true,event,event.action,keyword\n")
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **self.FAKE)
        self.assertEqual(rc, 0, out)
        rep = open(self.home5("report.md")).read()
        self.assertNotIn("2 rule(s) gave the same alerts as on 4.x", rep)
        self.assertIn("1 rule(s) gave the same alerts as on 4.x, 1 gave them plus a finding of another of your rules for the "
                      "same events (a related rule the ruleset tool could not leave out: see the ruleset report), 0 did not", rep)
        self.assertRegex(out, r"(?m)^  Your rules +done \(2, switched on\)$")
        self.assertIn("Some events give a finding of two of your rules where Wazuh 4.14 gave one alert (report.md, item ", out)
        self.assertIn("Some fields of your decoders are not kept on Wazuh 5.0 (report.md, item ", out)   # J1: short lines
        self.assertIn("Some events give a finding of two of your rules where Wazuh 4.x gave one alert: the events of rule 100101 "
                      "also give a finding of rule 100100. Each migrated rule leaves out the events of its child rules and of "
                      "the rules Wazuh 4.x tried before it", rep)
        self.assertNotIn("for every rule that matches", rep)
        self.assertIn("Some fields of your decoders are not kept on Wazuh 5.0.4 (decoder uxapp: uxaction, uxresult)", rep)
        self.assertIn("finding titles leave them out", rep)
        self.assertNotIn("<field>", out + rep)
        self.assertIn("--only ruleset (migration guide, \"Differences in rule behavior\")", rep)
        plain = open(self.home5("reports", "ruleset-report.md")).read()
        self.assertIn("## Rules that can give a finding together", plain)
        self.assertNotIn("Parent rules give findings", plain)
        self.assertNotIn("<field>", plain)
        self.assertIn("the events of rule 100101 also gave a finding of rule 100100", plain)
        self.assertIn("## Fields of your decoders that are not kept", plain)
        self.assertIn("decoder uxapp: uxaction, uxresult", plain)
        fields = self.home5("reports", "wazuh-5.0.4-fields.csv")
        self.assertIn("event.action", open(fields).read())            # the field names, where the person finds them
        self.assertIn("the field names are in %s" % fields, rep)

    def test_a_field_mapped_afterwards_is_loaded_by_the_next_run(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **self.FAKE)
        self.assertEqual(rc, 0, out)
        dec = self.home5("decisions.json")
        d = json.load(open(dec))
        d["ruleset"]["fields"]["uxaction"].update(action="map", wcs="event.action")
        json.dump(d, open(dec, "w"), indent=1)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, "--only", "ruleset", **self.FAKE)
        self.assertEqual(rc, 0, out)
        logs = os.path.join(self.home5("logs"))
        last = sorted(x for x in os.listdir(logs) if re.fullmatch(r"run-\d+\.log", x))[-1]
        self.assertIn("they are converted and loaded again", open(os.path.join(logs, last)).read())
        self.assertIn("Some fields of your decoders are not kept on Wazuh 5.0.4 (decoder uxapp: uxresult)",
                      open(self.home5("report.md")).read())
        self.assertEqual(json.load(open(os.path.join(self.home5("work", "ruleset-migration"), "decisions.json")))["fields"]["uxaction"]["wcs"],
                         "event.action")
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, "--only", "ruleset", **self.FAKE)
        self.assertEqual(rc, 0, out)
        last = sorted(x for x in os.listdir(logs) if re.fullmatch(r"run-\d+\.log", x))[-1]
        self.assertNotIn("they are converted and loaded again", open(os.path.join(logs, last)).read())   # nothing changed since


class RulesWazuhRefusesAreNeverSaidLoaded(_ScreensLab):
    """Wazuh 5.0.4 refused an integration of the migrated rules (a CDB list over its size limit): the ruleset tool set it
    aside, its rules were gone, and the screen said the rules were loaded. The rules line counts them, and "To do
    later" names the rules, Wazuh 5.0.4's message and what to do."""

    def test_the_refusal_is_said_on_screen_and_in_to_do(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_RMIG_SET_ASIDE="wazuh-local-rules",
                                   FAKE_RMIG_REPRODUCED="1", FAKE_RMIG_NO_SAMPLE="1", NX_PROMPT="", NX_QUIET="0")
        self.assertEqual(rc, 0, out)
        self.assertIn("2 of your 2 rules not migrated: 2 refused by Wazuh 5.0.4 (see To do later)", out)      # RC 3: counted
        rep = open(self.home5("report.md")).read()
        self.assertIn("Wazuh 5.0.4 refused 2 of your rules (100100, 100101), of wazuh-local-rules, so they are not on Wazuh "
                      "5.0.4. Its message: Request body exceeds maximum allowed size of 50000 bytes for type 'kvdb'.", rep)

    def test_nothing_is_said_when_nothing_was_refused(self):
        """guard"""
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_RMIG_REPRODUCED="1", FAKE_RMIG_NO_SAMPLE="1", NX_PROMPT="", NX_QUIET="0")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("which Wazuh 5.0.4 refused", out)
        self.assertNotIn("Wazuh 5.0.4 refused", open(self.home5("report.md")).read())


class TheToolsLineNamesTheRulesetToolVersion(unittest.TestCase):
    """The reports named the ruleset tool by its commit only; they name its version too, and say when the file carries
    one that is not the pinned version."""

    def line(self, **env):
        rp = helpers.load(os.path.join(SRC, "report.py"), "report_tools_line", extra_path=SRC)
        base = {"RMIG_DIR": "", "WM_RMIG_DIR": "/x", "WM_TOOL_FP": "0" * 16, "WM_RMIG_VERSION": "", "WM_RMIG_PIN": "", "WM_RMIG_COMMIT": ""}
        with mock.patch.dict(os.environ, dict(base, **env)):
            return rp.tools_line()

    def test_pinned_and_not(self):
        fp = "0" * 16
        self.assertEqual(self.line(WM_RMIG_COMMIT=_COMMIT, WM_RMIG_VERSION="1.0.0", WM_RMIG_PIN="pinned"),
                         "Tools: wazuh-migrate %s, with the ruleset tool 1.0.0 at commit %s." % (fp, _COMMIT))
        self.assertEqual(self.line(WM_RMIG_COMMIT=_COMMIT, WM_RMIG_VERSION="0.1.0", WM_RMIG_PIN="override"),
                         "Tools: wazuh-migrate %s, with the ruleset tool 0.1.0 at commit %s, not the pinned version." % (fp, _COMMIT))
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        os.makedirs(os.path.join(t, "rmig"))
        open(os.path.join(t, "rmig", "__init__.py"), "w").write('__version__ = "1.0.0"\n')
        self.assertEqual(self.line(RMIG_DIR=t), "Tools: wazuh-migrate %s, with the ruleset tool in %s (version 1.0.0)." % (fp, t))


class RulesBelowTheAlertLevelAreSaid(_ScreensLab):
    """The ruleset tool gives no finding for a rule below log_alert_level, as Wazuh 4.x gave no alert, and its review
    counts them ("Events, tagged"); the import's plain report and its review question counted them nowhere, so those
    rules were missing from what it said was migrated. They are a row of their own, with what it means."""
    FAKE = {"FAKE_RMIG_EVENTS": "2", "FAKE_RMIG_REPRODUCED": "1", "FAKE_RMIG_NO_SAMPLE": "1", "NX_PROMPT": "", "NX_QUIET": "1"}

    def test_the_plain_report_counts_them(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **self.FAKE)
        self.assertEqual(rc, 0, out)
        plain = open(self.home5("reports", "ruleset-report.md")).read()
        self.assertIn("| Events, no finding | 2 | Their level is below the level Wazuh 4.x alerted from (log_alert_level), so "
                      "Wazuh 4.x stored their events without an alert: Wazuh 5.0.4 stores them without a finding too.", plain)
        self.assertNotIn("not marked", plain)            # a row whose count is 0 is not printed

    def test_the_review_question_says_them(self):
        at = helpers.load(os.path.join(SRC, "ask_terminal.py"), "ask_terminal_events", extra_path=SRC)
        q = at.review_q({}, {"review": {"migrate": 2, "telemetry": 3, "untagged": 1, "log_alert_level": 4, "report": "r.md"}}, "")
        self.assertIn(("Events, no finding", "4 custom rule(s) below the level Wazuh 4.x alerted from (log_alert_level 4): "
                       "Wazuh 4.x stored their events without an alert, and so does Wazuh 5.0.4, with no finding"), q.facts)
        q = at.review_q({}, {"review": {"migrate": 2, "report": "r.md"}}, "")
        self.assertFalse([x for x in q.facts if x[0] == "Events, no finding"])          # guard: none, nothing said

    def test_the_summary_reads_the_rows_and_the_level(self):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        open(os.path.join(t, "report.md"), "w").write(
            "## Review before activate (mandatory)\n\n| Custom rules | Count | R |\n|---|---:|---|\n| Migrate | 1 | x |\n"
            "| Events, tagged | 2 | x |\n| Events, untagged | 1 | x |\n| Findings, no tag possible | 1 | x |\n\n"
            "log_alert_level 5 (`<alerts>` of ossec.conf): a rule below it raises no finding, as in 4.x.\n")
        s = MH.review_summary(t)
        self.assertEqual((s.get("migrate"), s.get("telemetry"), s.get("untagged"), s.get("finding_untagged"), s.get("log_alert_level")),
                         (1, 2, 1, 1, 5))


class TheProposedFieldIsSaidAndCanBeAccepted(_ScreensLab):
    """The ruleset tool proposes a Wazuh 5.0.4 field for an unmapped decoder field ("proposed" in the decisions file),
    used only once the person accepts it. The report, To do later, the question and the decisions-file help say the
    proposal and how to accept it; nothing accepts it for the person."""
    FAKE = {"FAKE_RMIG_NOTSTORED": "1", "FAKE_RMIG_PROPOSE": "1", "NX_PROMPT": "", "NX_QUIET": "1"}

    def test_the_report_and_the_todo(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **self.FAKE)
        self.assertEqual(rc, 0, out)
        self.assertIn("The decisions file proposes a field for uxaction (event.action); uxresult (event.outcome): to accept "
                      "one, set \"wcs\" to the proposed field.", open(self.home5("report.md")).read())
        plain = open(self.home5("reports", "ruleset-report.md")).read()
        self.assertIn("For some of them the decisions file proposes a Wazuh 5.0.4 field (\"proposed\"): uxaction: event.action; "
                      "uxresult: event.outcome. A proposal is not used until you accept it.", plain)
        d = json.load(open(self.home5("decisions.json")))
        self.assertIsNone(d["ruleset"]["fields"]["uxaction"]["action"])        # never accepted for the person
        self.assertEqual(d["ruleset"]["fields"]["uxaction"]["proposed"], "event.action")

    def test_the_question_and_the_help(self):
        at = helpers.load(os.path.join(SRC, "ask_terminal.py"), "ask_terminal_prop", extra_path=SRC)
        e = {"action": None, "wcs": None, "used_by": ["rule:100201"], "proposed": "event.outcome", "proposed_note": "success, failure, unknown"}
        q = at.field_q(e, "uxresult", "")
        self.assertIn(("Proposed", "event.outcome, which takes only success, failure, unknown (a guess from the field's name: "
                       "check that its values fit)"), q.facts)
        labels = [c["label"] for c in q.choices]
        self.assertTrue(labels[q.default - 1].startswith("drop it"))          # the recommended answer is unchanged
        q.choices[labels.index("keep its value in the proposed field, event.outcome")]["apply"]([])
        self.assertEqual((e["action"], e["wcs"]), ("map", "event.outcome"))
        self.assertEqual(len(at.field_q({"action": None, "used_by": []}, "uxresult", "").choices), 2)   # guard: no proposal
        q = [x for x in NF.open_questions({"ruleset": {"fields": {"uxresult": {"action": None, "used_by": ["rule:100201"],
                                                                              "proposed": "event.outcome"}}}}) if x[1] == "fields/uxresult"]
        self.assertIn('to accept the proposed field, "action": "map" and "wcs": "event.outcome"', q[0][3])


class AnUntaggableFindingIsAskedInItsOwnWords(unittest.TestCase):
    """With RMIG_FINDINGS=mitre the ruleset tool keeps a rule without a technique as a finding when its events cannot
    be tagged (decisions "findings", why "no tag possible ..."); the question said it "looks like a security finding" and
    that telemetry tags its events, neither true for it."""

    def test_the_words(self):
        at = helpers.load(os.path.join(SRC, "ask_terminal.py"), "ask_terminal_notag", extra_path=SRC)
        q = at.finding_q({"action": None, "why": "no tag possible: a list lookup"}, "100300", "")
        self.assertEqual(q.title, "a custom rule with no MITRE technique whose events cannot be marked")
        self.assertIn("keep only its events, without a finding and without the rule's tag", [c["label"] for c in q.choices])
        q = at.finding_q({"action": None, "why": "level 12"}, "100301", "")       # guard: the security-finding question
        self.assertEqual(q.title, "a custom rule with no MITRE technique that looks like a security finding")


def _rmig_version(d):
    m = re.search(r'__version__\s*=\s*"(\d+)\.(\d+)', open(os.path.join(d, "rmig", "__init__.py")).read()) if d else None
    return tuple(int(x) for x in m.groups()) if m else (0, 0)


@unittest.skipUnless(RMIG and STOCK_2 and _rmig_version(RMIG) >= (1, 0),
                     "needs the ruleset tool 1.0.0 or later and the 4.14.10 stock ruleset: set MIG_TEST_RMIG_DIR and MIG_TEST_STOCK_RULESET")
class EveryManagersAlertLevelIsKept(_Ruleset):
    """The ruleset tool takes the level a rule must reach to give a finding from <alerts><log_alert_level> of the
    ossec.conf it reads, the master's; a cluster's worker with a lower level alerted on rules the master did not, and
    those became events without a finding. The rules take the lowest level of all the managers. With the real ruleset
    tool: rule 200110 has level 3."""

    def shell(self, tree):
        sh = helpers.Shell(os.path.join(tree, "migrate.sh"), stop_marker="###### main\n")
        self.addCleanup(sh.close)
        lib = open(sh.lib).read()
        open(sh.lib, "w").write("set -- __step\n" + lib)
        cases.custom_etc(os.path.join(sh.bundle, "ruleset-src"))
        os.symlink(STOCK_2, os.path.join(sh.bundle, "ruleset-src", "ruleset"))
        return sh

    def build(self, sh, env=None):
        return super().build(sh, dict({"STATE": os.path.join(sh.tmp, "state"), "LOGS": os.path.join(sh.tmp, "logs"),
                                       "RESULTS": os.path.join(sh.tmp, "results")}, **(env or {})))

    def run_levels(self, master, workers):
        sh = self.shell(SRC)
        conf = os.path.join(sh.bundle, "ruleset-src", "etc", "ossec.conf")
        with open(conf, "a") as f:
            f.write("<ossec_config>\n  <alerts>\n    <log_alert_level>%d</log_alert_level>\n  </alerts>\n</ossec_config>\n" % master)
        for n, lv in workers.items():
            d = os.path.join(sh.bundle, "nodes", n, "v4", "config")
            os.makedirs(d)
            open(os.path.join(d, "ossec.conf"), "w").write(
                "<ossec_config>\n  <alerts>\n    <log_alert_level>%d</log_alert_level>\n  </alerts>\n</ossec_config>\n" % lv)
        rc, out = self.build(sh)
        self.assertIn(rc, (0, 1, 3), out)                              # 3: the review question is open
        tele = {i["ref"] for i in self.report(sh).get("items", []) for c in i.get("codes", []) if c.get("code", "").startswith("RM-R-TELEMETRY")}
        return sh, out, tele, open(conf).read()

    def test_a_worker_with_a_lower_level_keeps_the_findings(self):
        sh, out, tele, conf = self.run_levels(4, {"worker-1": 3, "worker-2": 5})
        self.assertNotIn("rule:200110", tele)
        lv = json.load(open(os.path.join(sh.bundle, "ruleset-migration", "alert-levels.json")))
        self.assertEqual(lv, {"master": 4, "nodes": {"worker-1": 3, "worker-2": 5}, "used": 3})
        self.assertIn("the Wazuh 4.x managers alerted from different levels: your rules take the lowest, 3", out)
        self.assertNotIn("<log_alert_level>3", conf)                  # the bundle's ossec.conf is not changed

    def test_the_masters_level_alone_is_the_ruleset_tools(self):
        sh, out, tele, _ = self.run_levels(4, {"worker-1": 5})
        self.assertIn("rule:200110", tele)                            # below 4 on every manager: events, no finding
        copy = open(os.path.join(sh.bundle, "ruleset-source", "ossec.conf")).read()   # always the masked copy
        self.assertIn("<log_alert_level>4<", copy)                    # the master's level, not lowered
        self.assertNotIn("alerted from different levels", out)


class TheLowerLevelCopyHoldsNoSecret(unittest.TestCase):
    """E38: a worker whose log_alert_level is lower than the master's made the import copy the whole 4.x etc folder to
    give the ruleset tool that level; the copy's ossec.conf kept the cluster key and the integration's hook_url outside
    the file's content, and the import ended with exit 1 ("a copy of a secret was found"). The copy's secrets are now
    masked: the level and the rules stay."""
    KEY, HOOK = "2123456789abcdef0123456789abcdef", "https://hooks.example.com/services/e38hooksecretvalue"
    CMD = "curl -s -u monitor:e39-command-password https://192.0.2.80/status"   # E39: a command line can hold a password

    def test_no_secret_left_outside_the_file(self):
        sh = helpers.Shell(os.path.join(SRC, "migrate.sh"), stop_marker="###### main\n")
        self.addCleanup(sh.close)
        lib = open(sh.lib).read()
        open(sh.lib, "w").write("set -- __step\n" + lib)
        etc = os.path.join(sh.bundle, "ruleset-src", "etc")
        os.makedirs(os.path.join(etc, "rules"))
        open(os.path.join(etc, "rules", "local_rules.xml"), "w").write('<group name="local,"><rule id="100200" level="3"><match>x</match></rule></group>\n')
        open(os.path.join(etc, "ossec.conf"), "w").write(
            "<ossec_config>\n  <cluster>\n    <key>%s</key>\n    <node_name>wazuh-1</node_name>\n  </cluster>\n"
            "  <integration>\n    <name>slack</name>\n    <hook_url>%s</hook_url>\n    <rule_id>100200</rule_id>\n  </integration>\n"
            "  <ruleset>\n    <rule_dir>etc/rules</rule_dir>\n  </ruleset>\n  <alerts>\n    <log_alert_level>3</log_alert_level>\n  </alerts>\n"
            "  <localfile>\n    <log_format>full_command</log_format>\n    <command>%s</command>\n  </localfile>\n"
            "</ossec_config>\n" % (self.KEY, self.HOOK, self.CMD))
        d = os.path.join(sh.bundle, "nodes", "wazuh-2", "v4", "config")
        os.makedirs(d)
        open(os.path.join(d, "ossec.conf"), "w").write("<ossec_config>\n  <alerts>\n    <log_alert_level>1</log_alert_level>\n  </alerts>\n</ossec_config>\n")
        work = os.path.join(sh.tmp, "import", "work")
        rc, out = sh.run('ruleset_source "$BUNDLE_DIR/ruleset-src" %s/ruleset-migration; echo "rc=$?"' % work)
        self.assertIn("rc=0", out)
        src = out.strip().splitlines()[-2]
        self.assertEqual(src, os.path.join(work, "ruleset-source"))
        conf = open(os.path.join(src, "ossec.conf")).read()
        self.assertIn("<log_alert_level>1</log_alert_level>", conf)
        self.assertIn("<rule_id>100200</rule_id>", conf)
        self.assertTrue(os.path.isfile(os.path.join(src, "rules", "local_rules.xml")))
        for r, _, fs in os.walk(work):
            for f in fs:
                t = open(os.path.join(r, f), errors="replace").read()
                self.assertNotIn(self.KEY, t, f)
                self.assertNotIn(self.HOOK, t, f)
                self.assertNotIn("e39-command-password", t, f)
        self.assertIn("<command>***</command>", conf)

    def test_the_secret_check_looks_for_the_commands_too(self):
        """E39: the work copy kept every 4.x <command> in clear, and the check at the end of the import did not look for
        them: it does now, so a copy left with one fails it."""
        BS = helpers.load(os.path.join(SRC, "bundle_secrets.py"), "b38_bundle_secrets")
        b = tempfile.mkdtemp(prefix="b38-bs-")
        self.addCleanup(shutil.rmtree, b, True)
        os.makedirs(os.path.join(b, "v4", "config"))
        open(os.path.join(b, "v4", "config", "ossec.conf"), "w").write(
            "<ossec_config><localfile><command>%s</command></localfile>"
            "<wodle name=\"command\"><command>/usr/local/bin/backup --token e39tokenvalue</command></wodle>"
            "<localfile><command>df -P</command></localfile></ossec_config>" % self.CMD)
        vals = BS.carried_values(b)
        self.assertEqual(vals.get("4.x <command> 1"), self.CMD)
        self.assertEqual(vals.get("4.x <command> 2"), "/usr/local/bin/backup --token e39tokenvalue")
        self.assertNotIn("df -P", vals.values())                    # shorter than 8 characters: not searched

    def test_the_secret_check_takes_any_form_of_a_command_block(self):
        """A command wodle in single quotes or with spaces around "=", or a <localfile> with an attribute, is carried."""
        BS = helpers.load(os.path.join(SRC, "bundle_secrets.py"), "b38_bundle_secrets_forms")
        for opening, closing in (("<wodle name='command'>", "</wodle>"), ('<wodle  name = "command">', "</wodle >"),
                                 ('<localfile id="x">', "</localfile>"), ('<wodle name="command">', "</wodle>")):
            with self.subTest(opening=opening):
                b = tempfile.mkdtemp(prefix="b38-bs-")
                self.addCleanup(shutil.rmtree, b, True)
                os.makedirs(os.path.join(b, "v4", "config"))
                open(os.path.join(b, "v4", "config", "ossec.conf"), "w").write("<ossec_config>%s<command timeout=\"5\">"
                    "/usr/bin/push --token S3cretPushToken</command>%s</ossec_config>" % (opening, closing))
                self.assertEqual(BS.carried_values(b).get("4.x <command> 1"), "/usr/bin/push --token S3cretPushToken")


# the stock Wazuh 4.x firewall-drop command and an active response that uses it, with a localfile command line and a
# command wodle that can hold a password
AR_CONF = """<ossec_config>
  <command>
    <name>firewall-drop</name>
    <executable>firewall-drop</executable>
    <timeout_allowed>yes</timeout_allowed>
  </command>
  <active-response>
    <command>firewall-drop</command>
    <location>local</location>
    <rules_id>5763</rules_id>
    <timeout>180</timeout>
  </active-response>
  <localfile>
    <log_format>full_command</log_format>
    <command>curl -s -u monitor:b43-localfile-password https://192.0.2.80/status</command>
  </localfile>
  <wodle name="command">
    <disabled>no</disabled>
    <command>/usr/local/bin/backup --token b43wodletokenvalue</command>
  </wodle>
</ossec_config>
"""


class TheActiveResponseKeepsItsCommandName(_Ruleset):
    """Review: conf-mask wrote *** for every <command>, also an active response's, which names a <command> block
    (firewall-drop): the ruleset tool found no such block and its report said "command *** is not defined in a <command>
    block" and "executable ?". Only a localfile's and a command wodle's command line is masked."""

    def test_the_masked_copy(self):
        M = helpers.load(os.path.join(SRC, "mig_helper.py"), "b43_conf_mask", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="b43-mask-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "ossec.conf")
        open(p, "w").write(AR_CONF)
        self.assertEqual(M.conf_mask(p), 0)
        t = open(p).read()
        self.assertIn("<active-response>\n    <command>firewall-drop</command>", t)
        self.assertIn("<name>firewall-drop</name>", t)
        self.assertNotIn("b43-localfile-password", t)
        self.assertNotIn("b43wodletokenvalue", t)
        self.assertEqual(t.count("<command>***</command>"), 2)

    @unittest.skipUnless(RMIG and STOCK_2 and _rmig_version(RMIG) >= (1, 0),
                         "needs the ruleset tool 1.0.0 or later and the 4.14.10 stock ruleset: set MIG_TEST_RMIG_DIR and MIG_TEST_STOCK_RULESET")
    def test_the_ruleset_tool_names_the_command_block(self):
        sh = helpers.Shell(os.path.join(SRC, "migrate.sh"), stop_marker="###### main\n")   # as EveryManagersAlertLevelIsKept
        self.addCleanup(sh.close)
        lib = open(sh.lib).read()
        open(sh.lib, "w").write("set -- __step\n" + lib)
        cases.custom_etc(os.path.join(sh.bundle, "ruleset-src"))
        os.symlink(STOCK_2, os.path.join(sh.bundle, "ruleset-src", "ruleset"))
        with open(os.path.join(sh.bundle, "ruleset-src", "etc", "ossec.conf"), "a") as f:
            f.write(AR_CONF)
        rc, out = self.build(sh, {"STATE": os.path.join(sh.tmp, "state"), "LOGS": os.path.join(sh.tmp, "logs"),
                                  "RESULTS": os.path.join(sh.tmp, "results")})
        self.assertIn(rc, (0, 1, 3), out)
        texts = {}
        for r, _, fs in os.walk(sh.bundle):
            for f in fs:
                if f.endswith((".md", ".json")) and "ruleset-src" not in r:
                    texts[os.path.relpath(os.path.join(r, f), sh.bundle)] = open(os.path.join(r, f), errors="replace").read()
        self.assertIn("ruleset-migration/out/references/01-active-response-firewall-drop.md", texts, sorted(texts))
        recipe = texts["ruleset-migration/out/references/01-active-response-firewall-drop.md"]
        self.assertIn("Explore > Active Responses: create the channel (name, executable block-ip (5.x folds firewall-drop "
                      "into it))", recipe)
        self.assertIn('"name": "firewall-drop"', texts["ruleset-migration/report.json"])
        self.assertIn("`active-response` firewall-drop", texts["reports/ruleset-report-full.md"])
        for k, v in texts.items():
            self.assertNotIn("is not defined in a <command> block", v, k)
            self.assertNotIn("executable ?", v, k)
            self.assertNotIn("command ***", v, k)
        for k, v in texts.items():
            self.assertNotIn("b43-localfile-password", v, k)
            self.assertNotIn("b43wodletokenvalue", v, k)


class TheScreenAndTheReportsAgreePerRule(unittest.TestCase):
    """E38: rule 100806 (an <if_level> rule left out) had written steps (reports/recipes/rule-100806.md, counted in the
    ruleset report's "To set up by hand 2") but its To do item said only "set it up again", the "cannot be written"
    item counted 1, and the "can do the same" item listed 100203, 100300 and 100806, none of them loaded. Now a rule
    with written steps is named with them, the count takes every such rule, and only a rule the build wrote is listed
    as one that can give a finding with another."""

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="b37-e38-")
        self.addCleanup(shutil.rmtree, self.home, True)
        os.makedirs(os.path.join(self.home, "reports", "recipes"))
        for r in ("100806", "100203"):
            open(os.path.join(self.home, "reports", "recipes", "rule-%s.md" % r), "w").write("steps\n")
        self.dec = {"ruleset": {"stock": dict(
            [("rule:%d" % (1000 + k), {"leave_out": True, "used_by": ["rule:100806"]}) for k in range(909)] +
            [("rule:5716", {"leave_out": True, "used_by": ["rule:100300"]})])}}
        self.rv = {"recipe": 2, "recipe_items": ["rule 100806", "rule 100203"]}

    def test_a_rule_left_out_with_written_steps_is_named_with_them(self):
        R = cases.REPORT
        lines = R.rules_left(self.dec, self.rv["recipe_items"], self.home)
        l806 = [l for l in lines if l.startswith("Rule 100806 ")][0]
        self.assertTrue(l806.endswith("Set it up by hand with the written steps in %s." % os.path.join(self.home, "reports", "recipes", "rule-100806.md")), l806)
        l300 = [l for l in lines if l.startswith("Rule 100300 ")][0]
        self.assertTrue(l300.endswith("Set it up again in Wazuh 5.0.4 if you need it."), l300)

    def test_the_count_takes_every_rule_with_written_steps(self):
        R = cases.REPORT
        line = R.recipe_todo(self.rv, R.own_rule_items(self.dec, self.home), self.home)[0]
        self.assertTrue(line.startswith("2 of your rules cannot be written as Wazuh 5.0.4 rules (rule 100203, and rule 100806 named above): "
                                        "set them up by hand"), line)

    def test_can_do_the_same_lists_only_rules_the_build_wrote(self):
        M = helpers.load(os.path.join(SRC, "mig_helper.py"), "b37_helper_notes", extra_path=SRC)
        rw = os.path.join(self.home, "rw")
        os.makedirs(rw)
        sh = [{"code": "RM-R-SHADOWING"}]
        json.dump({"items": [{"kind": "rule", "ref": "rule:100806", "state": "RECIPE", "codes": sh},
                             {"kind": "rule", "ref": "rule:100203", "state": "RECIPE", "codes": sh},
                             {"kind": "rule", "ref": "rule:100300", "state": "DECISION", "codes": sh},
                             {"kind": "rule", "ref": "rule:100801", "state": "AUTO", "codes": sh}]}, open(os.path.join(rw, "report.json"), "w"))
        self.assertEqual(M.ruleset_notes(rw)["possible"], ["100801"])
        # and the To do line, from a notes file of an earlier build that still names them
        json.dump({"possible": ["100203", "100300", "100806", "100801"]}, open(os.path.join(self.home, "ruleset-notes.json"), "w"))
        R = cases.REPORT
        own = R.own_rule_items(self.dec, self.home)
        out = R.ruleset_notes_todo(self.home, "./wazuh-migrate.sh", "FILE", "", not_loaded={x[5:] for x in own | set(self.rv["recipe_items"])})
        self.assertIn("Some events can give a finding of two of your rules where Wazuh 4.x gave one alert: rule 100801. ", out[0])
        self.assertNotIn("can do the same", out[0])         # with none seen in the check, nothing for "the same" to refer to
        for r in ("100203", "100300", "100806"):
            self.assertNotIn(r, out[0])


class TheRulesToSetUpByHandAreCountedAsListed(unittest.TestCase):
    """Experience Quality: one "To do later" item said 25 rules but listed 28 names, and 4 of them also had items of
    their own. The count is now the number of names the item lists, and a rule with its own item is not listed again."""

    def case(self, extra=()):
        items = ["rule %d" % (100300 + k) for k in range(28)] + list(extra)
        rv = {"recipe": 25, "recipe_items": items}
        dec = {"ruleset": {"stock": {"rule:%d" % (5700 + k): {"leave_out": True, "used_by": ["rule:%d" % (100300 + k)]}
                                     for k in range(4)}}}
        return rv, dec

    def test_experiences_case(self):
        rv, dec = self.case()
        own = cases.REPORT.rules_left(dec)
        self.assertEqual(len(own), 4)
        line = cases.REPORT.recipe_todo(rv, cases.REPORT.own_rule_items(dec, ""), "/root/wazuh-migrate/import")
        self.assertEqual(len(line), 1)
        m = re.match(r"^(\d+) of your rules cannot be written as Wazuh 5\.0\.\d+ rules \(rules ([0-9, ]+), and rules", line[0])
        self.assertTrue(m, line[0])
        listed = m.group(2).split(", ")
        self.assertEqual(len(listed), 24)
        for k in range(4):
            self.assertNotIn(str(100300 + k), listed)
        # B37 (E38): the count takes every rule with written steps; those with their own item are said to be named above
        self.assertEqual(int(m.group(1)), 28)
        self.assertIn(", and rules 100300, 100301, 100302, 100303 named above): set them up by hand", line[0])

    def test_decoders_are_counted_and_named_too(self):
        """a decoder the ruleset tool names counts like a rule"""
        rv, dec = self.case(extra=["decoder mig-json"])
        line = cases.REPORT.recipe_todo(rv, cases.REPORT.own_rule_items(dec, ""), "/root/wazuh-migrate/import")[0]
        self.assertTrue(line.startswith("29 of your rules cannot be written as Wazuh 5.0.4 rules ("), line)
        self.assertIn("decoder mig-json", line)

    def test_a_refused_rule_has_its_own_item_too(self):
        d = tempfile.mkdtemp(prefix="recipe-")
        self.addCleanup(shutil.rmtree, d, True)
        json.dump({"local_rules.xml": {"rules": ["100310", "100311"], "message": "too big"}}, open(os.path.join(d, "ruleset-set-aside.json"), "w"))
        rv, dec = self.case()
        line = cases.REPORT.recipe_todo(rv, cases.REPORT.own_rule_items(dec, d), d)[0]
        self.assertTrue(line.startswith("28 of your rules"), line)
        self.assertIn("rules 100300, 100301, 100302, 100303, 100310, 100311 named above", line)

    def test_nothing_left_to_name_gives_no_item(self):
        """B37 (E38): a rule whose only other item is its own is still counted, as the ruleset report counts it, and said
        to be named above (it was left out of the count, so the screen said 1 where the report said 2)"""
        rv = {"recipe": 1, "recipe_items": ["rule 100300"]}
        dec = {"ruleset": {"stock": {"rule:5700": {"leave_out": True, "used_by": ["rule:100300"]}}}}
        self.assertEqual(cases.REPORT.recipe_todo(rv, cases.REPORT.own_rule_items(dec, ""), ""),
                         ["1 of your rules cannot be written as Wazuh 5.0.4 rules (rule 100300 named above): set it up by hand with "
                          "the written steps in reports/recipes."])


class CommandLinesStayOutOfTheWorkFiles(_ScreensLab):
    """RC3: the import ended "Problem: a copy of a secret was found": the 4.x <command> values (a <localfile> command and a
    command wodle, which can hold a password) were in clear in work files. The ruleset tool's verification keeps each 4.x
    sample alert's location, and the location of a command's output is the command line. They are masked there."""

    CMD1 = "curl -s -u monitor:rc3-localfile-password https://192.0.2.80/status?a=1&b=2"
    CMD2 = "/usr/local/bin/backup.sh --token rc3wodletokenvalue"

    def test_no_work_file_holds_a_command_line(self):
        x = lambda s: s.replace("&", "&amp;")
        m = os.path.join(self.lab.v4root, "var/ossec/etc/ossec.conf")
        open(m, "a").write("\n<ossec_config>\n  <localfile>\n    <log_format>full_command</log_format>\n    <command>%s</command>\n"
                           "    <frequency>120</frequency>\n  </localfile>\n  <wodle name=\"command\">\n    <disabled>no</disabled>\n"
                           "    <tag>backup</tag>\n    <command>%s</command>\n    <interval>1d</interval>\n  </wodle>\n</ossec_config>\n"
                           % (x(self.CMD1), x(self.CMD2)))
        al = os.path.join(self.lab.v4root, "var/ossec/logs/alerts/alerts.json")
        with open(al, "a") as h:
            for c in (self.CMD1, self.CMD2):
                h.write(json.dumps({"rule": {"id": "100100"}, "location": c, "full_log": "ok 200"}) + "\n")
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, NX_PROMPT="", NX_QUIET="0")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("a copy of a secret was found", out)
        hits = []
        for r, _, fs in os.walk(self.lab.v5root):
            for n in fs:
                p = os.path.join(r, n)
                try:
                    t = open(p, "rb").read()
                except OSError:
                    continue
                hits += ["%s in %s" % (v, p) for v in ("rc3-localfile-password", "rc3wodletokenvalue") if v.encode() in t]
        self.assertEqual(hits, [])
        v = open(os.path.join(self.home5("work", "ruleset-migration"), "verification.json")).read()
        self.assertIn("a Wazuh 4.x <command>, masked", v)


class APlainCommandStaysOutOfTheRulesetToolsFiles(_ScreensLab):
    """RC3 (all-in-one and distributed reports, a tester's import): "Problem: a copy of a secret was found" still ended an
    all-in-one import. The ruleset tool read the file's ossec.conf as it was (only a cluster whose workers alerted from
    another level got a masked copy), wrote what it read into work/inventory.json, and kept a <command> that is only a
    script path as it was. The ruleset tool now always reads a masked copy of the file's etc."""

    CMD = "/usr/local/bin/lab-disk-usage.sh"
    EXTRA = ("\n<ossec_config>\n  <localfile>\n    <log_format>full_command</log_format>\n    <command>%s</command>\n"
             "    <alias>lab-disk-usage</alias>\n    <frequency>3600</frequency>\n  </localfile>\n</ossec_config>\n")

    def test_the_import_ends_without_the_problem_line(self):
        m = os.path.join(self.lab.v4root, "var/ossec/etc/ossec.conf")
        open(m, "a").write(self.EXTRA % self.CMD)
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, NX_PROMPT="", NX_QUIET="0")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("a copy of a secret was found", out)
        cmds = open(self.home5("logs", "rmig-commands.log")).read()
        srcs = re.findall(r" rmig (?:migrate|build) .*?--source (\S+)", cmds)
        self.assertTrue(srcs, cmds)
        for s_ in srcs:                       # the masked copy, never the file's own etc
            self.assertTrue(s_.endswith("/work/ruleset-source"), s_)
        conf = open(os.path.join(self.home5("work"), "ruleset-source", "ossec.conf")).read()
        self.assertNotIn(self.CMD, conf)
        self.assertIn("<command>***</command>", conf)

    def test_the_ruleset_tools_own_files_with_the_real_tool(self):
        if not cases.RMIG or not cases.STOCK_2:
            self.skipTest("needs MIG_TEST_RMIG_DIR and MIG_TEST_STOCK_RULESET")
        sh = helpers.Shell(os.path.join(SRC, "migrate.sh"), stop_marker="###### main\n")
        self.addCleanup(sh.close)
        lib = open(sh.lib).read()
        open(sh.lib, "w").write("set -- __step\n" + lib)
        cases.custom_etc(os.path.join(sh.bundle, "ruleset-src"))
        os.symlink(cases.STOCK_2, os.path.join(sh.bundle, "ruleset-src", "ruleset"))
        conf = os.path.join(sh.bundle, "ruleset-src", "etc", "ossec.conf")
        open(conf, "a").write(self.EXTRA % self.CMD)
        os.makedirs(os.path.join(sh.bundle, "v4", "config"), exist_ok=True)
        shutil.copy(conf, os.path.join(sh.bundle, "v4", "config", "ossec.conf"))     # what the end check reads
        rc, out = sh.run('MIGRATION_DECISIONS=$BUNDLE_DIR/decisions.json; w=$BUNDLE_DIR/../work/ruleset-build; '
                         'ruleset_build "$w" 5.0; echo "rc=$?"; verify_masked "$w"; '
                         'grep -rl -F -- %s "$w" "$(dirname "$w")/ruleset-source" || echo "no file holds it"' % self.CMD,
                         env={"RMIG_DIR": cases.RMIG, "LOGS": os.path.join(sh.tmp, "logs"), "STATE": os.path.join(sh.tmp, "state"),
                              "RESULTS": os.path.join(sh.tmp, "results")}, timeout=180)
        self.assertIn("no file holds it", out, out[-3000:])
        inv = os.path.join(sh.tmp, "work", "ruleset-build", "work", "inventory.json")
        self.assertTrue(os.path.isfile(inv), out[-3000:])
        sys.path.insert(0, SRC)
        import bundle_secrets
        vals = bundle_secrets.carried_values(sh.bundle)
        self.assertTrue([k for k, v in vals.items() if v == self.CMD], vals.keys())   # the end check counts it
        self.assertEqual(list(bundle_secrets.scan_file(inv, {k: v.encode() for k, v in vals.items()})), [])
        self.assertNotIn("alerted from different levels", out)     # an all-in-one: one level


class TheRuleCheckReadsTheAlertsOneLineAtATime(unittest.TestCase):
    """RC3 (8 GB all-in-one): the rule check ran out of memory. The export copied today's alerts twice (alerts.json and
    its dated twin, one file on Wazuh 4.x), and the import gave the ruleset tool's verification every alert file, which it
    reads whole into memory to keep 20 alerts per rule. A helper now reads the files one line at a time and writes one
    small file with, per rule, the alerts the verification picks, each alert once; the export copies today's file once."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="b40-samples-")
        self.addCleanup(shutil.rmtree, self.t, True)

    def alert(self, rid, ts, aid, **kw):
        a = {"timestamp": ts, "id": aid, "rule": {"id": rid, "level": 5}, "location": "/var/log/x", "full_log": "line %s %s" % (rid, aid)}
        a.update(kw)
        return json.dumps(a)

    def fixture(self):
        """alerts.json and its twin, a rotated .gz, a JSON list file: more than 20 alerts per rule, timestamps out of
        order, ties, alerts with no full_log and syscheck alerts, lines that are not JSON, a rule with no usable alert"""
        lines = []
        for k in range(60):
            lines.append(self.alert("100100", "2026-12-0%dT10:%02d:00.000+0000" % (1 + k % 7, (k * 37) % 60), "17%04d.%d" % (k, k)))
        for k in range(25):
            lines.append(self.alert("100101", "2026-12-05T10:00:00.000+0000", "same", full_log="tie %d" % k))   # ties: file order decides
        for k in range(5):
            lines.append(self.alert("100102", "2026-12-05T10:00:0%d.000+0000" % k, "n%d" % k))
        lines.append(self.alert("100103", "2026-12-05T10:00:00.000+0000", "s1", syscheck={"path": "/etc/x"}))
        lines.append(self.alert("100103", "2026-12-05T10:00:00.000+0000", "s2", full_log=""))
        lines.append(self.alert("5501", "2026-12-05T10:00:00.000+0000", "stock"))
        lines.append("not json at all")
        lines.append(json.dumps({"rule": {"id": "100100"}, "id": "x y", "timestamp": "2026-12-01T00:00:00Z", "full_log": "p q"}))
        a = os.path.join(self.t, "alerts.json")
        open(a, "w").write("\n".join(lines[:70]) + "\n")
        twin = os.path.join(self.t, "2026_Dec_ossec-alerts-09.json")
        shutil.copy(a, twin)
        gz = os.path.join(self.t, "2026_Dec_ossec-alerts-01.json.gz")
        with gzip.open(gz, "wt") as g:
            g.write("\n".join(lines[70:]) + "\n")
        arr = os.path.join(self.t, "array.json")
        open(arr, "w").write("  " + json.dumps([json.loads(self.alert("100102", "2026-12-04T00:00:00.000+0000", "arr%d" % k)) for k in range(3)]))
        work = os.path.join(self.t, "w")
        os.makedirs(os.path.join(work, "work"))
        items = [{"kind": "rule", "ref": "rule:%s" % r, "uid": r} for r in ("100100", "100101", "100102", "100103", "100104")]
        json.dump({"items": items}, open(os.path.join(work, "work", "plan.json"), "w"))
        return a, twin, gz, arr, work

    def helper(self, out, work, *files):
        p = subprocess.run([sys.executable, "-I", os.path.join(SRC, "mig_helper.py"), "ruleset-samples", out, work] + list(files),
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        self.assertEqual(p.returncode, 0, p.stdout)
        return p.stdout

    def rmig_samples(self, files, wanted):
        sys.path.insert(0, cases.RMIG)
        try:
            from rmig.verify import Verify, DEFAULT_LIMIT
        finally:
            sys.path.remove(cases.RMIG)
        v = Verify.__new__(Verify)
        v.alert_files, v.samples_dir, v.limit = list(files), None, DEFAULT_LIMIT
        v.rules, v.silencers = {r: {} for r in wanted}, {}
        got = v.samples()
        return got, {r: sorted(set(x)) for r, x in v.skipped.items()}, DEFAULT_LIMIT

    def test_the_same_picks_as_the_ruleset_tool_each_alert_once(self):
        if not cases.RMIG:
            self.skipTest("needs MIG_TEST_RMIG_DIR")
        a, twin, gz, arr, work = self.fixture()
        wanted = ["100100", "100101", "100102", "100103", "100104"]
        out = os.path.join(self.t, ".verify-samples.json")
        said = self.helper(out, work, a, twin, gz, arr)
        self.assertIn("kept for", said)
        theirs, skipped, limit = self.rmig_samples([a, gz, arr], wanted)       # the ruleset tool, today's alerts once
        mine, my_skipped, _ = self.rmig_samples([out], wanted)                 # the ruleset tool on the helper's file
        self.assertEqual(limit, 20)
        self.assertEqual(mine, theirs)
        self.assertEqual(my_skipped.get("100103"), skipped.get("100103"))     # why a rule has no sample, kept
        self.assertEqual([len(mine[r]) for r in wanted], [20, 20, 5 + 3, 0, 0])
        # each alert once, though today's file came twice; the stock rule's alert is not kept
        lines = [l for l in open(out) if l.strip()]
        self.assertEqual(len(lines), len(set(lines)))
        kept = [json.loads(l) for l in lines]
        self.assertNotIn("5501", {x["rule"]["id"] for x in kept})
        # what the ruleset tool would pick from the twin: the same alert twice
        dup, _, _ = self.rmig_samples([a, twin, gz, arr], wanted)
        self.assertNotEqual(dup["100100"], theirs["100100"])

    def test_without_a_plan_every_rule_is_kept(self):
        a, twin, gz, arr, work = self.fixture()
        os.remove(os.path.join(work, "work", "plan.json"))
        out = os.path.join(self.t, "s.json")
        self.helper(out, work, a, gz)
        rules = {json.loads(l)["rule"]["id"] for l in open(out) if l.strip()}
        self.assertIn("5501", rules)

    def test_memory_does_not_grow_with_the_alerts(self):
        work = os.path.join(self.t, "w")
        os.makedirs(os.path.join(work, "work"))
        json.dump({"items": [{"kind": "rule", "ref": "rule:%d" % (100100 + k)} for k in range(50)]},
                  open(os.path.join(work, "work", "plan.json"), "w"))

        def make(path, mb):
            pad = "x" * 900
            with open(path, "w") as f:
                n = 0
                while f.tell() < mb * 1024 * 1024:
                    f.write(self.alert(str(100100 + n % 50), "2026-12-0%dT%02d:%02d:%02d.000+0000" % (1 + n % 7, n % 24, n % 60, n % 59),
                                       "%d.%d" % (n, n), full_log="line %d %s" % (n, pad)) + "\n")
                    n += 1

        def rss(path):
            code = ("import resource, subprocess, sys; subprocess.run([sys.executable, '-I', %r, 'ruleset-samples', %r, %r, %r],"
                    " stdout=subprocess.DEVNULL, check=True); print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)"
                    % (os.path.join(SRC, "mig_helper.py"), os.path.join(self.t, "o.json"), work, path))
            return int(subprocess.run([sys.executable, "-c", code], stdout=subprocess.PIPE, check=True, universal_newlines=True).stdout) // 1024
        small, big = os.path.join(self.t, "small.json"), os.path.join(self.t, "big.json")
        make(small, 5)
        make(big, 50)
        r_small, r_big = rss(small), rss(big)
        # the ruleset tool reads a 50 MB file whole (about 350 MB of memory); the helper stays near Python's own size
        self.assertLess(r_big, 80, (r_small, r_big))
        self.assertLess(r_big - r_small, 15, (r_small, r_big))
        self.assertEqual(sum(1 for _ in open(os.path.join(self.t, "o.json"))), 50 * 20)

    def test_the_import_hands_the_verification_one_small_file(self):
        sh = helpers.Shell(os.path.join(SRC, "migrate.sh"), stop_marker="###### main\n")
        self.addCleanup(sh.close)
        lib = open(sh.lib).read()
        open(sh.lib, "w").write("set -- __step\n" + lib)
        a, twin, gz, arr, work = self.fixture()
        al = os.path.join(sh.bundle, "v4", "alerts")
        os.makedirs(al)
        for f in (a, twin, gz):                       # an export of an earlier build: alerts.json and its twin
            shutil.copy(f, al)
        logs = os.path.join(sh.tmp, "logs")
        rc, out = sh.run('ruleset_samples %s' % work, env={"LOGS": logs, "STATE": os.path.join(sh.tmp, "state"),
                                                         "RESULTS": os.path.join(sh.tmp, "results")})
        s = os.path.join(sh.bundle, "v4", "alerts", ".verify-samples.json")
        self.assertEqual(out.strip(), "--alerts %s" % s, out)
        kept = [l for l in open(s) if l.strip()]
        self.assertEqual(len(kept), len(set(kept)))
        self.assertIn("ruleset-samples: ", open(os.path.join(logs, "ruleset-samples.log")).read())


class TheExportCopiesTodaysAlertsOnce(_ScreensLab):
    """RC3: Wazuh 4.x keeps alerts.json as a hard link of today's ossec-alerts-DD.json; the export copied both. Once now,
    and the import's verification gets the one small file of picks."""

    def test_today_once_and_one_file_for_the_verification(self):
        al = os.path.join(self.lab.v4root, "var/ossec/logs/alerts")
        day = time.strftime("%d")
        dd = os.path.join(al, time.strftime("%Y"), time.strftime("%b"))
        os.makedirs(dd, exist_ok=True)
        os.link(os.path.join(al, "alerts.json"), os.path.join(dd, "ossec-alerts-%s.json" % day))   # as Wazuh 4.x keeps it
        with gzip.open(os.path.join(dd, "ossec-alerts-01.json.gz"), "wt") as g:
            for i in range(1000):
                g.write(json.dumps({"rule": {"id": "5501"}, "id": str(i), "full_log": "x" * 200}) + "\n")
        f, out = self.export()
        m = re.search(r"alert samples: (\d+) file\(s\)", out)
        self.assertIsNotNone(m, out)
        self.assertEqual(int(m.group(1)), 2, out)         # alerts.json and the rotated file; today's twin not again
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, NX_PROMPT="", NX_QUIET="0")
        self.assertEqual(rc, 0, out)
        cmds = open(os.path.join(self.lab.home(self.lab.v5root), "import", "logs", "rmig-commands.log")).read()
        v = [l for l in cmds.splitlines() if " rmig verify " in l]
        self.assertTrue(v, cmds)
        self.assertRegex(v[0], r"--alerts \S+/v4/alerts/\.verify-samples\.json( |$)")
        self.assertNotIn("ossec-alerts-", v[0])


class OneRefusedRuleIsLeftOutAlone(_ScreensLab):
    """RC3: Wazuh 5.0.4 refused the rule converted from 4.x rule 100301 ("Sigma condition has 168 logical operators, more
    than the 128 allowed"), and the ruleset tool set its whole integration aside: every rule that came with it stayed out.
    A rule over Wazuh 5.0.4's limits is left out alone before the apply; one it refuses at the apply is left out alone and
    the apply runs again. The screen, report.md, To do and ruleset-report.md name the rule and say why."""

    def run_(self, **env):
        f, _ = self.export()
        e = dict(FAKE_RMIG_REPRODUCED="1", FAKE_RMIG_NO_SAMPLE="1", NX_PROMPT="", NX_QUIET="0")
        e.update(env)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **e)
        self.assertEqual(rc, 0, out)
        return out, open(self.home5("report.md")).read(), open(self.home5("reports", "ruleset-report.md")).read()

    def loaded(self):
        st = json.load(open(os.path.join(self.home5("work", "ruleset-migration"), "work", "state.json")))
        return sorted(st["resources"]), st.get("set_aside") or {}

    def test_a_rule_over_the_limit_is_left_out_before_loading(self):
        out, rep, rr = self.run_(FAKE_RMIG_BIG="100101")
        self.assertEqual(self.loaded(), (["rule-100100"], {}))
        # RC 3: the rules line counts the rules not migrated; To do later names the rule and says why
        self.assertIn("1 of your 2 rules not migrated: 1 to set up by hand (see To do later)", out)
        self.assertIn("your rule 100101 (local rule 100101), of wazuh4-local: Wazuh 5.0.4 refuses it, because its condition "
                      "has 168 logical operators (and, or, not), and Wazuh 5.0.4 accepts at most 128", " ".join(out.split()))
        self.assertNotIn("which Wazuh 5.0.4 refused (see To do later)", out)     # not the whole integration
        self.assertIn("Set up by hand on Wazuh 5.0.4 your rule 100101 (local rule 100101), of wazuh4-local: Wazuh 5.0.4 refuses "
                      "it, because its condition has 168 logical operators (and, or, not), and Wazuh 5.0.4 accepts at most 128. "
                      "It is not loaded; the other rules that came with it are.", rep)
        short = "".join(open(x).read() for x in glob.glob(self.home5("state", "*", "todo-short.txt")))
        self.assertRegex(short, r"(?m)^Set up rule 100101 by hand: Wazuh 5\.0 refuses it \(report\.md, item \d+\)$")
        self.assertIn("| Left out, refused by Wazuh 5.0.4 | 1 |", rr)
        self.assertIn("rule 100101 (local rule 100101) of wazuh4-local: its condition has 168 logical operators", rr)

    def test_a_rule_refused_at_the_apply_is_left_out_and_the_rest_loaded(self):
        out, rep, rr = self.run_(FAKE_RMIG_APPLY_REFUSE="100100")
        self.assertEqual(self.loaded(), (["rule-100101"], {}))
        self.assertIn("1 of your 2 rules not migrated: 1 to set up by hand (see To do later)", out)
        self.assertIn("your rule 100100 (local rule 100100), of wazuh4-local: Wazuh 5.0.4 refuses it, because Wazuh 5.0.4 said: "
                      "Sigma condition has 168 logical operators, more than the 128 allowed", " ".join(out.split()))
        self.assertIn("Set up by hand on Wazuh 5.0.4 your rule 100100 (local rule 100100), of wazuh4-local: Wazuh 5.0.4 refuses "
                      "it, because Wazuh 5.0.4 said: Sigma condition has 168 logical operators, more than the 128 allowed.", rep)
        self.assertNotIn("Wazuh 5.0.4 refused 2 of your rules", rep)

    def test_nothing_is_left_out_when_every_rule_is_within_the_limits(self):
        """guard"""
        out, rep, rr = self.run_(FAKE_RMIG_BIG="none")
        self.assertEqual(self.loaded(), (["rule-100100", "rule-100101"], {}))
        self.assertNotIn("left out, which Wazuh 5.0.4 refuses", out)
        self.assertNotIn("Left out, refused", rr)


class TheFrequencyMonitorReadsTheRuleTag(unittest.TestCase):
    """RC 3 testing: a frequency rule's monitor filtered on the field "tags", but Wazuh 5.0.4 findings carry the rule tag
    in wazuh.rule.tags, so the monitor never fired. The ruleset tool writes the filter on wazuh.rule.tags (since 1.0.2) and
    the monitors in out/recipes/monitors, beside the recipes that name them (since 1.1.0); the import copies the recipes
    with their monitors to reports/recipes, as the ruleset tool wrote them."""
    RULES = (cases.AUDITD_RULES.replace('<mitre><id>T1560</id></mitre>', '').replace("</group>", """  <rule id="200112" level="10" frequency="5" timeframe="120">
    <if_matched_sid>200111</if_matched_sid>
    <description>Five tar archives in two minutes.</description>
  </rule>
</group>"""))

    def setUp(self):
        self.MH = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_b42_mon", extra_path=SRC)
        self.t = tempfile.mkdtemp(prefix="b42-mon-")
        self.addCleanup(shutil.rmtree, self.t, True)

    @unittest.skipUnless(RMIG and STOCK_2, "needs MIG_TEST_RMIG_DIR and MIG_TEST_STOCK_RULESET")
    def test_a_recipe_of_the_real_ruleset_tool(self):
        src, w = os.path.join(self.t, "src", "etc"), os.path.join(self.t, "w")
        fakehost.write(os.path.join(src, "ossec.conf"), cases.OSSEC_CONF)
        fakehost.write(os.path.join(src, "decoders", "auditd.xml"), cases.AUDITD_DEC)
        fakehost.write(os.path.join(src, "rules", "auditd.xml"), self.RULES)
        os.makedirs(os.path.join(src, "lists"))
        for a in (["migrate", "--source", src, "--stock-dir", STOCK_2, "--workdir", w, "--engine-helpers", "5.0"],
                  ["plan", "--workdir", w], ["build", "--workdir", w, "--source", src, "--stock-dir", STOCK_2, "--engine-helpers", "5.0"]):
            r = subprocess.run([sys.executable, "-m", "rmig"] + a, cwd=RMIG, capture_output=True, text=True, timeout=120)
            self.assertIn(r.returncode, (0, 1), r.stdout + r.stderr)
        self.assertFalse(os.path.exists(os.path.join(w, "out", "monitors")))
        raw = open(os.path.join(w, "out", "recipes", "monitors", "200112.json")).read()
        pub = self.MH.publish_recipes(w, os.path.join(self.t, "reports"))
        self.assertEqual(pub, os.path.join(self.t, "reports", "recipes"))
        md = open(os.path.join(pub, "rule-200112.md")).read()
        self.assertIn("monitors/200112.json", md)                          # the monitor it names is beside it
        self.assertEqual(open(os.path.join(pub, "monitors", "200112.json")).read(), raw)     # as the ruleset tool wrote it
        mon = json.loads(raw)
        flt = mon["inputs"][0]["search"]["query"]["query"]["bool"]["filter"]
        self.assertIn({"term": {"wazuh.rule.tags": "wazuh4.rule.200111"}}, flt)
        self.assertNotIn('"tags": "wazuh4.rule.', json.dumps(mon))         # no filter on the field "tags"

    def test_the_import_publishes_them_this_way(self):
        sh = open(os.path.join(SRC, "migrate.sh")).read()
        self.assertIn('python3 "$HELPER" publish-recipes "$w" "$IMPORT_HOME/reports"', sh)
        self.assertNotIn('cp -a "$w/out/recipes"', sh)


class TheLimitsAreThoseOfWazuh5(unittest.TestCase):
    """The limits Wazuh 5.0.4's Security Analytics plugin checks a rule's condition against (SigmaCondition.validateSize),
    and a real build of the ruleset tool with one rule over them: that rule alone is taken out, and the build stays one the
    ruleset tool reads (every detector names rules it has, the rule table matches)."""

    def test_the_counts(self):
        f = MH.sigma_refusal
        self.assertEqual(f(" and ".join(["a"] * 129)), "")                          # 128 operators
        self.assertIn("129 logical operators", f(" and ".join(["a"] * 130)))
        self.assertIn("129 logical operators", f(["x", " OR ".join(["a"] * 130)]))  # any case, a list of conditions
        self.assertEqual(f("android or notation"), "")                              # whole words only
        self.assertIn("33 levels deep", f("(" * 33 + "a" + ")" * 33))
        self.assertEqual(f("(" * 32 + "a" + ")" * 32), "")
        self.assertIn("4097 characters long", f("a" * 4097))
        self.assertEqual(f("a" * 4096), "")

    @helpers.needs(RMIG, STOCK_2)
    def test_a_real_build(self):
        t = tempfile.mkdtemp(prefix="limits-")
        self.addCleanup(shutil.rmtree, t, ignore_errors=True)
        src = os.path.join(t, "etc")
        os.makedirs(os.path.join(src, "rules"))
        os.makedirs(os.path.join(src, "decoders"))
        rules = ['<rule id="100300" level="3"><decoded_as>json</decoded_as><field name="svc">migsvc</field>'
                 '<description>migsvc event</description></rule>']
        rules += ['<rule id="%d" level="5"><if_sid>100300</if_sid><field name="tier">t%d</field><description>migsvc tier %d'
                  '</description></rule>' % (100302 + k, k, k) for k in range(85)]
        open(os.path.join(src, "rules", "local_rules.xml"), "w").write('<group name="migsvc,">\n%s\n</group>\n' % "\n".join(rules))
        w = os.path.join(t, "w")
        p = subprocess.run([sys.executable, "-m", "rmig", "migrate", "--source", src, "--stock-dir", STOCK_2, "--workdir", w, "--findings", "all"],
                           cwd=RMIG, capture_output=True, text=True, timeout=300)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        over = [f for f in glob.glob(os.path.join(w, "out", "integrations", "*", "rules", "*.json"))
                if MH.sigma_refusal(json.load(open(f))["resource"]["detection"]["condition"])]
        self.assertTrue(over, "no rule of this build is over Wazuh 5.0.4's limits")
        total = len(glob.glob(os.path.join(w, "out", "integrations", "*", "rules", "*.json")))
        o = subprocess.run([sys.executable, os.path.join(SRC, "mig_helper.py"), "ruleset-limits", w], capture_output=True, text=True)
        self.assertEqual(o.returncode, 0, o.stderr)
        self.assertEqual(o.stdout.count("WARNING: left out before loading, rule "), len(over))
        left = glob.glob(os.path.join(w, "out", "integrations", "*", "rules", "*.json"))
        self.assertEqual(len(left), total - len(over))
        self.assertEqual(len(json.load(open(os.path.join(w, "ruleset-refused-rules.json")))), len(over))
        chk = subprocess.run([sys.executable, "-c", "import sys, json\nfrom rmig.api.outdir import Out\no = Out(sys.argv[1])\n"
                              "ids = {r.local_id for i in o.integrations for r in i.rules}\n"
                              "assert all(l in ids for d in o.detectors for l in d['rules'])\n"
                              "f, rows = o.mapping_rows(); assert {r['local_id'] for r in rows} == ids, 'mapping'\nprint(len(ids))",
                              os.path.join(w, "out")], cwd=RMIG, capture_output=True, text=True)
        self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)
        self.assertEqual(int(chk.stdout.strip()), total - len(over))


class RulesLeftOffAreSwitchedOnWithOneCommand(_ScreensLab):
    """RC3: rules left off (some did not give the same alerts as on Wazuh 4.x) were to be switched on with the ruleset tool's
    own command, its flags and the indexer password typed by hand; the guide's way (answer "activate", import again with
    --only ruleset) did nothing, as the ruleset was unchanged. A second import dropped "Your rules are loaded but not
    switched on" although they still were. One command, through wazuh-migrate.sh: sudo wazuh-migrate.sh import --rules-on.
    It is in the To do line and in ruleset-report.md, and the line stays while they are off."""

    OFF = dict(FAKE_RMIG_REPRODUCED="1", FAKE_RMIG_NOT_REPRODUCED="1", FAKE_RMIG_NO_SAMPLE="0", NX_PROMPT="", NX_QUIET="0")

    def custom(self):
        return json.load(open(os.path.join(self.lab.rmig, "server.json"))).get("custom") or {}

    def short(self):
        return "".join(open(x).read() for x in glob.glob(self.home5("state", "*", "todo-short.txt")))

    def test_the_printed_command_switches_them_on(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **self.OFF)
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.custom(), {})
        cmd = "sudo %s import --rules-on" % os.path.join(SRC, "migrate.sh")
        rep = open(self.home5("report.md")).read()
        self.assertIn("Switch your rules on: they are loaded but off, because some did not give the same alerts as on Wazuh 4.x. "
                      "Until they are on, Wazuh 5.0.4 does not store the events that only your own decoders read. "
                      "Read %s first, then run: %s" % (self.home5("reports", "ruleset-report.md"), cmd), rep)
        m = re.search(r"(?m)^Switch your rules on when ready: %s \(report\.md, item (\d+)\)$" % re.escape(cmd), self.short())
        self.assertTrue(m, self.short())
        # the screen's line points to the report's item, which says what is not stored meanwhile
        item = re.search(r"(?m)^%s\. (.*)$" % m.group(1), rep.split("## To do later", 1)[-1])
        self.assertTrue(item and "does not store the events that only your own decoders read" in item.group(1), rep)
        self.assertLessEqual(len("Switch your rules on when ready: sudo ./wazuh-migrate.sh import --rules-on (report.md, item 99)"), 110)
        self.assertIn("To switch them on, run: %s." % cmd, open(self.home5("reports", "ruleset-report.md")).read())
        self.assertNotIn("python3 -m rmig", out + rep)
        # the second import of the same file: the rules are unchanged and still off, and it says so
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **self.OFF)
        self.assertEqual(rc, 0, out)
        self.assertIn("Switch your rules on: they are loaded but off", open(self.home5("report.md")).read())
        self.assertIn("Switch your rules on when ready: ", self.short())
        # the command as printed: no file, no flag of the ruleset tool, no password typed
        argv = cmd.split()[1:]
        self.assertEqual(argv[1:], ["import", "--rules-on"])
        rc, out = self.lab.run(self.lab.v5root, *argv[1:], NX_PROMPT="")
        self.assertEqual(rc, 0, out)
        self.assertIn("Your rules are switched on.", out)
        self.assertTrue(self.custom())
        self.assertFalse(os.path.exists(self.home5("ruleset.off")))
        self.assertIn("Converted for Wazuh 5.0.4, checked against your old alerts and switched on.",
                      open(self.home5("reports", "ruleset-report.md")).read())
        # and the next import no longer asks for it
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **self.OFF)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("Switch your rules on", open(self.home5("report.md")).read())

    def test_the_answer_activate_and_the_same_import_switch_them_on(self):
        """The guide's way: "activate" in decisions.json, then the import again (--only ruleset)."""
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **self.OFF)
        self.assertEqual(rc, 0, out)
        dec = self.home5("decisions.json")
        d = json.load(open(dec))
        [e for e in d["ruleset-activate"] if e.get("id") == "activate"][-1]["action"] = "activate"
        json.dump(d, open(dec, "w"))
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, "--only", "ruleset", **self.OFF)
        self.assertEqual(rc, 0, out)
        self.assertTrue(self.custom(), out)
        self.assertNotIn("Switch your rules on", open(self.home5("report.md")).read())

    def test_with_nothing_loaded_it_says_what_to_do(self):
        rc, out = self.lab.run(self.lab.v5root, "import", "--rules-on", NX_PROMPT="")
        self.assertEqual(rc, 2, out)
        self.assertIn("no rules of yours are loaded on this machine, so there is nothing to switch on", out)


class ARuleThatRaisedALevelIsNotLeftOutAsRecommended(unittest.TestCase):
    """RC 3 test (slot 13): rule 100110 built on the 4.x rule 5760 (level 5) for user root at level 10. The default import
    left it out as "Left out by the tool (recommended)" under "Wazuh 5.0.4 already detects most attacks", and nothing said
    that the level and the root condition were lost. A left-out rule that raised the level or narrowed the match of the 4.x
    rule it builds on has its own row, with what changes; one that only describes again or lowers the level stays as it was.
    The ruleset tool now builds the rules on the sshd stock rules (5760 among them) from its stock equivalence table
    (TheRulesOnAStockRuleTheToolKnowsAreMigrated): the same case here is on the PAM stock rules 5503 and 5504 (both level 5), which
    it still leaves out. The real ruleset tool and the 4.14.10 stock ruleset."""
    RULES = """<group name="local,">
  <rule id="100110" level="10">
    <if_sid>5503</if_sid>
    <user>root</user>
    <description>PAM: login failed for root</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>
  <rule id="100111" level="5">
    <if_sid>5504</if_sid>
    <description>PAM: a user that does not exist (our words)</description>
  </rule>
  <rule id="100112" level="3">
    <if_sid>5504</if_sid>
    <srcip>192.0.2.7</srcip>
    <description>PAM: failures from our scanner</description>
  </rule>
</group>
"""
    LOST = ("rule 100110 raised the 4.x rule 5503 to level 10 (it has level 5) for user root: on Wazuh 5.0.4 that alert is "
            "lost, and these events get a finding only from one of Wazuh 5.0.4's own rules, if one matches them, at that "
            "rule's level, with no condition on user root")

    @unittest.skipUnless(RMIG and STOCK_2, "needs MIG_TEST_RMIG_DIR and MIG_TEST_STOCK_RULESET")
    def setUp(self):
        self.MH = helpers.load(os.path.join(SRC, "mig_helper.py"), "mh_8125", extra_path=SRC)
        self.RP = helpers.load(os.path.join(SRC, "report.py"), "report_8125", extra_path=SRC)
        self.t = tempfile.mkdtemp(prefix="b44-raised-")
        self.addCleanup(shutil.rmtree, self.t, True)
        src, self.w = os.path.join(self.t, "src", "etc"), os.path.join(self.t, "w")
        fakehost.write(os.path.join(src, "ossec.conf"), cases.OSSEC_CONF)
        fakehost.write(os.path.join(src, "rules", "local_rules.xml"), self.RULES)
        os.makedirs(os.path.join(src, "decoders"))
        os.makedirs(os.path.join(src, "lists"))
        r = subprocess.run([sys.executable, "-m", "rmig", "migrate", "--source", src, "--stock-dir", STOCK_2, "--workdir", self.w,
                            "--engine-helpers", "5.0", "--findings", "all"], cwd=RMIG, capture_output=True, text=True, timeout=300)
        self.assertIn(r.returncode, (0, 1), r.stdout + r.stderr)
        # the default run's answer: every stock rule left out, by the tool (ask_terminal, no question asked)
        stock = json.load(open(os.path.join(self.w, "decisions.json")))["stock"]
        self.assertEqual(sorted(stock), ["rule:5503", "rule:5504"])
        for e in stock.values():
            e.update(leave_out=True, decided_by="tool-recommended")
        self.dec = {"ruleset": {"stock": stock}}
        self.flow = os.path.join(self.t, "answers.json")
        json.dump(self.dec, open(self.flow, "w"))

    def test_the_ruleset_report(self):
        t = re.sub(r"\s+", " ", open(self.MH.person_report(self.w, self.flow)).read())
        self.assertIn("| Left out: their level or condition is lost | 1 | Each builds on a Wazuh 4.x rule or group that "
                      "Wazuh 5.0.4 does not have, and asked more of it: %s. Set them up again on Wazuh 5.0.4 if you need them. |"
                      % self.LOST, t)
        self.assertIn("| Left out by the tool (recommended) | 2 | Each builds on a Wazuh 4.x rule or group that Wazuh 5.0.4 does not "
                      "have: rule 100111 (on the 4.x rule 5504); rule 100112 (on the 4.x rule 5504).", t)
        self.assertIn("the import migrates only those of yours it does not cover. The rules under \"Left out: their level or "
                      "condition is lost\" raised a level or narrowed a match: that is lost on Wazuh 5.0.4 unless "
                      "you set them up again.", t)

    def test_the_to_do_later_line(self):
        home = os.path.join(self.t, "home")
        os.makedirs(home)
        json.dump(self.MH.ruleset_notes(self.w), open(os.path.join(home, "ruleset-notes.json"), "w"))
        lines = self.RP.rules_left(self.dec, (), home)
        self.assertIn("Rule 100110 was not migrated: it builds on the Wazuh 4.x rule 5503, which Wazuh 5.0.4 does not have. It "
                      "raised the 4.x rule 5503 to level 10 (it has level 5) for user root: on Wazuh 5.0.4 that alert is lost, "
                      "and these events get a finding only from one of Wazuh 5.0.4's own rules, if one matches them, at that "
                      "rule's level, with no condition on user root. Set it up again in Wazuh 5.0.4 if you need it.", lines)
        self.assertEqual(sum("100110" in l for l in lines), 1)
        self.assertIn("Rule 100111, rule 100112 were not migrated: they build on the Wazuh 4.x rule 5504, which Wazuh 5.0.4 does "
                      "not have. Set them up again in Wazuh 5.0.4 if you need them.", lines)

    def test_only_what_the_tool_knows(self):
        """guard: with no level known for the 4.x rule, the rule is said narrowed, never raised"""
        p = os.path.join(self.w, "work", "stock-index.json")
        si = json.load(open(p))
        for r in si["rules"]:
            if str(r.get("id")) == "5503":
                r.pop("level", None)
        json.dump(si, open(p, "w"))
        w = self.MH.raised_or_narrowed(self.w)
        self.assertEqual(sorted(w), ["100110"])
        self.assertTrue(w["100110"].startswith("rule 100110 narrowed the 4.x rule 5503 to user root, at level 10: "), w)
        self.assertNotIn("raised", w["100110"])


class ARuleOnAStockGroupIsNotLeftOutAsRecommended(unittest.TestCase):
    """RC 3 test: rule 100120, level 10, on the 4.x group syscheck (<if_group>) for files under /opt/acme/conf/. The default
    import left it out as "Left out by the tool (recommended)", and nothing said its level 10 alert was lost: only the
    rules on <if_sid> were looked at. A rule on a stock group that narrowed the match or raised the level above every
    rule of the group gets the same row and To do later line, naming the group and its levels; one below every level of
    the group stays as it was. Wazuh 5.0.4 has rules of its own for file changes (wazuh-fim, at their level) but the tool
    cannot know it for every group, so the words never promise a finding. A rule on <if_level> is never left out: the
    ruleset tool writes steps for it. The real ruleset tool and the 4.14.10 stock ruleset."""
    RULES = """<group name="local,">
  <rule id="100120" level="10">
    <if_group>syscheck</if_group>
    <field name="file">/opt/acme/conf/</field>
    <description>ACME app: configuration file $(file) changed.</description>
  </rule>
  <rule id="100121" level="12">
    <if_level>10</if_level>
    <match>acme</match>
    <description>ACME: a level 10 alert or above about acme</description>
  </rule>
  <rule id="100122" level="2">
    <if_group>syscheck</if_group>
    <field name="file">/opt/acme/cache/</field>
    <description>ACME app: cache file changed (quiet)</description>
  </rule>
  <rule id="100123" level="13">
    <if_group>syscheck</if_group>
    <description>Any file change, at our level</description>
  </rule>
</group>
"""
    LOST_120 = ("rule 100120 narrowed the 4.x group syscheck (26 rules, levels 3 to 12) to field file /opt/acme/conf/, at "
                "level 10: on Wazuh 5.0.4 that alert is lost, and these events get a finding only from one of Wazuh 5.0.4's "
                "own rules, if one matches them, at that rule's level, with no condition on field file /opt/acme/conf/")
    LOST_123 = ("rule 100123 raised the 4.x group syscheck (26 rules, levels 3 to 12) to level 13: on Wazuh 5.0.4 that alert "
                "is lost, and these events get a finding only from one of Wazuh 5.0.4's own rules, if one matches them, at "
                "that rule's level")

    @unittest.skipUnless(RMIG and STOCK_2, "needs MIG_TEST_RMIG_DIR and MIG_TEST_STOCK_RULESET")
    def setUp(self):
        self.MH = helpers.load(os.path.join(SRC, "mig_helper.py"), "mh_8125g", extra_path=SRC)
        self.RP = helpers.load(os.path.join(SRC, "report.py"), "report_8125g", extra_path=SRC)
        self.t = tempfile.mkdtemp(prefix="b45-group-")
        self.addCleanup(shutil.rmtree, self.t, True)
        src, self.w = os.path.join(self.t, "src", "etc"), os.path.join(self.t, "w")
        fakehost.write(os.path.join(src, "ossec.conf"), cases.OSSEC_CONF)
        fakehost.write(os.path.join(src, "rules", "local_rules.xml"), self.RULES)
        os.makedirs(os.path.join(src, "decoders"))
        os.makedirs(os.path.join(src, "lists"))
        r = subprocess.run([sys.executable, "-m", "rmig", "migrate", "--source", src, "--stock-dir", STOCK_2, "--workdir", self.w,
                            "--engine-helpers", "5.0", "--findings", "all"], cwd=RMIG, capture_output=True, text=True, timeout=300)
        self.assertIn(r.returncode, (0, 1), r.stdout + r.stderr)
        stock = json.load(open(os.path.join(self.w, "decisions.json")))["stock"]
        self.assertEqual(sorted(stock), ["group:syscheck"])           # no question for the <if_level> rule
        for e in stock.values():
            e.update(leave_out=True, decided_by="tool-recommended")
        self.dec = {"ruleset": {"stock": stock}}
        self.flow = os.path.join(self.t, "answers.json")
        json.dump(self.dec, open(self.flow, "w"))

    def test_the_ruleset_report(self):
        t = re.sub(r"\s+", " ", open(self.MH.person_report(self.w, self.flow)).read())
        self.assertIn("| Left out: their level or condition is lost | 2 | Each builds on a Wazuh 4.x rule or group that Wazuh "
                      "5.0.4 does not have, and asked more of it: %s; %s. Set them up again on Wazuh 5.0.4 if you need them. |"
                      % (self.LOST_120, self.LOST_123), t)
        self.assertIn("| Left out by the tool (recommended) | 1 | Each builds on a Wazuh 4.x rule or group that Wazuh 5.0.4 does "
                      "not have: rule 100122 (on the 4.x group syscheck).", t)
        self.assertIn("| To set up by hand | 1 | Wazuh 5.0.4 cannot express them as rules (rule 100121)", t)
        self.assertNotIn("at its own level", t)

    def test_the_to_do_later_line(self):
        home = os.path.join(self.t, "home")
        os.makedirs(home)
        json.dump(self.MH.ruleset_notes(self.w), open(os.path.join(home, "ruleset-notes.json"), "w"))
        lines = self.RP.rules_left(self.dec, (), home)
        self.assertIn("Rule 100120 was not migrated: it builds on the Wazuh 4.x group syscheck, which Wazuh 5.0.4 does not have. "
                      "It %s. Set it up again in Wazuh 5.0.4 if you need it." % self.LOST_120.split(" ", 2)[-1], lines)
        self.assertIn("Rule 100122 was not migrated: it builds on the Wazuh 4.x group syscheck, which Wazuh 5.0.4 does not have. "
                      "Set it up again in Wazuh 5.0.4 if you need it.", lines)
        self.assertFalse(any("100121" in l for l in lines), lines)

    def test_a_group_with_a_few_rules_names_them(self):
        """a group of at most three stock rules is said by its rules and their level"""
        p = os.path.join(self.w, "work", "stock-index.json")
        si = json.load(open(p))
        si["rules"] = [r for r in si["rules"] if "syscheck" not in (r.get("groups") or []) or str(r.get("id")) in ("550", "554")]
        json.dump(si, open(p, "w"))
        w = self.MH.raised_or_narrowed(self.w)
        self.assertTrue(w["100120"].startswith("rule 100120 raised the 4.x group syscheck (rules 550, 554, levels 5 to 7) to "
                                               "level 10 for field file /opt/acme/conf/: "), w)


class TheRulesOnAStockRuleTheToolKnowsAreMigrated(unittest.TestCase):
    """RC 3 test (slot 13), with the ruleset tool that builds the rules on the sshd and sudo stock rules from its stock
    equivalence table: rule 100110 (on 5760, level 10, user root) and the two others on 5710 and 5716 are migrated, with no
    question; the Migrated row names them, nothing is left out, and ruleset-report.md says, rule by rule, what the Wazuh
    5.0.4 version of the stock rule matches differently (the ruleset tool's own sentence). Before, nothing said it. The
    real ruleset tool and the 4.14.10 stock ruleset."""
    RULES = """<group name="local,">
  <rule id="100110" level="10">
    <if_sid>5760</if_sid>
    <user>root</user>
    <description>sshd: password guessing on root</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>
  <rule id="100111" level="5">
    <if_sid>5710</if_sid>
    <description>sshd: a user that does not exist (our words)</description>
  </rule>
  <rule id="100112" level="3">
    <if_sid>5716</if_sid>
    <srcip>192.0.2.7</srcip>
    <description>sshd: failures from our scanner</description>
  </rule>
</group>
"""

    @unittest.skipUnless(RMIG and STOCK_2, "needs MIG_TEST_RMIG_DIR and MIG_TEST_STOCK_RULESET")
    def setUp(self):
        self.MH = helpers.load(os.path.join(SRC, "mig_helper.py"), "mh_8125t", extra_path=SRC)
        self.RP = helpers.load(os.path.join(SRC, "report.py"), "report_8125t", extra_path=SRC)
        self.t = tempfile.mkdtemp(prefix="b45-table-")
        self.addCleanup(shutil.rmtree, self.t, True)
        src, self.w = os.path.join(self.t, "src", "etc"), os.path.join(self.t, "w")
        fakehost.write(os.path.join(src, "ossec.conf"), cases.OSSEC_CONF)
        fakehost.write(os.path.join(src, "rules", "local_rules.xml"), self.RULES)
        os.makedirs(os.path.join(src, "decoders"))
        os.makedirs(os.path.join(src, "lists"))
        r = subprocess.run([sys.executable, "-m", "rmig", "migrate", "--source", src, "--stock-dir", STOCK_2, "--workdir", self.w,
                            "--engine-helpers", "5.0", "--findings", "all"], cwd=RMIG, capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.dec = {"ruleset": {"stock": json.load(open(os.path.join(self.w, "decisions.json")))["stock"]}}
        self.flow = os.path.join(self.t, "answers.json")
        json.dump(self.dec, open(self.flow, "w"))

    def test_no_question_and_the_rule_keeps_its_level_and_condition(self):
        self.assertEqual(self.dec["ruleset"]["stock"], {})
        rule = json.load(open(os.path.join(self.w, "out", "integrations", "wazuh4-on-system-auth", "rules", "100110.json")))["resource"]
        self.assertEqual(rule["level"], "high")
        self.assertIn("user.name|re", rule["detection"]["selection"])
        self.assertEqual(self.RP.rules_left(self.dec, (), ""), [])

    def test_the_ruleset_report(self):
        t = open(self.MH.person_report(self.w, self.flow)).read()
        row = [l for l in t.splitlines() if l.startswith("| Migrated |")]
        self.assertEqual(len(row), 1, t)
        self.assertTrue(row[0].startswith("| Migrated | 3 | Converted for Wazuh 5.0.4 (rule 100110, rule 100111, rule 100112). "), row)
        self.assertNotIn("Left out", t)
        self.assertIn("## Rules on a Wazuh 4.x rule that Wazuh 5.0.4 matches differently", t)
        self.assertIn("- Rule 100110, on the Wazuh 4.x rule 5760: Wazuh 5.0 also runs this rule on `Failed password for invalid "
                      "user` lines", t)
        self.assertIn("- Rule 100111, on the Wazuh 4.x rule 5710: ", t)
        self.assertIn("- Rule 100112, on the Wazuh 4.x rule 5716: ", t)
        self.assertIn("What to do: nothing, unless those lines matter to you; then compare the rule's findings with your old "
                      "alerts.", t)

    def test_the_to_do_later_lines(self):
        """nothing left out; the one line is the rules that can give a finding together, said as something that can happen
        (the check against old alerts saw none: it used to read "rules ... can do the same", with nothing before it)"""
        home = os.path.join(self.t, "home")
        os.makedirs(home)
        json.dump(self.MH.ruleset_notes(self.w), open(os.path.join(home, "ruleset-notes.json"), "w"))
        self.assertEqual(self.RP.rules_left(self.dec, (), home), [])
        out = self.RP.ruleset_notes_todo(home, "./wazuh-migrate.sh", "FILE", self.flow)
        self.assertEqual(len(out), 1, out)
        self.assertTrue(out[0].startswith("Some events can give a finding of two of your rules where Wazuh 4.x gave one alert: "
                                          "rules 100110, 100111, 100112. Each migrated rule leaves out"), out[0])

    def test_only_the_migrated_rules_are_named(self):
        """guard: a rule the import does not build (here answered out by hand) is not in the section"""
        rep = os.path.join(self.w, "report.json")
        r = json.load(open(rep))
        for it in r["items"]:
            if it.get("ref") == "rule:100111":
                it["state"] = "DECISION"
        json.dump(r, open(rep, "w"))
        d = self.MH.ruleset_notes(self.w)["differs"]
        self.assertEqual(sorted(d), ["100110", "100112"])
        self.assertEqual(len(d["100110"]), 1)


class TheReportSaysWhatTheRulesetTool131NewlySays(unittest.TestCase):
    """#1322: since the ruleset tool 1.3.1 its report.json has notes on a rule with child rules of the Wazuh 4.x stock
    ruleset, and a rule it failed on is left as written steps with RM-X-INTERNAL. The plain report named neither: the
    notes went nowhere, and the rule the tool failed on was said to be one Wazuh 5.0.4 cannot express. A report.json as
    the ruleset tool 1.3.1 writes it, with its notes and code as it words them."""
    NOTE_ALERT = ("rule 100500 raises a finding on the events of stock child rules 92600, 92603, where 4.x raised no alert of "
                  "this rule: the stock rule or a rule below it can alert there, and leaving the events out would lose that alert")
    NOTE_FREQ = ("stock child rule 60204 counts events, and 5.x does not count them: on the event that reaches its threshold "
                 "4.x raised rule 60204, and this rule raises a finding there instead")

    def setUp(self):
        self.MH = helpers.load(os.path.join(SRC, "mig_helper.py"), "mh_1322", extra_path=SRC)
        self.RP = helpers.load(os.path.join(SRC, "report.py"), "report_1322", extra_path=SRC)
        self.t = tempfile.mkdtemp(prefix="i1322-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.w = os.path.join(self.t, "w")
        os.makedirs(self.w)
        items = [{"kind": "rule", "ref": "rule:100500", "state": "AUTO", "notes": [self.NOTE_ALERT], "codes": []},
                 {"kind": "rule", "ref": "rule:100502", "state": "AUTO", "notes": [self.NOTE_FREQ], "codes": []},
                 {"kind": "rule", "ref": "rule:100501", "state": "RECIPE", "notes": [],
                  "codes": [{"code": "RM-X-INTERNAL", "details": ["translate: KeyError"]}]},
                 {"kind": "rule", "ref": "rule:100203", "state": "RECIPE", "notes": [], "codes": [{"code": "RM-R-IF-FTS"}]}]
        json.dump({"items": items}, open(os.path.join(self.w, "report.json"), "w"))
        open(os.path.join(self.w, "report.md"), "w").write("| Migrate | 2 |\n| Manual recipe | 2 |\n")
        self.errors = os.path.join(self.w, "work", "errors.txt")

    def test_the_notes_on_stock_child_rules(self):
        self.assertEqual(self.MH.ruleset_notes(self.w)["stock_children"], {"100500": [self.NOTE_ALERT], "100502": [self.NOTE_FREQ]})
        t = open(self.MH.person_report(self.w)).read()
        self.assertIn("## Rules on a Wazuh 4.x rule that Wazuh 5.0.4 matches differently", t)
        self.assertIn("can give findings on events where Wazuh 4.x gave no alert of them; the ruleset tool says why:", t)
        self.assertIn("- Rule 100500: " + self.NOTE_ALERT, t)
        self.assertIn("- Rule 100502: " + self.NOTE_FREQ, t)

    def test_the_rule_the_tool_failed_on(self):
        t = open(self.MH.person_report(self.w)).read()
        row = [l for l in t.splitlines() if l.startswith("| To set up by hand |")]
        self.assertEqual(len(row), 1, t)
        self.assertIn("Wazuh 5.0.4 cannot express them as rules (rule 100203):", row[0])
        self.assertIn("The ruleset tool failed on rule 100501: that is an error of the tool, not a Wazuh 5.0.4 limit.", row[0])
        self.assertIn("report the problem to Wazuh with the file %s." % self.errors, row[0])
        rv = self.MH.review_summary(self.w)
        self.assertEqual((rv["internal_items"], rv["internal_errors"]), (["rule 100501"], self.errors))
        home = os.path.join(self.t, "home")
        out = self.RP.recipe_todo(rv, set(), home)
        self.assertEqual(len(out), 2, out)
        self.assertTrue(out[0].startswith("1 of your rules cannot be written as Wazuh 5.0.4 rules (rule 100203): "), out)
        self.assertEqual(out[1], "The ruleset tool failed on rule 100501: that is an error of the tool, not a Wazuh 5.0.4 limit. "
                                 "Set it up by hand with the written steps in %s, and report the problem to Wazuh with the "
                                 "file %s." % (os.path.join(home, "reports", "recipes"), self.errors))

    def test_only_rules_the_tool_failed_on(self):
        """no "cannot express" when every rule left as written steps is one the tool failed on"""
        rep = os.path.join(self.w, "report.json")
        r = json.load(open(rep))
        r["items"] = [i for i in r["items"] if i["ref"] != "rule:100203"]
        json.dump(r, open(rep, "w"))
        open(os.path.join(self.w, "report.md"), "w").write("| Manual recipe | 1 |\n")
        t = open(self.MH.person_report(self.w)).read()
        self.assertNotIn("cannot express", t)
        self.assertIn("| To set up by hand | 1 | The ruleset tool failed on rule 100501: ", t)
        out = self.RP.recipe_todo(self.MH.review_summary(self.w), set(), os.path.join(self.t, "home"))
        self.assertEqual(len(out), 1, out)
        self.assertTrue(out[0].startswith("The ruleset tool failed on rule 100501: "), out)

    def test_the_review_question_and_the_short_to_do(self):
        """the screen: the review question asked before accepting it, and the short "To do later" line"""
        at = helpers.load(os.path.join(SRC, "ask_terminal.py"), "ask_terminal_1322", extra_path=SRC)
        rv = self.MH.review_summary(self.w)
        later = dict(at.review_q({"stock": {}}, {"review": rv}, "").facts)["For after it"]
        self.assertTrue(later.startswith("1 rule(s) Wazuh 5.0.4 cannot express (a written recipe each, in "), later)
        self.assertIn("the ruleset tool failed on rule 100501, an error of the tool and not a Wazuh 5.0.4 limit: set it up "
                      "by hand with the written steps in %s, and report the problem to Wazuh with the file %s" % (
                          rv["recipes"], self.errors), later)
        rv["recipe"], rv["internal_items"] = 1, ["rule 100501"]          # only the rule the tool failed on
        later = dict(at.review_q({"stock": {}}, {"review": rv}, "").facts)["For after it"]
        self.assertNotIn("cannot express", later)
        self.assertTrue(later.startswith("the ruleset tool failed on rule 100501, "), later)
        out = self.RP.recipe_todo({"recipe_items": ["rule 100501"], "internal_items": ["rule 100501"],
                                   "internal_errors": self.errors}, set(), os.path.join(self.t, "home"))
        self.assertEqual(self.RP.short_todo([("ruleset", l) for l in out], "./wazuh-migrate.sh"),
                         ["Set rule 100501 up by hand and report the ruleset tool's error to Wazuh (report.md, item 1)"])


class TheGuideSaysWhichRulesMatchDifferently(unittest.TestCase):
    """The guide's "Differences in rule behavior" names the rules the ruleset tool now builds from its stock equivalence
    table, and the ruleset report section that says what changes (TheRulesOnAStockRuleTheToolKnowsAreMigrated)."""

    def test_the_guide(self):
        g = cases.guide("import")
        self.assertIn("### Rules on a Wazuh 4.x rule that Wazuh 5.0.4 matches differently", g)
        self.assertIn("Your rules that build on the Wazuh 4.x sshd rules 5710, 5715, 5716 and 5760, or on the sudo rules 5401 "
                      "and 5402, are migrated on the Wazuh 5.0.4 rule that stands for that rule, with no question.", g)
        self.assertIn("The ruleset report names each of these rules and what changes, in \"Rules on a Wazuh 4.x rule that "
                      "Wazuh 5.0.4 matches differently\".", g)
        section = open(os.path.join(SRC, "mig_helper.py")).read()
        self.assertIn('"## Rules on a Wazuh 4.x rule that Wazuh 5.0.4 matches differently"', section)


class TheMigratedRowNamesItsRules(unittest.TestCase):
    """S13-005 (RC 3 test): in ruleset-report.md every row named its rules but "Migrated". It names them the same way, at
    most 20 and "and N more"; a rule covered, kept as events or refused by Wazuh 5.0.4 is not among them."""

    def test_the_row(self):
        MH_ = helpers.load(os.path.join(SRC, "mig_helper.py"), "mh_s13005", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="b44-migrated-")
        self.addCleanup(shutil.rmtree, d, True)
        open(os.path.join(d, "report.md"), "w").write(LAB_REPORT.replace("{D}", d))
        items = [{"kind": "rule", "ref": "rule:%d" % (100500 + k), "state": "AUTO", "codes": []} for k in range(22)]
        items += [{"kind": "rule", "ref": "rule:100600", "state": "AUTO", "codes": [{"code": "RM-R-TELEMETRY"}]},
                  {"kind": "rule", "ref": "rule:100601", "state": "AUTO", "codes": [{"code": "RM-S-STOCK-COVERED"}]},
                  {"kind": "decoder", "ref": "decoder:acme", "state": "AUTO", "codes": []}]
        json.dump({"items": items}, open(os.path.join(d, "report.json"), "w"))
        json.dump([{"id": "100521", "title": "too long", "integration": "acme", "why": "over the limits"}],
                  open(os.path.join(d, MH_.REFUSED_RULES), "w"))
        flow = os.path.join(d, "answers.json")
        json.dump({}, open(flow, "w"))
        with unittest.mock.patch.object(MH_, "ruleset_kinds", lambda w: {"covered": {}}):
            t = open(MH_.person_report(d, flow)).read()
        row = [l for l in t.splitlines() if l.startswith("| Migrated |")][0]
        named = ", ".join("rule %d" % (100500 + k) for k in range(20))
        self.assertIn("Converted for Wazuh 5.0.4 (%s and 1 more). The import loads them" % named, row)
        for x in ("rule 100521", "rule 100600", "rule 100601", "acme"):
            self.assertNotIn(x, row)

    @unittest.skipUnless(RMIG and STOCK_2, "needs MIG_TEST_RMIG_DIR and MIG_TEST_STOCK_RULESET")
    def test_on_the_real_ruleset_tool(self):
        """a decoder of their own and two rules: 100200 only groups (not migrated), 100201 is converted"""
        MH_ = helpers.load(os.path.join(SRC, "mig_helper.py"), "mh_s13005r", extra_path=SRC)
        t = tempfile.mkdtemp(prefix="b44-migrated-real-")
        self.addCleanup(shutil.rmtree, t, True)
        src, w = os.path.join(t, "src", "etc"), os.path.join(t, "w")
        fakehost.write(os.path.join(src, "ossec.conf"), cases.OSSEC_CONF)
        fakehost.write(os.path.join(src, "decoders", "local_decoder.xml"),
                       '<decoder name="acmeapp">\n  <program_name>^acmeapp</program_name>\n</decoder>\n'
                       '<decoder name="acmeapp-fields">\n  <parent>acmeapp</parent>\n  <regex>user=(\\S+) action=(\\S+)</regex>\n'
                       '  <order>user, action</order>\n</decoder>\n')
        fakehost.write(os.path.join(src, "rules", "local_rules.xml"),
                       '<group name="local,">\n  <rule id="100200" level="0">\n    <decoded_as>acmeapp</decoded_as>\n'
                       '    <description>acmeapp events</description>\n  </rule>\n  <rule id="100201" level="7">\n'
                       '    <if_sid>100200</if_sid>\n    <field name="action">^delete$</field>\n'
                       '    <description>acmeapp: delete by $(user)</description>\n  </rule>\n</group>\n')
        os.makedirs(os.path.join(src, "lists"))
        r = subprocess.run([sys.executable, "-m", "rmig", "migrate", "--source", src, "--stock-dir", STOCK_2, "--workdir", w,
                            "--engine-helpers", "5.0", "--findings", "all"], cwd=RMIG, capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        flow = os.path.join(t, "answers.json")
        json.dump({}, open(flow, "w"))
        rows = [l for l in open(MH_.person_report(w, flow)).read().splitlines() if l.startswith("| Migrated |")]
        self.assertEqual(len(rows), 1, rows)
        self.assertTrue(rows[0].startswith("| Migrated | 1 | Converted for Wazuh 5.0.4 (rule 100201). "), rows[0])


class ARuleNoDetectorRunsIsNotSaidSwitchedOn(_ScreensLab):
    """RC 3 test (slot 10): rule 100104 gave no finding on Wazuh 5.0.4 while the import said "Your rules done (1, switched
    on)". The ruleset tool switches the rules on and then makes one Security Analytics detector per integration, the only
    thing that runs them; it skips a detector (none of its rules reached the custom space) or leaves rules out of one, and
    still ends "activate: ok", exit 0. A rule no detector runs is never said switched on: the screen line counts it, To do
    later names it with what to do, both reports say it, and import --rules-on says it."""

    def two_rules(self):
        p = os.path.join(self.lab.v4root, "var", "ossec", "etc", "rules", "local_rules.xml")
        open(p, "w").write('<group name="local,"><rule id="100100" level="5"><if_sid>5716</if_sid><description>x</description></rule>'
                           '<rule id="100101" level="6"><if_sid>5716</if_sid><description>y</description></rule></group>\n')

    def run_import(self, nod):
        self.two_rules()
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_RMIG_NO_DETECTOR=nod, FAKE_RMIG_REPRODUCED="2",
                                   FAKE_RMIG_NO_SAMPLE="0", **SHORT)
        self.assertEqual(rc, 0, out)
        return f, out, open(self.home5("report.md")).read(), open(self.home5("reports", "ruleset-report.md")).read()

    def test_no_detector_at_all(self):
        f, out, rep, rr = self.run_import("1")
        line = [l for l in out.splitlines() if l.startswith("  Your rules ")]
        self.assertEqual(line, ["  Your rules    done (2 loaded, not running: no detector, see To do later)"], out)
        self.assertNotIn("switched on", line[0])
        todo = rep.split("## To do later", 1)[1].split("\n## ", 1)[0]
        cmd = os.path.join(SRC, "migrate.sh")
        self.assertIn("Your rules 100100, 100101 (of wazuh4-local) are loaded, but no detector runs them, so they give no "
                      "findings on Wazuh 5.0.4 (the ruleset tool said: it is not in the custom space). Try again with: sudo %s "
                      "import --rules-on. If it still says no detector runs them, create a detector for them in the Wazuh 5.0.4 "
                      "dashboard (Security Analytics > Detectors) on the index wazuh-events-v5-other, with the rules tagged "
                      "wazuh4.rule.100100, wazuh4.rule.100101. Details: %s, table \"Rules with no detector\"." % (
                          cmd, self.home5("reports", "ruleset-report-full.md")), todo)
        k = re.search(r"(?m)^(\d+)\. Your rules 100100, 100101 \(of", todo).group(1)
        self.assertRegex(out, r"(?m)^  \d+\. Your rules 100100, 100101 give no findings: no detector runs them \(report\.md, item %s\)$" % k)
        # what was loaded, and the plain ruleset report: no "active", no "switched on" for them
        self.assertIn("- Your rules: converted, checked against your old alerts (2 rule(s) gave the same alerts as on 4.x, 0 did "
                      "not, 0 had no old alert to check with) and loaded, but not running: no detector runs them (rules 100100, "
                      "100101; see To do later)", rep)
        self.assertIn("| Loaded, but no detector runs them | 2 | Converted for Wazuh 5.0.4 and loaded, but no detector runs them, "
                      "so they give no findings: rule 100100, rule 100101. Try again with: sudo %s import --rules-on." % cmd, rr)
        self.assertNotIn("switched on", rr)
        # import --rules-on runs the activation again: it says what is still not running
        rc, on = self.lab.run(self.lab.v5root, "import", "--rules-on", NX_PROMPT="", FAKE_RMIG_NO_DETECTOR="1")
        self.assertEqual(rc, 0, on)
        self.assertNotIn("Your rules are switched on.", on)
        self.assertIn("Your rules are loaded, but no detector runs them (rules 100100, 100101): they give no findings until one does.", on)
        # and once the detector is there, it says they are on, and the plain report no longer names them
        rc, on = self.lab.run(self.lab.v5root, "import", "--rules-on", NX_PROMPT="")
        self.assertEqual(rc, 0, on)
        self.assertIn("Your rules are switched on.", on)
        self.assertNotIn("no detector runs", open(self.home5("reports", "ruleset-report.md")).read())
        self.assertEqual(json.load(open(self.home5("ruleset-no-detector.json")))["not_running"], [])

    def test_one_rule_left_out_of_its_detector(self):
        f, out, rep, rr = self.run_import("one")
        self.assertIn("  Your rules    done (2 loaded: 1 switched on, 1 not running: no detector, see To do later)", out.splitlines())
        self.assertIn("Your rule 100100 (of wazuh4-local) is loaded, but no detector runs it, so it gives no findings on Wazuh "
                      "5.0.4 (the ruleset tool said: it is not in the custom space).", rep)
        self.assertIn("and active, except 1 of the 2 loaded: not running, no detector runs it (rule 100100; see To do later)", rep)
        self.assertIn("| Migrated | 1 | Converted for Wazuh 5.0.4, checked against your old alerts and switched on. |", rr)
        self.assertIn("| Loaded, but no detector runs them | 1 |", rr)

    def test_the_ruleset_tool_exits_1_and_names_them(self):
        """Since the ruleset tool 1.3.0, activate exits 1 and names each rule no detector runs (report.json
        activate.rules_without_detector): the import does not fail, reads the rules from that list, and the ruleset
        tool's own advice (run apply, verify and activate) never reaches the screen"""
        f, out, rep, rr = self.run_import("one")
        self.assertNotIn("failed", out.lower())
        self.assertNotIn("refused", out)
        self.assertNotIn("run apply", out)
        self.assertNotIn("activate again", out + rep)
        held = json.load(open(self.home5("ruleset-no-detector.json")))
        self.assertEqual([(x["id"], x["status"], x["table"]) for x in held["not_running"]],
                         [("100100", "it is not in the custom space", "Rules with no detector")])
        self.assertIn("(the ruleset tool said: it is not in the custom space). ", rep)
        self.assertIn("table \"Rules with no detector\".", rep)

    def test_any_other_exit_1_is_a_failure(self):
        """guard: an activate exit 1 that names no rule is not taken as switched on"""
        self.two_rules()
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_RMIG_ACTIVATE_EXIT1="1", FAKE_RMIG_REPRODUCED="2",
                                   FAKE_RMIG_NO_SAMPLE="0", **SHORT)
        self.assertNotEqual(rc, 0, out)
        self.assertNotIn("Your rules    done", out)
        self.assertIn("Wazuh 5.0.4 refused to switch on your rules", out)

    def test_every_rule_runs(self):
        """guard: nothing is said when every rule has its detector"""
        f, out, rep, rr = self.run_import("")
        self.assertIn("  Your rules    done (2, switched on)", out.splitlines())
        self.assertNotIn("no detector", out + rep + rr)


class TheRulesNoDetectorRunsAreReadFromTheRulesetTool(unittest.TestCase):
    """Since the ruleset tool 1.3.0, report.json activate.rules_without_detector names each rule no detector runs, and
    activate.rules_on_earlier_version the rules set aside that the detector of an earlier activate still runs (they give
    findings, on that version): only the first are said not running. Exit 1 that names no rule is a failure."""

    def setUp(self):
        self.mh = helpers.load(os.path.join(SRC, "mig_helper.py"), "mh_b48_held", extra_path=SRC)

    def work(self, act, log="activate: done\n"):
        w = tempfile.mkdtemp(prefix="b48-held-")
        self.addCleanup(shutil.rmtree, w, True)
        os.makedirs(os.path.join(w, "work"))
        open(os.path.join(w, "work", "mapping-applied.csv"), "w").write(
            "rule_id_4x,state,reasons,integration,resource_title,local_id,server_id\n"
            "100100,AUTO,,acme,r,l-100100,s1\n100101,AUTO,,acme,r,l-100101,s2\n100102,AUTO,,acme,r,l-100102,s3\n")
        json.dump({"activate": act}, open(os.path.join(w, "report.json"), "w"))
        open(os.path.join(w, "activate.log"), "w").write(log)
        return w

    def test_read_from_the_list(self):
        w = self.work({"detectors": [{"name": "d-acme", "index": "wazuh-events-v5-other", "status": "created"}],
                       "rules_without_detector": [
                           {"rule": "100100", "detector": "d-acme", "integration": "acme", "reason": "detector name taken"},
                           {"rule": "100101", "detector": "d-acme", "integration": "acme", "reason": "integration set aside"}],
                       "rules_on_earlier_version": ["100101"]})
        out = os.path.join(w, "held.json")
        with contextlib.redirect_stdout(io.StringIO()):
            self.mh.ruleset_held(w, out)
        d = json.load(open(out))
        self.assertEqual(d["loaded"], 3)
        self.assertEqual(d["on_earlier_version"], ["100101"])
        self.assertEqual([(x["id"], x["index"], x["status"]) for x in d["not_running"]],
                         [("100100", "wazuh-events-v5-other", "a detector that is not the tool's has the name of its detector")])
        self.assertEqual(self.mh.activate_exit1(w, os.path.join(w, "activate.log")), 0)

    def test_an_exit_1_that_names_no_rule(self):
        w = self.work({"detectors": [], "rules_without_detector": [], "rules_on_earlier_version": []})
        self.assertEqual(self.mh.activate_exit1(w, os.path.join(w, "activate.log")), 1)
        w = self.work({"detectors": [], "rules_without_detector": [{"rule": "100100", "reason": "not in custom"}]},
                      "activate: stopped: The promotion test -> custom failed.\n")
        self.assertEqual(self.mh.activate_exit1(w, os.path.join(w, "activate.log")), 1)
        w = self.work({"detectors": [], "result": "detectors left out: d-acme"})      # an older ruleset tool
        self.assertEqual(self.mh.activate_exit1(w, os.path.join(w, "activate.log")), 4)


class TheRulesetReportNamesYourLists(unittest.TestCase):
    """RC 3 test (slot 9): a migrated CDB list of the person's was named only in the ruleset tool's full report, and a list
    that works differently on Wazuh 5.0.4 was said nowhere else. The plain report names each list of the person's, with
    the ruleset tool's words when it is not exact; the package's own lists are left out. Items as the ruleset tool 1.2.0
    writes them."""
    ITEMS = [
        {"codes": [{"code": "RM-L-PREFIX-KEYS", "details": ["1 prefix key(s)"], "state": "AUTO", "text": "The list has network "
                    "prefix keys (ending in '.'): they become ip_cidr_match lookups (IPv4 only)."}], "fidelity": "approximate",
         "file": "etc/lists/bad-hosts", "kind": "list", "line": 1, "ref": "list:etc/lists/bad-hosts", "state": "AUTO"},
        {"codes": [{"code": "RM-X-TRANSLATED", "details": [], "state": "AUTO", "text": "Translated with no difference from 4.x "
                    "that the tool knows of."}], "fidelity": "exact", "file": "etc/lists/test-bad-ips", "kind": "list", "line": 1,
         "ref": "list:etc/lists/test-bad-ips", "state": "AUTO"},
        {"codes": [{"code": "RM-X-TRANSLATED", "details": [], "state": "AUTO", "text": "Translated with no difference."}],
         "fidelity": "exact", "file": "etc/lists/audit-keys", "kind": "list", "line": 1, "ref": "list:etc/lists/audit-keys", "state": "AUTO"}]

    def report(self, items):
        mh = helpers.load(os.path.join(SRC, "mig_helper.py"), "b46_mig_helper_lists", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="b46-lists-")
        self.addCleanup(shutil.rmtree, d, True)
        open(os.path.join(d, "report.md"), "w").write(LAB_REPORT.replace("{D}", d))
        json.dump({"items": items}, open(os.path.join(d, "report.json"), "w"))
        with mock.patch.object(mh, "ruleset_kinds", lambda w: {"covered": {}}):
            return open(mh.person_report(d, None, "on")).read()

    def test_each_list_of_yours_is_named(self):
        t = self.report(self.ITEMS)
        self.assertIn("Your lists, migrated with the rules that use them: etc/lists/bad-hosts (approximate: The list has network "
                      "prefix keys (ending in '.'): they become ip_cidr_match lookups (IPv4 only)); etc/lists/test-bad-ips.", t)
        self.assertNotIn("audit-keys", t)

    def test_no_line_without_a_list_of_yours(self):
        """guard"""
        self.assertNotIn("Your lists", self.report(self.ITEMS[2:]))

    def test_the_guide_points_to_the_plain_report(self):
        g = open(os.path.join(DOCS, "guide", "migration", "import.md")).read()
        self.assertIn("`/root/wazuh-migrate/import/reports/ruleset-report.md` names\neach of your lists", g)


class TheFindingsOfYourRulesAreWhereTheyLand(_Lab):
    """Since the ruleset tool 1.2.0, rules on the sshd and sudo stock rules are built on the integration system-auth, so
    their findings land in wazuh-findings-v5-system-activity, not -other (each rule's findings go to the findings index of
    its integration's category). Every migrated rule carries the tag wazuh4.rule.<its 4.x ID>, and its findings with it;
    the dashboard shows them in Threat Hunting > Findings. No line points a migrated rule at one index."""

    def test_no_line_names_one_index_for_every_migrated_rule(self):
        for f in ("migrate.sh", "next_flow.py", "report.py", "mig_helper.py"):
            self.assertNotIn("wazuh-findings-v5-other", open(os.path.join(SRC, f)).read(), f)
            self.assertNotIn("detector view does not count", open(os.path.join(SRC, f)).read(), f)
        self.assertNotIn("wazuh-findings-v5-other", open(os.path.join(DOCS, "guide", "migration", "import.md")).read())

    def test_the_finish_note_says_where_and_how_to_search(self):
        nf = helpers.load(os.path.join(SRC, "next_flow.py"), "nf_findings", extra_path=SRC)
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, "decisions.json")
            json.dump({"ruleset-hints": {"review": {"migrate": [{"rule": "100110", "integration": "wazuh4-on-system-auth"}]}}}, open(p, "w"))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                nf.cmd_finish_notes(p)
        self.assertIn("The findings of your migrated rules are in the Wazuh 5.0.4 dashboard, Threat Hunting > Findings: search "
                      "wazuh.rule.tags: wazuh4.rule.* for all of them, or wazuh4.rule.ID for one (ID: its Wazuh 4.x rule ID).",
                      buf.getvalue())

    def test_the_report_says_where_to_look(self):
        f, _ = self.export()
        self.import_(f)
        rep = open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read()
        self.assertIn("- Findings of your own rules: Threat Hunting > Findings, search wazuh.rule.tags: wazuh4.rule.* (one rule: "
                      "wazuh4.rule.ID, its Wazuh 4.x ID).", rep)
        self.assertNotIn("wazuh-findings-v5-other", rep)


class BringBackARuleLeftOut(_Lab):
    """RC 3 test (slot 13), second part: a rule left out (it builds on a Wazuh 4.x stock rule) could not be brought back.
    Its answer changed in the decisions file ("ruleset" > "stock") left the ruleset part's digest equal, so `import FILE
    --only ruleset` skipped convert, load and activate as done, said "done", and the "Rule N was not migrated" item went
    away while the rule was still missing. A changed stock answer now converts, loads and activates again (the rules
    already loaded and active are updated in place, the new one added); a run that changes nothing says so, with the
    way to bring the rule back; the item stays until a load builds the rule."""

    def dec_path(self):
        return os.path.join(self.lab.home(self.lab.v5root), "import", "decisions.json")

    def report(self):
        return open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read()

    def first_import(self):
        f, _ = self.export()
        rc, out = self.import_(f, FAKE_RMIG_STOCK_ONE="1", NX_PROMPT="")      # the default run: the tool's recommended answers
        self.assertIn("Rule 100101 was not migrated", self.report())
        self.assertTrue(json.load(open(self.dec_path()))["ruleset"]["stock"]["rule:5710"].get("leave_out"))
        self.assertNotIn("were not converted again", out)          # guard: the first import converts
        custom = dict(rmig_server(self.lab)["custom"])
        self.assertEqual(len(custom), 1, custom)
        return f, custom

    def only_ruleset(self, f):
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, "--only", "ruleset", FAKE_RMIG_STOCK_ONE="1", **SHORT)
        self.assertEqual(rc, 0, out)
        return out

    def test_the_same_answers_say_so_with_the_way_back(self):
        f, custom = self.first_import()
        out = self.only_ruleset(f)
        self.assertRegex(out, r"Your rules were not converted again: the file and your answers are as at the last import\. To "
                              r"bring back a rule left out: change its answer in \S+/import/decisions\.json, \"ruleset\" > "
                              r"\"stock\", then run: sudo \S+ import \S+ --only ruleset")
        self.assertIn("Rule 100101 was not migrated", self.report())          # the item stays
        self.assertIn("leave rule 100101 out for now", self.report())         # and the answer taken, still true
        self.assertEqual(rmig_server(self.lab)["custom"], custom)

    def test_a_changed_answer_brings_the_rule_back(self):
        f, custom = self.first_import()
        d = json.load(open(self.dec_path()))
        d["ruleset"]["stock"]["rule:5710"].update(decided_by="user", leave_out=False, integration="system-auth",
                                                  selection={"event.action": "authentication-failure"})
        json.dump(d, open(self.dec_path(), "w"), indent=1)
        out = self.only_ruleset(f)
        self.assertNotIn("were not converted again", out)
        self.assertRegex(out, r"(?m)^  Your rules +done \(2, switched on\)$")
        self.assertNotIn("Rule 100101 was not migrated", self.report())
        # the tool's answer the person replaced is no longer said as taken (RC 3 test: it stayed after the route)
        self.assertNotIn("leave rule 100101 out for now", self.report())
        after = rmig_server(self.lab)["custom"]
        self.assertEqual(len(after), 2, after)
        for k in custom:                     # the rule already loaded and active: the same copy, updated in place
            self.assertIn(k, after)
        # nothing changed since: not converted again, and no line about a rule left out (none is)
        out = self.only_ruleset(f)
        self.assertNotIn("were not converted again", out)
        logs = sorted(glob.glob(os.path.join(self.lab.home(self.lab.v5root), "import", "logs", "run-*.log")))
        self.assertNotIn("   step  ruleset: convert", open(logs[-1]).read())       # the steps done stay done
        self.assertEqual(rmig_server(self.lab)["custom"], after)

    def test_unit_the_answer_taken_goes_once_a_load_builds_the_rule(self):
        home = os.path.join(self.lab.tmp, "home-e2")
        line = ("one of your rules depends on a Wazuh 4.x rule that Wazuh 5.0.4 does not have: leave rule 100101, 100102 out "
                "for now: it is listed at the end, to set up again on Wazuh 5.0.4 (recommended)")
        dec = {"ruleset": {"stock": {"rule:5710": {"used_by": ["rule:100101", "rule:100102"], "leave_out": True}}}}
        fakehost.write(os.path.join(home, "work", "ruleset-migration", "report.json"), json.dumps(
            {"items": [{"kind": "rule", "ref": "rule:100101", "state": "DECISION"}, {"kind": "rule", "ref": "rule:100102", "state": "DECISION"}]}))
        self.assertFalse(cases.REPORT.left_out_since_built(line, dec, home))
        dec["ruleset"]["stock"]["rule:5710"].update(leave_out=False, integration="system-auth", selection={"a": "b"})
        self.assertFalse(cases.REPORT.left_out_since_built(line, dec, home))     # answered, not built yet: still true
        fakehost.write(os.path.join(home, "work", "ruleset-migration", "report.json"), json.dumps(
            {"items": [{"kind": "rule", "ref": "rule:100101", "state": "AUTO"}, {"kind": "rule", "ref": "rule:100102", "state": "AUTO"}]}))
        self.assertTrue(cases.REPORT.left_out_since_built(line, dec, home))
        self.assertFalse(cases.REPORT.left_out_since_built("users: keep (recommended)", dec, home))      # guard: other answers stay

    def test_unit_the_item_stays_until_a_load_builds_the_rule(self):
        home = os.path.join(self.lab.tmp, "home-e")
        fakehost.write(os.path.join(home, "work", "ruleset-migration", "report.json"), json.dumps(
            {"items": [{"kind": "rule", "ref": "rule:100101", "state": "DECISION"}, {"kind": "rule", "ref": "rule:100100", "state": "AUTO"}]}))
        changed = {"ruleset": {"stock": {"rule:5710": {"used_by": ["rule:100101"], "decided_by": "user", "leave_out": False,
                                                       "integration": "system-auth", "selection": {"a": "b"}}}}}
        self.assertTrue(any(l.startswith("Rule 100101 was not migrated") for l in cases.REPORT.rules_left(changed, (), home)))
        fakehost.write(os.path.join(home, "work", "ruleset-migration", "report.json"), json.dumps(
            {"items": [{"kind": "rule", "ref": "rule:100101", "state": "AUTO"}]}))
        self.assertEqual(cases.REPORT.rules_left(changed, (), home), [])


class AHandStockAnswerOnTheRealRulesetTool(unittest.TestCase):
    """The same, with the real ruleset tool at the pinned version and the 4.14.10 stock ruleset: rule 100120 on the PAM rule 5503 (not in
    the tool's stock table) is left at DECISION; the answer written by hand, with our own keys (decided_by, leave_out),
    changes the ruleset part's digest, and rmig plan + build take it and build the rule; the "not migrated" item follows
    what was built."""
    RULES = """<group name="local,">
  <rule id="100120" level="10">
    <if_sid>5503</if_sid>
    <user>root</user>
    <description>PAM: login failure for root</description>
  </rule>
  <rule id="100121" level="3">
    <if_sid>5715</if_sid>
    <description>sshd: a login we track</description>
  </rule>
</group>
"""

    @unittest.skipUnless(RMIG and STOCK_2, "needs MIG_TEST_RMIG_DIR and MIG_TEST_STOCK_RULESET")
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="b46-hand-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.src, self.w = os.path.join(self.t, "src", "etc"), os.path.join(self.t, "home", "work", "ruleset-migration")
        fakehost.write(os.path.join(self.src, "ossec.conf"), cases.OSSEC_CONF)
        fakehost.write(os.path.join(self.src, "rules", "local_rules.xml"), self.RULES)
        os.makedirs(os.path.join(self.src, "decoders"))
        os.makedirs(os.path.join(self.src, "lists"))
        self.rmig("migrate", "--source", self.src, "--stock-dir", STOCK_2, "--workdir", self.w, "--engine-helpers", "5.0", "--findings", "all")

    def rmig(self, *a):
        r = subprocess.run([sys.executable, "-m", "rmig"] + list(a), cwd=RMIG, capture_output=True, text=True, timeout=300)
        self.assertIn(r.returncode, (0, 1), r.stdout + r.stderr)       # 1: done, with a question open
        return r.returncode

    def states(self):
        return {i["ref"]: i["state"] for i in json.load(open(os.path.join(self.w, "report.json")))["items"] if i.get("kind") == "rule"}

    def digest(self, flow):
        """migrate.sh's part_digest ruleset, the function alone, on an empty file manifest and these answers"""
        b = os.path.join(self.t, "bundle")
        os.makedirs(b, exist_ok=True)
        open(os.path.join(b, "MANIFEST.sha256"), "w").write("")
        p = os.path.join(self.t, "flow.json")
        json.dump(flow, open(p, "w"))
        text = open(os.path.join(SRC, "migrate.sh")).read()
        fn = text[text.index("part_digest() {"):]
        fn = fn[:fn.index("\n}\n") + 3]
        r = subprocess.run(["bash", "-c", fn + "\npart_digest ruleset\n"], capture_output=True, text=True, timeout=60,
                           env=dict(os.environ, HERE=SRC, BUNDLE_DIR=b, MIGRATION_DECISIONS=p))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout.strip()

    def test_the_answer_builds_the_rule_and_the_item_follows(self):
        self.assertEqual(self.states(), {"rule:100120": "DECISION", "rule:100121": "AUTO"})
        entry = json.load(open(os.path.join(self.w, "decisions.json")))["stock"]["rule:5503"]
        self.assertEqual(entry["used_by"], ["rule:100120"])
        left = {"ruleset": {"stock": {"rule:5503": dict(entry, decided_by="tool-recommended", leave_out=True)}}}
        home = os.path.join(self.t, "home")
        self.assertTrue(any(l.startswith("Rule 100120 was not migrated") for l in cases.REPORT.rules_left(left, (), home)))
        back = {"ruleset": {"stock": {"rule:5503": dict(entry, decided_by="user", leave_out=False, integration="system-auth",
                                                         selection={"event.action": "authentication-failure"})}}}
        self.assertNotEqual(self.digest(left), self.digest(back))          # the changed answer reopens the ruleset steps
        self.assertEqual(self.digest(back), self.digest(json.loads(json.dumps(back))))     # guard: the same answers, the same digest
        # not built yet: the item stays, whatever the answer says now
        self.assertTrue(any(l.startswith("Rule 100120 was not migrated") for l in cases.REPORT.rules_left(back, (), home)))
        d = json.load(open(os.path.join(self.w, "decisions.json")))
        d["stock"] = back["ruleset"]["stock"]
        json.dump(d, open(os.path.join(self.w, "decisions.json"), "w"), indent=1)
        self.rmig("plan", "--workdir", self.w, "--findings", "all")
        self.rmig("build", "--workdir", self.w, "--source", self.src, "--stock-dir", STOCK_2, "--engine-helpers", "5.0", "--findings", "all")
        self.assertEqual(self.states(), {"rule:100120": "AUTO", "rule:100121": "AUTO"})
        self.assertTrue(glob.glob(os.path.join(self.w, "out", "integrations", "*", "rules", "100120.json")))
        self.assertEqual(cases.REPORT.rules_left(back, (), home), [])


class ACustomRuleFileBeforeAStockFileIsBuilt(_Ruleset):
    """An import stopped at the ruleset step with KeyError: 'stock-rule:0850-audit_rules.xml:11', and then with
    FileNotFoundError on decisions.json. Wazuh 4.x links a stock <if_group> or <if_matched_group> rule to each rule of
    that group loaded before it, so a custom rule file whose name sorts before a stock rule file gives its rules stock
    child rules. The ruleset tool 1.3.0 stopped on them with a traceback and exit 1, its code for "questions open", and
    wrote no decisions.json; since 1.3.1 it builds them. The import's own step, with the real ruleset tool and the
    4.14.10 stock ruleset: one rule per stock link (group audit and rule 92600 of 0850-audit_rules.xml,
    authentication_failed and 60204 of 0580-win-security_rules.xml, connection_attempt and 40601 of
    0280-attack_rules.xml)."""
    DECODERS = """<decoder name="acme-gw">
  <program_name>^acme-gw$</program_name>
</decoder>
<decoder name="acme-gw-fields">
  <parent>acme-gw</parent>
  <regex>user=(\\S+) action=(\\S+)</regex>
  <order>user, action</order>
</decoder>
"""
    RULE = """<group name="acme-gw,%s,">
  <rule id="%s" level="5">
    <decoded_as>acme-gw</decoded_as>
    <match>%s</match>
    <description>ACME gateway: %s.</description>
  </rule>
</group>
"""
    LINKS = (("audit", "100500", "config-change", "configuration changed", "92600"),
             ("authentication_failed", "100501", "login-denied", "login denied", "60204"),
             ("connection_attempt", "100502", "probe", "connection probe", "40601"))
    BUILT = {"rule:100500": "AUTO", "rule:100501": "AUTO", "rule:100502": "AUTO"}

    def shell(self, tree, name):
        sh = helpers.Shell(os.path.join(tree, "migrate.sh"), stop_marker="###### main\n")   # as EveryManagersAlertLevelIsKept
        self.addCleanup(sh.close)
        lib = open(sh.lib).read()
        open(sh.lib, "w").write("set -- __step\n" + lib)
        etc = os.path.join(sh.bundle, "ruleset-src", "etc")
        fakehost.write(os.path.join(etc, "ossec.conf"), cases.OSSEC_CONF)
        fakehost.write(os.path.join(etc, "decoders", "acme-gw_decoders.xml"), self.DECODERS)
        fakehost.write(os.path.join(etc, "rules", name), "".join(self.RULE % l[:4] for l in self.LINKS))
        os.makedirs(os.path.join(etc, "lists"))
        os.symlink(STOCK_2, os.path.join(sh.bundle, "ruleset-src", "ruleset"))
        return sh

    def build(self, sh, env=None):
        return super().build(sh, dict({"STATE": os.path.join(sh.tmp, "state"), "LOGS": os.path.join(sh.tmp, "logs"),
                                       "RESULTS": os.path.join(sh.tmp, "results")}, **(env or {})))

    def built(self, name):
        sh = self.shell(SRC, name)
        rc, out = self.build(sh)
        self.assertNotIn("Traceback", out)
        self.assertNotIn("KeyError", out)
        self.assertIn("rmig migrate exit 0 ", out)
        self.assertIn(rc, (0, 3), out)                                 # 3: the review question is open
        self.assertEqual(self.rdec(sh)["stock"], {})                   # decisions.json is written, with no question
        rules = {i["ref"]: i for i in self.report(sh)["items"] if i.get("kind") == "rule"}
        self.assertEqual({r: i["state"] for r, i in rules.items()}, self.BUILT)
        for rid in ("100500", "100501", "100502"):
            self.assertTrue(glob.glob(os.path.join(sh.bundle, "ruleset-migration", "out", "integrations", "*", "rules", rid + ".json")), rid)
        return {r: " ".join(i.get("notes") or []) for r, i in rules.items()}

    @unittest.skipUnless(RMIG and STOCK_2, "needs MIG_TEST_RMIG_DIR and MIG_TEST_STOCK_RULESET")
    def test_the_rules_with_stock_child_rules_are_built(self):
        notes = self.built("0100-acme-gw_rules.xml")
        for _, rid, _, _, stock in self.LINKS:                         # the case is the one meant: each stock rule is named
            self.assertIn(stock, notes["rule:" + rid])

    @unittest.skipUnless(RMIG and STOCK_2, "needs MIG_TEST_RMIG_DIR and MIG_TEST_STOCK_RULESET")
    def test_the_plain_report_says_what_the_notes_say(self):
        """#1322: the notes on the stock child rules reach the plain report and ruleset-notes.json (ruleset_notes)"""
        sh = self.shell(SRC, "0100-acme-gw_rules.xml")
        rc, out = self.build(sh)
        self.assertIn(rc, (0, 3), out)
        w = os.path.join(sh.bundle, "ruleset-migration")
        sc = MH.ruleset_notes(w)["stock_children"]
        self.assertTrue(sc.get("100500") and sc.get("100501"), sc)
        t = open(MH.person_report(w)).read()
        self.assertIn("- Rule 100500: rule 100500 raises a finding on the events of stock child rule", t)
        self.assertIn("stock child rule 60204 counts events", t)

    @unittest.skipUnless(RMIG and STOCK_2, "needs MIG_TEST_RMIG_DIR and MIG_TEST_STOCK_RULESET")
    def test_the_same_rules_after_the_stock_files_have_no_stock_child_rule(self):
        """guard: the file name's place among the stock files makes the case, not the rules"""
        notes = self.built("acme-gw_rules.xml")
        self.assertEqual(set(notes.values()), {""})
