"""E18 fold (B6, 2026-11-28): the findings of E18-aio-same (A) and E18-cluster-deb (D), each with a case that fails on the
tree before the fold unless marked guard. The in-memory indexer
of test_b1 now behaves as the real ISM did on the lab: an index a policy was attached to is not started until ISM's next
check (explain shows its policy but no version), it then starts on the policy as it was when attached, and a
change_policy is applied at that next check only."""
import contextlib
import datetime
import io
import json
import os
import re
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

import helpers
import fakehost
import test_b1_export_import as B1
import test_e14_fold as E14

SRC = helpers.SRC
_Lab = E14._Lab


def quiet(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        r = fn(*a, **k)
    return r, buf.getvalue()


# ================================================================================================ item 1 (A1, blocker)
class _Retention(unittest.TestCase):
    HL = B1.HistoryLoadAdd.HL
    LU = B1.ArchivesLoad.LU

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="e18-ret-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.mem = B1.MemIndexer()

    def run_hl(self, cmd, bundle, state, retention):
        HL = self.HL
        argv = ["history_load.py", cmd, "--bundle", bundle, "--state-dir", state, "--cluster-name", "wazuh", "--agent-ids",
                "not-carried", "--retention", retention, "--workers", "1", "--breaker-max", "0", "--add"]
        tmpl = {"index_patterns": [HL.MAIN_PREFIX + "*"], "template": {"mappings": {"_meta": dict(HL.MARK)}}}
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(HL, "Api", lambda a: self.mem), \
                mock.patch.object(HL, "build_template", lambda api, b, p, ids, reg=None: (dict(tmpl, template={"mappings": {"_meta": dict(HL.MARK, wazuh_migration_bundle=b.man["bundle_id"])}}), 1, {})), \
                mock.patch.object(HL, "url_is_local", lambda u: False), mock.patch.object(HL, "ISM_POLL_S", 0.01, create=True), \
                contextlib.redirect_stdout(buf):
            try:
                HL.main()
                rc = 0
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else 1
        return rc, buf.getvalue()

    def bundles(self):
        now = datetime.date.today()
        d1 = (now - datetime.timedelta(days=60)).strftime("%Y.%m.%d")
        d2 = (now - datetime.timedelta(days=20)).strftime("%Y.%m.%d")
        b1 = B1.history_bundle(os.path.join(self.t, "b1"), {"wazuh-alerts-4.x-" + d1: ["a1"], "wazuh-alerts-4.x-" + d2: ["b1"]}, "bundle-1")
        b2 = B1.history_bundle(os.path.join(self.t, "b2"), {"wazuh-alerts-4.x-" + d1: ["a1"], "wazuh-alerts-4.x-" + d2: ["b1", "b2"]}, "bundle-2")
        return b1, b2

    def a_minute_later(self):
        """As on the lab: a minute after an import, explain shows the policy of every month (not its version: ISM has
        not started them; its check comes about every 5 minutes)."""
        self.mem.hidden.clear()

    def legacy(self):
        return sorted(n for n in self.mem.idx if n.startswith((self.HL.MAIN_PREFIX, self.HL.CLOUD_PREFIX)))

    def ages(self):
        return {n: self.mem.runs_age(n) for n in self.legacy() if n in self.mem.attached}


class RetentionReachesMonthsNotStartedYetItem1(_Retention):
    """E18-aio-same A1 (blocker): import 2 with --alerts-retention 400d ran a minute after import 1, before ISM's check
    (about every 5 minutes) started the months import 1 loaded. The tool read "its own policy, no version shown yet" as
    current and did not move them; ISM then started them on the policy as it was when attached (90 days). The screen
    said 400 days; August would have been deleted two days later."""

    def test_a_second_import_before_ism_started_the_months_moves_them_all(self):
        b1, b2 = self.bundles()
        self.assertEqual(self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")[0], 0)
        self.a_minute_later()                                                        # ISM has not run in between
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "400d")
        self.assertEqual(rc, 0, out)
        self.mem.ism_run()
        self.assertTrue(self.ages())
        self.assertEqual(self.ages(), dict.fromkeys(self.ages(), "400d"))

    def test_a_second_import_after_ism_started_the_months_moves_them_all(self):
        """guard: the case E16 fixed (ISM shows the version), with the more real fake"""
        b1, b2 = self.bundles()
        self.assertEqual(self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")[0], 0)
        self.mem.ism_run()
        self.assertEqual(self.run_hl("apply", b2, os.path.join(self.t, "s2"), "400d")[0], 0)
        self.mem.ism_run()
        self.assertEqual(self.ages(), dict.fromkeys(self.ages(), "400d"))

    def test_the_moved_months_are_named_for_the_screen(self):
        b1, b2 = self.bundles()
        self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")
        self.a_minute_later()
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "400d")
        later = sorted(set(re.findall(r"(?m)^LATER (\S+)$", out)))
        self.assertEqual(later, self.legacy(), out)

    def test_each_index_is_moved_once_in_a_run(self):
        """E18-aio-same A5: the log moved each index twice (the move shows in ISM only after its next check)"""
        b1, b2 = self.bundles()
        self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")
        self.mem.ism_run()
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "400d")
        moves = re.findall(r"(?m)^  (\S+): moved from the retention policy", out)
        self.assertTrue(moves, out)
        self.assertEqual(len(moves), len(set(moves)), out)

    def test_an_import_with_the_same_retention_moves_nothing(self):
        """The policy is written again on every import (a new version number, the same 90 days): nothing to move, and
        nothing said on screen."""
        b1, b2 = self.bundles()
        self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")
        self.mem.ism_run()
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "90d")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("moved from", out)
        self.assertNotRegex(out, r"(?m)^LATER ")

    def test_when_ism_refuses_the_move_on_a_month_not_started_it_is_attached_again(self):
        b1, b2 = self.bundles()
        self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")
        self.a_minute_later()
        real = self.mem.handle

        def refuse(method, path, body):
            if path.startswith("/_plugins/_ism/change_policy/"):
                n = path.split("?")[0].rsplit("/", 1)[1]
                if not self.mem.started.get(n):
                    return 200, {"updated_indices": 0, "failures": True, "failed_indices": [{"index_name": n, "reason": "not initialized"}]}
            return real(method, path, body)
        self.mem.handle = refuse
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "400d")
        self.assertEqual(rc, 0, out)
        self.mem.ism_run()
        self.assertEqual(self.ages(), dict.fromkeys(self.ages(), "400d"))
        rc, out = self.run_hl("prove", b2, os.path.join(self.t, "s2"), "400d")
        self.assertEqual(rc, 0, out)


class ArchivesRetentionReachesMonthsNotStartedYetItem1(_Retention):
    """The same for the archives (load_unchanged.py): the lab's archives stayed on 365 days after import 2 asked 400."""
    setUp = B1.ArchivesLoad.setUp
    IDX = "wazuh-legacy-4x-archives-%s" % datetime.date.today().strftime("%Y.%m")

    def run_lu(self, bundle, state, retention):
        return B1.ArchivesLoad.run_lu(self, bundle, state, "--add", "--retention", retention)

    def bundle(self, name, ids):
        return B1.history_bundle(os.path.join(self.t, name), {"wazuh-archives-4.x-%s.01" % datetime.date.today().strftime("%Y.%m"): ids}, name)

    def test_a_second_import_before_ism_started_the_month_moves_it(self):
        self.assertEqual(self.run_lu(self.bundle("a1", ["x1"]), os.path.join(self.t, "s1"), "365d")[0], 0)
        self.a_minute_later()
        rc, err = self.run_lu(self.bundle("a2", ["x1", "x2"]), os.path.join(self.t, "s2"), "400d")
        self.assertEqual(rc, 0, err)
        self.mem.ism_run()
        self.assertEqual(self.mem.runs_age(self.IDX), "400d")

    def test_the_same_retention_again_moves_nothing(self):
        """guard"""
        self.run_lu(self.bundle("a1", ["x1"]), os.path.join(self.t, "s1"), "365d")
        self.mem.ism_run()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc, err = self.run_lu(self.bundle("a2", ["x1", "x2"]), os.path.join(self.t, "s2"), "365d")
        self.assertEqual(rc, 0, err)
        self.assertNotIn("moved to the retention", err)


class RetentionScreenSaysWhatIsTrueItem1(_Lab):
    """A1: the screen said "kept 400 days" while the indexer ran 90 on eight months. It now says that the months loaded
    earlier get the new time within a few minutes (the indexer applies it by itself)."""

    def test_a_longer_retention_on_a_later_import_says_when_it_applies(self):
        f, _ = self.export()
        self.import_(f)                     # B10: the long output (the short screen leaves these lines to the report)
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("e18-new"))
        f2, _ = self.export()
        rc, out = self.import_(f2, "--alerts-retention", "400d")
        self.assertIn("kept 400 days from the newest day of each month, as you set it", out)
        self.assertIn("2 months loaded earlier get it within a few minutes (the indexer applies it by itself)", out)

    def test_an_unchanged_retention_says_nothing_more(self):
        """guard"""
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("e18-new"))
        f2, _ = self.export()
        rc, out = self.import_(f2)
        self.assertNotIn("within a few minutes", out)


# ================================================================================================ item 2 (D1)
SS = helpers.load(os.path.join(SRC, "settings_stage.py"), "e18_settings_stage", extra_path=SRC)
IS = helpers.load(os.path.join(SRC, "identity_stage.py"), "e18_identity_stage", extra_path=SRC)
PCI = ('<agent_config>\n  <labels>\n    <label key="compliance.scope">pci</label>\n  </labels>\n  <syscheck>\n    <frequency>3600'
       '</frequency>\n  </syscheck>\n</agent_config>\n<agent_config os="Linux">\n  <syscheck>\n    <directories check_all="yes" '
       'realtime="yes">/opt/acme/conf</directories>\n  </syscheck>\n</agent_config>\n')


class UnchangedImportAfterTheUpgradeRestartsNothingItem2(unittest.TestCase):
    """E18-cluster-deb D1: an unchanged second import (after --upgrade-agents) restarted the 5.x master: the upgrade's
    post-upgrade pass had set pci-scope for Wazuh 5.x agents (its labels taken out, the real cleaner's output); the
    identity stage found that file "different" from the 4.x one, sent the 4.x one back and restarted ("manager restart
    (apply agent.conf of pci-scope)"); the pre-upgrade pass then found it "already as cleaned" (the lab read the
    difference as indentation: the restart had already put the 4.x text back)."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="e18-d1-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.groups = os.path.join(self.t, "groups4")
        os.makedirs(os.path.join(self.groups, "pci-scope"))
        open(os.path.join(self.groups, "pci-scope", "agent.conf"), "w").write(PCI)
        self.shared = os.path.join(self.t, "shared")
        os.makedirs(os.path.join(self.shared, "pci-scope"))
        open(os.path.join(self.shared, "pci-scope", "agent.conf"), "w").write(PCI)     # what import 1 left
        self.dec = os.path.join(self.t, "decisions.json")
        self.post = os.path.join(self.t, "groups-post")
        self.uploads = []

    def groups_pass(self, phase, *extra):
        work = os.path.join(self.t, "w-" + phase)

        def up(g, data):        # the 5.x API writes the file it is sent
            self.uploads.append((phase, g))
            open(os.path.join(self.shared, g, "agent.conf"), "wb").write(data)
            return 200, {"error": 0}
        argv = ["groups", "--phase", phase, "--groups", self.groups, "--decisions", self.dec, "--work",
                self.post if phase == "post-upgrade" else work, "--shared", self.shared] + list(extra)
        if phase == "post-upgrade":
            argv += ["--versions", json.dumps({"pci-scope": {"002": "Wazuh v5.0.0"}})]
        with mock.patch.object(SS, "upload_group_conf", up):
            rc, out = quiet(SS.main, argv)
        self.assertEqual(rc, 0, out)
        return out, work

    def upgrade(self):
        self.groups_pass("post-upgrade")
        held = open(os.path.join(self.shared, "pci-scope", "agent.conf")).read()
        self.assertNotIn("<labels>", held)            # the real cleaner takes them out for Wazuh 5.x agents
        return held

    def identity_uploads(self, record_pre=None, conf=PCI):
        m = {"groups": [{"name": "pci-scope", "agent_conf": conf}]}
        a = types.SimpleNamespace(expected_conf=record_pre, expected_conf_post=os.path.join(self.post, "uploaded.json"),
                                  state=os.path.join(self.t, "identity-stage"))
        exp = IS.expected_for(a, m)
        calls = []

        class Api:
            def call(self, method, path, *x, **k):
                calls.append((method, path))
                return 200, {"error": 0}
        st = types.SimpleNamespace(will_write=lambda what: calls.append(("will_write", what)), journal=lambda **k: None)
        with mock.patch.object(IS, "SHARED", self.shared):
            IS.do_groups(Api(), st, self.t, m, {"pci-scope"}, set(), __import__("collections").Counter(), exp)
        return [c for c in calls if c[0] == "PUT"]

    def test_the_identity_stage_keeps_what_the_upgrade_set(self):
        self.upgrade()
        self.assertEqual(self.identity_uploads(), [])

    def test_the_pre_upgrade_pass_keeps_it_too_and_the_check_after_agrees(self):
        held = self.upgrade()
        out, work = self.groups_pass("pre-upgrade", "--post-record", os.path.join(self.post, "uploaded.json"))
        self.assertEqual([u for u in self.uploads if u[0] == "pre-upgrade"], [], out)
        self.assertEqual(open(os.path.join(self.shared, "pci-scope", "agent.conf")).read(), held)
        self.assertIn("as the agent upgrade left it", out)
        self.assertEqual(self.identity_uploads(record_pre=os.path.join(work, "uploaded.json")), [])    # the verify after

    def test_a_changed_4x_group_file_is_still_sent(self):
        """guard"""
        self.upgrade()
        self.assertTrue(self.identity_uploads(conf=PCI.replace("3600", "7200")))


# ================================================================================================ item 3 (A2, D2)
LAB_REPORT = """# Ruleset migration report

Source: `etc` (etc layout). Tool: rmig 0.1.0.

## Review before activate (mandatory)

Most detection of the usual sources is already in the 5.0 stock content: the tool migrates only the custom rules that 5.0 does not cover. The review is mandatory: `activate` stops (`RM-P-REVIEW-PENDING`) until decisions.json has `"review": "accepted"` (accepted).

| Custom rules | Count | Recommendation |
|---|---:|---|
| Covered by 5.0 stock | 0 | Not migrated: an enabled stock rule of the same source has the same MITRE technique. The match is by technique, not by condition: compare each pair in decisions.json (`covered`), and set `action` to `migrate` for a rule you still need. |
| Migrate | 5 | Built in out/ (a silencer as part of the rule it silences). Apply, verify, then activate. |
| Needs your decision | 1 | Answer the entries of decisions.json, then run plan again. |
| Manual recipe | 1 | Follow the recipe of each one ({D}/out/recipes). |
| Not applicable | 1 | Nothing to migrate (tuning, silencers, content 4.x never loads). |

## Summary

| `AUTO` | 15 | 78.9 % |
"""


class TheRulesetReportIsPlainItem3(unittest.TestCase):
    """E18-aio-same A2: the plain report still told the person to edit the decisions file ("set action to migrate",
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
        self.assertIn("| Your answers | 1 | Your answers in the terminal decide what happens to them. |", text)   # E21 1 words

    def test_no_path_is_doubled(self):
        d, text = self.report()
        self.assertNotIn("//", text)
        self.assertEqual(text.count(d + "/out/recipes"), 1, text)
        self.assertIn("the ruleset tool's full report: %s" % os.path.join(d, "report.md"), text)


class EveryDetailsLineIsThePlainReportItem3(_Lab):
    """E18-cluster-deb D2: the activation question's "Details:" named import/work/ruleset-migration/report.md, the ruleset
    tool's own report (RM- codes, decisions.json, rmig); the plain one is import/reports/ruleset-report.md."""

    def test_the_activation_question_points_to_the_plain_report(self):
        f, _ = self.export()
        self.lab.import_(f, "--passphrase-file", self.pf)
        E14.answer_all(self.lab)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_RMIG_REPRODUCED="1", FAKE_RMIG_NO_SAMPLE="1")
        self.assertEqual(rc, 3, out)
        home = os.path.join(self.lab.home(self.lab.v5root), "import")
        e = json.load(open(os.path.join(home, "decisions.json")))["ruleset-activate"][0]
        self.assertEqual(e["report"], os.path.join(home, "reports", "ruleset-report.md"))
        self.assertTrue(os.path.isfile(e["report"]))


# ================================================================================================ item 4 (A3, A4, D3, D4, A5, D5)
class TheSettingsReportRowsA3(_Lab):
    """E18-aio-same A3: syslog rows "left out, as you chose" when the person was never asked (the tool decided: the only
    possible answer); white_list "Wazuh 5.x has no such setting" beside "nothing: Wazuh 5.x always does this"; email,
    integration and active-response field by field; "383 setting(s) had the Wazuh 4.x default value, which Wazuh 5.x
    does not use" read as if 5.x ignored them."""

    def report(self):
        f, _ = self.export()
        self.import_(f)
        t = open(os.path.join(self.lab.home(self.lab.v5root), "import", "reports", "settings-report.md")).read()
        return t, [l for l in t.splitlines() if l.startswith("| ") and not l.startswith("| 4.x setting")]

    def test_a_choice_the_tool_made_is_not_said_as_the_persons(self):
        t, rows = self.report()
        syslog = [r for r in rows if "syslog_output" in r]
        self.assertEqual(len(syslog), 1, syslog)
        self.assertNotIn("as you chose", syslog[0])
        self.assertIn("set it up again on Wazuh 5.x", syslog[0])

    def test_no_row_contradicts_itself_and_one_row_per_section(self):
        t, rows = self.report()
        for r in rows:
            self.assertFalse("has no such setting" in r and "always does this" in r, r)
        for sec in ("email_alerts", "integration", "active-response"):
            self.assertEqual(len([r for r in rows if "ossec.conf: %s >" % sec in r]), 1, sec)
        self.assertNotIn("which Wazuh 5.x does not use", t)
        self.assertRegex(t, r"\d+ other setting\(s\) had their Wazuh 4\.x default value, which Wazuh 5\.x does not need")


class TheCtrlCNoteIsTrueAtEachRoundA4(_Lab):
    """E18-aio-same A4: "Ctrl-C stops without writing anything" was said at the second round of questions (the activation
    question), when agents, users and settings were already written."""

    def test_the_second_round_says_what_is_loaded_stays(self):
        f, _ = self.export()
        rc, scr = self.lab.tty(self.lab.v5root, ["import", f, "--passphrase-file", self.pf, "--ask"],     # B10: --ask asks them
                               [(r"Your choice \[\d\]: ", "")] * 2 + [(r"activate them now", "\x03")],
                               FAKE_RMIG_REPRODUCED="1", FAKE_RMIG_NO_SAMPLE="1", timeout=200)
        heads = re.findall(r"(?m)^\d+ questions? before the import can go on\..*$", scr)
        self.assertEqual(len(heads), 2, scr)
        self.assertIn("Ctrl-C stops without writing anything", heads[0])
        self.assertNotIn("without writing anything", heads[1])
        self.assertIn("Ctrl-C stops here: what is loaded stays (agents, users, settings), these answers are not saved", heads[1])
        self.assertNotIn("nothing was written", scr)


CON = helpers.load(os.path.join(SRC, "console.py"), "e18_console", extra_path=SRC)


class _Screen:
    def __init__(self):
        self.lines, self.last = [], datetime.datetime.now().timestamp()

    def say(self, text, kind="line", to_log=True):
        self.lines.append(text)
        self.last = datetime.datetime.now().timestamp()


class ThePackageRestartIsSaidD3(_Lab):
    """E18-cluster-deb D3: --upgrade-agents restarted both 5.x managers once to set the package location; the screen said
    only "The agent packages: ... (read from /root/artifact_urls.yaml)"."""

    def test_the_restart_is_said(self):
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.import_("--upgrade-agents", "--quiet", "--packages", "https://packages-dev.example/wpk/", FAKE_NO_PACKAGES="1")
        self.assertEqual(rc, 0, out)
        self.assertIn("The manager restarted once to use this package location (connected agents reconnect within seconds).", out)
        rc, out = self.lab.import_("--upgrade-agents", "--quiet", "--packages", "https://packages-dev.example/wpk/", FAKE_NO_PACKAGES="1")
        self.assertNotIn("restarted once to use this package location", out)        # set already: no restart, nothing said


class TheFirstWaitLineNamesEveryAgentD4(unittest.TestCase):
    """E18-cluster-deb D4: the first wait line said "waiting for 002, 004" while 003 waited its turn (a later wave); 003
    appeared from the fourth line on."""

    def test_the_agents_of_a_later_wave_are_named(self):
        a = CON.Agents(_Screen())
        a.line("  wave 0 (one canary per operating system): 002, 004")
        a.line("  wave 1: 003")
        a.line("upgrade plan: 3 agent(s) to upgrade in this run; 3 in all, 0 already on 5.x, 0 never connected")
        a.last = 0
        a.line("2026-11-27T23:31:49Z waiting for 2 agent(s): 002 (acme-m-01) requested, requested 60s ago, due by "
               "2026-11-27T23:50:49Z; 004 (acme-win-01) requested, requested 60s ago, due by 2026-11-27T23:50:49Z; the manager "
               "offers an upgrade to a 4.x agent on its poll, every 900s")
        self.assertIn("waiting for 002, 004, then 003: a Wazuh 4.x agent gets its upgrade", a.screen.lines[-1])


class SmallWordsAndTimesA5(unittest.TestCase):
    """E18-aio-same A5: the first "Still upgrading your agents (10 s so far)" came 22 s after the phase began."""

    def test_a_still_line_of_the_agents_phase_counts_from_the_phase(self):
        import time as _t
        scr = _Screen()
        w = CON.Words()
        w("=== PHASE 4 agents BEGIN")
        waits = CON.Waits(scr, w)
        waits.tick()
        waits.phase_since = _t.time() - 41
        waits.started("agents: upgrade in waves")
        waits.since = _t.time() - 13
        scr.last = _t.time() - 21
        waits.tick()
        self.assertRegex(scr.lines[-1], r"^   Still upgrading your agents \(4[12] s so far\)$")


class TheOldestMonthGoingSoonIsSaidD5(_Lab):
    """E18-cluster-deb D5: "the oldest month, 2026-08, is deleted on 2026-11-29", two days after the import, with no hint
    how to keep it longer."""

    def test_a_month_deleted_within_a_week_gets_a_line_with_the_option(self):
        f, _ = self.export()
        days = (datetime.date.today() - datetime.date(2026, 10, 31)).days + 3      # the fake's oldest month ends 2026-10-31
        self.assertGreater(days, 0)
        rc, out = self.import_(f, "--alerts-retention", "%dd" % days)       # B10: the long output
        self.assertRegex(out, r"the oldest month, 2026-10, is deleted on \d{4}-\d\d-\d\d\n\S* *That is within a week: to keep it "
                              r"longer, run the same command again with --alerts-retention and a longer time, for example "
                              r"--alerts-retention 400d\.")
        # B10 (J-A, J-C): and in the To do list, which the short screen shows
        self.assertRegex(out, r"  \d\. Your old alerts of 2026-10 are deleted on \d{4}-\d\d-\d\d, within a week: to keep them longer, run "
                              r"the same command again with --alerts-retention and a longer time, for example --alerts-retention 400d\.")

    def test_no_line_when_it_is_further_away(self):
        """guard"""
        f, _ = self.export()
        rc, out = self.import_(f, "--alerts-retention", "400d")
        self.assertNotIn("within a week", out)


# ================================================================================================ E18-cluster-rpm (R1-R5)
class AnAgentARestartCutOffIsNotToldToMoveR1(_Lab):
    """E18-cluster-rpm R1: import 2's last lines told the person to point 004 at this machine; 004 was only cut off by
    that import's own restart (the restart itself is D1, item 2)."""

    def test_an_agent_heard_from_a_moment_ago_is_said_as_reconnecting(self):
        f, _ = self.export()
        rc, out = self.import_(f, FAKE_BACK="001 002 003")       # B10: the long output (the short screen: its To do list)
        self.assertIn("3 reconnecting by themselves (they were connected to Wazuh 5.x a moment ago)", out)
        self.assertNotIn("point the address", out)
        self.assertIn("Next: upgrade the connected agents to Wazuh 5.x", out)


class TheUpgradeWordsR2R3R5(unittest.TestCase):
    """E18-cluster-rpm R2: "its log on the agent (ossec.log) says why": the reason is in the agent's upgrade.log; "(error
    2)" on the last per-agent line. R3: the name line led with the state, 279 characters."""

    def test_a_failed_agent_names_the_upgrade_log(self):
        w = CON.failed_words("failed", "the agent reported upgrade result error 2: Upgrade failed; still on v4.14.11")
        self.assertIn("/var/ossec/logs/upgrade.log", w)
        self.assertNotIn("ossec.log)", w)

    def test_the_name_line_leads_with_the_action_and_is_short(self):
        FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "e18_fleet_upgrade", extra_path=SRC)
        line = "003 (acme-w-01): " + FU.NAME_WORDS % ("198.51.100.10", "003", "mgr2.acme.lab")
        self.assertLess(len(line), 200, line)
        self.assertNotIn("cannot see", line)


class TheReviewQuestionNamesThePlainReportR4(unittest.TestCase):
    """E18-cluster-rpm R4: the review question named work/ruleset-build/report-for-you.md; the plain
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


class TheSettingRowsOfOneSettingAreOneR5(unittest.TestCase):
    """E18-cluster-rpm R5: global > white_list twice, "has no such setting" and "does this another way"."""

    def test_one_setting_one_row_with_the_careful_words(self):
        t = tempfile.mkdtemp(prefix="e18-r5-")
        self.addCleanup(shutil.rmtree, t, True)
        rep = os.path.join(t, "report.md")
        open(rep, "w").write(
            "# Migration report\n\nStatus: candidate.\n\nAll input values are masked.\n\n"
            "| Option id | Classification | Guide section | Action left to user |\n|---|---|---|---|\n"
            "| ossec.conf:/ossec_config[1]/global[1]/white_list[1] | dropped_without_replacement | g | Ignored: 5.x always does this. |\n"
            "| ossec.conf:/ossec_config[1]/global[1]/white_list[2] | dropped_without_replacement | g | Ignored: 5.x always does this. |\n"
            "| ossec.conf:/ossec_config[1]/global[1]/white_list[3] | dropped_with_replacement | g | No equivalent. |\n")
        text = open(os.path.join(SRC, "migrate.sh")).read()
        fn = text[text.index("report_applied() {"):text.index("\nim_settings() {")]      # the function alone, as migrate.sh has it
        out = os.path.join(t, "copy.md")
        import subprocess
        p = subprocess.run(["bash", "-c", fn + "\nreport_applied \"$1\" \"$2\"", "x", rep, out], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, env=dict(os.environ, BUNDLE_DIR=t, MIGRATION_DECISIONS=os.path.join(t, "none.json")))
        self.assertTrue(os.path.exists(out), p.stdout)
        rows = [l for l in open(out).read().splitlines() if "white_list" in l]
        self.assertEqual(len(rows), 1, rows)
        self.assertIn("nothing, unless you relied on it", rows[0])


if __name__ == "__main__":
    unittest.main()
