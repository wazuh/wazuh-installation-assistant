"""E21 fold (B9, 2026-11-29): the findings of E21-aio-same and E21-cluster-rpm, each with a case that fails on the tree
before the fold unless marked guard. Words and small items:
no blocker. The README's "Upgrading an agent by hand" (items 3-6) is text only: its case checks the steps the lab
followed are there and the wrong ones are gone."""
import argparse
import contextlib
import io
import json
import os
import re
import shutil
import tempfile
import unittest
from unittest import mock

import helpers
import test_e14_fold as E14
import test_e18_fold as E18
import test_e19_fold as E19
import test_e20_fold as E20

SRC = helpers.SRC
_Lab = E14._Lab
FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "e21_fleet_upgrade", extra_path=SRC)
MH = helpers.load(os.path.join(SRC, "mig_helper.py"), "e21_mig_helper", extra_path=SRC)
# the README of the tree under test; MIG_TEST_README names another one (the copy kept with an earlier tree)
_ROOT = os.path.dirname(os.path.abspath(SRC))
# The workspace keeps the README in export/; the exported tree has it beside src/.
README = os.environ.get("MIG_TEST_README") or next(
    (p for p in (os.path.join(_ROOT, "export", "README.md"), os.path.join(_ROOT, "README.md")) if os.path.isfile(p)),
    os.path.join(_ROOT, "export", "README.md"))


def quiet(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        r = fn(*a, **k)
    return r, buf.getvalue()


# ================================================================================================ items 3-6 (H1-H4)
class TheHandUpgradeStepsH1toH4(unittest.TestCase):
    """E21-cluster-rpm H1-H4: the README's hand upgrade gave the Windows CA as etc/certs/root-ca.pem, did not say where
    the package comes from, gave commands not on the PATH and no order, and kept "not checked on a lab yet" marks the lab
    settled."""

    def section(self):
        t = open(README).read()
        a = t.index("#### Upgrading an agent by hand")
        return t[a:t.index("\n#### ", a + 10)]

    def test_the_steps_that_worked_in_their_order(self):
        s = self.section()
        order = ["Get the Wazuh 5.x agent package", "Install it over the Wazuh 4.x agent", "Set its manager address",
                 "Make an enrollment token on the Wazuh 5.x manager", "Install the manager's CA on the agent"]
        at = [s.index(x) for x in order]
        self.assertEqual(at, sorted(at), s)
        for x in ("/var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address IP --no-credential > /root/agent.token",
                  "/var/ossec/bin/wazuh-agent-auth --token-file /root/agent.token --certs-only",
                  "systemctl stop wazuh-agent", "systemctl start wazuh-agent",
                  "Stop-Service WazuhSvc", "Start-Service WazuhSvc",
                  '& "C:\\Program Files (x86)\\ossec-agent\\wazuh-agent-auth.exe" --token-file C:\\agent.token --certs-only',
                  "C:\\Program Files (x86)\\ossec-agent\\ossec.conf",
                  "`certs\\root-ca.pem` in\n   the agent's folder",
                  "packages.wazuh.com", "artifact_urls.yaml", "wazuh_agent_windows",
                  "a Wazuh 4.x agent does not have it yet", "on a cluster, on the master",
                  "Step 5 is needed: Wazuh 5.x does not send its CA to an agent upgraded by hand"):
            self.assertIn(x, s)

    def test_the_wrong_and_settled_words_are_gone_and_the_untested_said(self):
        s = self.section()
        self.assertNotIn("etc/certs/root-ca.pem` in the agent's folder", s)     # wrong for Windows
        self.assertNotIn("Not checked on a lab yet", s)
        self.assertNotIn("as far as this tool knows", s)
        self.assertNotIn("`wazuh-manager-authd --create", s)                    # not on the PATH
        self.assertIn("Not tried yet: macOS", s)
        self.assertIn("`WAZUH_ENROLLMENT_TOKEN` setting the package mentions", s)
        self.assertNotIn("WAZUH_ENROLLMENT_TOKEN=", s)                          # not documented as a way: untested
        self.assertNotRegex(s, r"[A-Za-z0-9_-]{60,}")                           # no token in the examples


# ================================================================================================ item 7 (J1)
class AlreadyOn5xNotByAnEarlierRunJ1(E19._Upgrade):
    """E21-cluster-rpm J1: agents upgraded by hand were counted "by an earlier run" ("3 of 4 agent(s) upgraded (by an
    earlier run)", "4 of 4 ... (3 of them by an earlier run)")."""

    def hand(self, i):
        self.lab.set_world(lambda w: w["v5"]["agents"][i].__setitem__(2, "5.0.0"))

    def test_one_upgraded_by_hand_and_one_by_this_run(self):
        self.hand("002")
        self.connect("001", "002")
        rc, out = self.upgrade_long()     # B10 (J-C): the long output keeps each agent's line (the short screen: the report)
        self.assertEqual(rc, 0, out)
        self.assertIn("002 (db-01): already on Wazuh 5.x and connected securely to your manager", out)
        self.assertIn("001 (web-01): upgraded to Wazuh 5.x", out)
        self.assertIn("Agent upgrade finished: 2 of 2 agent(s) on Wazuh 5.x (1 of them before this run).", out)
        self.assertNotIn("earlier run", out)

    def test_only_agents_upgraded_by_hand_and_one_still_on_a_name(self):
        self.hand("002")
        self.connect("001", "002")
        rc, out = self.upgrade(FAKE_NAME_AGENTS="001:mgr2.acme.lab")
        self.assertEqual(rc, 0, out)
        self.assertIn("Agent upgrade finished: 1 of 2 agent(s) on Wazuh 5.x (already before this run).", out)
        self.assertNotIn("earlier run", out)

    def test_a_run_with_none_before_still_says_upgraded(self):
        """guard"""
        self.connect("001", "002")
        rc, out = self.upgrade()
        self.assertIn("Agent upgrade finished: 2 of 2 agent(s) upgraded.", out)


# ================================================================================================ item 8 (J2)
class TheReportIsThisRunsJ2(unittest.TestCase):
    """E21-cluster-rpm J2: the upgrade's report (import/fleet/report.json, and the report in the run's log) kept the
    reason "change its manager address ... --agents-moved 004" for agents upgraded by hand since: the state kept the
    reason of the run before."""

    STALE = "change its manager address to 198.51.100.19 and run again with --agents-moved 004 (mgr2.acme.lab is not in the certificate)"

    def plan(self):
        return {"target": "v5.0.0", "poll_interval": 900, "task_ttl": 3600,
                "plan": {"004": {"name": "acme-w-02", "platform": "rhel", "arch": "x86_64", "os": "Red Hat 9.9", "dialed": ["mgr2.acme.lab"],
                                 "warn": [], "skip": "already-target", "version": "v5.0.0", "steps": []}}}

    def state(self, state):
        return {"agents": {"004": {"name": "acme-w-02", "state": state, "reason": self.STALE, "give": "198.51.100.19",
                                   "step": 0, "requests": [], "evidence": {}}}, "events": []}

    def check(self, st):
        s = st["agents"]["004"]
        self.assertEqual(s["state"], "already-target")
        self.assertEqual(s["reason"], "already on Wazuh 5.0.0 when this run started: nothing to ask")
        self.assertNotIn("give", s)
        d = tempfile.mkdtemp(prefix="e21-j2-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "report.json")
        _, out = quiet(FU.report, st, argparse.Namespace(report=p))
        self.assertNotIn("change its manager address", out)
        self.assertNotIn("change its manager address", open(p).read())
        self.assertEqual(json.load(open(p))["agents"]["004"]["reason"], s["reason"])

    def test_upgraded_by_hand_after_a_run_that_skipped_it(self):
        st = self.state("skipped")
        quiet(FU.merge_plan, st, self.plan())
        self.check(st)

    def test_a_state_an_earlier_tool_left_with_the_old_reason(self):
        st = self.state("already-target")
        quiet(FU.merge_plan, st, self.plan())
        self.check(st)

    def test_an_agent_this_tool_upgraded_keeps_its_reason(self):
        """guard"""
        st = self.state("upgraded")
        st["agents"]["004"]["reason"] = "reports v5.0.0, active; the agent reports verification_mode=full"
        st["agents"]["004"]["requests"] = [{"t": 1, "version": "v5.0.0"}]
        quiet(FU.merge_plan, st, self.plan())
        self.assertEqual(st["agents"]["004"]["state"], "upgraded")
        self.assertEqual(st["agents"]["004"]["reason"], "reports v5.0.0, active; the agent reports verification_mode=full")


# ================================================================================================ items 1-2
class TheFirstRoundReportWordsItem1(unittest.TestCase):
    """E21-aio-same 1: at the review question (first round, before loading) the plain report said the import "switches
    them on" and "asks you about these ... rule 100300" after that rule was answered one question earlier (the round's
    answers are saved after its last question)."""

    def report(self, activation=None):
        d = tempfile.mkdtemp(prefix="e21-1-")
        self.addCleanup(shutil.rmtree, d, True)
        open(os.path.join(d, "report.md"), "w").write(E18.LAB_REPORT.replace("{D}", d))
        json.dump({"items": [{"kind": "rule", "ref": "rule:100300", "state": "DECISION"}]}, open(os.path.join(d, "report.json"), "w"))
        flow = os.path.join(d, "answers.json")
        json.dump({}, open(flow, "w"))
        with mock.patch.object(MH, "ruleset_kinds", lambda w: {"covered": {}}):
            return open(MH.person_report(d, flow, activation)).read()

    def test_words_that_hold_before_and_after_the_rounds_answers(self):
        t = self.report()
        self.assertNotIn("switches them on.", t)
        self.assertIn("| Migrated | 5 | Converted for Wazuh 5.x. The import loads them and checks them against your old alerts, "
                      "then switches them on if every check passes, or asks you first. |", t)
        self.assertNotIn("asks you about these", t)
        self.assertIn("| Your answers | 1 | Your answers in the terminal decide these: rule 100300. |", t)

    def test_the_activation_words_stay(self):
        """guard (B8)"""
        self.assertIn("switched on if you say yes", self.report("pending"))


class TheReviewTimeReportOnTheFakeItem1(_Lab):
    def test_the_report_the_review_question_names(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 3, out)
        t = open(os.path.join(self.lab.home(self.lab.v5root), "import", "reports", "ruleset-report.md")).read()
        self.assertIn("then switches them on if every check passes, or asks you first.", t)
        self.assertNotIn("switches them on.", t)


class TheListYouGaveItem2(E19._Upgrade):
    """E21-aio-same 2: the no-WPK stop called a list given with --packages FILE "the list Wazuh 5.x was installed from"."""

    def test_a_list_given_with_packages(self):
        p = os.path.join(self.lab.v5root, "root", "artifact_urls-nowpk.yaml")
        open(p, "w").write(E20.NOWPK)
        self.connect("001")
        rc, out = self.upgrade("--packages", p)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: %s, the list you gave, does not say where the agent upgrade packages are." % p, out)
        self.assertNotIn("the list Wazuh 5.x was installed from", out)
        self.assertIn("most likely in %s/wpk/" % E20.H, out)

    def test_the_list_found_by_itself(self):
        """guard"""
        p = os.path.join(self.lab.v5root, "root", "artifact_urls.yaml")
        open(p, "w").write(E20.NOWPK)
        self.connect("001")
        rc, out = self.upgrade()
        self.assertEqual(rc, 2, out)
        self.assertIn(", the list Wazuh 5.x was installed from, does not say where", out)


if __name__ == "__main__":
    unittest.main()
