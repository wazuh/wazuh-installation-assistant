"""E19 fold (B7, 2026-11-28): the findings of E19-aio-same (A), E19-cluster-rpm (R) and E19-cluster-deb (E), each with a
case that fails on the tree before the fold unless marked
guard. Words and small items: no blocker."""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import helpers
import test_e14_fold as E14
import test_e18_fold as E18

SRC = helpers.SRC
_Lab = E14._Lab
CON = helpers.load(os.path.join(SRC, "console.py"), "e19_console", extra_path=SRC)
FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "e19_fleet_upgrade", extra_path=SRC)
MH = helpers.load(os.path.join(SRC, "mig_helper.py"), "e19_mig_helper", extra_path=SRC)

NIGHTLY = ("wazuh_agent_x86_64_rpm: \"https://packages-dev.example/nightly/5.0.0/yum/wazuh-agent-5.0.0-latest.x86_64.rpm\"\n"
           "wazuh_agent_debug_x86_64_rpm: \"https://packages-dev.example/nightly/5.0.0/debug-symbols/yum/wazuh-agent-debuginfo-5.0.0-latest.x86_64.rpm\"\n"
           "wazuh_agent_windows: \"https://packages-dev.example/nightly/5.0.0/windows/wazuh-agent-5.0.0-latest.msi\"\n"
           "wazuh_manager_amd64_deb: \"https://packages-dev.example/nightly/5.0.0/apt/pool/main/w/wazuh-manager/wazuh-manager_5.0.0-latest_amd64.deb\"\n"
           "wazuh_installation_assistant: \"https://packages-dev.example/nightly/5.0.0/installation-assistant/wazuh-install-5.0.0-latest.sh\"\n")


class _Upgrade(_Lab):
    def setUp(self):
        super().setUp()
        f, _ = self.export()
        self.import_(f)

    def connect(self, *ids):
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", list(ids)))

    def upgrade(self, *args, **env):
        env.setdefault("FAKE_NEVER", "003")
        return self.lab.import_("--upgrade-agents", "--quiet", *args, **env)

    def upgrade_long(self, *args, **env):
        """B10 (J-C): the long output, which keeps each agent's line (the short screen leaves them to the report)."""
        env.setdefault("FAKE_NEVER", "003")
        return self.lab.import_("--upgrade-agents", *args, **env)


# ================================================================================================ item 1 (R1)
class ARunThatUpgradesNothingClaimsNoAgentR1(_Upgrade):
    """E19-cluster-rpm R1: a run with every agent on Wazuh 5.x (0 requests) said "upgraded to Wazuh 5.x" for each and "4 of
    4 agent(s) upgraded": the upgrade's state keeps "upgraded" from the earlier run."""

    def test_agents_an_earlier_run_upgraded_are_already_on_5x(self):
        self.connect("001", "002")
        rc, out = self.upgrade_long()
        self.assertEqual(rc, 0, out)
        self.assertIn("001 (web-01): upgraded to Wazuh 5.x", out)
        rc, out = self.upgrade_long()
        self.assertEqual(rc, 0, out)
        self.assertIn("001 (web-01): already on Wazuh 5.x and connected securely to your manager", out)
        self.assertIn("002 (db-01): already on Wazuh 5.x and connected securely to your manager", out)
        self.assertNotIn("upgraded to Wazuh 5.x", out)
        self.assertIn("Agent upgrade finished: the 2 agent(s) were already on Wazuh 5.x, so this run had nothing to upgrade.", out)

    def test_a_run_that_upgrades_some_says_how_many_an_earlier_run_did(self):
        self.connect("001")
        rc, out = self.upgrade()
        self.assertIn("Agent upgrade finished: 1 of 2 agent(s) upgraded.", out)        # the first run: no earlier one
        self.connect("001", "002")
        rc, out = self.upgrade_long()
        self.assertEqual(rc, 0, out)
        self.assertIn("001 (web-01): already on Wazuh 5.x", out)
        self.assertIn("002 (db-01): upgraded to Wazuh 5.x and connected securely to your manager", out)
        self.assertIn("Agent upgrade finished: 2 of 2 agent(s) on Wazuh 5.x (1 of them before this run).", out)   # E21 J1 words


# ================================================================================================ item 2 (R2)
class ThePackagesLocationIsKeptR2(_Upgrade):
    """E19-cluster-rpm R2: after a run with --packages set the location on the manager, the next run without it stopped
    again ("names no single place for the agent packages")."""

    def test_a_later_run_uses_the_location_an_earlier_run_was_given(self):
        self.connect("001")
        rc, out = self.upgrade("--packages", "https://packages-dev.example/wpk/", FAKE_NO_PACKAGES="1")
        self.assertEqual(rc, 0, out)
        self.connect("001", "002")
        rc, out = self.upgrade_long(FAKE_NO_PACKAGES="1")
        self.assertEqual(rc, 0, out)
        self.assertIn("The agent packages: https://packages-dev.example/wpk/ (given on an earlier run).", out)   # E20 J3 words
        self.assertIn("002 (db-01): upgraded to Wazuh 5.x", out)
        self.assertNotIn("PACKAGES RESTARTED", out)      # the manager has it already (the short screen's "restarted once" line)

    def test_a_new_location_replaces_the_kept_one(self):
        """guard"""
        self.connect("001")
        self.upgrade("--packages", "https://packages-dev.example/wpk/", FAKE_NO_PACKAGES="1")
        self.connect("001", "002")
        rc, out = self.upgrade_long("--packages", "https://other-dev.example/wpk/", FAKE_NO_PACKAGES="1")
        self.assertIn("The agent packages: https://other-dev.example/wpk/.", out)
        self.assertIn("<wpk_repository>https://other-dev.example/wpk/</wpk_repository>",
                      open(os.path.join(self.lab.v5root, "etc/wazuh-manager/wazuh-manager.conf")).read())


# ================================================================================================ item 3 (A1, E1)
class NoUpgradePackagesInTheListA1E1(_Upgrade):
    """E19-aio-same A1, E19-cluster-deb E1: tonight's nightly list had no agent upgrade package: --upgrade-agents stopped
    with "(wazuh_wpk_* lines): give it with --packages URL", with no address on screen or in the README."""

    def list_(self, text):
        p = os.path.join(self.lab.v5root, "root", "artifact_urls.yaml")
        open(p, "w").write(text)
        return p

    def test_the_stop_is_plain_and_proposes_the_wpk_folder_next_to_the_packages(self):
        p = self.list_(NIGHTLY)
        self.connect("001")
        rc, out = self.upgrade("--agents-moved", "002")
        self.assertEqual(rc, 2, out)
        self.assertNotIn("wazuh_wpk", out)
        self.assertIn("Not started: %s, the list Wazuh 5.x was installed from, does not say where the agent upgrade packages are." % p, out)
        self.assertIn("most likely in https://packages-dev.example/nightly/5.0.0/wpk/. To use that: sudo ", out)
        self.assertRegex(out, r"sudo \S+ import --upgrade-agents --packages https://packages-dev\.example/nightly/5\.0\.0/wpk/ --agents-moved 002")
        self.assertEqual(self.lab.world_()["v5"]["agents"]["001"][2], "4.14.11")      # nothing was asked

    def test_without_one_place_it_asks_for_the_address(self):
        """a list whose packages are in several places proposes no folder"""
        self.list_(NIGHTLY + "wazuh_dashboard_x86_64_rpm: \"https://elsewhere.example/yum/wazuh-dashboard.rpm\"\n")
        rc, out = self.upgrade()
        self.assertEqual(rc, 2, out)
        self.assertIn("Give their web address: sudo ", out)
        self.assertNotIn("most likely", out)
        self.assertNotIn("wazuh_wpk", out)


class TheLikelyPlaceA1(unittest.TestCase):
    def guess(self, text):
        d = tempfile.mkdtemp(prefix="e19-wpk-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "artifact_urls.yaml")
        open(p, "w").write(text)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            rc = MH.wpk_guess(p)
        return rc, buf.getvalue().strip()

    def test_nightly_and_pre_release_lists(self):
        self.assertEqual(self.guess(NIGHTLY), (0, "https://packages-dev.example/nightly/5.0.0/wpk/"))
        self.assertEqual(self.guess('a: "https://h.example/pre-release/5.x/apt/pool/x.deb"\nwazuh_b: "https://h.example/pre-release/5.x/yum/y.rpm"\n'
                                    .replace("a:", "wazuh_a:")), (0, "https://h.example/pre-release/5.x/wpk/"))

    def test_the_published_place_is_never_guessed(self):
        self.assertEqual(self.guess('wazuh_a: "https://packages.wazuh.com/5.x/yum/wazuh-agent.rpm"\n')[0], 1)
        self.assertEqual(self.guess('wazuh_a: "https://h.example/somewhere/wazuh-agent.rpm"\n')[0], 1)


# ================================================================================================ item 4 (A3, A4)
class TheCtrlCLineAtTheSecondRoundA3A4(_Lab):
    """E19-aio-same A3: Ctrl-C at the second round printed two near-identical stop lines, the first telling the person to
    "answer them in .../decisions.json" and giving the command without sudo. A4: it listed "Not loaded yet: your rules"
    right after the screen said the rules were loaded and checked."""

    def test_one_stop_line_with_sudo_and_the_rules_said_as_loaded_not_on(self):
        f, _ = self.export()
        rc, scr = self.lab.tty(self.lab.v5root, ["import", f, "--passphrase-file", self.pf, "--ask"],     # B10: --ask asks them
                               [(r"Your choice \[\d\]: ", "")] * 2 + [(r"activate them now", "\x03")],
                               FAKE_RMIG_REPRODUCED="1", FAKE_RMIG_NO_SAMPLE="1", timeout=200)
        stops = re.findall(r"(?m)^(?:\d\d:\d\d:\d\d )?Stopped.*$", scr)
        self.assertEqual(len(stops), 1, scr)
        s = stops[0]
        self.assertNotIn("decisions.json", s)
        self.assertNotIn("answer them in", scr)
        self.assertRegex(s, r"run the same command again: sudo \S+ import \S+")
        self.assertIn("at a question: these answers were not saved", s)
        self.assertIn("your rules: loaded, not switched on yet", s)
        self.assertNotRegex(s, r"Not loaded yet: [^.]*your rules")


# ================================================================================================ item 5 (A5, R3, A6)
REPORT = E18.LAB_REPORT


class TheRulesetReportNamesTheRulesA5(unittest.TestCase):
    """E19-aio-same A5: the plain report did not name the rules (100203 to set up by hand, 100300 left out), and "Your
    answers: 1 ... the import asks you about these" stayed after the question was answered."""

    def report(self, answered):
        d = tempfile.mkdtemp(prefix="e19-a5-")
        self.addCleanup(shutil.rmtree, d, True)
        open(os.path.join(d, "report.md"), "w").write(REPORT.replace("{D}", d))
        json.dump({"items": [{"kind": "rule", "ref": "rule:100300", "state": "DECISION"},
                             {"kind": "rule", "ref": "rule:100203", "state": "RECIPE"},
                             {"kind": "rule", "ref": "rule:100200", "state": "NOT_APPLICABLE", "codes": [{"code": "RM-R-GROUPING-ONLY"}]}]},
                  open(os.path.join(d, "report.json"), "w"))
        flow = os.path.join(d, "answers.json")
        json.dump({"ruleset": {"stock": {"rule:5716": {"leave_out": answered, "used_by": ["rule:100300"]}}}}, open(flow, "w"))
        with mock.patch.object(MH, "ruleset_kinds", lambda w: {"covered": {}}):
            return open(MH.person_report(d, flow)).read()

    def test_the_rules_are_named_and_an_answer_is_said_as_given(self):
        t = self.report(True)
        self.assertIn("rule 100203", t)
        self.assertIn("| Left out, as you chose | 1 | Each builds on a Wazuh 4.x rule that Wazuh 5.x does not have: rule 100300 "
                      "(on the 4.x rule 5716).", t)
        self.assertNotIn("asks you about these", t)
        for x in ("decisions", "stock", "Waiting", "`"):
            self.assertNotIn(x, t)

    def test_before_the_answer_it_names_the_rule_it_asks_about(self):
        t = self.report(False)
        self.assertIn("| Your answers | 1 | Your answers in the terminal decide these: rule 100300. |", t)   # E21 1 words


class TheAgentLinesR3(unittest.TestCase):
    """E19-cluster-rpm R3: the name line was 214 characters; "waiting for 003, 004, 005 (it checks in every 15 min)"."""

    def test_the_name_line_is_shorter(self):
        line = "003 (acme-w-01): " + FU.NAME_WORDS % ("198.51.100.7", "003", "mgr2.acme.lab") + "; until then it stays on Wazuh 4.x"
        self.assertLessEqual(len(line), 180, line)
        self.assertTrue(line.startswith("003 (acme-w-01): change its manager address to 198.51.100.7"))
        self.assertIn("mgr2.acme.lab", line)

    def wait_line(self, ids):
        a = CON.Agents(E18._Screen())
        a.line("upgrade plan: %d agent(s) to upgrade in this run; %d in all, 0 already on 5.x, 0 never connected" % (len(ids), len(ids)))
        a.why, a.last = True, 0          # the first line, with the long reason, was said already
        a.line("2026-11-28T02:30:11Z waiting for %d agent(s): %s; the manager offers an upgrade to a 4.x agent on its poll, every 900s"
               % (len(ids), "; ".join("%s (x) requested, requested 60s ago, due by 2026-11-28T02:50:11Z" % i for i in ids)))
        return a.screen.lines[-1]

    def test_they_for_several_agents(self):
        self.assertIn("waiting for 003, 004, 005 (they check in every 15 min)", self.wait_line(["003", "004", "005"]))

    def test_it_for_one(self):
        """guard"""
        self.assertIn("waiting for 004 (it checks in every 15 min)", self.wait_line(["004"]))

    def test_the_address_the_certificate_carries_is_kept_for_the_last_line(self):
        st = {"agents": {}}
        p = {"target": "5.0.0", "poll_interval": 900, "task_ttl": 3600,
             "plan": {"004": {"name": "acme-w-02", "platform": "rhel", "arch": "x86_64", "os": {}, "dialed": ["mgr2.acme.lab"],
                              "warn": [], "skip": "", "steps": [], "wave": 1, "give": "198.51.100.7"}}}
        with contextlib.redirect_stdout(io.StringIO()):
            FU.merge_plan(st, p)
        self.assertEqual(st["agents"]["004"].get("give"), "198.51.100.7")


class AFailedAgentSaysWhatToDoNextR3(_Upgrade):
    """E19-cluster-rpm R3: the failed agent's last line said why and where to read it, not what to do next."""

    def test_the_last_line_says_what_to_do_next(self):
        self.connect("001", "002")
        rc, scr = self.upgrade(FAKE_UPGRADE_FAIL="002")
        # B10 (J-C): on the short screen, in the To do list, with the whole command
        self.assertRegex(scr, r"  1\. 002 \(db-01\): not upgraded, still on Wazuh 4\.x: its installer stopped; .*Next: fix what that log "
                              r"says \(most often: point it at the manager's IP address\), then run: sudo \S+ import "
                              r"--upgrade-agents --agents-moved 002\n")
        rc, out = self.upgrade_long(FAKE_UPGRADE_FAIL="002")
        self.assertEqual(rc, 1, out)
        line = [l for l in out.splitlines() if "002 (db-01): not upgraded" in l and "  1. 002" not in l]
        self.assertEqual(len(line), 1, out)
        self.assertRegex(line[0], r"Next: fix what that log says \(most often: point it at an address in the Wazuh 5\.x certificate\), "
                                  r"then run again with --agents-moved 002$")
        self.assertIn("/var/ossec/logs/upgrade.log", line[0])


class TheRetentionLogReadsPlainlyA6(E18._Retention):
    """E19-aio-same A6 (log only): "moved from the retention policy version (not started yet) to 123" read oddly."""

    def test_a_month_not_started_yet_is_said_plainly(self):
        b1, b2 = self.bundles()
        self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")
        self.a_minute_later()
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "400d")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("(not started yet)", out)
        self.assertRegex(out, r"(?m)^  \S+: moved to the retention policy version \S+ \(400d\); the indexer had not started it yet "
                              r"and applies it at its next check$")


class TheServerApiUsersStepR3(_Lab):
    """E19-cluster-rpm R3: "Server API users and roles created (41 s)" (12 s on E18), with nothing in the log to say where
    the time went. A try the 5.x security database refuses was tried again after 10 s."""

    def test_its_parts_are_timed_and_a_refused_try_is_tried_again_soon(self):
        b = os.path.join(self.lab.v5root, "var", "wazuh-manager", "bin", "rbac_control")
        n = os.path.join(self.lab.tmp, "rbac-tries")
        open(b, "w").write("#!/usr/bin/env bash\ncat > /dev/null\nc=$(cat %s 2>/dev/null || echo 0); c=$((c + 1)); echo $c > %s\n"
                           "[ $c -gt 2 ]\n" % (n, n))           # two tries refused, as a security database still being rebuilt
        f, _ = self.export()
        rc, out = self.import_(f, "--only", "agents,users", PASSWORD_WAIT="")
        self.assertEqual(rc, 0, out)
        log = open(sorted(p for p in (os.path.join(self.lab.home(self.lab.v5root), "import", "logs", x) for x in
                                      os.listdir(os.path.join(self.lab.home(self.lab.v5root), "import", "logs"))) if re.search(r"run-\d+\.log$", p))[-1]).read()
        self.assertRegex(log, r"users: the manager restarted in \d+ s")
        self.assertRegex(log, r"users: the Server API answered \d+ s after the restart began")
        self.assertRegex(log, r"passwords: try 1: the 5\.x security database did not take them yet \(\d+ s\)")
        self.assertRegex(log, r"login as wazuh works \(try 3, \d+ s\)")
        took = int(re.search(r"done  users: Server API users and roles \((\d+) s\)", log).group(1))
        self.assertLess(took, 15, log)           # two waits of 3 s (20 s before)


if __name__ == "__main__":
    unittest.main()
