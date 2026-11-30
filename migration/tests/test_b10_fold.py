"""B10 fold (2026-11-30): the user test of export and import (J-A no questions by default, J-B stop Wazuh 4.x first,
J-C short screens and one report, J-D agent 000) and the E22-cluster-rpm leftovers (the README's hand upgrade, the
dialed address of an agent upgraded by hand, the count during the agent wait). Each case fails on the tree before the
fold unless marked guard."""
import contextlib
import io
import json
import os
import re
import shutil
import tempfile
import unittest

import helpers
import fakehost
import fakecluster
import test_e14_fold as E14

SRC = helpers.SRC
PASS = fakehost.PASS
_Lab = E14._Lab
_ROOT = os.path.dirname(os.path.abspath(SRC))
# The workspace keeps the README in export/; the exported tree has it beside src/.
README = os.environ.get("MIG_TEST_README") or next(
    (p for p in (os.path.join(_ROOT, "export", "README.md"), os.path.join(_ROOT, "README.md")) if os.path.isfile(p)),
    os.path.join(_ROOT, "export", "README.md"))
DEFAULT = {"NX_PROMPT": ""}                       # the default run, as a person (or a script without flags) runs it
SHORT = {"NX_PROMPT": "", "NX_QUIET": "1"}        # ... with the short screen a terminal gets
B11_REDO = ("Email alerts, the integration (custom-acme-webhook), syslog output and active response were not migrated: set "
            "them up again in Wazuh 5.x if you need them.")


def screen_lines(out):
    return [l for l in out.splitlines() if l.strip()]


class _B10(_Lab):
    def home5(self, *p):
        return os.path.join(self.lab.home(self.lab.v5root), "import", *p)

    def calls4(self):
        return open(os.path.join(self.lab.v4root, "fake", "calls.log")).read()

    def stopped4(self):
        p = os.path.join(self.lab.v4root, "fake", "stopped")
        return sorted(open(p).read().split()) if os.path.exists(p) else []


# ================================================================================================ J-A
class NoQuestionByDefaultJA(_B10):
    """J-A: the default run takes the tool's recommended answer for every question it can decide (the setting 5.x cannot
    use as it is, the ruleset review, the activation) and asks nothing but the passphrase."""

    def test_the_default_import_asks_nothing_and_takes_the_recommended_answers(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **DEFAULT)
        self.assertEqual(rc, 0, out)                              # one run, no exit 3
        self.assertNotIn("QUESTION:", out)
        d = json.load(open(self.home5("decisions.json")))
        day = next(e for k, e in d["settings"].items() if "day_wait" in k)
        self.assertEqual((day["action"], str(day["value"]), day["decided_by"]), ("replace", "10", "tool-recommended"))
        self.assertEqual(d["ruleset"]["review"], "accepted")
        self.assertIn("To do later:", out)
        self.assertIn("Details: ", out)
        # the report says what the tool decided, never "as you chose" for it
        rep = open(self.home5("report.md")).read()
        self.assertIn("## What the tool decided for you", rep)
        self.assertIn("monitord.day_wait (a manager setting 5.x cannot use as it is): set it to 10 seconds", rep)
        self.assertIn("the ruleset review: yes, accept it", rep)
        sr = open(self.home5("reports", "settings-report.md")).read()
        self.assertIn("the tool's recommended", sr)

    def test_no_prompt_still_stops_at_every_question_for_scripts(self):   # guard
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, "--no-prompt", NX_PROMPT="")
        self.assertEqual(rc, 3, out)
        self.assertIn("QUESTION:", out)

    def test_ask_asks_every_question_in_a_terminal(self):
        f, _ = self.export()
        rc, scr = self.lab.tty(self.lab.v5root, ["import", f, "--passphrase-file", self.pf, "--ask"], [(r"Your choice \[\d\]: ", "")] * 4)
        self.assertEqual(rc, 0, scr)
        self.assertIn("2 questions before the import can go on", scr)
        self.assertIn("Question 1 of 2: a manager setting 5.x cannot use as it is", scr)
        d = json.load(open(self.home5("decisions.json")))
        day = next(e for k, e in d["settings"].items() if "day_wait" in k)
        self.assertNotIn("decided_by", day)                     # the person's own answer


class AutoAnswersUnit(unittest.TestCase):
    """J-A at unit level: ask_terminal.run(auto=True)."""

    def setUp(self):
        self.AT = helpers.load(os.path.join(SRC, "ask_terminal.py"), "b10_ask_terminal", extra_path=SRC)
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t, True)
        self.f = os.path.join(self.t, "decisions.json")

    def run_auto(self, d, can_ask=False, env=None):
        json.dump(d, open(self.f, "w"))
        out = io.StringIO()
        old = dict(os.environ)
        os.environ.update(env or {})
        try:
            rc = self.AT.run("sudo ./wazuh-migrate.sh import F", [self.f], inp=lambda: "\n", out=out, auto=True, can_ask=can_ask)
        finally:
            os.environ.clear()
            os.environ.update(old)
        return rc, out.getvalue(), json.load(open(self.f))

    def test_a_recommended_stop_stops_with_one_plain_line(self):
        rc, out, d = self.run_auto({"history-roles": [{"id": "role-loss", "action": None, "roles": ["analyst"], "choices": ["accept"]}]})
        self.assertEqual(rc, 5)
        self.assertIn("Stopped: your old alerts are loaded but not shown yet: the indexer roles analyst would lose access to them.", out)
        self.assertIsNone(d["history-roles"][0]["action"])

    def test_what_needs_typing_is_left_open_without_a_terminal(self):
        rc, out, d = self.run_auto({"inputs": [{"id": "RMIG_DIR", "path": None, "fill": ["path"], "question": "Where is it? x"}]})
        self.assertEqual(rc, 4)
        self.assertIsNone(d["inputs"][0]["path"])

    def test_every_decidable_answer_is_taken_and_logged_for_the_report(self):
        log = os.path.join(self.t, "auto.txt")
        rc, out, d = self.run_auto({"ruleset-activate": [{"id": "activate", "action": None, "choices": ["activate", "test"],
                                                           "recommended": "test", "summary": "NOT_REPRODUCED 1"}]},
                                   env={"WM_AUTO_LOG": log})
        self.assertEqual(rc, 0)
        self.assertEqual(out, "")                                   # nothing on the screen
        self.assertEqual((d["ruleset-activate"][0]["action"], d["ruleset-activate"][0]["decided_by"]), ("test", "tool-recommended"))
        self.assertIn("your rules: keep them loaded but not active", open(log).read())


# ================================================================================================ J-C
class ShortScreensJC(_B10):
    """J-C: the import's and the export's screen is about 15 lines on a clean run: one line per part, the end, one "To
    do later" list and the report; the rest is in the report."""

    def test_the_import_screen_is_the_mock_up(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        lines = screen_lines(out)
        self.assertRegex(lines[0], r"^Importing Wazuh 4\.14\.11 from \S+ \(exported \d{4}-\d\d-\d\d \d\d:\d\d\)$")
        self.assertEqual(lines[1:8], ["  Agents        done (3)", "  Users         done", "  Settings      done",
                                      "  Your rules    done (2, switched on)", "  Dashboards    done (2)", "  Old alerts    done (5)",
                                      "  Archives      done (4)"])
        self.assertEqual(lines[8:10], ["Import finished.", "To do later:"])
        # B11 (E23 F2): every setting the settings report says to set up again, in one line (syslog alone before)
        self.assertEqual(lines[10], "  1. %s" % B11_REDO)
        self.assertEqual(lines[11], "  2. Wazuh 5.x does not watch its own machine as 4.x did (agent 000). To keep watching it, install a Wazuh agent on it.")
        self.assertRegex(lines[12], r"^  3\. Point your agents to this machine( \(\S+\))?, then run: sudo \S+ import --upgrade-agents$")
        self.assertEqual(lines[13], "Details: %s" % self.home5("report.md"))
        self.assertEqual(len(lines), 14)
        for w in ("The passphrase is asked on every run", "Kept to go back", "Where to look", "The tool decided", "== ", "Loaded:"):
            self.assertNotIn(w, out)

    def test_the_report_holds_what_left_the_screen(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        rep = open(self.home5("report.md")).read()
        for h in ("# Wazuh 4.x import: report", "## To do later", "## What was loaded", "## Where to look in the Wazuh 5.x dashboard",
                  "## What the tool decided for you", "## Copies kept to go back", "## The other reports"):
            self.assertIn(h, rep)
        self.assertIn("- Old alerts: 5 alert(s), kept 90 days", rep)
        self.assertIn("- Old alerts: Discover, index pattern wazuh-findings-v5*-legacy-4x.", rep)
        self.assertIn(self.home5("reports", "settings-report.md"), rep)
        self.assertIn(self.home5("reports", "ruleset-report.md"), rep)
        self.assertIn("The passphrase is asked on every run", rep)
        self.assertIn("rbac.db.pre-migration", rep)
        self.assertEqual(os.stat(self.home5("report.md")).st_mode & 0o077, 0)

    def test_the_long_output_keeps_its_lines(self):   # guard: without a terminal, every line as before
        f, _ = self.export()
        rc, out = self.import_(f)
        for w in ("Loaded:", "   Old alerts: 5 alert(s), kept 90 days", "Where to look in the Wazuh 5.x dashboard:", "Import finished.",
                  "Kept to go back, root only:"):
            self.assertIn(w, out)

    def test_the_export_screen(self):
        rc, out = self.lab.export("--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        lines = screen_lines(out)
        self.assertRegex(lines[0], r"^Exporting Wazuh 4\.14\.11 from \S+ \(Wazuh 4\.x is stopped before the copy\)$")
        self.assertEqual(lines[1:8], ["  Agents        done (3)", "  Users         done", "  Settings      done",
                                      "  Your rules    done (3 files)", "  Dashboards    done (2)", "  Old alerts    done (5)",
                                      "  Archives      done (4)"])
        self.assertRegex(lines[8], r"^Export finished\. The file: \S+\.tar\.gz\.gpg \(\S+\)\.$")
        self.assertEqual(lines[9], "Wazuh 4.x is stopped, so nothing arrives after the copy. To start it again meanwhile, sudo "
                                   "systemctl start wazuh-manager filebeat (then export again just before you switch).")
        self.assertRegex(lines[10], r"^Next: copy the file to the Wazuh 5\.x machine \(keep it safe: it holds your agents' keys\), "
                                    r"then run there: sudo \S+ import wazuh-export-\S+\.tar\.gz\.gpg$")
        self.assertRegex(lines[11], r"^Details: \S+/export-\d{8}-\d{6}/report\.md$")
        self.assertEqual(len(lines), 12)
        rep = open(lines[11].split(" ", 1)[1]).read()
        for w in ("# Wazuh 4.x export: report", "## Wazuh 4.x is stopped", "## What the file carries", "Each agent's own state",
                  "store it like a password"):
            self.assertIn(w, rep)


class UpgradeScreenJC(_B10):
    """J-C for --upgrade-agents: the wait keeps its line a minute; its end: the counts, then one "To do later" list for the
    agents left on Wazuh 4.x with what to do, and the by-hand option in one line."""

    def setUp(self):
        super().setUp()
        f, _ = self.export()
        self.import_(f)

    def test_the_end_is_counts_then_to_do_then_the_report(self):
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.import_("--upgrade-agents", "--quiet", FAKE_NEVER="003", FAKE_NAME_AGENTS="001:mgr2.acme.lab")
        self.assertEqual(rc, 0, out)
        lines = screen_lines(out)
        self.assertEqual(lines[0], "Upgrading your agents to Wazuh 5.x")
        i = next(k for k, l in enumerate(lines) if l.startswith("Agent upgrade finished:"))
        self.assertEqual(lines[i], "Agent upgrade finished: 1 of 2 agent(s) upgraded.")
        self.assertEqual(lines[i + 1], "To do later:")
        # B11 (E23 F8): the action first, the command alone at the end of the line, no "certificate"
        self.assertRegex(lines[i + 2], r"^  1\. 001 \(web-01\) uses the name mgr2\.acme\.lab: change its manager address to \S+, "
                                       r"then run: sudo \S+ import --upgrade-agents --agents-moved 001$")
        self.assertEqual(lines[i + 3], '  You can also upgrade 001 by hand, without this tool (README, "Upgrading an agent by hand").')
        self.assertEqual(lines[i + 4], "Details: %s" % self.home5("report.md"))
        self.assertEqual(len(lines), i + 5)
        self.assertNotIn("Agents:", out)
        self.assertNotIn("002 (db-01): upgraded", out)
        rep = open(self.home5("report.md")).read()
        self.assertIn("## Agent upgrade", rep)
        self.assertIn("- 002 (db-01): upgraded to Wazuh 5.x and connected securely to your manager", rep)
        self.assertIn("# Wazuh 4.x import: report", rep)         # one file: the import's section stays


# ================================================================================================ J-B
class Stop4xFirstJB(_B10):
    """J-B: the export stops the 4.x manager and Filebeat before it copies (after the passphrase and every check), leaves
    them stopped and says so in one line with the command to start them; a second export of a stopped 4.x works."""

    def test_the_stop_comes_after_the_checks_and_before_the_copy(self):
        f, out = self.export()
        c = self.calls4()
        self.assertEqual(self.stopped4(), ["filebeat", "wazuh-manager"])
        self.assertLess(c.index("_cat/indices/wazuh-alerts-4.x-*,wazuh-archives-4.x-*"), c.index("systemctl stop wazuh-manager"))  # the space check
        self.assertLess(c.index("systemctl stop wazuh-manager"), c.index("_cat/indices/wazuh-archives-4.x-*?h=index"))           # the copy
        self.assertIn("Wazuh 4.x is stopped, so nothing arrives after the copy. To start it again meanwhile, sudo systemctl start "
                      "wazuh-manager filebeat", out)
        self.assertTrue(os.path.exists(os.path.join(self.lab.home(self.lab.v4root), "export-fleet-facts.json")))

    def test_a_refused_export_stops_nothing(self):   # guard
        json.dump({"wazuh-manager": "4.13.0-1", "wazuh-indexer": "4.13.0-1", "wazuh-dashboard": "4.13.0-1"},
                  open(os.path.join(self.lab.v4root, "fake", "packages.json"), "w"))
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertNotIn("systemctl stop", self.calls4())
        self.assertEqual(self.stopped4(), [])

    def test_a_second_export_of_a_stopped_4x_works(self):
        f1, _ = self.export()
        self.assertEqual(self.stopped4(), ["filebeat", "wazuh-manager"])
        f2, out = self.export()
        self.assertNotEqual(f1, f2)
        self.assertIn("Agents: 3 agents, 2 groups", out)
        log = re.search(r"Details: (\S+)/report\.md", out).group(1) + "/logs/run-01.log"
        self.assertIn("what it knew of each agent comes from that export", open(log).read())
        rc, out = self.lab.import_(f2, "--passphrase-file", self.pf, **DEFAULT)
        self.assertEqual(rc, 0, out)
        self.assertEqual(sorted(json.load(open(self.home5("preflight", "fleet-facts.json")))["agents"]), ["001", "002", "003"])

    def test_a_stopped_4x_no_export_read_says_what_to_do_and_changes_nothing(self):
        open(os.path.join(self.lab.v4root, "fake", "stopped"), "w").write("wazuh-manager\n")
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: the Wazuh 4.x manager is not running, and no earlier export read what it knows of your agents. "
                      "Start it (sudo systemctl start wazuh-manager), then run the same command again", out)
        self.assertNotIn("systemctl stop", self.calls4())
        self.assertNotIn("Passphrase", out)                          # refused before anything is asked

    def test_an_export_that_fails_after_the_stop_says_4x_is_stopped(self):
        rc, out = self.lab.export("--passphrase-file", self.pf, FAKE_DUMP_FAIL="1")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("Wazuh 4.x is stopped, so nothing arrives after the copy. To start it again meanwhile, sudo systemctl start "
                      "wazuh-manager filebeat", out)


class Stop4xClusterJB(unittest.TestCase):
    """J-B on a cluster: every manager stopped over the same SSH; the line names them; a second export of the stopped
    cluster uses the node list the first one kept."""

    def setUp(self):
        if not os.path.isfile(fakehost.IDENTITY):
            self.skipTest("needs the identity tool wazuh-migrate-identity.py: set MIG_TEST_IDENTITY_TOOL")
        self.lab = fakecluster.ClusterLab()
        self.addCleanup(self.lab.close)
        self.pf = self.lab.passfile()

    def export(self):
        for _ in range(3):
            rc, out = self.lab.export("--passphrase-file", self.pf)
            if rc != 3:
                return rc, out
            self.lab.ssh_answer(self.lab.v4root)
        return rc, out

    def test_without_a_terminal_the_ssh_access_still_stops_the_default_run(self):   # guard (J-A: what the tool cannot guess)
        rc, out = self.lab.export("--passphrase-file", self.pf, NX_PROMPT="")
        self.assertEqual(rc, 3, out)
        self.assertIn("QUESTION:", out)
        self.assertIn("ssh-access", out)
        self.assertNotIn("systemctl stop", open(os.path.join(self.lab.v4root, "fake", "calls.log")).read())

    def test_every_manager_is_stopped_and_a_second_export_works(self):
        rc, out = self.export()
        self.assertEqual(rc, 0, out)
        w = self.lab.node_root("4", "worker-4")
        self.assertIn("systemctl stop wazuh-manager", open(os.path.join(w, "fake", "calls.log")).read())
        self.assertEqual(sorted(open(os.path.join(w, "fake", "stopped")).read().split()), ["filebeat", "wazuh-manager"])
        # B11 (E23-cluster-deb D7): each manager with its address, the master as "this machine"
        self.assertRegex(out, r"To start it again meanwhile, on each Wazuh 4\.x manager \(master-4 \(this machine, [0-9.]+\), worker-4 "
                              r"\([0-9.]+\)\): sudo systemctl start wazuh-manager filebeat")
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 0, out)
        self.assertIn("Export finished.", out)


# ================================================================================================ J-D
class Agent000JD(_B10):
    """J-D: Wazuh 5.x does not watch its own machine as 4.x did (agent 000): a "To do later" line, and the report lists
    the 4.x manager's own monitoring settings that differ from what the package sets."""

    def test_the_to_do_line_and_the_report_section(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **DEFAULT)
        self.assertEqual(rc, 0, out)
        self.assertIn("Wazuh 5.x does not watch its own machine as 4.x did (agent 000). To keep watching it, install a Wazuh agent on it.", out)
        rep = open(self.home5("report.md")).read()
        self.assertIn("## Wazuh 4.x watched its own machine (agent 000)", rep)
        self.assertIn("<command>df -P</command>", rep)               # the fixture's own localfile, not in the 4.x package's
        sec = rep.split("## Wazuh 4.x watched its own machine (agent 000)")[1].split("\n## ")[0]
        self.assertNotIn("<location>/var/ossec/logs/active-responses.log</location>", sec)   # one the package sets

    def test_unit_nothing_differs_and_nothing_watched(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "b10_report", extra_path=SRC)
        conf = "<ossec_config><syscheck><disabled>no</disabled><frequency>43200</frequency></syscheck>" \
               "<localfile><log_format>syslog</log_format><location>/var/log/x</location></localfile></ossec_config>"
        self.assertEqual(R.own_settings(conf, conf), [])
        own = R.own_settings(conf.replace("43200", "3600"), conf)
        self.assertEqual([k for k, _ in own], ["syscheck"])
        self.assertIn("<frequency>3600</frequency>", own[0][1])
        off = "<ossec_config><syscheck><disabled>yes</disabled></syscheck><rootcheck><disabled>yes</disabled></rootcheck>" \
              "<sca><enabled>no</enabled></sca></ossec_config>"
        self.assertFalse(R.watched(off))
        self.assertTrue(R.watched(conf))


# ================================================================================================ E22 leftovers
class E22Leftovers(unittest.TestCase):
    def test_item5_an_agent_upgraded_by_hand_shows_what_it_dials_now(self):
        FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "b10_fu", extra_path=SRC)
        self.assertEqual(FU.dialed_on_target(["mgr2.acme.lab"], None), ([], ["mgr2.acme.lab"]))
        self.assertEqual(FU.dialed_on_target(["mgr2.acme.lab"], ["198.51.100.18"]), (["198.51.100.18"], ["mgr2.acme.lab"]))
        self.assertEqual(FU.dialed_on_target(["198.51.100.18"], ["198.51.100.18"]), (["198.51.100.18"], None))
        st = {"agents": {"004": {"name": "acme-w-02", "state": "already-target", "dialed": ["mgr2.acme.lab"], "step": 0,
                                 "requests": [], "evidence": {}}}, "events": []}
        plan = {"target": "v5.0.0", "poll_interval": 900, "task_ttl": 3600,
                "plan": {"004": {"name": "acme-w-02", "platform": "rhel", "arch": "x86_64", "os": "Red Hat 9.9", "dialed": [],
                                 "dialed_4x": ["mgr2.acme.lab"], "warn": [], "skip": "already-target", "version": "v5.0.0", "steps": []}}}
        with contextlib.redirect_stdout(io.StringIO()):
            FU.merge_plan(st, plan)
        self.assertEqual((st["agents"]["004"]["dialed"], st["agents"]["004"]["dialed_4x"]), ([], ["mgr2.acme.lab"]))

    def test_item6_the_wait_counts_agents_on_5x_as_the_last_line_does(self):
        C = helpers.load(os.path.join(SRC, "console.py"), "b10_console", extra_path=SRC)

        class S:
            lines = []

            def say(self, t, *a, **k):
                self.lines.append(t)
        s = S()
        s.lines = []
        a = C.Agents(s)
        a.line("upgrade plan: 1 agent(s) to upgrade in this run; 4 in all, 2 already on 5.x, 1 never connected")
        a.line("2026-11-30T10:00:00Z [004] upgraded: reports v5.0.0, active")
        self.assertEqual(s.lines[0], "   Agents on Wazuh 5.x: 3 of 4 (2 of them before this run; 1 that never connected is not counted)")
        s.lines = []
        a = C.Agents(s)
        a.line("upgrade plan: 2 agent(s) to upgrade in this run; 2 in all, 0 already on 5.x, 0 never connected")
        a.line("2026-11-30T10:00:00Z [001] upgraded: reports v5.0.0, active")
        self.assertEqual(s.lines[0], "   Agents upgraded: 1 of 2")    # none before: the words as before

    def test_items1_to_4_the_readme_hand_upgrade(self):
        t = open(README).read()
        sec = t.split("#### Upgrading an agent by hand")[1].split("####")[0]
        self.assertIn("curl -fsSLO URL", sec)                                    # 4: a download command
        self.assertIn("Invoke-WebRequest -Uri URL -OutFile C:\\wazuh-agent-5.0.0.msi", sec)
        self.assertIn("in the folder where the file is", sec)
        self.assertIn('Get-Content "C:\\Program Files (x86)\\ossec-agent\\VERSION.json"', sec)   # 3: checks on Windows
        self.assertIn('Select-String -Path $f -Pattern "<address>"', sec)
        self.assertIn('"credential: no"', sec)                                  # 1: the token's details are expected
        self.assertIn("delete both copies of the token", sec)                   # 2: both copies
        self.assertIn("the one on the manager (`/root/agent.token`)", sec)

    def test_readme_says_what_the_fold_changed(self):
        t = open(README).read()
        self.assertRegex(t, r"It stops the Wazuh 4\.x manager and\s+Filebeat first")
        self.assertIn("#### The manager's own machine (agent 000)", t)
        self.assertIn("run the import with `--ask`", t)
        self.assertIn("how many events an agent keeps over a long stop is not\nmeasured yet", t)


if __name__ == "__main__":
    unittest.main()
