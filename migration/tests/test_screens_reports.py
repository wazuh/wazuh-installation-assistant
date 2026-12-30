"""What a person reads: the console lines and waits, Ctrl-C, the end of a run, the reports and the To do list, the README,
and the words of the messages."""
from unittest import mock
import argparse
import contextlib
import fakehost
import glob
import hashlib
import helpers
import importlib.util
import io
import json
import os
import pty
import re
import shutil
import shutil as _shutil
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock

from cases import (_ScreensLab, _Lab, _Screen, _Screen_2, answer_all, ask_module, REDO_LINE, seen_before, KEEP_LINE, BS_2 as BS,
    CODES, CON, CON_2, CONSOLE, COPY, DF_STUB, feed_console, FU_9 as FU, FU_12, LAB_REPORT, Lines, MH_4 as MH, newer_4x,
    NF_2 as NF, quiet_3 as quiet, README, guide, REPORT, screen_lines, shipped_strings, SHORT, SRC, Tmp)


class NoSilenceAtTheEnd(_Lab):
    def test_the_end_of_the_export_and_import_says_what_it_does(self):
        f, out = self.export()
        self.assertIn("Deleting the unencrypted copy of the file", out)      # Each thing it does, as it starts it
        text = open(os.path.join(SRC, "migrate.sh")).read()
        self.assertIn('say "   Still: ${cur:-deleting the unencrypted copy and checking for secrets}', text)
        self.assertNotIn("sweep_bundle >> ", text.split("swept() {", 1)[0])    # every sweep goes through swept()


class PlainWords(unittest.TestCase):
    def test_the_words_the_lab_could_not_follow_are_gone(self):
        text = "".join(open(os.path.join(SRC, f)).read() for f in ("migrate.sh", "ask_terminal.py", "next_flow.py", "history_load.py", "console.py"))
        for w in ("take the final delta after the write stop", "Rerun apply: it resumes", "documents in the target, the bundle has",
                  "trust from the agent's own report", "made its own private copy", "test space", "called an integration",
                  "a manager setting 5.0 cannot"):
            self.assertNotIn(w, text, w)
        self.assertNotRegex(open(os.path.join(SRC, "ask_terminal.py")).read(), r"(?<![\w.])5\.0(?![.\d])")

    def test_a_stock_list_is_not_counted_among_your_rules(self):
        self.assertIn("audit-keys|security-eventchannel|amazon/aws-(eventnames|sources)", open(os.path.join(SRC, "migrate.sh")).read())


class ExitCodesMatchTheReadme(_Lab):
    def test_a_part_way_stop_exits_4_and_names_what_is_loaded(self):
        f, _ = self.export()
        rc, out = self.import_(f, ok=False, FAKE_HISTORY_FAIL="1")
        self.assertEqual(rc, 4, out)
        self.assertIn("Loaded from this file: users, settings, your rules, agents, dashboards. Not loaded yet: old alerts, archives.", out)   # in the order loaded
        self.assertIn("Run the same command again: it goes on from the part that failed", out)


class SummaryCoversEarlierRuns(_Lab):
    def test_a_resumed_import_still_lists_every_part(self):
        f, _ = self.export()
        rc, out = self.import_(f, ok=False, FAKE_HISTORY_FAIL="1")
        self.assertEqual(rc, 4, out)
        rc, out = self.import_(f)
        last = out.split("Opening the export file")[-1]
        for line in ("Agents: 3 agents with their IDs and keys", "Users: Server API users and roles", "Settings: the manager configuration",
                     "Your rules: converted", "Dashboards: 2 saved object(s) (dashboards, visualizations and saved searches)", "Old alerts: 5 alert(s)", "Archives: 4 archived event(s)"):
            self.assertIn(line, last)


class TimeLeftAndNoLongSilence(unittest.TestCase):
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


class ShortScreens(_ScreensLab):
    """The import's and the export's screen is about 15 lines on a clean run: one line per part, the end, one "To
    do later" list and the report; the rest is in the report."""

    def test_the_import_screen_is_the_mock_up(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        lines = screen_lines(out)
        self.assertRegex(lines[0], r"^Importing Wazuh 4\.14\.11 from \S+ \(exported \d{4}-\d\d-\d\d \d\d:\d\d\)$")
        # The agents come after the users, the settings and the rules
        # right after the agents, that they can be pointed now (the old alerts and archives load meanwhile)
        self.assertEqual(lines[1:9], ["  Users         done", "  Settings      done", "  Your rules    done (2, switched on)",
                                      "  Agents        done (3)", POINT_NOW % "old alerts and archives", "  Dashboards    done (2)",
                                      "  Old alerts    done (5)", "  Archives      done (4)"])
        # the agents' reload on their first connection, one line before the list
        self.assertEqual(lines[9:12], ["Import finished.", "Each Wazuh 4.x agent reloads once when it first connects, and can "
                                       "lose the events it kept during the stop.", "To do later:"])
        # J1 (manual test): one short line per item, pointing the agents first, the things not carried in one
        # line with their counts, each saying where its details are (report.md keeps every line whole)
        self.assertEqual(lines[12:15], [
            "  1. Point your Wazuh agents to Wazuh 5.0, then upgrade them (guide \"Pointing the Wazuh agents to Wazuh 5.0\")",
            "  2. Set up again, if you need them: 4 settings that the migration doesn't carry (report.md, item 1)",
            "  3. Install a Wazuh agent on this host to monitor it (guide \"Monitoring the Wazuh manager host\")"])
        self.assertEqual(lines[15], "Details: %s" % self.home5("report.md"))
        self.assertEqual(len(lines), 16)
        for l in lines[12:15]:
            self.assertLessEqual(len(l), 115, l)
        todo = re.search(r"## To do later\n\n(.*?)\n\n", open(self.home5("report.md")).read(), re.S).group(1).splitlines()
        self.assertEqual(todo[0], "1. %s" % REDO_LINE)        # every setting to set up again, in one line
        self.assertEqual(todo[1], "2. Wazuh 5.0.4 does not watch its own machine as 4.x did (agent 000). To keep watching it, install a Wazuh agent on it (migration guide, \"Monitoring the Wazuh manager host\").")
        self.assertRegex(todo[2], r"^3\. Point your agents to this machine( \(\S+\))?, then run: sudo \S+ import --upgrade-agents$")
        for w in ("The passphrase is asked on every run", "Kept to go back", "Where to look", "The tool decided", "== ", "Loaded:"):
            self.assertNotIn(w, out)

    def test_the_report_holds_what_left_the_screen(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        rep = open(self.home5("report.md")).read()
        for h in ("# Wazuh 4.x import: report", "## To do later", "## What was loaded", "## Where to look in the Wazuh 5.0.4 dashboard",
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
        for w in ("Loaded:", "   Old alerts: 5 alert(s), kept 90 days", "Where to look in the Wazuh 5.0.4 dashboard:", "Import finished.",
                  "Kept to go back, root only:"):
            self.assertIn(w, out)

    def test_the_export_screen(self):
        rc, out = self.lab.export("--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        lines = screen_lines(out)
        self.assertRegex(lines[0], r"^Exporting Wazuh 4\.14\.11 from \S+ \(Wazuh 4\.x is stopped before the copy\)$")
        self.assertEqual(lines[1:8], ["  Agents        done (3)", "  Users         done", "  Settings      done",
                                      "  Your rules    done (3 files of rules, decoders and lists)", "  Dashboards    done (2)", "  Old alerts    done (5)",
                                      "  Archives      done (4)"])
        self.assertRegex(lines[8], r"^Export finished\. The file: \S+\.tar\.gz\.gpg \(\S+\)\.$")
        # The short stop in one sentence; J1: no offer to start Wazuh 4.x again (the guide's "Export again" page has it)
        self.assertEqual(lines[9], "Wazuh 4.x is stopped, so nothing arrives after the copy. %s" % KEEP_LINE.rstrip())
        # J1: the copy and the import with the real file (root's here: the run has no sudo user), only NEW-HOST to fill in
        f = re.search(r"The file: (\S+) \(", lines[8]).group(1)
        self.assertEqual(lines[10:13], [
            "Next: copy the file to your Wazuh 5.0.4 machine. On this machine, as root, since only root has access to the file "
            "(NEW-HOST: the address of your Wazuh 5.0.4 machine, or of a safe machine if you install Wazuh 5.0.4 on this one):",
            "  scp %s NEW-HOST:" % f,
            "Then, on Wazuh 5.0.4 (the new machine, or this one once Wazuh 4.x is removed and Wazuh 5.0.4 installed), in the "
            "folder where you put wazuh-migrate.sh (for example /root; the import finds the file in your home): sudo %s import %s" % (
                re.search(r"sudo (\S+) import", lines[12]).group(1), os.path.basename(f))])
        self.assertNotIn("off this one", out)
        self.assertRegex(lines[13], r"^Details: \S+/export-\d{8}-\d{6}/report\.md$")
        self.assertEqual(len(lines), 14)
        rep = open(lines[13].split(" ", 1)[1]).read()
        for w in ("# Wazuh 4.x export: report", "## Wazuh 4.x is stopped", "## What the file carries", "Each agent's own state",
                  "store it like a password"):
            self.assertIn(w, rep)


class EveryDetailsLineIsThePlainReport(_Lab):
    """The activation question's "Details:" named import/work/ruleset-migration/report.md, the ruleset
    tool's own report (RM- codes, decisions.json, rmig); the plain one is import/reports/ruleset-report.md."""

    def test_the_activation_question_points_to_the_plain_report(self):
        f, _ = self.export()
        self.lab.import_(f, "--passphrase-file", self.pf)
        answer_all(self.lab)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_RMIG_REPRODUCED="1", FAKE_RMIG_NO_SAMPLE="1")
        self.assertEqual(rc, 3, out)
        home = os.path.join(self.lab.home(self.lab.v5root), "import")
        e = json.load(open(os.path.join(home, "decisions.json")))["ruleset-activate"][0]
        self.assertEqual(e["report"], os.path.join(home, "reports", "ruleset-report.md"))
        self.assertTrue(os.path.isfile(e["report"]))


class TheActivationQuestionHasItsText(_Lab):
    """RC 3 user test: without a terminal, the rule activation question printed an empty "QUESTION:" line (the lines
    around it said what it was); the other questions print their text there."""

    def test_the_question_line(self):
        f, _ = self.export()
        self.lab.import_(f, "--passphrase-file", self.pf)
        answer_all(self.lab)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_RMIG_REPRODUCED="1", FAKE_RMIG_NO_SAMPLE="1")
        self.assertEqual(rc, 3, out)
        q = [l for l in out.splitlines() if "QUESTION:" in l]
        self.assertTrue(q, out)
        self.assertIn("QUESTION: your rules: activate them now? They are loaded in Wazuh 5.0.4 but not active, and were "
                      "checked against your old alerts: some had no old alert to check with. Read ", q[0])
        self.assertIn("reports/ruleset-report.md first. \"activate\" switches them on; \"test\" keeps them loaded but not active", q[0])
        self.assertIn("some did not give the same alerts (the report names each one and why)",
                      open(os.path.join(SRC, "migrate.sh")).read())       # the words when some did not reproduce
        self.assertNotRegex(out, r"QUESTION:\s*(\n|$)")


class TheCtrlCNoteIsTrueAtEachRound(_Lab):
    """"Ctrl-C stops without writing anything" was said at the second round of questions (the activation
    question), when agents, users and settings were already written."""

    def test_the_second_round_says_what_is_loaded_stays(self):
        f, _ = self.export()
        rc, scr = self.lab.tty(self.lab.v5root, ["import", f, "--passphrase-file", self.pf, "--ask"],     # --ask asks them
                               [(r"Your choice \[\d\]: ", "")] * 2 + [(r"activate them now", "\x03")],
                               FAKE_RMIG_REPRODUCED="1", FAKE_RMIG_NO_SAMPLE="1", timeout=200)
        heads = re.findall(r"(?m)^\d+ (?:more )?questions? before the import can go on\..*$", scr)
        self.assertEqual(len(heads), 2, scr)
        self.assertTrue(heads[1].startswith("1 more question before the import can go on."), heads[1])   # one count per run
        self.assertIn("Question 3 of 3:", scr)
        self.assertIn("Ctrl-C stops without writing anything", heads[0])
        self.assertNotIn("without writing anything", heads[1])
        self.assertIn("Ctrl-C stops here: what is loaded stays (users, settings), these answers are not saved", heads[1])   # The agents after the rules
        self.assertNotIn("nothing was written", scr)


class SmallWordsAndTimes(unittest.TestCase):
    """The first "Still upgrading your agents (10 s so far)" came 22 s after the phase began."""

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


class TheProgressIsOneLine(unittest.TestCase):
    """"Copying/Loading your old alerts: N %" printed 11 and 12 lines for a 5 s copy."""

    def test_in_a_terminal_one_line_in_place_erased_at_the_end(self):
        out, log = feed_console(COPY, tty=True, env={"WM_CONSOLE_PROGRESS_AFTER": "0.2"})
        self.assertIn("\r   Copying your old alerts: ", out)                     # updated in place
        lines = out.split("\n")
        for l in lines:
            if "Copying your old alerts" in l:
                self.assertIn("\r", l)                                         # never a line of its own
        self.assertEqual(re.sub(r"\x1b\[K", "", [l for l in lines if l.strip()][-1].split("\r")[-1]), "  Old alerts    done (101,967)")
        self.assertEqual(len([l for l in lines if l.strip()]), 1, out)          # one screen line in all
        self.assertIn("(console) Copying your old alerts: 10 %", log)            # the log keeps a line at each 10 %

    def test_a_quick_copy_shows_no_progress(self):
        out, _ = feed_console(COPY, tty=True, env={"WM_CONSOLE_PROGRESS_AFTER": "10"})
        self.assertNotIn("Copying your old alerts", out)
        self.assertEqual([l for l in out.split("\n") if l.strip()], ["  Old alerts    done (101,967)"])

    def test_without_a_terminal_a_line_every_25_percent_at_most(self):
        out, log = feed_console(COPY, tty=False)
        prog = [l for l in out.splitlines() if "Copying your old alerts" in l]
        self.assertEqual([re.search(r"(\d+) %", l).group(1) for l in prog], ["25", "50", "75"])
        self.assertEqual(len(re.findall(r"\(console\) Copying your old alerts: \d+ %", log)), 11)    # the log: each 10 % and the end


    def test_a_finished_small_copy_never_shows_as_running_later(self):
        C = helpers.load(CONSOLE, "b11_console_small", extra_path=SRC)

        class S:
            out, lines = io.StringIO(), []

            def say(self, t, *a, **k):
                self.lines.append(t)

            def note(self, t):
                pass
        p = C.Progress(S(), short=True)
        p.start(5, "load", "alerts.load")
        for _ in range(5):
            p.item()
        self.assertIsNone(p.now_line())                 # the later waits say "Still ..." again, never "0 %"
        self.assertFalse(p.tick())


class ToDoOnlyWhatAPersonDoes(unittest.TestCase):
    def setUp(self):
        self.R = helpers.load(os.path.join(SRC, "report.py"), "b11_report_d4", extra_path=SRC)

    def test_a_setting_5x_sets_itself_is_not_a_to_do(self):
        d = {"settings": {"ossec.conf:/ossec_config/remote[1]/queue_size": {"action": "omit", "decided_by": "tool",
                                                                           "question": {"option": "remote/queue_size"}}},
             "nodes": {"w": {"settings": {"ossec.conf:/ossec_config/syslog_output[1]": {"action": "omit", "question": {"option": "syslog_output"}}}}}}
        names = []
        self.assertEqual(self.R.settings_left(d, names), [])
        self.assertEqual(names, ["syslog output"])

    def test_the_import_end(self):
        src = open(os.path.join(SRC, "report.py")).read()
        self.assertNotIn('todo.append("New events are not archived', src)
        self.assertIn("Wazuh 5.0.4 does not watch its manager machines as 4.x did (agent 000 on %s)", src)
        # the To do line names the guide section, as the screen's short line does
        self.assertIn('a Wazuh agent on each (migration guide, \\"Monitoring the Wazuh manager host\\").', src)


class GuideAgent000AndHandUpgradeToken(unittest.TestCase):
    def test_agent_000_steps_as_they_worked(self):
        sec = guide("agent-000")
        self.assertIn("ignores\n   `WAZUH_MANAGER`", sec)
        self.assertIn("/var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address IP --max-uses 1 > /root/own.token", sec)
        self.assertIn("/var/ossec/bin/wazuh-agent-auth --token-file /root/own.token", sec)
        self.assertIn("umask 077", sec)
        self.assertNotIn("not checked on a lab yet", sec)
        self.assertIn("systemctl enable --now wazuh-agent", sec)          # Started after a reboot too

    def test_hand_upgrade_token_file_root_only(self):
        sec = guide("upgrade-agents-by-hand")
        self.assertRegex(sec, r"umask 077\s+/var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address IP --no-credential > /root/agent\.token")

    def test_the_guide_says_what_changed(self):
        t = guide()
        self.assertIn("one line updated in place", t)
        self.assertIn("4,691 older than the\nretention (90 days) were not loaded", t)
        self.assertIn("uses the name mgr2.acme.lab: change its manager\naddress to 192.0.2.51, then run: sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 003", t)
        self.assertIn("Left out by the tool (recommended)", t)
        self.assertIn("The wait's line is said again only when it changes", t)
        self.assertIn("asks nothing of you and is in the report only", t)


class GuideImportOrderAndWindows(unittest.TestCase):
    def test_the_guide_says_the_order_windows_and_the_short_stop(self):
        t = guide()
        for w in ("**Keep the stop short.**", "all of them on a Linux agent, part of them on a Windows agent",
                  "**The agents come in last.**",
                  "Waiting until Wazuh 5.0.4 uses your rules, before\nyour agents come in", "your rules may start a few minutes late",
                  "Windows event logs from your\nWindows agents are not analysed until those agents are upgraded",
                  "An upgraded agent cannot go back to Wazuh 4.x: upgrade them once you no longer need the rollback.",
                  "in waves, the Windows agents first", "The events your agents produce while it is stopped are lost: install Wazuh 5.0.4 and import soon."):
            self.assertIn(w, t)
        self.assertNotIn("how many events an agent keeps over a long stop is not\nmeasured yet", t)


class SmallWords(unittest.TestCase):
    """An --ask run's Ctrl-C line gave the command without --ask; --no-prompt said the review was
    "printed above" when it was not."""

    def test_the_ctrl_c_line_keeps_ask(self):
        t = open(os.path.join(SRC, "migrate.sh")).read()
        fn = t[t.index("rerun_cmd() {"):t.index("\ninputs_or_ask() {")]      # the functions alone, as migrate.sh has them
        code = ('say() { echo "SAY $*"; }; ME=./wazuh-migrate.sh; IN_FILE=wazuh-export-x.tar.gz.gpg; IN_GIVEN=""\n'
                'RUN_ARGS=(import wazuh-export-x.tar.gz.gpg)\n%s\nimport_interrupted' % fn)
        for prompt, want in (("1", " --ask\n"), ("auto", ".gpg\n")):
            out = subprocess.run(["bash", "-c", code], env=dict(os.environ, NX_PROMPT=prompt, BUNDLE_DIR="/nonexistent"),
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.decode()
            self.assertIn("run the same command again: sudo ./wazuh-migrate.sh import wazuh-export-x.tar.gz.gpg", out)
            self.assertTrue(out.endswith(want), (prompt, out))

    def test_the_review_question_says_where_the_review_is(self):
        q = [x for x in NF.open_questions({"ruleset": {"review": None}}) if x[1] == "review"]
        self.assertEqual(len(q), 1)
        self.assertNotIn("printed above", q[0][2])
        self.assertIn("work/ruleset-build/report.md", q[0][2])


class TheToDoKeepsWhatIsStillOpen(_ScreensLab):
    """A later run that loaded only some parts (--only) dropped the other parts' To-do lines."""

    def test_a_run_with_only_some_parts_keeps_the_other_lines(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        first = re.search(r"## To do later\n\n(.*?)\n\n", open(self.home5("report.md")).read(), re.S).group(1)
        self.assertIn(REDO_LINE, first)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, "--only", "dashboards", **SHORT)
        self.assertEqual(rc, 0, out)
        second = re.search(r"## To do later\n\n(.*?)\n\n", open(self.home5("report.md")).read(), re.S).group(1)
        self.assertEqual(second, first)
        self.assertIn("Set up again, if you need them: 4 settings that the migration doesn't carry (report.md, item 1)", out)   # the screen's list too (J1)


class AnImportThatStoppedAtTheAgentsSaysSo(_ScreensLab):
    """An import stopped at the agents; a later `--only dashboards` run said "Import finished." and "To do later:
    Nothing." though the agents were never loaded and the settings and rules lines (written at the end of a run that
    finishes) never reached the To-do list. The later run says the agents are not loaded, keeps the To-do of the parts
    the first run loaded, and --upgrade-agents refuses in plain words, with no time stamp."""

    def test_the_later_run_keeps_the_todo_and_says_the_agents_are_not_loaded(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_IDENTITY_FAIL="1", **SHORT)
        self.assertEqual(rc, 4, out)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, "--only", "dashboards", **SHORT)
        self.assertEqual(rc, 0, out)
        # Experience: the last line names every part of this file not in Wazuh 5.0.4 (the stopped run never reached the
        # old alerts and archives either)
        self.assertIn("Import finished, except your agents, old alerts and archives: not loaded yet (see To do later).", out)
        self.assertRegex(out, r"(?m)^  \d\. Old alerts and archives not loaded yet: sudo \S+ import \S+ --only alerts,archives$")
        todo = re.search(r"## To do later\n\n(.*?)\n\n", open(self.home5("report.md")).read(), re.S).group(1)
        self.assertRegex(todo, r"Not loaded yet: old alerts and archives \(this run was not asked for them\)\. To load them: "
                               r"sudo \S+ import \S+ --only alerts,archives")
        self.assertNotEqual(todo, "Nothing.")
        self.assertIn("Your agents are not loaded yet", todo)
        self.assertIn("--only agents", todo)
        self.assertIn("were not migrated: set them up again in Wazuh 5.0.4", todo)     # the settings line of the first run

    def test_upgrade_agents_refuses_in_plain_words(self):
        rc, out = self.lab.import_("--upgrade-agents")
        self.assertEqual(rc, 2, out)
        self.assertNotRegex(out, r"\[\d{4}-\d\d-\d\dT")
        self.assertIn("Not started: your agents are not loaded on this machine yet", out)
        self.assertIn("--only agents", out)


class ALaterPartialRunSaysWhatThisFileDidNotLoad(_ScreensLab):
    """Experience, new host, a newer export after the agents were imported from an earlier file and upgraded: an
    `--only dashboards` run whose dashboards were not loaded, then `--only archives`. The end said "Import finished,
    except your agents" and "Your agents are not loaded yet: Wazuh 5.0.4 does not know them" while they worked, and listed
    the earlier file's dashboards as loaded. The end line names every part of this file not in Wazuh 5.0.4, the agents line reads
    Wazuh 5.0.4 first, and a part an earlier file loaded is said as such."""

    def test_the_end_line_and_the_lists_are_true(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertIn("Import finished.", out)
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("b28-later"))
        f2, _ = self.export()
        rc, out = self.lab.import_(f2, "--passphrase-file", self.pf, "--only", "dashboards", FAKE_DASH_FAIL="1", **SHORT)
        self.assertEqual(rc, 0, out)
        rc, out = self.lab.import_(f2, "--passphrase-file", self.pf, "--only", "archives", **SHORT)
        self.assertEqual(rc, 0, out)
        # this file's dashboards failed; the other parts are in Wazuh 5.0.4 from the earlier file (said in the summary),
        # and its agents work
        self.assertIn("Import finished, except dashboards: not loaded yet (see To do later).", out)
        self.assertNotIn("Your agents are not loaded yet", out)
        self.assertRegex(out, r"(?m)^  \d\. This file's Wazuh agents were not loaded: sudo \S+ import \S+ --only agents$")   # J1
        self.assertNotIn("Not loaded yet", out)                # a later file's --only run is a choice: no line per part
        self.assertNotIn("not loaded yet:", out)
        self.assertIn("Dashboards were not loaded", out)                       # this file's dashboards, with what to do
        rep = open(self.home5("report.md")).read()
        self.assertIn("This file's agents were not loaded. Wazuh 5.0.4 already has 3 agent(s), from an earlier import: they "
                      "keep working. To load this file's agents too", rep)
        self.assertRegex(rep, r"Dashboards: [^\n]*\(from another file, exported [^;]*; this file's copy is not loaded\)")
        self.assertNotIn("- Loaded:", rep)


class GuideTokenUpgradeReportAndRefusedApi(unittest.TestCase):
    def test_the_guide_token_made_on_the_5x_manager_for_another_machine(self):
        t = guide()
        sec = guide("agent-000")
        self.assertIn("only it has `wazuh-manager-authd`", sec)
        self.assertIn("scp /root/own.token root@MACHINE:/root/own.token && rm -f /root/own.token", sec)
        self.assertIn("Unable to add agent (from manager)\":\nit then connects as itself", t)      # F-e, a note only
        self.assertIn("updated in place in a terminal and gone once the next line comes", t)               # G1

    def test_where_to_look_after_the_upgrade(self):
        d = tempfile.mkdtemp(prefix="b12-where-")
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        os.makedirs(os.path.join(d, "reports"))
        open(os.path.join(d, "reports", "import-section.md"), "w").write(
            "# Wazuh 4.x import: report\n\n## Where to look in the Wazuh 5.0.4 dashboard\n\n- Agents: Agents management > Summary. "
            "4 still report to Wazuh 4.x: point the address they use to this machine; 1 never connected.\n- Old alerts: Discover.\n")
        REPORT.where_after_upgrade(d)
        t = open(os.path.join(d, "reports", "import-section.md")).read()
        self.assertNotIn("still report to Wazuh 4.x", t)
        self.assertRegex(t, r"- Agents: Agents management > Summary\. Where each agent is now \(after the agent upgrade of "
                            r"\d{4}-\d\d-\d\d \d\d:\d\d UTC\): see \"Agent upgrade\" below\.\n- Old alerts: Discover\.")

    def test_a_refused_4x_api_is_one_plain_line(self):
        import socket
        s_ = socket.socket(); s_.bind(("127.0.0.1", 0)); port = s_.getsockname()[1]; s_.close()     # nothing listens there
        p = subprocess.run([sys.executable, os.path.join(SRC, "fleet-facts-4x.py"), "--insecure", "--api", "https://127.0.0.1:%d" % port,
                            "--out", os.devnull], env=dict(os.environ, WAZUH_API_PASSWORD="x"), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out = p.stdout.decode()
        self.assertNotEqual(p.returncode, 0)
        self.assertNotIn("Traceback", out)
        self.assertIn("fleet facts: the Wazuh 4.x Server API did not answer", out)


class StillLinesPendingAgentsAndRefusedExport(_ScreensLab):
    def test_the_still_lines_are_one_line_in_place_in_a_terminal(self):
        d = tempfile.mkdtemp(prefix="b12-still-")
        self.addCleanup(_shutil.rmtree, d, True)
        log = os.path.join(d, "run.log")
        m, s_ = pty.openpty()
        p = subprocess.Popen([sys.executable, CONSOLE, log, "--short"], stdin=subprocess.PIPE, stdout=s_,
                             env=dict(os.environ, WM_CONSOLE_WAIT_S="1"))
        os.close(s_)
        p.stdin.write(b"=== PHASE 4 agents BEGIN\n[t]   step  agents: preflight (read-only)\n"); p.stdin.flush()
        time.sleep(6)
        p.stdin.write(b"PART Agents: done (3)\n"); p.stdin.close()
        raw = b""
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
        raw = raw.decode(errors="replace")
        self.assertGreaterEqual(raw.count("Still checking your agents"), 2, raw)      # updated in place
        self.assertEqual(seen_before(raw), ["  Agents        done (3)"], raw)            # and gone once a line comes

    def test_a_pending_agent_line_is_plain_and_ends_with_the_command(self):
        w = REPORT.todo_agent("003", "lin-01", "not upgraded, still on Wazuh 4.x: agent is pending after 120s of waiting (connected, "
                              "but its session with this manager is not complete; right after the opening it may still be applying "
                              "the new shared configuration): run the agents phase again once it is active", "./wazuh-migrate.sh")
        self.assertNotIn("phase", w)
        self.assertTrue(w.endswith("in a few minutes, run: sudo ./wazuh-migrate.sh import --upgrade-agents"), w)

    def test_a_refused_export_prints_no_stop_header(self):
        stub = os.path.join(self.lab.tmp, "stub-bin")
        os.makedirs(stub)
        open(os.path.join(stub, "df"), "w").write(DF_STUB.replace("exec /usr/bin/env -u WM_NONE df", "exec %s" % _shutil.which("df")))
        os.chmod(os.path.join(stub, "df"), 0o755)
        full = os.path.join(self.lab.tmp, "full")
        os.makedirs(full)
        rc, out = self.lab.export("--passphrase-file", self.pf, "-o", os.path.join(full, "w.tar.gz.gpg"),
                                  PATH=stub + ":" + self.lab.bin + ":" + os.environ["PATH"], **SHORT)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: not enough free disk", out)
        self.assertNotIn("stopped before the copy", out)


class TheStopSaysWhatThisFileLoaded(_Lab):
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
        self.assertRegex(out, r"Loaded from this file: users, settings[^.]*\. Not loaded yet: your rules, agents, dashboards, old alerts, archives\.")   # The agents after the rules
        # a refusal a rerun meets again: no rerun proposed, what helps instead; the request stays in the log only
        self.assertNotIn("Run the same command again: it goes on", out)
        self.assertIn("Wazuh 5.0.4 refused to switch on your rules", out)
        self.assertIn("--only agents,dashboards,alerts,archives", out)
        self.assertNotIn("/_plugins/", out)
        self.assertIn("/_plugins/_content_manager/promote", open(os.path.join(self.lab.home(self.lab.v5root), "import", "results", "ruleset.activate.log")).read())

    def test_a_stop_of_an_unknown_kind_still_proposes_the_rerun(self):
        f, _ = self.export()
        rc, out = self.import_(f, "--quiet", ok=False, FAKE_HISTORY_FAIL="1")
        self.assertIn("Run the same command again", out)
        self.assertRegex(out, r"Loaded from this file: users, settings, your rules, agents, dashboards\. Not loaded yet: old alerts, archives\.")


class WordsAndSmall(_Lab):
    def test_the_settings_report_says_they_were_applied(self):
        f, _ = self.export()
        self.import_(f)
        t = open(os.path.join(self.lab.home(self.lab.v5root), "import", "reports", "settings-report.md")).read()
        self.assertNotIn("candidate_requires_lab_validation", t)
        self.assertNotIn("No runtime validation was run", t)
        self.assertIn("Your settings were converted, checked by Wazuh 5.0.4 and applied", t)
        self.assertNotIn(" lab", t)          # No notes to the converter's developers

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
        rc, out = self.import_(f)      # The long output (the short screen leaves these words to the report)
        # RC3: "Wazuh 5.0.4 has no setting for that" was not true: it keeps raw events instead, off by default
        self.assertIn("Wazuh 4.x kept a copy of every event (archives); Wazuh 5.0.4 keeps them as raw events instead, which are "
                      "off by default and not switched on by the import, so new events are not kept for now (see To do later)", out)
        self.assertNotIn("has no setting for that", out)
        rep = open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read()
        self.assertIn("Switch raw events on to keep every event, as the archives of Wazuh 4.x did: Wazuh 5.0.4 keeps them in "
                      "wazuh-events-raw-v5, off by default, and the import does not switch them on.", rep)
        self.assertRegex(rep, r"curl --cacert \S+root-ca\.pem -u admin -X PUT https://[^ ]+:9200/_plugins/_setup/settings -H "
                              r"'Content-Type: application/json' -d '\{\"engine\":\{\"index_raw_events\":true\}\}'")
        self.assertIn("Wazuh 5.0.4 keeps raw events a short time", rep)
        sr = open(os.path.join(self.lab.home(self.lab.v5root), "import", "reports", "settings-report.md")).read()
        self.assertIn("Wazuh 5.0.4 keeps every event as raw events instead (wazuh-events-raw-v5), off by default", sr)
        self.assertNotRegex(sr, r"logall_json \| not carried: Wazuh 5\.0\.\d+ has no such setting")
        short = "".join(open(x).read() for x in glob.glob(os.path.join(self.lab.home(self.lab.v5root), "import", "state", "*", "todo-short.txt")))
        self.assertRegex(short, r"(?m)^Switch raw events on to keep every event, as Wazuh 4\.14 archives did \(report\.md, item \d+\)$")

    def test_no_raw_events_line_when_4x_did_not_archive(self):
        """guard"""
        f, _ = self.export()
        rc, out = self.import_(f)
        rep = open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read()
        self.assertNotIn("Switch raw events on", rep)


class RulesNotMigratedAreCounted(_Lab):
    """RC 3 testing: an import whose only rules build on Wazuh 4.x content that Wazuh 5.0.4 does not have said "Your rules:
    no rule of yours needed migrating", then listed them as not migrated; the rules line counted only the refused rules.
    The line says how many of your rules are not migrated and why, the short screen's part line too, and never "needed
    migrating" then."""

    def test_rules_that_build_on_4x_content_are_counted(self):
        f, _ = self.export()
        rc, out = self.import_(f, FAKE_RMIG_STOCK="1", NX_PROMPT="")      # the default run, the long output
        self.assertIn("Your rules: 2 of your 2 rules not migrated: 2 left out (see To do later); nothing to switch on", out)
        self.assertNotIn("needed migrating", out)
        self.assertIn("Not migrated: rule 100100, because it builds on the 4.x decoder sshd", out)
        rep = open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read()
        self.assertIn("2 of your 2 rules not migrated: 2 left out (see To do later)", rep)
        self.assertNotIn("needed migrating", rep)

    def test_the_short_screen_says_it_on_the_part_line(self):
        f, _ = self.export()
        rc, out = self.import_(f, FAKE_RMIG_STOCK="1", NX_PROMPT="", NX_QUIET="1")
        self.assertRegex(out, r"(?m)^  Your rules +done \(2 of your 2 not migrated, see To do later\)$")

    def test_the_guide(self):
        g = " ".join(guide("import").split())
        self.assertIn("`Your rules done (2, switched on; 3 of your 5 not migrated, see To do later)`", g)
        self.assertIn("left out (it builds on Wazuh 4.x content that Wazuh 5.0.4 does not have), to set up by hand, or refused "
                      "by Wazuh 5.0.4", g)
        self.assertNotIn('says "except"', g)

    def test_unit_the_words_count_left_out_by_hand_and_refused(self):
        MH = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_b42_nm", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="b42-nm-")
        self.addCleanup(shutil.rmtree, d, True)
        open(os.path.join(d, "report.md"), "w").write(
            "| Kind | Rules |\n| --- | --- |\n| covered by 5.0 stock | 1 |\n| migrate | 3 |\n| needs your decision | 2 |\n"
            "| manual recipe | 1 |\n| not applicable | 0 |\n")
        json.dump({"items": [{"kind": "rule", "ref": "rule:1", "state": "DECISION"}, {"kind": "rule", "ref": "rule:2", "state": "DECISION"}]},
                  open(os.path.join(d, "report.json"), "w"))
        flow = os.path.join(d, "decisions.json")
        json.dump({"ruleset": {"stock": {"rule:5710": {"used_by": ["rule:1"], "leave_out": True},
                                         "rule:5716": {"used_by": ["rule:2"], "integration": "x", "selection": {"a": "b"}}}}}, open(flow, "w"))
        json.dump([{"id": "100101", "why": "x"}], open(os.path.join(d, "ruleset-refused-rules.json"), "w"))
        with unittest.mock.patch.object(MH, "ruleset_kinds", lambda w: {"covered": {}}):
            # rule 2's answer names an integration, but the build loaded (report.json) left it undone: it is still
            # left out until a load builds it (slot 13, second part)
            self.assertEqual(MH.not_migrated(d, flow, d), (2, 2, 0, 7))
            r, o = quiet(MH.not_migrated_words, d, flow, d)
        self.assertEqual(o.strip(), "4 of your 7 rules not migrated: 2 left out, 2 to set up by hand (see To do later)")
        R = helpers.load(os.path.join(SRC, "report.py"), "report_b42_nm", extra_path=SRC)
        s = "converted, checked against your old alerts (3 rule(s) gave the same alerts as on 4.x, 0 did not, 0 had no old alert) and active; " + o.strip()
        with unittest.mock.patch.object(R, "note_of", lambda p: ({"carried": True, "summary": s}, None)):
            self.assertEqual(R.import_status("ruleset"), "done (3, switched on; 4 of your 7 not migrated, see To do later)")


class NothingMigratedSaysSo(_Lab):
    def test_no_rule_migrated_is_said_in_one_line(self):
        f, _ = self.export()
        rc, out = self.import_(f, FAKE_RMIG_NONE="1")      # The long output (the short screen leaves these words to the report)
        self.assertIn("Your rules: no rule of yours needed migrating", out)
        self.assertNotIn("reproduced every checked alert", out)


class TheWaitSaysTheRealLimit(unittest.TestCase):
    def test_the_limit_is_the_runs_own_and_the_count_does_not_change(self):
        import subprocess, sys, tempfile, shutil
        lines = ["wait limit: 19:30 (--max-wait 21600s)", "  wave 0 (one canary per operating system): 002", "  wave 1: 003, 004",
                 "2026-11-27T13:34:25Z waiting for 2 agent(s): 003 (a) requested, due by 2026-11-27T13:46:11Z; 004 (b) requested, "
                 "due by 2026-11-27T13:46:11Z; the manager offers an upgrade to a 4.x agent on its poll, every 900s",
                 "2026-11-27T13:35:00Z [002] upgraded: reports v5.0.4, active"]
        d = tempfile.mkdtemp(prefix="e15-con-")
        self.addCleanup(shutil.rmtree, d, True)
        p = subprocess.run([sys.executable, os.path.join(fakehost.SRC, "console.py"), os.path.join(d, "run.log")], input="\n".join(lines) + "\n",
                           stdout=subprocess.PIPE, universal_newlines=True)
        out = [re.sub(r"^\d\d:\d\d:\d\d ", "", l) for l in p.stdout.splitlines()]
        self.assertEqual(out, ["   Agents upgraded: 0 of 3; waiting for 003, 004: a Wazuh 4.x "
                               "agent gets its upgrade when it next checks in, every 15 min; it should end within about 20 min",
                               "   Agents upgraded: 1 of 3"])


class OnlyListsWhatMatters(_Lab):
    def test_parts_an_earlier_run_loaded_are_not_listed_as_not_loaded(self):
        f, _ = self.export()
        self.import_(f)
        newer_4x(self.lab, "e15-31")
        f2, _ = self.export()
        rc, out = self.import_(f2, "--quiet", "--only", "alerts")
        self.assertNotIn("not asked for", out)
        self.assertNotIn("Agents:", out.split("Where to look")[0].split("Loaded:")[-1])


class CtrlCDuringAnImport(_Lab):
    """Ctrl-C during the alert load ended with exit 130 and no line on what was loaded, that the data
    is safe, or that the same command goes on."""

    def test_ctrl_c_says_what_is_loaded_and_the_command_to_go_on(self):
        f, _ = self.export()
        self.import_(f, "--only", "agents,users,settings,ruleset")
        rc, screen = self.lab.tty(self.lab.v5root, ["import", f, "--passphrase-file", self.pf],
                                  [(r"  Agents        done", "\x03")], FAKE_HISTORY_SLEEP="40")   # The short screen's part line (the agents after the rules)
        self.assertEqual(rc, 130, screen)
        self.assertRegex(screen, r"Stopped \(Ctrl-C\)\. Loaded from this file: users, settings, your rules, agents[^.]*\. Not loaded yet: "
                                 r"[^.]*old alerts, archives\. Nothing is lost: to go on, run the same command again: sudo \S+ import \S+")


class TheEndOfARunIsNotSilent(unittest.TestCase):
    """25 s (export, 22 MB) to 70 s (import, 206 MB) with no line at the end of every run: the deletion of the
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
        # One fdatasync per file, this copy's data only, in place of a sync of everything
        self.assertEqual((len(runs), len(syncs), len(fsyncs)), (0, 0, 30))

    def test_a_line_at_least_every_20_seconds(self):
        self.assertIn("every=${WM_PROGRESS_S:-20}", open(os.path.join(SRC, "migrate.sh")).read())


class OneCountAndWhyItWaits(unittest.TestCase):
    """"Agents upgraded: 1 of 2" then "2 of 3" in the same second, "waiting
    for 003 (until 22:45 at most)" every minute for 14 minutes with no reason, a six-hour limit read as an estimate."""

    def test_the_count_is_the_runs_plan_and_the_wait_says_why(self):
        import subprocess
        import sys
        lines = ["wait limit: 22:45 (--max-wait 21600s)", "upgrade plan: 2 agent(s) to upgrade in this run",
                 "  wave 0 (one canary per operating system): 004", "  wave 1: 003",
                 "2026-11-27T16:47:00Z waiting for 2 agent(s): 003 (ag2) requested, due by 2026-11-27T17:02:00Z; 004 (w) requested, "
                 "due by 2026-11-27T17:02:00Z; the manager offers an upgrade to a 4.x agent on its poll, every 900s",
                 "2026-11-27T16:48:00Z [004] upgraded: reports v5.0.4, active", "  wave 2: 005",
                 "2026-11-27T17:00:00Z [003] upgraded: reports v5.0.4, active"]
        d = tempfile.mkdtemp(prefix="e16-con-")
        self.addCleanup(shutil.rmtree, d, True)
        p = subprocess.run([sys.executable, os.path.join(SRC, "console.py"), os.path.join(d, "run.log")], input="\n".join(lines) + "\n",
                           stdout=subprocess.PIPE, universal_newlines=True)
        out = [re.sub(r"^\d\d:\d\d:\d\d ", "", l) for l in p.stdout.splitlines()]
        self.assertEqual(out, ["   Agents upgraded: 0 of 2; waiting for 003, 004: a Wazuh "
                               "4.x agent gets its upgrade when it next checks in, every 15 min; it should end within about 35 min",
                               "   Agents upgraded: 1 of 2", "   Agents upgraded: 2 of 2"])


class TheEndCountLeavesOutNeverConnected(_Lab):
    def test_the_last_line_counts_the_agents_that_can_upgrade(self):
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.import_("--upgrade-agents", "--quiet", FAKE_NEVER="003")
        self.assertIn("Agent upgrade finished: 2 of 2 agent(s) upgraded.", out)
        self.assertNotIn("of 3", out)


class PlainWordsInTheSettingsReportAndQuestion(_Lab):
    """The settings report's table in developer words; A8: question 2 ("builds on the 4.x rule 5716 that Wazuh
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
        self.assertIn("one of your rules depends on a Wazuh 4.x rule that Wazuh 5.0.4 does not have", text)
        self.assertIn("100300 adds to the Wazuh 4.x rule 5716 (events of authentication failed)", text)   # No "sshd, syslog"
        for x in ("that Wazuh ships", "decisions file", "builds on", "Proposal"):
            self.assertNotIn(x, text)


class NoRawJsonOnScreen(_Lab):
    """The indexer's answer was printed on screen as raw JSON, twice (the ERROR line and the stop's last lines)."""

    def test_the_console_cuts_an_answer_in_json(self):
        line = ('ERROR attaching the retention policy to wazuh-legacy-4x-alerts-2026.08: {"updated_indices": 0, "failures": true, '
                '"failed_indices": [{"index_name": "wazuh-legacy-4x-alerts-2026.08", "reason": "This index already has a policy"}]}')
        r = CON_2.Words()(line)
        text = r[1] if isinstance(r, tuple) else str(r)
        self.assertNotIn("{", text)
        self.assertIn("wazuh-legacy-4x-alerts-2026.08", text)

    def test_a_stop_shows_no_json(self):
        f, _ = self.export()
        rc, out = self.import_(f, "--quiet", ok=False, FAKE_HISTORY_FAIL="json")
        self.assertEqual(rc, 4, out)
        self.assertIn("Stopped", out)
        self.assertNotRegex(out, r'[{\[]\s*"')


class CtrlCSaysStoppingAtOnce(_Lab):
    """Nothing on screen between the key and the stop line; S3: the command it gave dropped the file's folder."""

    def test_stopping_is_said_at_once_and_the_command_has_the_path_as_given(self):
        f, _ = self.export()
        self.import_(f, "--only", "agents,users,settings,ruleset,dashboards")
        given = os.path.join("..", os.path.basename(os.path.dirname(f)), os.path.basename(f))   # relative, with its folder
        if not os.path.exists(os.path.join(self.lab.tmp, given)):
            given = f
        rc, screen = self.lab.tty(self.lab.v5root, ["import", given, "--passphrase-file", self.pf],
                                  [(r"Loading your old alerts", "\x03")], FAKE_HISTORY_SLEEP="40", FAKE_HISTORY_SLOW_STOP="8")
        self.assertEqual(rc, 130, screen)
        self.assertRegex(screen, r"(?m)^Stopping \(Ctrl-C\)")
        self.assertRegex(screen, r"(?m)^Stopped \(Ctrl-C\)")
        # The short screen has no time on its lines; the run's log has both lines with theirs
        logs = os.path.join(self.lab.home(self.lab.v5root), "import", "logs")
        log = open(os.path.join(logs, sorted(x for x in os.listdir(logs) if re.match(r"^run-\d+\.log$", x))[-1])).read()
        m1 = re.search(r"\[\d{4}-\d\d-\d\dT(\d\d):(\d\d):(\d\d)Z\] \(console\) Stopping \(Ctrl-C\)", log)
        m2 = re.search(r"\[\d{4}-\d\d-\d\dT(\d\d):(\d\d):(\d\d)Z\] Stopped \(Ctrl-C\)", log)
        self.assertTrue(m1 and m2, log[-1500:])
        sec = lambda m: int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3))
        self.assertGreaterEqual((sec(m2) - sec(m1)) % 86400, 6, screen[-2500:])
        self.assertIn("run the same command again: sudo %s import %s" % (re.search(r"sudo (\S+) import", screen).group(1), given), screen)


class NoLineClaimsWorkNotDone(_Lab):
    """"Indexer users and roles created" with nothing written; the summary of a run that skipped every
    step said "the manager restarted once to take them". the rerun after a stop said the restarts of
    the stopped run."""

    def test_a_rerun_of_the_same_file_says_what_an_earlier_run_loaded_and_no_restart(self):
        f, _ = self.export()
        rc, out = self.import_(f)               # The long output (the short screen leaves these lines to the report)
        self.assertIn("restarted once", out)                 # the first import inserted the agents (fake: one restart)
        rc, out = self.import_(f)
        self.assertNotIn("restarted", out)
        self.assertIn("Loaded by an earlier run of this file:", out)
        self.assertNotIn("Indexer users and roles created", out)

    def test_a_newer_file_with_the_same_users_does_not_say_created(self):
        f, _ = self.export()
        self.import_(f, "--quiet")
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("e17-s5"))
        f2, _ = self.export()
        rc, out = self.import_(f2, "--quiet")
        self.assertNotIn("Indexer users and roles created", out)
        self.assertNotIn("Your rules converted", out)


class TheWaitLimitIsReadable(unittest.TestCase):
    """RC 3 user test: the agent upgrade printed "wait limit: 01:42 at 1796866955 (--max-wait 21600s)", a raw Unix time.
    It prints the day and time in UTC and the wait in hours and minutes; the short screen still reads the moment."""

    def test_the_line_fleet_upgrade_prints(self):
        t = open(os.path.join(SRC, "fleet-upgrade.py")).read()
        self.assertIn('wait limit: until {time.strftime(\'%Y-%m-%d %H:%M\', time.gmtime(deadline))} UTC (it waits {span} at most, '
                      '--max-wait {a.max_wait}s)', t)
        self.assertNotIn("at {int(deadline)}", t)

    def test_the_console_reads_it_back(self):
        a = CON_2.Agents(_Screen_2())
        when = (int(time.time()) // 60 + 600) * 60
        a.line("wait limit: until %s UTC (it waits 6 h at most, --max-wait 21600s)" % time.strftime("%Y-%m-%d %H:%M", time.gmtime(when)))
        self.assertEqual((a.limit, int(a.at)), (time.strftime("%H:%M", time.gmtime(when)), when))

    def test_a_real_run_prints_it(self):
        import textwrap
        import types
        src = open(os.path.join(SRC, "fleet-upgrade.py")).read()
        line = re.search(r"\n(    w = int\(a.max_wait\)\n.*?\n    print\(f\"wait limit: .*?flush=True\))", src, re.S).group(1)
        out = io.StringIO()
        ns = {"a": types.SimpleNamespace(max_wait=5400), "deadline": 1796866955, "time": time, "print": lambda *x, **k: out.write(" ".join(x) + "\n")}
        exec(textwrap.dedent(line), ns)
        self.assertEqual(out.getvalue(), "wait limit: until 2026-12-10 01:42 UTC (it waits 1 h 30 min at most, --max-wait 5400s)\n")


class TheWaitSaysWhyAndWhen(unittest.TestCase):
    """The reason was given once, then 14 lines "waiting for 003 (this run stops waiting at 02:22 at
    the latest)", 02:22 being tomorrow; "(agents that never connected are not counted)" with none such. "1 of 1" then "1 of 4"; P4: a failed agent only left the "waiting for" list."""

    def agents(self):
        a = CON_2.Agents(_Screen_2())
        tomorrow = (int(time.time()) // 86400 + 1) * 86400 + 2 * 3600 + 22 * 60
        a.line("wait limit: 02:22 at %d (--max-wait 21600s)" % tomorrow)
        return a

    def wait(self, a, ids="003 (acme-w-01) requested"):
        a.last = 0
        a.line("2026-11-27T20:25:50Z waiting for 1 agent(s): %s, due by 2026-11-27T20:40:00Z; the manager offers an upgrade to "
               "a 4.x agent on its poll, every 900s" % ids)

    def test_every_wait_line_says_why_and_the_day(self):
        a = self.agents()
        a.line("upgrade plan: 1 agent(s) to upgrade in this run; 3 in all, 2 already on Wazuh 5.0.4, 0 never connected")
        self.wait(a)
        self.wait(a)
        first, second = a.screen.lines
        # With agents already on Wazuh 5.0.4, the line counts agents on Wazuh 5.0.4, as the last line does
        self.assertEqual(first, "   Agents on Wazuh 5.0.4: 2 of 3 (2 of them before this run); waiting for 003: a Wazuh 4.x agent gets "
                                "its upgrade when it next checks in, every 15 min; it should end within about 20 min")
        self.assertEqual(second, "   Agents on Wazuh 5.0.4: 2 of 3; waiting for 003 (it checks in every 15 min); it should end within "
                                 "about 20 min")

    def test_the_bound_is_what_the_waves_need_and_the_six_hours_only_when_they_come_first(self):
        """The line said "this run stops waiting tomorrow at 02:12 UTC at the latest" (six hours ahead) for an upgrade
        that ended in two minutes: it says how long the waves still waited for should take, one check-in and the
        install each, and the run's own limit only when that comes first or the check-in interval is not known."""
        a = CON_2.Agents(_Screen_2())
        soon = int(time.time()) + 600
        a.line("wait limit: %s at %d (--max-wait 600s)" % (time.strftime("%H:%M", time.gmtime(soon)), soon))
        for l in ("  wave 0 (one canary per operating system): 001", "  wave 1: 002", "  wave 2: 003"):
            a.line(l)
        a.last = 0
        a.line("2026-11-30T20:13:30Z waiting for 1 agent(s): 001 (lin) requested, due by 2026-11-30T20:30:00Z; the manager "
               "offers an upgrade to a 4.x agent on its poll, every 900s")
        self.assertTrue(a.screen.lines[-1].endswith("; this run stops waiting %s" % CON_2.at_words(time.strftime("%H:%M", time.gmtime(soon)), soon)),
                        a.screen.lines[-1])
        b = CON_2.Agents(_Screen_2())
        b.line("wait limit: 02:12 at %d (--max-wait 21600s)" % (int(time.time()) + 21600))
        for l in ("  wave 0 (one canary per operating system): 001", "  wave 1: 002", "  wave 2: 003"):
            b.line(l)
        b.last = 0
        b.line("2026-11-30T20:13:30Z waiting for 1 agent(s): 001 (lin) requested, due by 2026-11-30T20:30:00Z; the manager "
               "offers an upgrade to a 4.x agent on its poll, every 300s")
        self.assertTrue(b.screen.lines[-1].endswith("; it should end within about 25 min"), b.screen.lines[-1])   # 3 x (5 + 2)
        self.assertNotIn("02:12", b.screen.lines[-1])

    def test_never_connected_is_said_only_when_there_are_some(self):
        a = self.agents()
        a.line("upgrade plan: 3 agent(s) to upgrade in this run; 3 in all, 0 already on Wazuh 5.0.4, 1 never connected")
        self.wait(a)
        self.assertIn("Agents upgraded: 0 of 3 (1 that never connected is not counted)", a.screen.lines[0])

    def test_one_count_with_the_agents_an_earlier_run_upgraded(self):
        a = self.agents()
        a.line("upgrade plan: 1 agent(s) to upgrade in this run; 4 in all, 3 already on Wazuh 5.0.4, 1 never connected")
        a.line("2026-11-27T21:18:00Z [004] upgraded: reports v5.0.4, active")
        self.assertTrue(a.screen.lines[-1].startswith("   Agents on Wazuh 5.0.4: 4 of 4"), a.screen.lines)

    def test_a_failed_agent_is_said_when_it_fails_in_plain_words(self):
        a = self.agents()
        a.line("upgrade plan: 2 agent(s) to upgrade in this run; 2 in all, 0 already on Wazuh 5.0.4, 0 never connected")
        a.line("2026-11-27T20:47:54Z [004] failed: the agent reported upgrade result error 2: Upgrade failed; still on v4.14.11")
        self.assertIn("004 did not upgrade: its installer stopped and it stays on Wazuh 4.x", a.screen.lines[-1])
        self.assertNotIn("Upgrade failed", a.screen.lines[-1])


class NoSilenceOverAbout20s(unittest.TestCase):
    """54 s with no line at the start of --upgrade-agents, the first "Still" line then said "35 s so
    far"; 45 s before "Agents registered"."""

    def test_a_still_line_after_20_seconds_with_the_time_since_the_phase_began(self):
        scr = _Screen_2()
        w = CON_2.Words()
        w("=== PHASE 4 agents BEGIN")
        waits = CON_2.Waits(scr, w)
        waits.tick()
        waits.phase_since = getattr(waits, "phase_since", 0) and time.time() - 54
        waits.started("agents: the manager uses the agent package repository the upgrade names")
        waits.since = time.time() - 35
        scr.last = time.time() - 21
        waits.tick()
        self.assertTrue(scr.lines, "no line after 21 s of silence")
        self.assertRegex(scr.lines[-1], r"\((54|55) s so far\)|pointing the manager")


class TheCtrlCLineAtTheSecondRound(_Lab):
    """Ctrl-C at the second round printed two near-identical stop lines, the first telling the person to
    "answer them in .../decisions.json" and giving the command without sudo. A4: it listed "Not loaded yet: your rules"
    right after the screen said the rules were loaded and checked."""

    def test_one_stop_line_with_sudo_and_the_rules_said_as_loaded_not_on(self):
        f, _ = self.export()
        rc, scr = self.lab.tty(self.lab.v5root, ["import", f, "--passphrase-file", self.pf, "--ask"],     # --ask asks them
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


class TheReportIsThisRuns(unittest.TestCase):
    """The upgrade's report (import/fleet/report.json, and the report in the run's log) kept the
    reason "change its manager address ... --agents-moved 004" for agents upgraded by hand since: the state kept the
    reason of the run before."""

    STALE = "change its manager address to 198.51.100.27 and run again with --agents-moved 004 (mgr2.acme.lab is not in the certificate)"

    def plan(self):
        return {"target": "v5.0.4", "poll_interval": 900, "task_ttl": 3600,
                "plan": {"004": {"name": "acme-w-02", "platform": "rhel", "arch": "x86_64", "os": "Red Hat 9.9", "dialed": ["mgr2.acme.lab"],
                                 "warn": [], "skip": "already-target", "version": "v5.0.4", "steps": []}}}

    def state(self, state):
        return {"agents": {"004": {"name": "acme-w-02", "state": state, "reason": self.STALE, "give": "198.51.100.27",
                                   "step": 0, "requests": [], "evidence": {}}}, "events": []}

    def check(self, st):
        s = st["agents"]["004"]
        self.assertEqual(s["state"], "already-target")
        self.assertEqual(s["reason"], "already on Wazuh 5.0.4 when this run started: nothing to ask")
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
        st["agents"]["004"]["reason"] = "reports v5.0.4, active; the agent reports verification_mode=full"
        st["agents"]["004"]["requests"] = [{"t": 1, "version": "v5.0.4"}]
        quiet(FU.merge_plan, st, self.plan())
        self.assertEqual(st["agents"]["004"]["state"], "upgraded")
        self.assertEqual(st["agents"]["004"]["reason"], "reports v5.0.4, active; the agent reports verification_mode=full")


class TheFirstRoundReportWords(unittest.TestCase):
    """At the review question (first round, before loading) the plain report said the import "switches
    them on" and "asks you about these ... rule 100300" after that rule was answered one question earlier (the round's
    answers are saved after its last question)."""

    def report(self, activation=None):
        d = tempfile.mkdtemp(prefix="e21-1-")
        self.addCleanup(shutil.rmtree, d, True)
        open(os.path.join(d, "report.md"), "w").write(LAB_REPORT.replace("{D}", d))
        json.dump({"items": [{"kind": "rule", "ref": "rule:100300", "state": "DECISION"}]}, open(os.path.join(d, "report.json"), "w"))
        flow = os.path.join(d, "answers.json")
        json.dump({}, open(flow, "w"))
        with mock.patch.object(MH, "ruleset_kinds", lambda w: {"covered": {}}):
            return open(MH.person_report(d, flow, activation)).read()

    def test_words_that_hold_before_and_after_the_rounds_answers(self):
        t = self.report()
        self.assertNotIn("switches them on.", t)
        self.assertIn("| Migrated | 5 | Converted for Wazuh 5.0.4. The import loads them and checks them against your old alerts, "
                      "then switches them on if every check passes, or asks you first. |", t)
        self.assertNotIn("asks you about these", t)
        self.assertIn("| Your answers | 1 | Your answers in the terminal decide these: rule 100300. |", t)

    def test_the_activation_words_stay(self):
        """guard"""
        self.assertIn("switched on if you say yes", self.report("pending"))


class NoNamesOrDesignCodesInMessages(unittest.TestCase):
    """A person's name and a date in the assess WARN, "settings stage (C4 converter)", "decision 3",
    "decision 11", "rule 14", "rule 9" in what the person reads. None is left in the shipped messages."""

    def test_the_tree_has_none(self):
        self.assertEqual(shipped_strings(SRC), [])


class AnswersInTheRunsLog(Tmp):
    """At the prompt itself: with WM_ANSWER_LOG, every question line and every typed answer goes to that file;
    Enter is written as "(Enter)"."""

    def test_questions_and_answers_are_copied_to_the_log(self):
        dec = os.path.join(self.t, "d.json")
        self.plan(dec)
        logf = os.path.join(self.t, "run-01.log")
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"WM_ANSWER_LOG": logf}):
            rc = ask_module().run("./wazuh-migrate.sh", [dec], inp=Lines("2", "30"), out=out)
        self.assertEqual(rc, 0, out.getvalue())
        log = open(logf).read()
        self.assertIn("Question 1 of 1: a manager setting Wazuh 5.0.4 cannot use as it is", log)
        self.assertIn("Your choice [1]: 2\n", log)
        self.assertIn("New value, in seconds: 30\n", log)
        self.assertIn("Answers saved in", log)


class Wording(Tmp):
    """A review line with 0, "Nothing to do: 1 (tuning and content 4.x never loads)", "Not taken: … is not
    there (a file).", and a choice to name 5.0 integrations and fields with no hint how."""

    def test_the_review_prints_no_zero_line_and_says_what_needs_nothing(self):
        A = ask_module()
        q = A.review_q({"stock": {}}, {"review": {"migrate": 5, "covered": 0, "recipe": 1, "not_applicable": 1,
                                                  "report": "/r.md", "recipes": "/rec"}}, "")
        text = "\n".join("%s: %s" % f for f in q.facts)
        self.assertNotIn("Covered by 5.0", text)
        self.assertNotIn("Nothing to do", text)
        self.assertIn("Not needed: 1 custom item(s) with nothing to migrate: a rule that only groups other rules", text)

    def test_a_missing_key_file_reads_plainly(self):
        A = ask_module()
        ok, why = A.check_file("file", "key file")("/nonexistent/id_ed25519")
        self.assertEqual((ok, why), (False, "that key file does not exist: /nonexistent/id_ed25519"))

    def test_no_5_0_names_are_typed_at_the_prompt(self):
        A = ask_module()
        e = {"integration": None, "selection": None, "used_by": ["rule:100300"]}
        q = A.stock_q({}, "rule:5716", e, {"candidates": ["system-auth"], "proposal": None}, "")
        labels = [c["label"] for c in q.choices]
        self.assertFalse(any("yourself" in l and not l.startswith("stop here") for l in labels), labels)
        self.assertTrue(labels[-1].startswith("stop here, so someone who knows Wazuh 5.0.4 can say which events match"))   # the plain words
        self.assertEqual(q.choices[-1]["result"], A.STOP)
        self.assertFalse(any(c["ask"] for c in q.choices))


class NoLabNamesInMessages(unittest.TestCase):
    """"(rules 21, 22)" in an outage step's name, RMIG_DIR in --version, "(RMIG_DECISIONS still names a
    file of its own)" at the first stop, BUNDLE_DIR at the end of the way back, HISTORY_LOAD=after-open. The sweep of
    shipped strings now looks for these too."""

    MORE = re.compile(r"\(rules? \d+(, ?\d+)+\)|HISTORY_LOAD=|RMIG_DECISIONS still|asks for RMIG_DIR|new BUNDLE_DIR|"
                      r"state_dir and bundle_dir|'\$0 --inventory|or set %s in the environment")

    def test_none(self):
        with mock.patch("cases.CODES", re.compile(CODES.pattern + "|" + self.MORE.pattern)):
            self.assertEqual(shipped_strings(SRC), [])


class ProgressLinesSayWhoAndUntilWhen(unittest.TestCase):
    """The stop came 17 minutes after the agent left, while the run waited for another agent's
    900 s poll, and the progress lines did not say so. Each line names every agent waited for and when its request is
    due, and when an agent that is not connected is left for a later run."""

    def test_line(self):
        t = 1_000_000
        play = {"003": {"state": "requested", "name": "acme-w-01", "requests": [{"t": t - 100}]},
                "002": {"state": "waiting-for-agent", "name": "acme-m-01", "requests": [{"t": t - 50}]}}
        line = FU_12.progress_line(play, ["003", "002"], {"poll_interval": 900}, 180, 0, t)
        self.assertIn("003 (acme-w-01) requested, requested 100s ago, due by %s" % FU_12.iso(t - 100 + 900), line)
        self.assertIn("002 (acme-m-01) not connected", line)
        self.assertIn("left for a later run once the others are done (by %s at the latest), then 180s more" % FU_12.iso(t + 800), line)


# ------------------------------------------------------------------------------------------------ the one-file build carries the ruleset tool; the guide; the parallel runner
_HERE = os.path.dirname(os.path.abspath(__file__))
_GUIDE_REF = re.compile(r'migration (?:"\s*")?guide, (?:"\s*")?\\?"([^"\\]+)\\?"')


def _guide_pages():
    for d in (os.environ.get("MIG_TEST_DOCS"), os.path.join(_HERE, "..", "export", "docs"), os.path.join(_HERE, "..", "..", "docs")):
        if d and os.path.isdir(os.path.join(d, "guide", "migration")):
            return os.path.join(d, "guide", "migration")
    return None


class TheScreensNameTheMigrationGuide(unittest.TestCase):
    """The tool's lines that sent the user to "the README" name the migration guide's section instead, by its title."""

    FILES = ("migrate.sh", "report.py", "fleet-upgrade.py", "mig_helper.py", "next_flow.py", "ask_terminal.py")

    def refs(self):
        out = []
        for f in self.FILES:
            text = open(os.path.join(SRC, f)).read()
            out += [(f, m.group(1)) for m in _GUIDE_REF.finditer(text)]
        return out

    def test_no_line_names_the_readme(self):
        for f in self.FILES:
            with open(os.path.join(SRC, f)) as fh:
                lines = fh.readlines()
            for n, line in enumerate(lines, 1):
                if line.lstrip().startswith("#") and "README" in line and f.endswith(".py"):
                    continue
                self.assertNotRegex(line, r"\(README\b|README, ", "%s:%d" % (f, n))

    def test_every_title_named_is_a_heading_of_the_guide(self):
        refs = self.refs()
        self.assertGreaterEqual(len({t for _, t in refs}), 4, refs)
        pages = _guide_pages()
        if pages is None:
            self.skipTest("the docs are not beside this tree: set MIG_TEST_DOCS to the docs folder")
        heads = set()
        ref = os.path.join(pages, "..", "..", "ref", "migration")         # "Migration tool reference" is a reference page
        for f in [os.path.join(pages, n) for n in os.listdir(pages)] + [os.path.join(ref, n) for n in os.listdir(ref)]:
            for line in open(f):
                m = re.match(r"#+ +(?:\d+\. +)?(.+?)\s*$", line)
                if m:
                    heads.add(m.group(1))
        for f, title in refs:
            self.assertIn(title, heads, "%s names %r, which is no heading of the migration guide" % (f, title))


class EarlierPartsStayInTheReport(_ScreensLab):
    """After `import FILE --only dashboards`, report.md's "What was loaded" kept only the dashboards line, with a stale
    "import the alerts part", and the other parts' lines and places to look were gone (the To do list keeps them)."""

    def test_an_only_run_keeps_the_earlier_parts(self):
        f, _ = self.export()
        self.import_(f)
        self.import_(f, "--only", "dashboards")
        rep = open(self.home5("report.md")).read()
        loaded = rep.split("## What was loaded", 1)[1].split("\n## ", 1)[0]
        for part in ("Agents:", "Users:", "Settings:", "Old alerts:", "Archives:", "Dashboards:"):
            self.assertIn("- " + part, loaded, rep)
        self.assertNotIn("import the alerts part", loaded)
        look = rep.split("## Where to look in the Wazuh 5.0.4 dashboard", 1)[1].split("\n## ", 1)[0]
        for where in ("Agents:", "Old alerts:", "Your dashboards:"):
            self.assertIn("- " + where, look, rep)


class TheStillLineWaitsForTheStepToLast(unittest.TestCase):
    """"Still pointing the manager to the agent packages (2 s so far)" came 2 s into that step, because the screen had
    been quiet a while before it: a step is said as "Still ..." only once it has lasted the usual wait, in plain words."""

    def test_not_before_the_wait_and_in_plain_words(self):
        scr = _Screen_2()
        w = CON_2.Words()
        w("=== PHASE 3 import BEGIN")
        waits = CON_2.Waits(scr, w)
        waits.tick()
        waits.started("agents: the manager uses the agent package location, set before the agents come in")
        waits.since = waits.phase_since = time.time() - 2
        scr.last = time.time() - 60
        waits.tick()
        self.assertEqual(scr.lines, [])
        waits.since = waits.phase_since = time.time() - 25
        waits.tick()
        self.assertRegex(scr.lines[-1], r"^   Still setting where your agents get their upgrade \((25|26) s so far\)$")


class NoReconnectWordsBeforeAnyAgent(_ScreensLab):
    """report.md said "the manager restarted once to take them (connected agents reconnect within seconds)" on the first
    import, when no agent can be connected yet (the agents are registered last)."""

    def test_the_first_import_says_the_restart_without_agents(self):
        f, _ = self.export()
        self.import_(f)
        rep = open(self.home5("report.md")).read()
        self.assertIn("restarted once to take them", rep)
        self.assertNotIn("reconnect within seconds", rep)


class TheWaitNamesAgentsInTheOrderAsked(unittest.TestCase):
    """The first wait line said "waiting for 002, 004, then 003" (by ID: Linux first) while the requests went to the
    Windows agent first; the agents are named in the order they were asked."""

    def test_windows_first_as_asked(self):
        scr = _Screen_2()
        a = CON_2.Agents(scr)
        for l in ("  wave 0 (one canary per operating system): 002, 004", "  wave 1: 003",
                  "2026-11-30T08:01:21Z [004] requested: v5.0.4 (step 1 of 1)",
                  "2026-11-30T08:01:21Z [002] requested: v5.0.4 (step 1 of 1)",
                  "2026-11-30T08:02:21Z waiting for 2 agent(s): 002 (acme-m-01) requested, requested 60s ago, due by "
                  "2026-11-30T08:21:21Z; 004 (acme-win-01) requested, requested 60s ago, due by 2026-11-30T08:21:21Z; the "
                  "manager offers an upgrade to a 4.x agent on its poll, every 900s"):
            a.line(l)
        said = "\n".join(scr.lines)
        self.assertIn("waiting for 004, 002, then 003", said)


if __name__ == "__main__":
    unittest.main()


def _short_host():
    import socket
    return socket.gethostname().split(".")[0]


class ANameOfThisMachineIsThisMachine(_ScreensLab):
    """RC 3 testing: on a same-machine import, agents that dial a DNS name of this machine were said to "still report to
    Wazuh 4.x", with a To do to point their address. A name the agents dial counts as this machine's when it resolves to
    one of its addresses. Here the machine's address is 127.0.0.1 (a stand-in hostname -I) and the agents dial
    localhost."""

    def here_is_loopback(self):
        fakehost.write(os.path.join(self.lab.bin, "hostname"),
                       '#!/bin/sh\n[ "$1" = -I ] && { echo 127.0.0.1; exit 0; }\nexec %s "$@"\n' % shutil.which("hostname"), 0o755)

    def test_agents_on_a_name_of_this_machine_have_nothing_to_point(self):
        self.here_is_loopback()
        self.lab.set_world(lambda w: w["v4"].__setitem__("dials", {i: ["localhost"] for i in w["v4"]["agents"]}))
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("Point your", out)
        rep = open(self.home5("report.md")).read()
        self.assertNotIn("still report to Wazuh 4.x", rep)
        self.assertIn("they already use the address of this machine", rep)
        self.assertNotIn("point the address they use to this machine", rep)

    def test_a_name_of_another_machine_is_still_pointed(self):        # guard
        self.here_is_loopback()
        self.lab.set_world(lambda w: w["v4"].__setitem__("dials", {i: ["manager4.invalid"] for i in w["v4"]["agents"]}))
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertIn("Point your Wazuh agents to Wazuh 5.0", out)

    def test_unit_the_lookup(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "report_b42_names", extra_path=SRC)
        dns = {"wazuh.acme.lab": "192.0.2.51", "old.acme.lab": "192.0.2.10"}

        def gai(n, *a):
            if n == "slow.acme.lab":
                time.sleep(5)
            if n not in dns:
                raise OSError("no such name")
            return [(2, 1, 6, "", (dns[n], 0))]
        facts = {"001": {"dialed": ["wazuh.acme.lab"]}, "002": {"dialed": ["192.0.2.51"]}, "003": {"dialed": ["old.acme.lab"]},
                 "004": {"dialed": ["slow.acme.lab"]}}
        here = ["192.0.2.51", "wazuh-aio"]
        with unittest.mock.patch("socket.getaddrinfo", gai):
            self.assertTrue(R.same_address(["001", "002"], facts, here))
            self.assertFalse(R.same_address(["001", "003"], facts, here))
            t0 = time.time()
            self.assertFalse(R.same_address(["004"], facts, here))
            self.assertLess(time.time() - t0, 4)                     # a name that does not answer is not waited for


class TheSameMachineHasNothingToPoint(_ScreensLab):
    """Wazuh 5.0.4 on the same machine as Wazuh 4.x: the To-do said "Point your agents to this machine (IP)" though the
    agents already use that address. Agents whose Wazuh 4.x addresses are all this machine's are told there is nothing
    to change on them; the report's agents line says the same."""

    def test_the_todo_says_nothing_to_change(self):
        here = _short_host()
        self.lab.set_world(lambda w: w["v4"].__setitem__("dials", {i: [here] for i in w["v4"]["agents"]}))
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"(?m)^  \d\. Upgrade your Wazuh agents once they show as connected: sudo \S+ import "
                              r"--upgrade-agents$")                                              # J1: the short screen
        self.assertNotIn("Point your agents", out)
        rep = open(self.home5("report.md")).read()
        self.assertRegex(rep, r"(?m)Your agents already use the address of this machine( \(\S+\))?: nothing to change "
                              r"on them\. Once they show as connected, run: sudo \S+ import --upgrade-agents$")
        self.assertIn("they already use the address of this machine", rep)
        self.assertNotIn("point the address they use to this machine", rep)

    def test_agents_of_another_address_are_still_told_to_point(self):   # guard: new machines
        """... and the line names the address they use (an Elastic IP on an AMI), not only this machine's private one."""
        self.lab.set_world(lambda w: w["v4"].__setitem__("dials", {i: ["192.0.2.99"] for i in w["v4"]["agents"]}))
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r'(?m)^  \d\. Point your Wazuh agents to Wazuh 5\.0, then upgrade them \(guide "Pointing the Wazuh agents to '
                              r'Wazuh 5\.0"\)$')                                       # J1: the short screen
        rep = open(self.home5("report.md")).read()
        self.assertRegex(rep, r"(?m)Point your agents to this machine: move the address they use \(192\.0\.2\.99\) to it, "
                              r"for example an Elastic IP, a NAT rule or a DNS name, then run: sudo \S+ import --upgrade-agents; "
                              r"or change it on each agent to \S+, then run: sudo \S+ import --upgrade-agents --agents-moved "
                              r"\d{3}(,\d{3})*$")
        self.assertNotIn("already use the address", out)

    def test_unit_some_connected_and_the_line_goes_after_the_upgrade(self):
        d = tempfile.mkdtemp(prefix="same-addr-")
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        facts = os.path.join(d, "facts.json")
        json.dump({"agents": {"001": {"status": "active", "dialed": ["192.0.2.51"]},
                              "002": {"status": "active", "dialed": ["192.0.2.51"]}}}, open(facts, "w"))
        st = os.path.join(d, "state"); os.makedirs(st)
        json.dump({"on5": [], "on4": ["001"], "disconnected": ["002"], "never": [], "off5": [], "back": []},
                  open(os.path.join(st, "agents.now"), "w"))
        out = REPORT.agents_todo("./wazuh-migrate.sh", False, "", "192.0.2.51", st, facts, ["192.0.2.51", "aio"])
        self.assertEqual(out, ["The 1 agent not connected yet already uses the address of this machine (192.0.2.51): nothing "
                               "to change on it. Once it shows as connected, run: sudo ./wazuh-migrate.sh import "
                               "--upgrade-agents (it upgrades the connected ones too)"])
        self.assertTrue(REPORT.AGENT_TODO.match("3. " + out[0]))
        # an agent that used another address too: pointed, and that address named (moving it here is the change)
        json.dump({"agents": {"001": {"status": "active", "dialed": ["192.0.2.51"]},
                              "002": {"status": "active", "dialed": ["192.0.2.51", "manager.example.com"]}}}, open(facts, "w"))
        out = REPORT.agents_todo("./wazuh-migrate.sh", False, "", "192.0.2.51", st, facts, ["192.0.2.51", "aio"])
        self.assertEqual(out[0], "Point the 1 agent not connected yet to this machine: move the address they use "
                                 "(manager.example.com) to it, for example an Elastic IP, a NAT rule or a DNS name, then run: "
                                 "sudo ./wazuh-migrate.sh import --upgrade-agents (it upgrades the connected ones too); or change "
                                 "it on each agent to 192.0.2.51, then run: sudo ./wazuh-migrate.sh import --upgrade-agents "
                                 "--agents-moved 002")


class AnAgentWhoseAddressIsChangedIsNamedInTheCommand(unittest.TestCase):
    """A new host: the "To do later" line and the guide's last step said to change the manager address on each agent,
    then run plain --upgrade-agents, which refuses such an agent (the tool cannot see the change, and the address it
    knows is not in the certificate). That way now has its own command, with --agents-moved and the agents' IDs."""

    def todo(self, now):
        d = tempfile.mkdtemp(prefix="moved-")
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        facts = os.path.join(d, "facts.json")
        json.dump({"agents": {"001": {"status": "never"}, "002": {"status": "active", "dialed": ["192.0.2.10"]},
                              "003": {"status": "active", "dialed": ["192.0.2.10"]}}}, open(facts, "w"))
        st = os.path.join(d, "state"); os.makedirs(st)
        if now is not None:
            json.dump(now, open(os.path.join(st, "agents.now"), "w"))
        return REPORT.agents_todo("./wazuh-migrate.sh", False, "", "192.0.2.51", st, facts, ["192.0.2.51", "new5"])

    def test_the_line_gives_both_ways_with_their_commands(self):
        out = self.todo({"on5": [], "on4": [], "disconnected": ["001", "002", "003"], "never": [], "off5": [], "back": []})
        self.assertEqual(out[0], "Point your agents to this machine: move the address they use (192.0.2.10) to it, for "
                                 "example an Elastic IP, a NAT rule or a DNS name, then run: sudo ./wazuh-migrate.sh import "
                                 "--upgrade-agents; or change it on each agent to 192.0.2.51, then run: sudo ./wazuh-migrate.sh "
                                 "import --upgrade-agents --agents-moved 002,003")
        self.assertTrue(REPORT.AGENT_TODO.match("5. " + out[0]))     # replaced by the upgrade's own list afterwards

    def test_without_the_state_of_wazuh_500_too(self):
        out = self.todo(None)
        self.assertTrue(out[0].endswith("; once they show as connected, run: sudo ./wazuh-migrate.sh import --upgrade-agents; "
                                        "or change it on each agent to 192.0.2.51, then run: sudo ./wazuh-migrate.sh import "
                                        "--upgrade-agents --agents-moved 002,003"), out)

    def test_agents_already_on_this_machine_get_no_such_command(self):   # guard
        d = tempfile.mkdtemp(prefix="moved-")
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        facts = os.path.join(d, "facts.json")
        json.dump({"agents": {"002": {"status": "active", "dialed": ["192.0.2.51"]}}}, open(facts, "w"))
        st = os.path.join(d, "state"); os.makedirs(st)
        json.dump({"on5": [], "on4": [], "disconnected": ["002"], "never": [], "off5": [], "back": []},
                  open(os.path.join(st, "agents.now"), "w"))
        out = REPORT.agents_todo("./wazuh-migrate.sh", False, "", "192.0.2.51", st, facts, ["192.0.2.51", "new5"])
        self.assertNotIn("--agents-moved", " ".join(out))

    def test_the_guide_says_it_in_the_last_step(self):
        page = guide("all-in-one")
        step = page[page.index("**Upgrade the agents**"):page.index("**Do what the \"To do later\" list says.**")]
        self.assertIn("An agent whose manager address you changed (by name or IP address) needs `--agents-moved` with its ID", step)
        self.assertIn("sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 002,003", step)


class OnlyARestartAfterTheAgentsIsSaid(_ScreensLab):
    """report.md said "the manager restarted once to take them" in the agents' line although the only restart was
    before the agents (the API limit, a secret): no restart came after them."""

    def test_restarts_before_the_agents_are_not_said_in_their_line(self):
        f, _ = self.export()
        rc, out = self.import_(f, FAKE_IDENTITY_RESTART_BEFORE="1")
        agents = [l for l in out.splitlines() if "Agents registered with their IDs and keys" in l or "agents with their IDs and keys" in l]
        self.assertTrue(agents, out)
        for l in agents:
            self.assertNotIn("restarted", l)
        rep = open(self.home5("report.md")).read()
        self.assertFalse([l for l in rep.splitlines() if l.startswith("- Agents") and "to take them" in l], rep)

    def test_a_restart_after_the_agents_is_still_said(self):   # guard
        f, _ = self.export()
        rc, out = self.import_(f)
        self.assertIn("the manager restarted once to take them", out)


class AStopLeadsWithItsPlainWords(_ScreensLab):
    """E32-ansible: the stop for an indexer of another build began "Stopped: something went wrong in "alerts: load"" (a
    step's name, not words for a person) before the plain lines. A stop that has plain words now leads with them; the
    log is named after them; what helps comes last."""

    def stopped(self, out):
        lines = screen_lines(out)
        i = next(k for k, l in enumerate(lines) if l.startswith("Stopped"))
        return lines[i:]

    def test_the_indexer_of_another_build(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_HISTORY_FAIL="stop", **SHORT)
        self.assertEqual(rc, 4, out)
        lines = self.stopped(out)
        self.assertEqual(lines[0], "Stopped: the Wazuh 5.0.4 indexer is a different build from the one this tool was checked with: it "
                                   "stores @timestamp as keyword, not date_nanos, so the old alerts cannot be loaded as they should. "
                                   "Nothing of the old alerts was loaded.")
        self.assertRegex(lines[1], r"^   Its log: \S+alerts\.load\.log$")
        self.assertNotIn("something went wrong", out)
        self.assertIn("   Install the Wazuh 5.0.4 indexer of the release this tool migrates to", "\n".join(lines))

    def test_words_that_begin_with_wazuh_keep_their_capital(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_IDENTITY_RENAMED="002", **SHORT)
        self.assertEqual(rc, 4, out)
        lines = self.stopped(out)
        self.assertTrue(lines[0].startswith("Stopped: Wazuh 5.0.4 already has an agent with ID 002 under another name"), lines)
        self.assertNotIn("something went wrong", out)

    def test_a_stop_without_plain_words_still_names_its_step(self):
        """guard"""
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_HISTORY_FAIL="1", **SHORT)
        self.assertNotEqual(rc, 0)
        self.assertIn('Stopped: something went wrong in "alerts: load"', out)


class AnAgentIdUnderAnotherNameIsSaidPlainly(_ScreensLab):
    """The agents step stopped on "1 agent id(s) on the target carry another name (first ['002'])" and told the person
    to run the same command again, which stops at the same place. The screen says what happened in plain words and
    what helps."""

    def test_the_screen_says_what_to_do(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_IDENTITY_RENAMED="002", **SHORT)
        self.assertEqual(rc, 4, out)
        self.assertIn("Wazuh 5.0.4 already has an agent with ID 002 under another name: an agent that is not in this file "
                      "enrolled on Wazuh 5.0.4 before the import", out)
        self.assertIn("Remove agent 002 in Wazuh 5.0.4 (Agents management > Summary), then run the same command again.", out)
        self.assertNotIn("it goes on from the part that failed", out)
        self.assertNotIn("BLOCKER", out)

    def test_two_ids(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_IDENTITY_RENAMED="002,003", **SHORT)
        self.assertEqual(rc, 4, out)
        self.assertIn("Wazuh 5.0.4 already has agents with IDs 002, 003 under other names", out)
        self.assertIn("Remove agents 002, 003 in Wazuh 5.0.4", out)


class TheReloadOnFirstConnectionIsSaid(_ScreensLab):
    """Each Wazuh 4.x agent reloads its settings when it first connects to Wazuh 5.0.4 (the group sums differ), and the
    events it kept are lost then; only the docs and the agents log said so. The import screen says it in one line after
    "Import finished.", and the agents' line of report.md says it; only the run that writes the agents."""

    def test_the_screen_and_the_report_say_it(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        lines = screen_lines(out)
        i = lines.index("Import finished.")
        self.assertEqual(lines[i + 1], "Each Wazuh 4.x agent reloads once when it first connects, and can lose the "
                                       "events it kept during the stop.")
        rep = open(self.home5("report.md")).read()
        self.assertIn("each Wazuh 4.x agent reloads its settings once when it first connects to Wazuh 5.0.4, and the events it "
                      "kept during the stop can be lost then", rep)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)       # a rerun writes no agent: not said
        self.assertEqual(rc, 0, out)
        self.assertNotIn("Each Wazuh 4.x agent reloads", out)

    def test_not_said_when_the_sums_are_equal(self):   # guard
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, FAKE_MERGED_SAME="1", **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("reloads once", out)


class TheGuideSaysWhatTheImportDoesNow(unittest.TestCase):
    """The guide promised that the events the agents kept are not lost, told to import before the agents can reach
    Wazuh 5.0.4 (they can, now), said that Windows event logs are kept, had no entry for an agent ID under another name,
    and its --version example named only a build fetched from GitHub."""

    def test_no_promise_about_the_kept_events(self):
        t = guide()
        self.assertNotIn("so the events they kept are not lost", t)
        self.assertNotIn("and send the events they kept", t)
        self.assertNotIn("keeps the events they kept during the stop", t)
        self.assertNotIn("Windows event log, and are kept", t)
        self.assertNotIn("Windows event log and are kept", t)
        self.assertIn("**The first connection reloads the agents' settings, and the events they kept are lost.**", guide("import"))
        self.assertIn("Each Wazuh 4.x agent reloads once when it first connects, and can lose the events it kept during "
                      "the stop.", guide("import"))

    def test_agents_may_reach_5x_before_the_import(self):
        t = guide()
        self.assertNotIn("Import before the agents can reach Wazuh 5.0.4", t)
        self.assertIn("**Your agents may reach Wazuh 5.0.4 before the import.**", guide("install-5x"))
        self.assertIn("Your agents can reach Wazuh 5.0.4 before the import", guide("all-in-one"))

    def test_troubleshooting_names_the_other_name_stop(self):
        t = guide("troubleshooting")
        self.assertIn("Wazuh 5.0.4 already has an agent with ID ... under another name", t)
        self.assertIn("Remove that agent in Wazuh 5.0.4 (Agents management > Summary), then run the same command again", t)
        self.assertIn("There is nothing to run again: the same command goes on and ends", t)

    def test_the_version_example_says_both_sources(self):
        t = guide("before-you-start")
        self.assertIn("The released file says `the pinned version`. A file that says `NOT the pinned version` was built with "
                      "another ruleset tool, for testing: do not use it for your migration", t)
        self.assertIn("tools/ruleset-migration 1.3.1 at commit eec36f428ab4bffee0e4fb683c6770e5ffacd6ad (tag rmig-v1.3.1, the "
                      "pinned version): embedded", t)
        self.assertNotIn("fetched at main", t)
        self.assertNotIn("so each file carries the current one", t)


class TheWaitSaysWhyALaterWaveWaits(unittest.TestCase):
    """--upgrade-agents put a Linux agent in a second wave and the wait line named it ("then 004") without saying why it
    waited: the first agent of each system tries the package first (by design)."""

    def test_the_line_says_why(self):
        scr = _Screen_2()
        a = CON_2.Agents(scr)
        for l in ("  wave 0 (one canary per operating system): 002, 003", "  wave 1: 004",
                  "2026-11-30T13:12:05Z [003] requested: v5.0.4 (step 1 of 1)",
                  "2026-11-30T13:12:05Z [002] requested: v5.0.4 (step 1 of 1)",
                  "2026-11-30T13:13:05Z waiting for 2 agent(s): 002 (t1aio-lin) requested, requested 60s ago, due by "
                  "2026-11-30T13:32:05Z; 003 (t1aio-win) requested, requested 60s ago, due by 2026-11-30T13:32:05Z; the "
                  "manager offers an upgrade to a 4.x agent on its poll, every 900s"):
            a.line(l)
        self.assertIn("waiting for 003, 002, then 004, after the first agent of the same system: a Wazuh 4.x agent gets its "
                      "upgrade when it next checks in, every 15 min", "\n".join(scr.lines))


class TheGuideSaysTheSameAboutKeptEventsAndAgent000(unittest.TestCase):
    """before-you-start.md and export.md said Windows event logs "are kept" while import.md says kept events can be lost at
    the first connection; agent-000.md gave no download command and did not show ssh-copy-id's first question; the
    waves were not explained."""

    def test_every_page_says_kept_events_are_lost(self):
        # QA: every event a Wazuh 4.x Linux agent kept was lost at its first connection to Wazuh 5.0.4, and part of a
        # Windows agent's; the guide said "can be lost" and offered the agent's buffer as protection
        for p in ("before-you-start", "export", "import", "migration"):
            self.assertIn("all of them on a Linux agent, part of them on a Windows agent", guide(p), p)
        for p in ("before-you-start", "export", "import", "migration", "all-in-one"):
            for w in ("can be lost", "1,000 events", "buffer", "keep their events"):
                self.assertNotIn(w, guide(p), p)
        self.assertNotIn("are kept.", re.sub(r"`[^`]*`", "", guide("before-you-start") + guide("export")).replace("They are kept in", ""))

    def test_the_rollback_says_the_stop_drops_the_last_seconds(self):
        self.assertIn("Stopping the Wazuh manager 5.0.4 drops the events it received in its last seconds", guide("all-in-one"))
        self.assertIn("Stopping the Wazuh manager 5.0.4 nodes drops the events they received in their last seconds",
                      guide("clusterized"))

    def test_rules_on_stock_rules_are_left_out_unless_asked(self):
        t = guide("import")
        self.assertIn("A rule of yours that builds on a Wazuh 4.x stock rule", t)
        self.assertIn("is left out by the default run", t)
        self.assertIn("run the first import with `--ask` and choose \"stop here\" at its question", t)

    def test_agent_000_download_lines_and_the_host_key_question(self):
        t = guide("agent-000")
        for w in ("grep wazuh_agent_x86_64_rpm artifact_urls.yaml curl -fLO", "grep wazuh_agent_amd64_deb artifact_urls.yaml curl -fLO",
                  "Are you sure you want to continue connecting", "answer `yes`"):
            self.assertIn(w, t)

    def test_the_waves_are_explained(self):
        self.assertIn("The first wave takes one agent of each operating system", guide("upgrade-agents"))


from cases import DOCS as _DOCS     # noqa: E402  (the guide folder the other cases read)


def _target_5x(text):
    """Where text names "5.x" (the target as a series), leaving out package locations such as
    packages.wazuh.com/production/5.x/: a URL is not a target the person reads."""
    t = re.sub(r"\S*/5\.x/\S*", "", text)
    return [t[max(0, m.start() - 60):m.end() + 20] for m in re.finditer(r"(?<![\w.])5\.x\b", t)]


NEWER_TOOL = re.compile(r"newer (version of (this|the) tool|wazuh-migrate)|or a newer one|use a newer version", re.I)


class TheTargetIsWazuh500(_ScreensLab):
    """The tool migrates to Wazuh 5.0.4 only: everything a person reads (the screens, report.md, the export report, the
    other reports, --help, the one file's header, the README and the guide, reference and development pages) names
    the target as Wazuh 5.0.4, never as "5.x", and nothing sends the person to a newer version of the tool."""

    def test_the_guide_and_the_readme(self):
        pages = [README] + [os.path.join(_DOCS, s, "migration", n) for s in ("guide", "ref", "dev")
                            for n in sorted(os.listdir(os.path.join(_DOCS, s, "migration"))) if n.endswith(".md")]
        self.assertGreater(len(pages), 15)
        for p in pages:
            text = open(p).read()
            self.assertEqual(_target_5x(text), [], p)
            self.assertIsNone(NEWER_TOOL.search(text), p)
        readme = re.sub(r"\s+", " ", open(README).read())
        self.assertIn("any Wazuh 4.14.x (tested on 4.14.0 to 4.14.11)", readme)
        self.assertIn("It migrates to Wazuh 5.0.4 only", readme)
        self.assertIn("**Wazuh 4.x:** any Wazuh 4.14.x. Tested on 4.14.0 to 4.14.11", guide("migration"))
        self.assertIn("install Wazuh 5.0.4, import, then upgrade Wazuh as usual", guide("migration"))
        self.assertIn("any Wazuh 4.14.x on the Wazuh 4.x machine (tested on 4.14.0 to 4.14.11)", guide("before-you-start"))

    def test_help_and_the_one_files_header(self):
        p = subprocess.run(["bash", os.path.join(SRC, "migrate.sh"), "--help"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("to Wazuh 5.0.4 (to Wazuh 5.0.4 only)", p.stdout)
        self.assertEqual(_target_5x(p.stdout), [])
        self.assertIsNone(NEWER_TOOL.search(p.stdout))
        b = open(os.path.join(SRC, "build-wazuh-migrate.sh")).read()
        head = b[b.index("cat <<'LAUNCHER'"):b.index("set -euo pipefail", b.index("cat <<'LAUNCHER'"))]
        self.assertIn("any Wazuh 4.14.x to Wazuh 5.0.4 only", head)
        self.assertEqual(_target_5x(head), [])

    def test_no_message_of_the_tool(self):
        """Every quoted string of the shipped bash and Python (not comments; the agent lab helpers and the converter,
        whose reports the tool rewrites, are left out)."""
        found = []
        for root, _, files in os.walk(SRC):
            rel = os.path.relpath(root, SRC)
            if "__pycache__" in root or rel.split(os.sep)[0] in ("converter", "agent"):
                continue
            for fn in files:
                if not fn.endswith((".sh", ".py")):
                    continue
                for n, l in enumerate(open(os.path.join(root, fn), errors="replace"), 1):
                    if l.strip().startswith("#"):
                        continue
                    code = re.sub(r"\s#\s.*$", "", l)
                    for q in re.findall(r'"((?:[^"\\]|\\.)*)"', code) + re.findall(r"'((?:[^'\\]|\\.)*)'", code):
                        if _target_5x(q) or NEWER_TOOL.search(q):
                            found.append((os.path.join(rel, fn), n, q[:120]))
        self.assertEqual(found, [])

    def test_a_whole_run(self):
        rc, out_e = self.lab.export("--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out_e)
        f = self.lab.export_file(out_e)
        rc, out_i = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out_i)
        texts = {"export screen": out_e, "import screen": out_i}
        exp_rep = re.search(r"Details: (\S+/report\.md)", out_e).group(1)
        texts["export report"] = open(exp_rep).read()
        texts["report.md"] = open(self.home5("report.md")).read()
        for n in sorted(os.listdir(self.home5("reports"))):
            if n.endswith(".md"):
                texts["reports/" + n] = open(self.home5("reports", n)).read()
        self.assertIn("reports/settings-report.md", texts)
        for k, t in texts.items():
            self.assertEqual(_target_5x(t), [], k)
            self.assertIsNone(NEWER_TOOL.search(t), k)
        self.assertIn("Wazuh 5.0.4", out_i)


class TheDeploymentsPage(unittest.TestCase):
    """The guide's page "Deployment types": which deployments the tool covers (the installation assistant, Ansible; AMI
    and OVA from the lab), and Docker and Kubernetes, which it does not, with their own 5.0.4 migration guides and one
    plain line why. Linked from "Before you start" and "Migration from 4.x", listed in SUMMARY.md, and named by the
    tool's refusal on a Docker host or inside a container."""

    PAGE = os.path.join(_DOCS, "guide", "migration", "deployments.md")
    LAB = "TO BE FILLED FROM LAB"

    def test_the_page_and_its_sections(self):
        t = open(self.PAGE).read()
        self.assertTrue(t.startswith("# Deployment types\n"))
        heads = re.findall(r"(?m)^## (.+)$", t)
        self.assertEqual(heads, ["Installation assistant", "AMI and OVA", "Ansible", "Migrating Docker and Kubernetes deployments"])
        w = guide("deployments")
        for url in ("https://github.com/wazuh/wazuh-docker/blob/5.0.4/docs/ref/migration.md",
                    "https://github.com/wazuh/wazuh-kubernetes/blob/5.0.4/docs/ref/migration.md"):
            self.assertIn(url, t)
        self.assertIn("The tool does not migrate Wazuh in Docker or Kubernetes: there the services run in containers, and the "
                      "tool needs packages and system services on the machine.", w)
        self.assertNotIn("newer", t)
        self.assertEqual(_target_5x(t), [])

    def test_it_is_linked_and_listed(self):
        for page in ("before-you-start", "migration"):
            self.assertIn("[Deployment types](./deployments.md)", open(os.path.join(_DOCS, "guide", "migration", page + ".md")).read(), page)
        sp = os.path.join(os.path.dirname(SRC), "export", "summary_patch.py")
        if not os.path.isfile(sp):
            self.skipTest("summary_patch.py is not beside this tree (the exported repository lists the page in docs/SUMMARY.md)")
        line = "  - [Deployment types](guide/migration/deployments.md)\n"
        fresh = ("- [Run Tests](dev/run-tests/run-tests.md)\n- [Glossary](ref/glossary.md)\n- [Migration from 4.x](guide/migration/migration.md)\n"
                 "  - [All in one](guide/migration/all-in-one.md)\n  - [Clusterized](guide/migration/clusterized.md)\n")
        with tempfile.TemporaryDirectory() as d:
            for name, text in (("fresh", fresh), ("patched", None)):
                src, out = os.path.join(d, name + ".md"), os.path.join(d, name + ".out")
                if text is None:          # a SUMMARY.md an earlier version patched: the page is added to it
                    text = open(os.path.join(d, "fresh.out")).read().replace(line, "")
                open(src, "w").write(text)
                p = subprocess.run([sys.executable, sp, src, out], capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stderr)
                got = open(out).read()
                self.assertEqual(got.count(line), 1, got)
                self.assertLess(got.index("(guide/migration/clusterized.md)"), got.index(line))
                self.assertLess(got.index(line), got.index("(guide/migration/before-you-start.md)"))
            p = subprocess.run([sys.executable, sp, os.path.join(d, "fresh.out"), os.path.join(d, "again.out")], capture_output=True, text=True)
            self.assertEqual(open(os.path.join(d, "again.out")).read(), open(os.path.join(d, "fresh.out")).read())

    def test_the_sidebar_titles_are_the_pages_headings(self):
        sp = os.path.join(os.path.dirname(SRC), "export", "summary_patch.py")
        if not os.path.isfile(sp):
            self.skipTest("summary_patch.py is not beside this tree (the exported repository lists the pages in docs/SUMMARY.md)")
        fresh = ("- [Run Tests](dev/run-tests/run-tests.md)\n- [Glossary](ref/glossary.md)\n- [Migration from 4.x](guide/migration/migration.md)\n"
                 "  - [All in one](guide/migration/all-in-one.md)\n  - [Clusterized](guide/migration/clusterized.md)\n")
        sys.path.insert(0, os.path.dirname(sp))
        try:
            import summary_patch
        finally:
            sys.path.pop(0)
        # a SUMMARY.md an earlier version patched: the old titles of the guide, the reference and the agent pages
        earlier = summary_patch.GUIDE
        for old, new in summary_patch.RETITLED:
            earlier = earlier.replace(new, old)
        earlier = fresh.replace(summary_patch.GUIDE_OLD, earlier).replace(
            "- [Glossary](ref/glossary.md)\n", "- [Migration Tool Command Line Options](ref/migration/command-line-options.md)\n- [Glossary](ref/glossary.md)\n")
        earlier = earlier.replace("- [Run Tests](dev/run-tests/run-tests.md)\n", "- [Run Tests](dev/run-tests/run-tests.md)\n"
                                  "- [Migration Tool](dev/migration/migration-tool.md)\n")
        with tempfile.TemporaryDirectory() as d:
            for name, text in (("fresh", fresh), ("earlier", earlier)):
                src, out = os.path.join(d, name + ".md"), os.path.join(d, name + ".out")
                open(src, "w").write(text)
                p = subprocess.run([sys.executable, sp, src, out], capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stderr)
                seen = 0
                for title, page in re.findall(r"\[([^\]]+)\]\(((?:guide|ref)/migration/[^)]+)\)", open(out).read()):
                    head = next(l[2:].strip() for l in open(os.path.join(_DOCS, page)) if l.startswith("# "))
                    self.assertEqual(title.lower(), head.lower(), (name, page))
                    seen += 1
                self.assertEqual(seen, 15, name)

    def test_the_tools_refusals_name_it(self):
        src = open(os.path.join(SRC, "migrate.sh")).read()
        self.assertIn('NOT_HERE="Wazuh in Docker or Kubernetes is not migrated with this tool: see the migration guide, \\"Migrating Docker and Kubernetes deployments\\""', src)
        # the container line; the export's and the import's "not installed", said first (installed_check) and kept in
        # the export's and the import's own checks
        self.assertEqual(src.count("$NOT_HERE"), 5)

    def test_no_section_waits_for_the_lab(self):
        """Fails while a section still holds the lab's placeholder: the AMI and OVA results fill it before the page ships."""
        left = [n for n, l in enumerate(open(self.PAGE), 1) if self.LAB in l]
        self.assertEqual(left, [], "deployments.md still waits for the lab on line(s) %s" % left)


class EachAgentIsCountedOnce(unittest.TestCase):
    """A second --upgrade-agents run: 002 (upgraded by the first run, settled at the start of this one) and 003 already
    on Wazuh 5.0.4, 001 still on 4.x. The screen said "Agents upgraded: 1 of 2", then "Agents on Wazuh 5.0.4: 3 of 3;
    waiting for 001" while 001 was on 4.x, then "4 of 4": 002 was counted twice."""

    def test_the_counts_agree(self):
        scr = _Screen_2()
        a = CON_2.Agents(scr)
        for l in ("2026-11-30T17:11:05Z [002] upgraded: v5.0.4 (connected again)",
                  "upgrade plan: 1 agent(s) to upgrade in this run; 3 in all, 2 already on Wazuh 5.0.4, 0 never connected",
                  "  wave 0 (one canary per operating system): 001",
                  "2026-11-30T17:11:13Z [001] requested: v5.0.4 (step 1 of 1)"):
            a.line(l)
        a.last = 0
        a.line("2026-11-30T17:12:13Z waiting for 1 agent(s): 001 (e29a-lin) requested, requested 60s ago, due by "
               "2026-11-30T17:31:13Z; the manager offers an upgrade to a 4.x agent on its poll, every 900s")
        a.line("2026-11-30T17:25:05Z [001] upgraded: v5.0.4")
        said = [l for l in scr.lines if "Agents" in l]
        self.assertTrue(said, scr.lines)
        self.assertTrue(said[0].startswith("   Agents on Wazuh 5.0.4: 2 of 3 (2 of them before this run); waiting for 001"), said)
        self.assertEqual(said[-1], "   Agents on Wazuh 5.0.4: 3 of 3")
        for l in said:
            n, tot = map(int, re.search(r": (\d+) of (\d+)", l).groups())
            self.assertLessEqual(n, tot, l)
            self.assertEqual(tot, 3, l)


class TheAmiAndAnsibleStepsAsTheLabRanThem(unittest.TestCase):
    """What the AMI and Ansible lab runs needed that the pages did not say: the AMI user cannot open /root, the 5.0.4 AMI
    answers SSH only minutes after it starts, a nightly's package list goes to /root before the import (after it, the
    first --upgrade-agents restarts the manager once), on Ansible too, and archives written to files but not indexed."""

    def test_before_you_start_says_where_the_tool_goes_on_the_ami(self):
        w = guide("before-you-start")
        for text in ("On the Wazuh AMI you log in as `wazuh-user`, who cannot open `/root`. Put both files in `/home/wazuh-user`",
                     "sudo chmod 700 /root/wazuh-migrate.sh", "sudo /root/wazuh-migrate.sh --version",
                     "use that folder in place of `/root` in the commands below",
                     "A new Wazuh 5.0.4 AMI answers SSH only about six minutes after it starts."):
            self.assertIn(text, w)

    def test_the_package_list_goes_to_root_before_the_import(self):
        w = guide("deployments")
        self.assertIn("put one in `/root` as `artifact_urls.yaml` **before the import** (step 4)", w)
        self.assertNotIn("in `/root` before `--upgrade-agents`", w)
        self.assertIn("the first `--upgrade-agents` restarts the manager once to set it", w)
        ans = w[w.index("## Ansible"):w.index("## Migrating Docker and Kubernetes deployments")]
        self.assertIn("copy `roles/vars/artifact_urls.yaml` from your 5.0.4 clone to `/root` on the Wazuh 5.0.4 master first", ans)
        self.assertIn("the Wazuh 5.0.4 master resolve the name", ans)
        self.assertIn("written to files but not indexed", ans)
        self.assertNotIn('the export says "none"', ans)

    def test_the_wait_is_said_as_a_bound(self):
        w = guide("upgrade-agents")
        self.assertIn('"it should end within about 20 min"', w)
        self.assertNotIn("with the time this run stops waiting at the latest: six hours after it starts", w)


class TheGuideSaysWhatTheToolNowCarriesOrNames(unittest.TestCase):
    """QA batch 1: each change in behaviour is on the page a person reads: what the import cannot carry and says, the
    Server API users a later import replaces, what the export cannot copy, every alert index loaded, FIPS hosts, the
    two dead-end lines; and (E31-ami) where a nightly AMI's package list comes from."""

    def test_the_ami_page_says_where_the_package_list_comes_from(self):
        w = guide("deployments")
        self.assertIn("none ships with the AMI", w)
        self.assertIn("`https://ADDRESS/nightly/5.0.4/artifact-urls/artifact_urls_5.0.4-latest.yaml`", w)
        self.assertIn("A published release needs no list.", w)
        self.assertIn("The Wazuh 4.14 OVA runs in FIPS mode", w)

    def test_the_import_page_names_what_it_cannot_carry(self):
        w = guide("import")
        for text in ("## What the import cannot carry", "An enrollment password shorter than 16 characters.",
                     "A group whose `agent.conf` is not well-formed XML", "Wazuh 5.0.4 has no syslog listener",
                     "A setting written twice inside one section",
                     "A setting written in two `<ossec_config>` blocks is carried as Wazuh 4.x uses it"):
            self.assertIn(text, w)

    def test_export_again_warns_about_users_made_on_wazuh_5(self):
        w = guide("export-again")
        self.assertIn("rbac.db.before-import-<time>", w)
        self.assertIn("make them after the last import, or import the last file without users", w)

    def test_the_export_page_says_what_it_cannot_copy(self):
        w = guide("export")
        for text in ("A **closed** alert or archive index", "outside `wazuh-alerts-4.x-*` and `wazuh-archives-4.x-*`",
                     "`<rule_dir>`, `<decoder_dir>`, `<list>`, `<rule_include>`, `<decoder_include>`",
                     "shorter than 16 characters"):
            self.assertIn(text, w)

    def test_old_alerts_and_troubleshooting(self):
        self.assertIn("a monthly one\n(`wazuh-alerts-4.x-2026.10`", open_guide_raw("old-alerts"))
        w = guide("troubleshooting")
        self.assertIn("Running the same command again ends the same way.", w)
        self.assertIn("cannot compute the ... hash the tool needs", w)


def open_guide_raw(page):
    import cases
    return open(os.path.join(cases.DOCS, "guide", "migration", page + ".md")).read()


class TheLeftoversAreInTheToDo(unittest.TestCase):
    """Experience Quality found three things a user still has to do that the "To do later" list did not say: the old
    Wazuh 4.x machines of a migration to new hosts stay stopped and disabled with their data; a name the agents dial must
    be in the Wazuh 5.0.4 certificate for their upgrade; and the devices that sent syslog to Wazuh 4.x send it nowhere."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="b22-left-")
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_new_hosts_name_the_old_machines_and_what_is_left_on_them(self):
        fmt = {"source": {"host": "wazuh-aio-414", "deployment": "all-in-one"}}
        self.assertEqual(REPORT.old_machines_todo(fmt, ["192.0.2.51", "wazuh-aio-50", "wazuh-aio-50.example"]), [
            "Wazuh 4.x on wazuh-aio-414 (the machine the file was exported from) stays as the export left it: the manager and "
            "Filebeat stopped and disabled (unless you started them again), the indexer, the dashboard and the data still "
            "there. Once Wazuh 5.0.4 works as you want, remove Wazuh 4.x from it, or retire the machine; until then it is "
            "your way back."])     # E39: the export's own restart command may have started them again
        cl = {"source": {"host": "m4", "deployment": "cluster", "nodes": [
            {"name": "m4", "role": "master", "address": "192.0.2.10"}, {"name": "w4", "role": "worker", "address": "192.0.2.11"},
            {"name": "i4", "role": "indexer", "address": "192.0.2.12"}]}}
        self.assertTrue(REPORT.old_machines_todo(cl, ["192.0.2.60", "m5"])[0].startswith(
            "Wazuh 4.x on m4, w4 and i4 (the machines the file was exported from) stays as the export left it"))

    def test_the_same_machine_has_no_such_line(self):
        """guard"""
        fmt = {"source": {"host": "wazuh-aio", "deployment": "all-in-one"}}
        self.assertEqual(REPORT.old_machines_todo(fmt, ["192.0.2.51", "wazuh-aio"]), [])
        cl = {"source": {"host": "m4", "deployment": "cluster", "nodes": [{"name": "m4", "role": "master", "address": "192.0.2.10"}]}}
        self.assertEqual(REPORT.old_machines_todo(cl, ["192.0.2.10", "m5"]), [])

    def agents(self, dialed):
        facts = os.path.join(self.d, "facts.json")
        json.dump({"agents": {"001": {"status": "active", "dialed": dialed}}}, open(facts, "w"))
        st = os.path.join(self.d, "state")
        os.makedirs(st, exist_ok=True)
        json.dump({"on5": [], "on4": [], "disconnected": ["001"], "never": [], "off5": [], "back": []},
                  open(os.path.join(st, "agents.now"), "w"))
        return st, facts

    def test_a_name_the_agents_dial_must_be_in_the_certificate(self):
        st, facts = self.agents(["manager.example.com"])
        with mock.patch.object(REPORT, "cert_names", lambda p: ["wazuh-aio-50", "192.0.2.51"]):
            out = REPORT.agents_todo("./wazuh-migrate.sh", False, "", "192.0.2.51", st, facts, ["192.0.2.51"], cert="remoted.pem")
        self.assertIn("Your agents reach the manager by the name manager.example.com, which the Wazuh 5.0.4 certificate does not "
                      "carry: their upgrade to Wazuh 5.0.4 needs it there (migration guide, \"Adding an address to the Wazuh "
                      "manager certificate\"), or change their manager address to 192.0.2.51 before you upgrade them.", out)

    def test_no_line_when_the_certificate_carries_the_name_or_they_dial_an_address(self):
        """guard"""
        st, facts = self.agents(["manager.example.com"])
        with mock.patch.object(REPORT, "cert_names", lambda p: ["manager.example.com"]):
            out = REPORT.agents_todo("./wazuh-migrate.sh", False, "", "192.0.2.51", st, facts, ["192.0.2.51"], cert="remoted.pem")
        self.assertFalse(any("certificate" in l for l in out), out)
        st, facts = self.agents(["203.0.113.40"])
        with mock.patch.object(REPORT, "cert_names", lambda p: []):
            out = REPORT.agents_todo("./wazuh-migrate.sh", False, "", "192.0.2.51", st, facts, ["192.0.2.51"], cert="remoted.pem")
        self.assertFalse(any("by the name" in l for l in out), out)

    def test_the_syslog_line_says_to_point_the_devices(self):
        ss = helpers.load(os.path.join(SRC, "settings_stage.py"), "b22_ss_syslog", extra_path=SRC)
        row = {"rule": "remote.syslog", "source": "ossec.conf", "option": "/ossec_config[1]/remote[2]/connection[1]",
               "action": "A syslog listener (port 514, protocol udp) cannot be carried."}
        q = ss.section_question("settings", "ossec.conf:/ossec_config[1]/remote[2]", row, 4)
        d = {"settings": {"ossec.conf:/ossec_config[1]/remote[2]": {"action": "omit", "question": q}}}
        self.assertIn("point the devices that sent syslog to Wazuh 4.x (port 514/udp) at that syslog server",
                      REPORT.listeners_left(d)[0])


class TheGuideCoversTheExperienceFindings(unittest.TestCase):
    """Experience Quality's guide gaps: the certificate steps took an installation-assistant cluster's master down (no CA
    key on the manager); --agents-moved was said only for names; the by-hand page missed the 4.14 minimum and the
    conffile prompt; top-N tables differ after the migration; the build on macOS."""

    def page(self, *p):
        from cases import DOCS as d
        return " ".join(open(os.path.join(d, *p)).read().split())

    def test_the_certificate_steps_check_the_ca_key_before_anything_is_deleted(self):
        t = self.page("guide", "migration", "upgrade-agents.md")
        sec = t[t.index("## Adding an address to the Wazuh manager certificate"):t.index("## Agent upgrade packages")]
        check, backup, delete = sec.index("ls -l /etc/wazuh-manager/ca/"), sec.index("cp -a /etc/wazuh-manager/certs"), \
            sec.index("rm -f /etc/wazuh-manager/certs/remoted.pem")
        self.assertLess(check, delete)
        self.assertLess(backup, delete)
        self.assertIn("wazuh-install-files.tar", sec)
        self.assertIn("-fingerprint -sha256", sec)                            # the right CA, or stop before any change
        self.assertIn("sudo rm -f /etc/wazuh-manager/ca/root-ca.key", sec)      # removed afterwards
        self.assertLess(sec.index("sudo rm -f /etc/wazuh-manager/ca/root-ca.key"), sec.index("sudo systemctl start wazuh-manager"))

    def test_agents_moved_is_also_for_a_changed_ip_address(self):
        t = self.page("guide", "migration", "upgrade-agents.md")
        w = re.sub(r"\s+", " ", t)
        self.assertIn("An agent whose manager address you changed (by name or IP address) needs `--agents-moved` with its ID", w)
        self.assertIn("An agent whose manager address you changed (by name or IP address) needs `--agents-moved` with its ID",
                      self.page("ref", "migration", "command-line-options.md"))

    def test_the_by_hand_page_says_the_414_minimum_and_how_to_get_there(self):
        t = self.page("guide", "migration", "upgrade-agents-by-hand.md")
        self.assertIn("The Wazuh 5.0.4 agent package installs only over a Wazuh 4.14.x agent", t)
        self.assertIn("DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confold", t)
        self.assertLess(t.index("must run 4.14"), t.index("## 1. Get the Wazuh 5.0.4 agent package"))

    def test_top_n_tables_and_the_macos_build_are_said(self):
        """The build page said macOS is not supported, then gave a recipe to build there: it says Linux only now, and no
        page gives a macOS build recipe."""
        self.assertIn("a \"top 10\" table (a terms aggregation", self.page("guide", "migration", "old-alerts.md"))
        b = self.page("dev", "migration", "build.md")
        self.assertIn("The build runs on Linux only. The tool runs on the Linux hosts where Wazuh is installed, and the "
                      "published file is built on Linux.", b)
        from cases import DOCS as d
        for root, _, files in os.walk(d):
            for f in files:
                if f.endswith(".md"):
                    t = open(os.path.join(root, f)).read()
                    for w in ("### On macOS", "brew install", "gnu-tar", "gnubin"):
                        self.assertNotIn(w, t, os.path.join(root, f))

    def test_the_build_page_says_what_the_umask_changes(self):
        b = self.page("dev", "migration", "build.md")
        self.assertNotIn("whatever the builder's umask", b)
        self.assertIn("in file modes only. The run extracts the tool under umask 077 without those modes, so the tool on "
                      "the target is the same.", b)


POINT_NOW = ("   Your agents are registered: you can point them to Wazuh 5.0.4 now (migration guide, \"Pointing the Wazuh agents "
             "to Wazuh 5.0\"). The %s keep loading meanwhile.")


class TheAgentsDoNotWaitForTheOldAlerts(_ScreensLab):
    """The agents are registered before the old alerts and archives load, and nothing restarts the manager after them, but
    nothing said so before "Import finished": with 3.1 million alerts the agents stayed off for 3 h 19 min, waiting for a
    load they did not need."""

    def test_the_line_comes_right_after_the_agents(self):
        self.lab.set_world(lambda w: w["v4"].__setitem__("dials", {i: ["192.0.2.99"] for i in w["v4"]["agents"]}))
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        lines = screen_lines(out)
        i = lines.index("  Agents        done (3)")
        self.assertEqual(lines[i + 1], POINT_NOW % "old alerts and archives")
        self.assertEqual(lines[i + 2], "  Dashboards    done (2)")
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)        # the long output says it too
        self.assertIn(POINT_NOW.strip() % "old alerts and archives", out)

    def test_only_the_parts_that_follow_are_named(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, "--only", "agents,archives", **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertIn(POINT_NOW % "archives", screen_lines(out))
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, "--only", "agents", **SHORT)
        self.assertNotIn("you can point them", out)            # nothing loads after them

    def test_the_same_machine_has_nothing_to_point(self):
        here = _short_host()
        self.lab.set_world(lambda w: w["v4"].__setitem__("dials", {i: [here] for i in w["v4"]["agents"]}))
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("you can point them", out)

    def test_the_guide_says_when(self):
        self.assertIn("Point them as soon as the screen says your agents are registered: you do not need to wait for the "
                      "old alerts and archives", guide("import"))


class NoAgentsNothingToPoint(_ScreensLab):
    """With no agents in the file, the import still said "Your agents are registered: you can point them to Wazuh 5.0.4
    now". Not said when the file carries no agents."""

    def point_now(self, agents):
        t = tempfile.mkdtemp(prefix="b32-point-")
        self.addCleanup(_shutil.rmtree, t, True)
        f = os.path.join(t, "fleet-facts.json")
        json.dump({"agents": agents}, open(f, "w"))
        with mock.patch.dict(os.environ, {"WM_HOST_ADDRS": "192.0.2.51", "CLUSTER": ""}):
            o = io.StringIO()
            with __import__("contextlib").redirect_stdout(o):
                REPORT.cmd_point_now(f, "alerts,archives")
        return o.getvalue()

    def test_no_agents_no_line(self):
        self.assertEqual(self.point_now({}), "")

    def test_an_agent_elsewhere_still_gets_it(self):     # guard
        self.assertEqual(self.point_now({"001": {"dialed": ["198.51.100.9"]}}).rstrip("\n"), POINT_NOW % "old alerts and archives")

    def test_an_import_of_a_file_without_agents_does_not_say_it(self):
        self.lab.set_world(lambda w: (w["v4"]["agents"].clear(), w["v4"].pop("dials", None)))
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("you can point them", out)


class TheGuideSaysWhatTheExperienceReportFound(unittest.TestCase):
    """Experience report 2: the guide gave plain --upgrade-agents to agents whose address was changed on them (cluster
    and import pages), never said what migrated rules do differently nor how to keep a decoder's fields, nor what a
    later import does with dashboards an earlier one loaded, and placed the installation files in the current folder
    and /root only."""

    def test_the_pages(self):
        cl, im = guide("clusterized"), guide("import")
        self.assertIn("An agent whose manager address you changed (by name or IP address) needs `--agents-moved` with its ID", cl)
        self.assertIn("sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 002,003", cl)
        self.assertIn("An agent whose manager address you changed (by name or IP address) needs `--agents-moved` with its ID "
                      "to be upgraded", im)
        self.assertIn("### Rules that can give a finding together", im)
        self.assertIn("### Fields of your decoders that are not kept", im)
        self.assertIn('"uxaction": {"action": "map", "wcs": "event.action", "proposed": "event.action"', im)
        self.assertIn("run the same import again with `--only ruleset`", im)
        self.assertIn("/root/wazuh-migrate/import/reports/wazuh-5.0.4-fields.csv", im)
        self.assertIn("are updated when they changed on Wazuh 4.x", guide("export-again"))
        self.assertIn("such as `/home/<user>/wazuh-install/`", guide("export"))
        self.assertIn("sudo find / -name wazuh-install-files.tar", guide("export"))


class TheGuideSaysWhatTheRulesDoNow(unittest.TestCase):
    """The guide said that rules below the 4.x <log_alert_level> give findings on Wazuh 5.0.4, that a parent rule gives a
    finding of its own with its child, and that titles show <field> for a field not kept. The migrated rules now follow
    Wazuh 4.x: no finding below the level (the lowest of a cluster's managers), one finding per event, and a title leaves
    such a field out; the decisions file proposes a field for some, and the page says how to accept it."""

    def test_the_import_page(self):
        im = guide("import")
        for gone in ("Rules below the Wazuh 4.x alert level give findings", "On Wazuh 5.0.4 these rules give findings",
                     "so levels 0 to 2", "Parent rules give findings of their own", "On Wazuh 5.0.4 every rule that matches gives",
                     "`<uxaction>`", "shows its name instead", "Three differences"):
            self.assertNotIn(gone, im)
        self.assertIn("### Rules below the Wazuh 4.x alert level", im)
        self.assertIn("The migrated rule gives no finding either", im)
        self.assertIn("On a cluster whose managers had different levels, your rules follow the lowest", im)
        self.assertIn("Your migrated rules do the same:\neach one leaves out the events of its child rules", im)
        self.assertIn("a finding title that used it on Wazuh 4.x (`$(uxaction)`) leaves it out", im)
        self.assertIn("`\"proposed\"`: it is not used until you accept it", im)


class TheHelpGivesOneRuleAndCommandsThatWork(unittest.TestCase):
    """The walk-through readers ran `bash wazuh-migrate.sh --help`: the usage lines said `sudo wazuh-migrate.sh`, which is
    not found from its folder; --self-test was not listed; --agents-moved read "agents connected from another IP address
    need no option", then "the same option names an agent whose IP address you changed", against the guide; and a run
    without sudo said "Wazuh 4.x is not installed on this machine" before it said root was needed."""

    def run_tool(self, *args, cwd):
        env = {k: v for k, v in os.environ.items() if k not in ("WM_ROOT", "WAZUH_MIGRATE_HOME")}
        stubs = os.path.join(cwd, "stubs")
        os.makedirs(stubs, exist_ok=True)
        # no Wazuh package on this machine, whatever its package manager
        fakehost.write(os.path.join(stubs, "dpkg-query"), "#!/bin/sh\nexit 1\n", 0o755)
        fakehost.write(os.path.join(stubs, "rpm"), "#!/bin/sh\necho 'package wazuh-manager is not installed'\nexit 1\n", 0o755)
        env.update(PATH=stubs + ":" + os.environ["PATH"], WM_SELF="wazuh-migrate.sh")
        p = subprocess.run(["bash", os.path.join(SRC, "migrate.sh")] + list(args), env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, cwd=cwd)
        return p.returncode, p.stdout.decode()

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="b33-help-")
        self.addCleanup(shutil.rmtree, self.d, True)
        open(os.path.join(self.d, "wazuh-migrate.sh"), "w").close()      # the file in the folder the person runs it from

    def test_the_usage_lines_work_as_printed(self):
        rc, h = self.run_tool("--help", cwd=self.d)
        self.assertEqual(rc, 0, h)
        self.assertIn("sudo ./wazuh-migrate.sh export [OPTIONS]", h)
        self.assertIn("sudo ./wazuh-migrate.sh import --upgrade-agents", h)
        self.assertNotIn("sudo wazuh-migrate.sh", h)
        self.assertIn("--self-test", h)

    def test_one_rule_for_agents_moved(self):
        # J1: --help lists what each option does in a few words; the rule is in the command line reference
        rc, h = self.run_tool("--help", cwd=self.d)
        self.assertIn("--agents-moved ID,ID       --upgrade-agents: the agents whose manager address you changed on the agent", h)
        w = re.sub(r"\s+", " ", open(os.path.join(_DOCS, "ref", "migration", "command-line-options.md")).read())
        self.assertIn("An agent whose manager address you changed (by name or IP address) needs `--agents-moved` with its ID "
                      "(the address is `<client><server><address>` in the agent's `ossec.conf`)", w)
        self.assertIn("Agents that reach Wazuh 5.0.4 at the same address as on 4.x need nothing, when the Wazuh 5.0.4 "
                      "certificate carries that address", w)
        self.assertNotIn("from another IP address than on 4.x need no option", w)
        self.assertNotIn("The same option names an agent whose IP address you changed", w)
        # the guide says the same
        for page in ("upgrade-agents", "all-in-one", "clusterized", "import"):
            self.assertIn("An agent whose manager address you changed (by name or IP address) needs `--agents-moved` with "
                          "its ID", guide(page), page)

    @unittest.skipIf(os.geteuid() == 0, "run as root: the check passes")
    def test_without_root_it_says_so_first(self):
        rc, out = self.run_tool("export", cwd=self.d)
        self.assertEqual((rc, out.strip()), (2, "Not started: run the export as root (sudo ./wazuh-migrate.sh export). "
                                                "Nothing was changed."))
        rc, out = self.run_tool("import", "x", cwd=self.d)
        self.assertEqual((rc, out.strip()), (2, "Not started: run the import as root (sudo ./wazuh-migrate.sh import FILE). "
                                                "Nothing was changed."))
        rc, out = self.run_tool("import", "--upgrade-agents", cwd=self.d)
        self.assertEqual((rc, out.strip()), (2, "Not started: run the import as root (sudo ./wazuh-migrate.sh import "
                                                "--upgrade-agents). Nothing was changed."))


class TheGuideSaysWhatIsTrue(unittest.TestCase):
    """The walk-through readers found the guide behind the tool: a status box that said "not ready for production use"
    for a tool tested on every 4.14 release and deployment kind; no copy command that works for a root-only file; nothing
    on agents older than 4.14, the systems the upgrade covers, what is not carried, the OVA, a lost installation file,
    a mirror of the packages, a rehearsal, the dashboard password, the roles on the new findings or the new host's
    disk."""

    def test_the_status_box_says_what_was_tested_and_to_rehearse(self):
        g = guide("migration")
        self.assertNotIn("work in progress", g)
        self.assertNotIn("not ready for production use", g)
        self.assertIn("tested from Wazuh 4.14.0 to 4.14.11 to Wazuh 5.0.4, on all-in-one and cluster deployments", g)
        self.assertIn("[Rehearse first](#rehearse-first)", g)
        self.assertIn("## Rehearse first", g)
        self.assertIn("192,787", g)
        self.assertIn("each export copies every old alert again", g)

    def test_the_copy_to_the_new_host_works_for_a_root_only_file(self):
        """J1: the file is the sudo user's now (in that user's home), so the copy is one scp as that user"""
        g = guide("all-in-one")
        self.assertIn("scp /home/ubuntu/wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg ubuntu@NEW-HOST:", g)
        self.assertNotIn("sudo install -m 600 -o", g)

    def test_older_agents_the_systems_covered_and_what_is_not_carried(self):
        for page in ("before-you-start", "upgrade-agents"):
            g = guide(page)
            self.assertIn("installs only over a Wazuh 4.14.x agent", g, page)
            self.assertIn("upgrade-agents-by-hand.md#before-you-start-the-agent-must-run-414", g, page)
            self.assertIn("macOS agents (Intel and Apple silicon)", g, page)
        b = guide("before-you-start")
        for w in ("## What is not carried", "email alerts and email reports", "integrations", "active response",
                  "syslog output", "the syslog listener", "import.md#answer-the-questions-yourself",
                  "three times the uncompressed size"):
            self.assertIn(w, b)
        self.assertIn("before-you-start.md#what-is-not-carried", guide("migration"))

    def test_the_ova_the_lost_installation_file_and_a_mirror(self):
        d = guide("deployments")
        self.assertIn("**The OVA.**", d)
        self.assertIn("defaults, `admin` and `wazuh`", d)
        self.assertNotIn("and the OVA.", d)
        e = guide("export")
        self.assertIn("**The file is lost**", e)
        self.assertIn("curl -sO https://packages.wazuh.com/4.14/wazuh-passwords-tool.sh", e)
        self.assertIn("bash wazuh-passwords-tool.sh -u admin -p 'NEW-PASSWORD'", e)
        self.assertIn("bash wazuh-passwords-tool.sh -A -au wazuh-wui -ap 'WAZUH-WUI-PASSWORD' -u wazuh -p 'NEW-PASSWORD'", e)
        u = guide("upgrade-agents")
        self.assertIn("### Your own copy of the packages", u)
        spec = importlib.util.spec_from_file_location("fleet_upgrade_b33", os.path.join(SRC, "fleet-upgrade.py"))
        fu = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fu)
        for plat, arch, fam in (("windows", "x86_64", None), ("darwin", "x86_64", None), ("darwin", "aarch64", None),
                                ("ubuntu", "x86_64", "deb"), ("ubuntu", "aarch64", "deb"), ("centos", "x86_64", "rpm"),
                                ("centos", "aarch64", "rpm")):
            path, name = fu.wpk_location("https://LOCATION/", plat, arch, fam, "v5.0.4")
            self.assertIn(path.replace("https://", "") + name, u, (plat, arch))

    def test_the_dashboard_password_and_the_roles_on_new_findings(self):
        i = guide("import")
        self.assertIn("## Log in to the dashboard", i)
        self.assertIn("as `admin` with its Wazuh 5.0.4 password", i)
        self.assertIn("the old alerts and the new findings (`wazuh-findings-v5*`)", i)
        self.assertIn("the role reads no new finding until the filter is rewritten", i)


class TheAgentsAreNotSentToANatAddress(unittest.TestCase):
    """QA, on the OVA: "To do later" offered the VirtualBox NAT address 10.0.2.15 for the agents ("change their manager
    address to 10.0.2.15 before you upgrade them"), which the agents cannot reach; the certificate carries 198.51.100.30,
    the address they do reach. The address offered is one the Wazuh 5.0.4 certificate carries or one on the agents'
    network; never the NAT one when another is known; several are listed, to pick the one the agents reach."""
    HERE = ["10.0.2.15", "198.51.100.30", "wazuh-ova"]

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="nat-")
        self.addCleanup(shutil.rmtree, self.d, True)

    def todo(self, sans, dialed=("manager.example.com",), ip4x=None, nets="", here=None):
        facts = os.path.join(self.d, "facts.json")
        json.dump({"agents": {"001": dict({"status": "active", "dialed": list(dialed)}, **({"ip": ip4x} if ip4x else {}))}},
                  open(facts, "w"))
        st = os.path.join(self.d, "state")
        os.makedirs(st, exist_ok=True)
        json.dump({"on5": [], "on4": [], "disconnected": ["001"], "never": [], "off5": [], "back": []},
                  open(os.path.join(st, "agents.now"), "w"))
        with mock.patch.object(REPORT, "cert_names", lambda p: sans), mock.patch.dict(os.environ, {"WM_HOST_NETS": nets}):
            return REPORT.agents_todo("./wazuh-migrate.sh", False, "", (here or self.HERE)[0], st, facts, here or self.HERE,
                                      cert="remoted.pem")

    def test_qa_case_the_certificate_address_not_the_nat_one(self):
        for sans in (["198.51.100.30", "wazuh-ova"], ["10.0.2.15", "198.51.100.30"]):
            out = self.todo(sans)
            text = "\n".join(out)
            self.assertNotIn("10.0.2.15", text)
            self.assertIn("or change their manager address to 198.51.100.30 before you upgrade them.", text)
            self.assertIn("or change it on each agent to 198.51.100.30, then run: sudo ./wazuh-migrate.sh import "
                          "--upgrade-agents --agents-moved 001", text)

    def test_the_agents_network_when_the_certificate_says_nothing(self):
        out = self.todo(None, dialed=("192.0.2.99",), ip4x="198.51.100.31", nets="10.0.2.15/24 198.51.100.30/24")
        self.assertIn("or change it on each agent to 198.51.100.30, then run", out[0])
        self.assertNotIn("10.0.2.15", out[0])
        out = self.todo(None, dialed=("192.0.2.99",))          # nothing tells: the first address that is not the NAT one
        self.assertIn("or change it on each agent to 198.51.100.30, then run", out[0])

    def test_several_are_listed_to_pick_the_one_the_agents_reach(self):
        out = self.todo(["198.51.100.30", "198.51.100.10", "10.0.2.15"], dialed=("192.0.2.99",),
                        here=["10.0.2.15", "198.51.100.30", "198.51.100.10"])
        self.assertIn("or change it on each agent to 198.51.100.30 or 198.51.100.10 (pick the one your agents reach), then "
                      "run", out[0])

    def test_a_machine_with_only_the_nat_address_keeps_it(self):
        """guard: the only address known is offered"""
        out = self.todo(None, dialed=("192.0.2.99",), here=["10.0.2.15"])
        self.assertIn("or change it on each agent to 10.0.2.15, then run", out[0])


class TheImportOffersTheAddressTheAgentsReach(_ScreensLab):
    """The same on the import's screen and report: a machine with the VirtualBox NAT address first (hostname -I) and the
    certificate carrying the other one."""

    def test_the_todo_and_the_report_name_the_certificate_address(self):
        self.lab.set_world(lambda w: w["v4"].__setitem__("dials", {i: ["192.0.2.99"] for i in w["v4"]["agents"]}))
        f, _ = self.export()
        fakehost.write(os.path.join(self.lab.bin, "hostname"), "#!/bin/sh\ncase \"$1\" in -I) echo '10.0.2.15 198.51.100.30 ';; "
                       "*) echo wazuh-ova;; esac\n", 0o755)
        fakehost.write(os.path.join(self.lab.bin, "ip"), "#!/bin/sh\necho '2: enp0s3    inet 10.0.2.15/24 brd 10.0.2.255 scope "
                       "global dynamic enp0s3'\necho '3: enp0s8    inet 198.51.100.30/24 brd 198.51.100.32 scope global enp0s8'\n", 0o755)
        certs = os.path.join(self.lab.v5root, "etc", "wazuh-manager", "certs")
        os.makedirs(certs, exist_ok=True)
        pem = os.path.join(certs, "remoted.pem")
        if os.path.exists(pem):
            shutil.copy(pem, pem + ".kept")
            self.addCleanup(shutil.move, pem + ".kept", pem)
        r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=wazuh-ova", "-days", "1",
                            "-addext", "subjectAltName=IP:198.51.100.30,DNS:wazuh-ova", "-keyout", os.path.join(self.lab.tmp, "k.pem"),
                            "-out", pem], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 0)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        todo = out[out.index("To do later:"):]
        self.assertNotIn("10.0.2.15", todo)
        rep = open(self.home5("report.md")).read()
        self.assertIn("or change it on each agent to 198.51.100.30, then run", rep)       # J1: the whole line is in report.md
        self.assertNotIn("change it on each agent to 10.0.2.15", rep)
        self.assertIn("this machine (198.51.100.30)", rep)
        self.assertNotIn("this machine (10.0.2.15)", rep)


class VariablesAreSetAfterSudo(unittest.TestCase):
    """Experience Quality: a variable set before sudo (DASHBOARD5_URL=... sudo ./wazuh-migrate.sh) does not reach the tool,
    which then asked for the dashboard again. The guide and --help show every variable after sudo, in the form that works."""
    VAR = re.compile(r"\b(DASHBOARD[45]_URL|WAZUH_MIGRATE_HOME|V[45]_INSTALL_FILES_TAR|IDENTITY_TOOL|RMIG_DIR|HISTORY_RETENTION|"
                     r"ARCHIVES_RETENTION|ACCEPT_ROLE_LOSS|FEED_WAIT_MAX|WPK_REPO|FORCE_BUILDS|IDENTITY_LIMIT_MODE|HISTORY_PROCS)=")

    def pages(self):
        for s in ("guide", "ref"):
            d = os.path.join(_DOCS, s, "migration")
            for n in sorted(os.listdir(d)):
                if n.endswith(".md"):
                    yield os.path.join(s, "migration", n), open(os.path.join(d, n)).read()

    def test_the_guide_shows_each_variable_after_sudo(self):
        bad = []
        for name, text in self.pages():
            for line in text.splitlines():
                if line.lstrip().startswith("| `") or "does not reach the tool" in line:
                    continue          # the table of variables, and the line that says why they go after sudo
                for m in self.VAR.finditer(line):
                    if not line[:m.start()].endswith("sudo "):
                        bad.append("%s: %s" % (name, line.strip()))
        self.assertEqual(bad, [])
        opts = " ".join(open(os.path.join(_DOCS, "ref", "migration", "command-line-options.md")).read().split())
        self.assertIn("does not reach the tool", opts)

    def test_help_shows_them_after_sudo(self):
        h = subprocess.run(["bash", os.path.join(SRC, "migrate.sh"), "--help"], capture_output=True, text=True).stdout
        self.assertIn("Variables go after sudo: sudo NAME=VALUE ", h)
        for line in h.splitlines():
            for m in self.VAR.finditer(line):
                self.assertTrue(line[:m.start()].endswith("sudo "), line)


class TheEnrollmentPasswordStaysPrivateDuringTheImport(unittest.TestCase):
    """An agent that enrolls with the name of an existing agent while the import runs keeps that agent's ID (so agents that
    enroll again during a same-host import keep theirs): the guide says to keep the enrollment password private until
    the migration is done."""

    def test_the_import_page_says_so(self):
        w = " ".join(open(os.path.join(_DOCS, "guide", "migration", "import.md")).read().split())
        self.assertIn("While the import runs, an agent that enrolls with the name of an existing agent keeps that agent's ID", w)
        self.assertIn("keep the enrollment password private until the migration is done", w)


class EveryMessageSetsVariablesAfterSudo(unittest.TestCase):
    """The guide and --help showed each variable after sudo, but some screen messages still said "rerun with
    FEED_WAIT_MAX=0" or "(V4_INSTALL_FILES_TAR=/path)": typed before sudo, the variable does not reach the tool. Every
    message that tells the person to run the tool with a variable shows `sudo NAME=VALUE ./wazuh-migrate.sh ...`."""
    VARS = ("ACCEPT_ROLE_LOSS ARCHIVES_RETENTION DASHBOARD4_URL DASHBOARD5_URL FEED_WAIT_MAX FORCE_BUILDS HISTORY_PROCS "
            "HISTORY_RETENTION IDENTITY_LIMIT_MODE IDENTITY_TOOL RMIG_DECISIONS RMIG_DIR RMIG_ENGINE_HELPERS RMIG_ENGINE_LIMITS "
            "RMIG_FINDINGS RMIG_SAMPLES V4_INSTALL_FILES_TAR V5_INSTALL_FILES_TAR WAZUH_MIGRATE_HOME WAZUH_MIGRATE_TMP WPK_REPO "
            "V4_API_PASSWORD V4_INDEXER_ADMIN_PASSWORD BUNDLE_DIR").split()
    # not a command: the name of a mode in a review row and its note, a docstring, and the words the message puts after sudo
    NOT_A_COMMAND = ('"RMIG_FINDINGS=mitre: no MITRE technique', "or with RMIG_FINDINGS=mitre, no MITRE technique",
                     "accepted (--ask answer, or ACCEPT_ROLE_LOSS=1)", "give+=\"V4_INDEXER_ADMIN_PASSWORD='PASSWORD' \"",
                     "give+=\"V4_API_PASSWORD='PASSWORD' \"", 'echo "given in V4_INDEXER_ADMIN_PASSWORD"')

    def test_no_message_sets_a_variable_before_sudo(self):
        rx = re.compile(r"\b(%s)=" % "|".join(self.VARS))
        bad = []
        for f in sorted(os.listdir(SRC)):
            if not f.endswith((".py", ".sh")) or f == "build-wazuh-migrate.sh":
                continue
            for n, line in enumerate(open(os.path.join(SRC, f)), 1):
                if line.lstrip().startswith("#") or any(x in line for x in self.NOT_A_COMMAND):
                    continue
                for m in rx.finditer(line):
                    before, after = line[:m.start()], line[m.end():]
                    if re.search(r"(^|[\s;(|&{])$", before) and re.match(r"""("?\$|""|\(|[01];|'?\$)""", after):
                        continue                    # code: an assignment, or the environment of a command it runs
                    if re.search(r"sudo (\$\([^)]*\))?([A-Z0-9_]+=\S+ )*$", before) or "printf 'V4_INSTALL_FILES_TAR=%q '" in line:
                        continue
                    bad.append("%s:%d: %s" % (f, n, line.strip()[:160]))
        self.assertEqual(bad, [])

    def test_the_feed_wait_says_how_to_run_again_without_it(self):
        t = tempfile.mkdtemp(prefix="feed-")
        self.addCleanup(shutil.rmtree, t, True)
        log = os.path.join(t, "wazuh-manager.log")
        open(log, "w").write("")
        H = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_sudo", extra_path=SRC)
        clock = [1000.0]
        buf = io.StringIO()
        with unittest.mock.patch.dict(os.environ, {"WM_SELF": "./wazuh-migrate.sh"}), contextlib_redirect(buf):
            r = H.feed_wait(log, "60", "", "30", lambda: clock[0], lambda s: clock.__setitem__(0, clock[0] + s))
        self.assertEqual(r, 1, buf.getvalue())
        self.assertIn("run the same command again with the wait off, after sudo: sudo FEED_WAIT_MAX=0 ./wazuh-migrate.sh "
                      "import --upgrade-agents", buf.getvalue())

    def test_the_detector_cap_says_how_to_run_again_with_the_limit(self):
        t = tempfile.mkdtemp(prefix="cap-")
        self.addCleanup(shutil.rmtree, t, True)
        log = os.path.join(t, "rmig-7-activate.log")
        open(log, "w").write("activate: stopped: RM-P-ENGINE-LIMIT max_detectors 10 reached\n")
        H = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_sudo2", extra_path=SRC)
        buf = io.StringIO()
        with unittest.mock.patch.dict(os.environ, {"WM_SELF": "./wazuh-migrate.sh", "IN_FILE": "wazuh-4x.wmig"}), \
                contextlib_redirect(buf):
            r = H.rmig_outcome("activate", log, "1")
        self.assertEqual(r, 3, buf.getvalue())
        self.assertIn('then run the same import again with the limit after sudo: sudo RMIG_ENGINE_LIMITS="max_detectors=N" '
                      "./wazuh-migrate.sh import wazuh-4x.wmig (the tool passes it to rmig as --engine-limit max_detectors=N)",
                      buf.getvalue())

    def test_another_bundle_is_named_with_a_command_that_exists(self):
        """It said "BUNDLE_DIR=... migrate.sh discard deletes them": a variable before the command, and a command the tool
        does not have."""
        t = tempfile.mkdtemp(prefix="bundles-")
        self.addCleanup(shutil.rmtree, t, True)
        b, other = os.path.join(t, "bundle"), os.path.join(t, "old-run")
        for d in (b, other):
            os.makedirs(os.path.join(d, "state"))
            os.makedirs(os.path.join(d, "settings"))
            open(os.path.join(d, "journal.ndjson"), "w").write("{}\n")
        BS = helpers.load(os.path.join(SRC, "bundle_secrets.py"), "bundle_secrets_sudo")
        buf = io.StringIO()
        with contextlib_redirect(buf):
            BS.sweep(b, [], (), False, [t])
        self.assertIn("%s (another migration bundle on this host" % os.path.realpath(other), buf.getvalue())
        self.assertIn("once that run is over, delete the folder: sudo rm -rf %s)" % os.path.realpath(other), buf.getvalue())
        self.assertNotIn(" discard", buf.getvalue())


def contextlib_redirect(buf):
    import contextlib
    return contextlib.redirect_stdout(buf)


class TheToolIsCheckedAsAUserWithSudo(unittest.TestCase):
    """E39: "Check the tool" put the file in /root, then gave its first command without sudo: it works only in a root
    shell (cd /root and the cut fail for a user). Every command there now runs as a user with sudo, on /root paths."""

    def test_every_command_runs_as_a_user_with_sudo(self):
        t = open(os.path.join(_DOCS, "guide", "migration", "before-you-start.md")).read()
        sec = t[t.index("## Check the tool"):t.index("## Choose where Wazuh 5.0.4 goes")]
        lines = [l.strip() for b in re.findall(r"```\n(.*?)```", sec, re.S) for l in b.splitlines() if l.strip()]
        cmds = [l for l in lines if not l.startswith(("wazuh-migrate.sh ", "ruleset tool ", "identity tool "))]
        self.assertEqual(cmds, ["F=/root/wazuh-migrate-5.0.4.sh",
                                'echo "$(sudo cut -d\' \' -f1 "$F.sha512")  $F" | sudo sha512sum -c -',
                                'sudo mv "$F" /root/wazuh-migrate.sh', "sudo chmod 700 /root/wazuh-migrate.sh",
                                "sudo /root/wazuh-migrate.sh --version", "sudo /root/wazuh-migrate.sh --self-test"])
        self.assertIn("It must say `/root/wazuh-migrate-5.0.4.sh: OK`", sec)
        self.assertIn("open a root shell there first\n(`sudo -i` starts in `/root`), or give the full path instead", sec)


class TheToolIsDownloadedAndCheckedAsPublished(unittest.TestCase):
    """Security review: "Get the tool" said the file is published as wazuh-migrate-<version>-<revision>.sh with its
    checksum beside it. The release renames it and puts the checksum in another folder of packages.wazuh.com. The guide
    gives both addresses, and "Check the tool" checks the downloaded name; the checksum file still names the file as the
    build wrote it (the pre-release name), so the check compares the checksum only."""

    FILE = "https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-migrate-5.0.4.sh"
    SUM = "https://packages.wazuh.com/production/5.x/checksums/wazuh/5.0.4/wazuh-migrate-5.0.4.sh.sha512"

    def section(self, name, end):
        t = open(os.path.join(_DOCS, "guide", "migration", "before-you-start.md")).read()
        return t[t.index(name):t.index(end)]

    def test_get_the_tool_gives_both_published_addresses(self):
        sec = self.section("## Get the tool", "## Check the tool")
        self.assertIn("sudo curl -fsS -o /root/wazuh-migrate-5.0.4.sh %s\n" % self.FILE, sec)
        self.assertIn("sudo curl -fsS -o /root/wazuh-migrate-5.0.4.sh.sha512 %s\n" % self.SUM, sec)
        for page in glob.glob(os.path.join(_DOCS, "guide", "migration", "*.md")):
            t = open(page).read()
            self.assertNotIn("<revision>", t, page)
            self.assertNotIn("checksum beside", t, page)

    def test_the_guides_commands_on_the_renamed_file(self):
        sec = self.section("## Check the tool", "## Choose where Wazuh 5.0.4 goes")
        lines = [l.strip() for b in re.findall(r"```\n(.*?)```", sec, re.S) for l in b.splitlines() if l.strip()]
        f_line = next(l for l in lines if l.startswith("F="))
        check = next(l for l in lines if "sha512sum -c" in l)
        self.assertEqual(f_line, "F=/root/wazuh-migrate-5.0.4.sh")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        tool = os.path.join(d, "wazuh-migrate-5.0.4.sh")
        open(tool, "wb").write(b"#!/usr/bin/env bash\necho the tool\n")
        digest = hashlib.sha512(open(tool, "rb").read()).hexdigest()
        # as the build writes it: the checksum, then the place it wrote the file, under its pre-release name
        open(tool + ".sha512", "w").write("%s  /build/out/wazuh-migrate-5.0.4-rc3.sh\n" % digest)

        def run():
            script = "%s\n%s\n" % (f_line.replace("/root", d), check.replace("sudo ", ""))
            return subprocess.run(["bash", "-c", script], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  universal_newlines=True)
        r = run()
        self.assertEqual((r.returncode, r.stdout), (0, "%s: OK\n" % tool))
        # sha512sum -c on the checksum file as it is looks for the pre-release name: why the guide does not use it
        r2 = subprocess.run(["sha512sum", "-c", tool + ".sha512"], cwd=d, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            universal_newlines=True)
        self.assertNotEqual(r2.returncode, 0, r2.stdout)
        open(tool, "ab").write(b"echo changed\n")       # a changed file
        r = run()
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn("%s: FAILED" % tool, r.stdout)


class TheGuideIsTrueToTheSecurityFixes(unittest.TestCase):
    """The guide pages the security fixes changed: the checksum is checked before any run of the file and the self-test
    is said to catch damage only; the clean-up list says what is overwritten, what is only deleted, what is kept and
    how to remove it; the report's masked command lines are explained."""

    def test_the_checksum_comes_before_any_run(self):
        g = guide("before-you-start")
        self.assertIn("Do not run the file in any way before that, not even with `--version`.", g)
        self.assertIn('echo "$(sudo cut -d\' \' -f1 "$F.sha512")  $F" | sudo sha512sum -c -', g)
        self.assertLess(g.index("sha512sum -c -"), g.index("sudo /root/wazuh-migrate.sh --version"))
        self.assertIn('sudo mv "$F" /root/wazuh-migrate.sh', g)
        self.assertIn("It cannot tell a file that someone changed together with those values: that is what the published "
                      "checksum above is for.", g)
        for page in ("export", "import", "clusterized", "deployments"):
            self.assertIn("(./before-you-start.md#check-the-tool)", guide(page), page)

    def test_the_cleanup_list_is_true_to_the_code(self):
        g = guide("troubleshooting")
        self.assertIn("The export's work folder (with its copy of the 4.x agent registry) is deleted, not overwritten.", g)
        self.assertIn("If one of these deletions fails, the others still run, and the last line names what is left", g)
        self.assertIn("`sudo rm -rf /root/wazuh-migrate/import/groups4`", g)
        self.assertIn("readable by root only", g)

    def test_the_masked_command_is_explained(self):
        g = guide("agent-000")
        self.assertIn("The report does not show the value of a `<command>`", g)
        self.assertIn("COPY FROM wazuh-1 /var/ossec/etc/ossec.conf: /ossec_config[1]/localfile[2]/command", g)


# J1 (the manual test of 2026-12-04): the "To do later" of that import, its words kept, the lab's addresses changed for
# documentation ones
J1_TODO = [
    ("settings", "Email alerts, the integration (custom-acme-webhook), syslog output and active response were not migrated: set them up again in Wazuh 5.0.4 if you need them."),
    ("ruleset", "Rule 100300 was not migrated: it builds on the Wazuh 4.x rule 5716, which Wazuh 5.0.4 does not have. Set it up again in Wazuh 5.0.4 if you need it."),
    ("ruleset", "1 of your rules cannot be written as Wazuh 5.0.4 rules (rule 100203): set it up by hand with the written steps in /root/wazuh-migrate/import/reports/recipes."),
    ("ruleset", "Some fields of your decoders are not kept on Wazuh 5.0.4 (decoder acmeshop-login: acmeshop.tenant; decoder acmeshop-payment: acmeshop.amount, acmeshop.currency, acmeshop.merchant): your rules still check them, but their values are not stored in the events, and finding titles leave them out. To keep one, map it to a Wazuh 5.0.4 field in /root/wazuh-migrate/import/decisions.json (section \"ruleset\", \"fields\": \"action\": \"map\", \"wcs\": the field; the field names are in /root/wazuh-migrate/import/reports/wazuh-5.0.4-fields.csv), then run: sudo ./wazuh-migrate.sh import /home/ubuntu/wazuh-export-wazuh-aio-20261204-114301.tar.gz.gpg --only ruleset (migration guide, \"Differences in rule behavior\")."),
    ("dashboards.left", "Your Wazuh 4.x dashboard's Advanced settings are not carried: metaFields, timelion:max_buckets, timepicker:timeDefaults. Set them again on Wazuh 5.0.4 if you need them (Dashboards Management > Advanced settings)."),
    ("settings.agent000", "Wazuh 5.0.4 does not watch its own machine as 4.x did (agent 000). To keep watching it, install a Wazuh agent on it (migration guide, \"Monitoring the Wazuh manager host\")."),
    ("agents", "Point your agents to this machine: move the address they use (192.0.2.10) to it, for example an Elastic IP, a NAT rule or a DNS name, then run: sudo ./wazuh-migrate.sh import --upgrade-agents; or change it on each agent to 192.0.2.51, then run: sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 001,003"),
    ("agents", "Windows event logs from your Windows agents are not analysed until those agents are upgraded (sudo ./wazuh-migrate.sh import --upgrade-agents). An upgraded agent cannot go back to Wazuh 4.x: upgrade them once you no longer need the rollback."),
    ("oldhosts", "Wazuh 4.x on wazuh-aio (the machine the file was exported from) stays as the export left it: the manager and Filebeat stopped and disabled, the indexer, the dashboard and the data still there. Once Wazuh 5.0.4 works as you want, remove Wazuh 4.x from it, or retire the machine; until then it is your way back."),
]


class TheToDoOnScreenIsShort(unittest.TestCase):
    """J1 (manual test): "to do later is huge, we need to shorten this, maybe point to documentation". Her import's list had 9
    items, several over 300 characters. On screen: one short line per item, pointing and upgrading the agents first, each
    saying where its details are; the things not carried in one line with counts. Every item stays reachable: each
    screen line names report.md's item (or the guide section that the report repeats)."""

    def setUp(self):
        self.R = helpers.load(os.path.join(SRC, "report.py"), "j1_report_short", extra_path=SRC)

    def test_julias_list(self):
        short = self.R.short_todo(J1_TODO, "./wazuh-migrate.sh")
        self.assertEqual(short, [
            "Point your Wazuh agents to Wazuh 5.0, then upgrade them (guide \"Pointing the Wazuh agents to Wazuh 5.0\")",
            "Upgrade your Windows Wazuh agents: Wazuh 5.0 doesn't analyze their event logs until then (report.md, item 8)",
            "Set up 1 rule by hand. The report has the steps (report.md, item 3)",
            "Some fields of your decoders are not kept on Wazuh 5.0 (report.md, item 4)",
            "Set up again, if you need them: 4 settings, 1 rule and 3 dashboard settings (report.md, items 1, 2 and 5)",
            "Install a Wazuh agent on this host to monitor it (guide \"Monitoring the Wazuh manager host\")",
            "Remove Wazuh 4.14 from wazuh-aio when Wazuh 5.0 works as you expect (report.md, item 9)"])
        for l in short:
            self.assertLessEqual(len(l), 110, l)
        named = {int(n) for l in short for n in re.findall(r"\b(\d+)(?=[,)]| \(| and)", re.sub(r"^.*?\((report\.md, items? [\d, and]+)\)$", r"\1)", l))
                 if "report.md, item" in l}
        self.assertEqual(named | {6, 7}, set(range(1, 10)))     # 6 and 7: the guide's section and the report's section

    def test_a_long_unknown_line_is_cut_at_its_first_clause(self):
        t = self.R.first_clause("Some permissions of your Wazuh 4.x indexer roles were not given on Wazuh 5.0.4, because the "
                                "tool cannot carry them exactly: role-a (its document filter cannot be translated). Those roles")
        self.assertLessEqual(len(t), 84)
        self.assertTrue(t.startswith("Some permissions of your Wazuh 4.x indexer roles were not given on Wazuh 5.0.4"), t)

    def test_the_agent_upgrades_list_is_short_too(self):
        d = tempfile.mkdtemp(prefix="j1-up-")
        self.addCleanup(shutil.rmtree, d, True)
        gate = os.path.join(d, "gate.log")
        open(gate, "w").write("agent 002 web-1 change its manager address to 192.0.2.51 and run again with --agents-moved 002 "
                              "(wazuh.example.com is not in the certificate); it stays on 4.x until then\n")
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"IMPORT_HOME": d, "WM_SELF_CMD": "./wazuh-migrate.sh", "RUNLOG": gate}), \
                mock.patch("sys.stdout", out):
            self.R.cmd_upgrade_end(gate)
        lines = out.getvalue().splitlines()
        full = [l[5:] for l in lines if l.startswith("TODO\t")]
        short = [l[6:] for l in lines if l.startswith("SHORT\t")]
        self.assertEqual(len(full), 1)
        self.assertEqual(short, ["002 (web-1) uses the name wazuh.example.com (report.md, \"Agent upgrade\", item 1)"])
        self.assertIn(full[0], open(os.path.join(d, "report.md")).read())

    def test_the_report_says_how_to_point_the_agents_on_each_system(self):
        self.R.POINT.clear()
        self.R.POINT.update(old=["192.0.2.10"], new="192.0.2.51", where="this machine", cluster=False,
                            up="sudo ./wazuh-migrate.sh import --upgrade-agents", moved="001,003")
        sec = "\n".join(self.R.point_section("./wazuh-migrate.sh"))
        for w in ("## Point your agents to Wazuh 5.0.4", "Wazuh 4.x cannot change an agent's manager address from the manager",
                  "move the DNS name, the Elastic IP, the NAT rule or the load balancer target",
                  "inside `<client><server>`, change `<address>192.0.2.10</address>` to `<address>192.0.2.51</address>`",
                  "| Linux | `/var/ossec/etc/ossec.conf` | `sudo systemctl restart wazuh-agent` |",
                  "| Windows | `C:\\Program Files (x86)\\ossec-agent\\ossec.conf` | `Restart-Service WazuhSvc`",
                  "| macOS | `/Library/Ossec/etc/ossec.conf` | `sudo /Library/Ossec/bin/wazuh-control restart` |",
                  "your own tools (Ansible, a Windows GPO, ...)",
                  "run: sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 001,003"):
            self.assertIn(w, sec)
        # the simplest way comes first
        self.assertLess(sec.index("move the address"), sec.index("Or change the address on each agent"))
        self.R.POINT.clear()
        self.assertEqual(self.R.point_section("./wazuh-migrate.sh"), [])      # nothing to point: no section


class TheHelpIsTheOptionsList(unittest.TestCase):
    """J1 (manual test): --help "is huge, outdated and not friendly for someone new with the tool; it doesn't need to explain
    HOW it works, just the options it has". A short list: what the tool is, the three commands with where to run them,
    one line per option, the variables rule and the exit codes. What it said before is in the command line reference."""

    def help(self):
        p = subprocess.run(["bash", os.path.join(SRC, "migrate.sh"), "--help"], capture_output=True, text=True,
                           env=dict(os.environ, WM_SELF="wazuh-migrate.sh"))
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def test_it_is_short(self):
        h = self.help()
        self.assertLessEqual(len(h.splitlines()), 30)
        self.assertLessEqual(max(len(l) for l in h.splitlines()), 120)
        for w in ("sudo wazuh-migrate.sh export [OPTIONS]", "sudo wazuh-migrate.sh import [FILE] [OPTIONS]",
                  "sudo wazuh-migrate.sh import --upgrade-agents [OPTIONS]", "Migration guide", "Exit codes:",
                  "Variables go after sudo"):
            self.assertIn(w, h)

    def test_it_lists_every_option_the_parser_takes_and_no_other(self):
        m = open(os.path.join(SRC, "migrate.sh")).read()
        loop = m[m.index('  export|import) while [ $# -gt 0 ]; do case "$1" in'):m.index('  __step|__export|__import')]
        took = set(re.findall(r"(?:^|[\s|(])(--?[a-z][a-z-]*)(?==\*\)|\)|\|)", loop, re.M))
        top = m[m.index('case "$CMD" in'):m.index('  export|import) while')]
        took |= set(re.findall(r"(--?[a-z][a-z-]*)(?=\)|\|)", top))
        b = open(os.path.join(SRC, "build-wazuh-migrate.sh")).read()
        if "  --self-test)" in b:
            took.add("--self-test")            # the one-file tool's own
        took -= {"-*"}
        h = self.help()
        opts = h[h.index("Options:"):h.index("Variables go after sudo")]
        listed = set()
        for l in opts.splitlines()[1:]:
            col = re.split(r"\s{2,}", l.strip(), 1)[0]
            listed |= set(re.findall(r"(?<![\w-])(--?[a-z][a-z-]*)", col))
        listed |= {"--upgrade-agents"} if "import --upgrade-agents" in h else set()
        listed |= {"--rules-on"} if "import --rules-on" in h else set()
        self.assertEqual(sorted(listed), sorted(took))

    def test_what_left_the_help_is_in_the_reference(self):
        ref = " ".join(open(os.path.join(_DOCS, "ref", "migration", "command-line-options.md")).read().split())
        for w in ("when Wazuh 4.x deleted none, every month is loaded and kept", "`--ask`, `--prompt`", "`--quiet`",
                  "a development build has them in the `wpk/` folder", "set later, it restarts each manager once",
                  "`<client><server><address>` in the agent's `ossec.conf`", "or upgrade it by hand",
                  "`import [FILE]`", "the home of the user who ran `sudo`", "`WAZUH_MIGRATE_HOME=DIR`",
                  "`--self-test`", "does not reach the tool", "| 130 |", "the 4.x agents keep working against Wazuh 5.0.4"):
            self.assertIn(w, ref)


class TheGuideAnswersTheRC3Questions(unittest.TestCase):
    """RC 3 testing: where the CDB lists went, what an upgrade log naming the certificate at port 1517 means, what
    becomes of a rule that only matches text, and whether the archive files are carried. One line each in the guide."""

    def test_the_lists_are_named_in_the_full_report(self):
        # the plain report names each list of the person's (the full one keeps the details)
        self.assertIn("Your CDB lists are loaded with the rules that use them. `/root/wazuh-migrate/import/reports/"
                      "ruleset-report.md` names each of your lists", guide("import"))

    def test_the_certificate_at_1517_says_add_the_name_then_agents_moved(self):
        g = guide("troubleshooting")
        self.assertIn('the CA "does not verify the manager\'s certificate at NAME:1517"', g)
        self.assertIn("[Adding an address to the Wazuh manager certificate](upgrade-agents.md#adding-an-address-to-the-wazuh-"
                      "manager-certificate)", g)
        self.assertIn("`sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved ID`", g)

    def test_a_rule_that_only_matches_text_is_set_up_by_hand(self):
        g = guide("before-you-start")
        w = g[g.index("## What is not carried"):g.index("These are carried, but not quite as they were")]
        self.assertIn("a rule of yours that only matches the text of the log (`<match>` or `<regex>`) with no decoder", w)
        self.assertIn("to set it up by hand", w.split("only matches the text")[1])

    def test_only_the_archive_indices_are_carried(self):
        g = guide("old-alerts")
        self.assertIn("Only the archive indices of the Wazuh 4.x indexer are carried, not the files in "
                      "`/var/ossec/logs/archives`", g[:g.index("Every alert index")])


class TheGuideSaysWhatTheCommandBlocksGiveOn5(unittest.TestCase):
    """A distributed migration on the same hosts, following the guide: the <localfile> blocks with a <command> copied to
    the Wazuh 5.0.4 agent stored nothing (their output is kept only when "Index unclassified events" is on, off by
    default, and no stock rule alerts on it), and the copy step before the removal named the backup and the blocks of one
    host only. The guide says both."""

    def test_agent_000_says_what_the_command_blocks_give(self):
        g = guide("agent-000")
        w = g[g.index("keep a copy of those `<localfile>` blocks"):g.index("## 1. Install the Wazuh 5.0.4 agent")]
        self.assertIn("On a cluster, keep the blocks of every Wazuh manager node", w)
        self.assertIn("A default Wazuh 4.14 `ossec.conf` has two of these blocks: `netstat -tulpn` and `last -n 20`", w)
        self.assertIn("It is stored only when **Index unclassified events** is on, and it is off by default", w)
        self.assertIn("**Ruleset management** > **Overview**, select the **Standard** space, open **Actions** > **Edit**, "
                      "switch on **Index unclassified events** under **Settings**, and click **Save**", w)
        self.assertIn("It is stored as unclassified events, in `wazuh-events-v5-unclassified`", w)
        self.assertIn("No stock rule alerts on it. On Wazuh 4.x, stock rules did, for example rule 533", w)
        step3 = g[g.index("## 3. Add the settings the report lists"):]
        self.assertIn("only when **Index unclassified events** is on, and no stock rule alerts on it", step3)

    def test_the_same_hosts_copy_step_names_every_node(self):
        g = guide("clusterized")
        step2 = g[g.index("2. **Export, on the 4.x master, as the very last step before the removal**"):g.index("3. **Remove 4.x**")]
        self.assertIn("the backup of every node: the 4.x backup guide keeps it on each node, in `/root/wazuh_files_backup/`", step2)
        self.assertIn("the `<localfile>` blocks with a `<command>` in `/var/ossec/etc/ossec.conf` of every Wazuh manager node", step2)
        self.assertIn("Step 3 removes 4.x from every node, so before it copy off the hosts too", step2)
        one = guide("all-in-one")
        step3 = one[one.index("3. **Copy the file, and the passphrase, off the host**"):one.index("4. **Remove 4.x.**")]
        self.assertIn("Also copy off the host your backup (the 4.x backup guide keeps it in `/root/wazuh_files_backup/`)", step3)
        self.assertIn("the `<localfile>` blocks with a `<command>` in `/var/ossec/etc/ossec.conf`", step3)
        self.assertIn("before step 4 removes 4.x", step3)


class TheGuideSaysToRecordTheMastersOwnKey(unittest.TestCase):
    """RC 3 user test: a cluster with the Wazuh indexer and dashboard on the master; the export asked for the master's
    own host key, and the SSH section said only to record "each node's key". It says the master's own address too."""

    def test_the_ssh_section(self):
        g = guide("clusterized")
        w = g[g.index("## SSH"):g.index("## What each node gives")]
        self.assertIn("When the Wazuh indexer or the Wazuh dashboard runs on the master, the tool reaches the master too, by "
                      "the address the node list shows for it, and asks for its key like any other node's: record the "
                      "master's own address the same way, on the master itself.", w)


class TheGuideSaysWhatTheTesterMissed(unittest.TestCase):
    """J1 (manual test): "i'm blocked here i dont know how to get the export" (all-in-one.md step 4 with `<your user>`,
    `<machine>`, `<time>`), "the user probably won't know the variables", and "there is no real explanation of how to
    point the agents, i'm blocked here again". The guide shows filled-in commands, says where the file is, and has one
    section on pointing the agents, per system, linked from every path."""

    def test_the_copy_step_has_no_placeholder_to_guess(self):
        for page in ("all-in-one", "clusterized", "deployments", "install-5x", "import", "export", "export-again", "old-alerts"):
            g = guide(page)
            for w in ("<your user>", "<machine>-<time>", "sudo install -m 600 -o"):
                self.assertNotIn(w, g, page)
        g = guide("all-in-one")
        self.assertIn("scp /home/ubuntu/wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg ubuntu@NEW-HOST:", g)
        self.assertIn("Only `NEW-HOST`, the address of your Wazuh 5.0.4 machine, is left", g)
        self.assertIn("Delete both copies once the migration is checked", g)

    def test_the_export_page_shows_the_new_end(self):
        g = guide("export")
        self.assertNotIn("To start it again meanwhile", g)
        self.assertNotIn("off this one if Wazuh 5.0.4 goes here", g)
        self.assertIn("The passphrase needs at least 12 characters (a few words work well). You type it twice.", g)
        self.assertIn("(Wazuh 4.x is stopped before the copy)\nWhen you give the passphrase, Wazuh 4.x stops: the events your agents "
                      "produce from then until the import are lost. To stop here: Ctrl-C (nothing is changed).\nThe passphrase", g)
        self.assertIn("in the folder where you put wazuh-migrate.sh (for example /root; the import finds the file in your home): sudo ./wazuh-migrate.sh import wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg", g)
        self.assertIn("sudo systemctl enable --now wazuh-manager filebeat", guide("export-again"))    # kept there only

    def test_pointing_the_agents_has_its_section(self):
        g = guide("upgrade-agents")
        s = g[g.index("## Pointing the Wazuh agents to Wazuh 5.0"):g.index("## Run it")]
        for w in ("`/var/ossec/etc/ossec.conf` | `sudo systemctl restart wazuh-agent`",
                  "`C:\\Program Files (x86)\\ossec-agent\\ossec.conf` | `Restart-Service WazuhSvc`",
                  "`/Library/Ossec/etc/ossec.conf` | `sudo /Library/Ossec/bin/wazuh-control restart`",
                  "<address>192.0.2.51</address>", "--agents-moved 001,003", "your own tools (Ansible, a Windows GPO, ...)",
                  "force_reconnect_interval", "**The simplest: move the address.**"):
            self.assertIn(w, s)
        for page in ("all-in-one", "clusterized", "import", "before-you-start"):
            self.assertIn("upgrade-agents.md#pointing-the-wazuh-agents-to-wazuh-50", guide(page), page)

    def test_before_you_start_says_how_the_agents_reach_wazuh_5(self):
        g = guide("before-you-start")
        self.assertLess(g.index("## How your agents will reach Wazuh 5.0.4"), g.index("## Requirements"))
        s = g[g.index("## How your agents will reach Wazuh 5.0.4"):g.index("## Requirements")]
        for w in ("**The same machine.** Nothing to do", "**A new machine, keeping the address the agents use.**",
                  "**A new machine with a new address.**", "Wazuh 4.x cannot change it from the manager",
                  "only takes `force_reconnect_interval` in `<client>`", "so this step is yours"):
            self.assertIn(w, s)


class EveryGuideTitleIsTheDocsTeams(unittest.TestCase):
    """RC3 (docs team): the "To do later" list and other lines named migration guide sections that do not exist ("Point
    your agents to Wazuh 5.0.4", "The manager's own machine (agent 000)", "Upgrade an agent by hand", "Command line
    options", "Agent upgrade packages", "Before you start", "Deployment types"). Every title the tool cites (screen,
    report.md, To do, --help, the export's lines) and every one our pages show in sample output is a heading of the
    docs team's migration guide; our pages carry the same words; the short To do lines use the docs team's words."""

    HEADINGS = {
        "Migration guide", "Migrated data", "Choosing a migration path", "Preparing for the migration", "Requirements",
        "Network ports", "Preparing the hosts", "Migrating Wazuh", "All-in-one deployment", "Migrating to a new host",
        "Rolling back to Wazuh 4.14", "Migrating on the existing host", "Distributed deployment", "Migrating to new hosts",
        "Migrating on the existing hosts", "Wazuh AMI and OVA deployments", "Wazuh Ansible deployments",
        "Migrating to a different deployment layout", "Connecting and upgrading the Wazuh agents",
        "Pointing the Wazuh agents to Wazuh 5.0", "Upgrading the Wazuh 4.14 agents to 5.0", "After redirecting Wazuh agent connections",
        "After updating the Wazuh agent configuration", "Adding an address to the Wazuh manager certificate",
        "Upgrading a Wazuh agent manually", "Post-migration tasks", "Monitoring the Wazuh manager host",
        "Differences in rule behavior", "Viewing the Wazuh 4.14 alerts and archives", "Troubleshooting", "Exit codes",
        "Reports and logs", "Common issues", "Migration tool reference", "Usage", "Options", "Environment variables",
        "Migrating Docker and Kubernetes deployments", "Docker deployments", "Kubernetes deployments"}
    CITE = re.compile(r'(?:[Gg]uide,? |guide\'s )\\?"([^"\\]+)\\?"((?: > \\?"[^"\\]+\\?")*)')

    def cited(self, text):
        out = []
        for m in self.CITE.finditer(text):
            out.append(m.group(1))
            out += re.findall(r'"([^"\\]+)\\?"', m.group(2))
        return out

    def test_the_tool_cites_only_their_headings(self):
        found = []
        for f in sorted(glob.glob(os.path.join(SRC, "*.sh")) + glob.glob(os.path.join(SRC, "*.py")) + glob.glob(os.path.join(SRC, "*", "*.sh"))):
            for n, l in enumerate(open(f, errors="replace"), 1):
                if l.lstrip().startswith("#") and not (f.endswith("migrate.sh") and n < 40):   # a comment is no citation; the help is
                    continue
                found += [(os.path.basename(f), n, x) for x in self.cited(l)]
        self.assertGreater(len(found), 10)
        self.assertEqual([x for x in found if x[2] not in self.HEADINGS], [])

    def test_our_pages_show_only_their_headings_in_sample_output(self):
        bad = []
        for f in sorted(glob.glob(os.path.join(_DOCS, "guide", "migration", "*.md"))):
            for l in open(f):
                bad += [(os.path.basename(f), x) for x in self.cited(l) if x not in self.HEADINGS]
        self.assertEqual(bad, [])

    def test_our_matching_headings_use_their_words(self):
        heads = lambda p: re.findall(r"(?m)^#+ (.+)$", open(os.path.join(_DOCS, *p.split("/"))).read())
        self.assertIn("Pointing the Wazuh agents to Wazuh 5.0", heads("guide/migration/upgrade-agents.md"))
        self.assertIn("Adding an address to the Wazuh manager certificate", heads("guide/migration/upgrade-agents.md"))
        self.assertEqual(heads("guide/migration/agent-000.md")[0], "Monitoring the Wazuh manager host")
        self.assertEqual(heads("guide/migration/upgrade-agents-by-hand.md")[0], "Upgrading a Wazuh agent manually")
        self.assertEqual(heads("ref/migration/command-line-options.md")[0], "Migration tool reference")
        self.assertTrue({"Options", "Environment variables"} <= set(heads("ref/migration/command-line-options.md")))
        self.assertIn("Differences in rule behavior", heads("guide/migration/import.md"))
        self.assertIn("Requirements", heads("guide/migration/before-you-start.md"))
        self.assertEqual(heads("guide/migration/migration.md")[0], "Migration guide")
        self.assertEqual(heads("guide/migration/clusterized.md")[0], "Distributed deployment")

    def test_the_short_to_do_lines_use_their_words(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "report_docs_words", extra_path=SRC)
        cmd = "./wazuh-migrate.sh"
        pairs = [("agents", "Point your agents to this machine (192.0.2.51), then run: sudo %s import --upgrade-agents" % cmd),
                 ("agents", "Windows event logs from your Windows agents are not analysed until those agents are upgraded (sudo x)."),
                 ("settings", "Wazuh 4.x let new agents enroll without a password: an agent needs one now."),
                 ("ruleset", "1 of your rules cannot be written as Wazuh 5.0.4 rules (rule 100203): the written steps are in x."),
                 ("ruleset", "Set up by hand on Wazuh 5.0.4 your rule 100301 (svc), of wazuh4-json-events: Wazuh 5.0.4 refuses it, because x."),
                 ("ruleset", "Switch your rules on: they are loaded but off, because x. Read y first, then run: sudo %s import --rules-on" % cmd),
                 ("settings", "Switch raw events on to keep every event, as the archives of Wazuh 4.x did: x."),
                 ("settings.agent000", "Wazuh 5.0.4 does not watch its own machine as 4.x did (agent 000). To keep watching it, install one."),
                 ("oldhosts", "Wazuh 4.x on wazuh-4x-aio (the machine 192.0.2.10) is stopped. Remove it when done.")]
        short = R.short_todo(pairs, cmd)
        self.assertEqual(short[0], 'Point your Wazuh agents to Wazuh 5.0, then upgrade them (guide "Pointing the Wazuh agents to Wazuh 5.0")')
        self.assertIn("Upgrade your Windows Wazuh agents: Wazuh 5.0 doesn't analyze their event logs until then (report.md, item 2)", short)
        self.assertIn("Install a Wazuh agent on this host to monitor it (guide \"Monitoring the Wazuh manager host\")", short)
        self.assertIn("Remove Wazuh 4.14 from wazuh-4x-aio when Wazuh 5.0 works as you expect (report.md, item 9)", short)
        self.assertIn("Set up 1 rule by hand. The report has the steps (report.md, item 4)", short)
        for t in short:
            self.assertLessEqual(len(t), 110, t)
            self.assertNotRegex(t, r"Wazuh 4\.x|Wazuh 5\.0\.\d+|(?<![\w-])4\.x|analysed|(?<!Wazuh )(?<![\w-])agents?\b(?!-)", t)

    def test_the_help(self):
        h = subprocess.run(["bash", os.path.join(SRC, "migrate.sh"), "--help"], capture_output=True, text=True,
                           env=dict(os.environ, WM_SELF="wazuh-migrate.sh")).stdout
        self.assertIn('Guide: "Migration guide"', h)
        self.assertIn('(guide, "Migration tool reference" > "Environment variables")', h)
        self.assertIn("sudo wazuh-migrate.sh import --rules-on", h)


class TheClusterSshNeedIsSaidBeforeTheRun(unittest.TestCase):
    """RC3: a cluster export stopped on a node whose host key root had not recorded (an indexer, the dashboard): the guide
    said it in the SSH section, after the steps. Before you start and the cluster page say it before the run: SSH from
    the master to every node, the indexers and the dashboard included, each host key recorded. No page shows a
    config.yml whose manager nodes are under "server:" (Wazuh 5.0.0 RC3 uses "manager:")."""

    def test_before_the_run(self):
        c = guide("clusterized")
        steps = c[c.index("## New hosts"):c.index("3. **Export, on the 4.x master.**")]
        self.assertIn("Before you run the export, set up SSH from the 4.x master to every other node of the 4.x deployment, "
                      "the Wazuh indexer nodes and the Wazuh dashboard included, and record each node's host key on that master", steps)
        same = c[c.index("## Same hosts"):c.index("2. **Export, on the 4.x master, as the very last step")]
        self.assertIn("the Wazuh indexer nodes and the Wazuh dashboard included, with each host key recorded, before you run the export", same)
        b = guide("before-you-start")
        req = b[b.index("## Requirements"):b.index("## The Wazuh 5.0.4 machines")]
        self.assertIn("Before the export, the 4.x master must reach every other node of the deployment this way, the Wazuh "
                      "indexer nodes and the Wazuh dashboard included, and root on the master must have recorded each node's host key", req)

    def test_no_config_yml_with_server_nodes(self):
        for f in glob.glob(os.path.join(_DOCS, "**", "*.md"), recursive=True):
            for block in re.findall(r"```[a-z]*\n(.*?)```", open(f).read(), re.S):
                if "nodes:" in block:
                    self.assertNotRegex(block, r"(?m)^\s+server:\s*$", f)


class TheBuildDoesNotClaimToRunTheTests(unittest.TestCase):
    """The build manifest said "the build workflow runs the ruleset tool's own tests and this tool's tests before each
    build", and the build and test pages said so too: the build workflow runs no tests (the pull request workflow runs
    this tool's tests; QA runs the ruleset tool's own when the pin moves)."""

    def test_the_manifest_and_the_pages(self):
        r = json.load(open(os.path.join(SRC, "manifest", "builds.json")))["ruleset_tool"]
        self.assertIn("the build workflow runs no tests", r["checked"])
        self.assertIn("5_check_migration_tool.yaml", r["checked"])
        self.assertIn(r["checked"].rsplit("(", 1)[1].rstrip(")"), r)        # the tests line it names is there
        self.assertIn("746 run, OK", r["tests_1_3_1"])
        texts = [json.dumps(r)] + [open(os.path.join(_DOCS, "dev", "migration", p)).read() for p in ("build.md", "run-tests.md")]
        for t in texts:
            self.assertNotRegex(" ".join(t.split()), r"(?i)build workflow runs (the|this|its|the same) [^.]*tests|tests before (each|every) build|"
                                                     r"Runs the (ruleset tool's own|migration tool's unit) tests")


class ACarriedNameCannotAddALineToTheReport(unittest.TestCase):
    """Security review: report.md's "What the tool decided for you" and "Notes" are the run log's lines that start with
    "decided by the tool:", "The tool took the recommended answer:" or "WARN". A name carried from the export file (a
    group folder, an agent, a user or role, a rule file, a saved object, an index, a node, a setting, a decision ID) was
    printed as it was, so "x\\ndecided by the tool: ..." added a forged item. Every step's line now goes through one
    helper (oneline.py) that writes control characters and line breaks as escapes, on one line."""

    PREFIXES = ("decided by the tool: forged item", "The tool took the recommended answer: forged item", "WARN forged note")
    BREAKS = ("\n", "\r", "\r\n", "\x1b[2K\r", "\x0b", "\x0c", "\x1c", "\x85", " ", " ")
    # each kind of carried name, the module that prints it, how it prints, and one of its lines (%s: the name)
    KINDS = [
        ("group name", "settings_stage.py", "print", "settings plan: group %s, manager pass: 0 question(s) open"),
        ("settings key and value", "settings_stage.py", "print", "decided by the tool: remote > %s set to the installed value."),
        ("decision ID", "settings_stage.py", "print", "  open: settings / %s: which value?"),
        ("agent name", "identity_stage.py", "log", "enrolled again: agent 001 (%s) cannot keep its 4.x ID"),
        ("agent's own report", "fleet-upgrade.py", "log", "agent 001 reports the manager %s"),
        ("user or role name", "indexer_stage.py", "print", "  carried          internalusers/%s: added"),
        ("rule, decoder or list file", "mig_helper.py", "print", "  rule 100100 (%s): a decision"),
        ("saved object title, ID or type", "mig_helper.py", "print", "dashboards: %s left out: it reads data not migrated"),
        ("index name", "load_unchanged.py", "log", "%s: made by an earlier import: this file adds to it"),
        ("index name", "history_load.py", "out", "  mapping: 4.x daily indices disagree on %s"),
        ("index name", "dump.py", "log", "1 closed index(es) opened for the copy: %s"),
        ("node name", "next_flow.py", "print", "a question is open: which Wazuh 4.x settings go to %s"),
        ("file name in the export", "export_file.py", "print", "not copied: %s"),
        ("To do line", "report.py", "print", "Set up rule 100100 by hand: %s (report.md, item 3)"),
        ("setting row", os.path.join("converter", "convert_manager_conf.py"), "print", "row: %s"),
    ]

    def mods(self):
        if not hasattr(self.__class__, "_m"):
            self.__class__._m = {}
        return self.__class__._m

    def mod(self, f):
        m = self.mods()
        if f not in m:
            extra = os.path.dirname(os.path.join(SRC, f))
            m[f] = helpers.load(os.path.join(SRC, f), "b40_one_" + re.sub(r"\W", "_", f), extra_path=extra)
        return m[f]

    def printed(self, f, how, text):
        M = self.mod(f)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            getattr(M, how)(text)
        return out.getvalue() + err.getvalue()

    def test_a_rule_description_in_the_ruleset_review_adds_nothing(self):
        M, R = self.mod("mig_helper.py"), self.mod("report.py")
        for p in self.PREFIXES:
            block = "Review before activate\n- rule 100100: Web attack\n" + p + "\n  " + p + "\n- rule 100101: ok"
            lines = M.review_lines(block)
            self.assertEqual(len(lines), 5)
            self.assertEqual(lines[0], "Review before activate")
            with tempfile.TemporaryDirectory() as d:
                log = os.path.join(d, "run.log")
                open(log, "w").write("".join("[2026-12-09T10:00:00Z] %s\n" % l for l in lines))
                for rx in (R.DECIDED, R.TOOK, R.WARN):
                    self.assertEqual(R.log_lines(log, rx), [], (p, rx.pattern))

    def test_every_kind_of_carried_name_stays_on_its_line(self):
        R = self.mod("report.py")
        logs = []
        for kind, f, how, line in self.KINDS:
            clean = self.printed(f, how, line % "web-group")
            for p in self.PREFIXES:
                for b in self.BREAKS:
                    name = "web-group" + b + p
                    got = self.printed(f, how, line % name)
                    self.assertEqual(len(got.splitlines()), 1, (kind, f, repr(got)))
                    self.assertEqual(got.count("\n"), 1, (kind, f, repr(got)))
                    self.assertNotIn("\x1b", got, (kind, f))
                    logs.append((kind, f, clean, got))
        # report.md's decisions and Notes read the run log: the forged names add nothing to them
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for kind, f, clean, got in logs:
            a, b = os.path.join(d, "clean.log"), os.path.join(d, "forged.log")
            open(a, "w").write("[2026-12-09T10:00:00Z] " + clean)
            open(b, "w").write("[2026-12-09T10:00:00Z] " + got)
            for rx in (R.DECIDED, R.TOOK, R.WARN):
                n_clean, n_forged = len(R.log_lines(a, rx)), len(R.log_lines(b, rx))
                self.assertEqual(n_forged, n_clean, (kind, f, rx.pattern, got))

    def test_the_helper(self):
        O = self.mod("oneline.py")
        for p in self.PREFIXES:
            for b in self.BREAKS:
                v = O.vis("x" + b + p)
                self.assertEqual(len(v.splitlines()), 1, repr(v))
                self.assertTrue(v.startswith("x\\"), v)
        self.assertEqual(O.vis("a\tb"), "a\\tb")
        self.assertEqual(O.vis("a\tb", keep_tab=True), "a\tb")
        self.assertEqual(O.vis("plain é ñ"), "plain é ñ")
        # the shell's lines: the same helper, run as a script
        out = subprocess.run([sys.executable, "-I", os.path.join(SRC, "oneline.py"), "agent-01\ndecided by the tool: x"],
                             stdout=subprocess.PIPE, universal_newlines=True).stdout
        self.assertEqual(out, "agent-01\\ndecided by the tool: x\n")

    def test_the_print_sites_go_through_the_helper(self):
        bound = ["settings_stage.py", "indexer_stage.py", "next_flow.py", "load_unchanged.py", "history_load.py", "dump.py",
                 "export_file.py", "report.py", "mig_helper.py", os.path.join("converter", "convert_manager_conf.py"),
                 os.path.join("converter", "clean_agent_conf.py"), os.path.join("converter", "cluster_check.py"),
                 os.path.join("converter", "extract_ranges.py")]
        for f in bound:
            t = open(os.path.join(SRC, f)).read()
            self.assertRegex(t, r"(?m)^from oneline import vis, print1 as print\b", f)
            self.assertNotRegex(t, r"(?m)^def (vis|print1)\(", f)              # one helper, not one per script
        logged = {"identity_stage.py": 'vis(msg)), flush=True)', "fleet-upgrade.py": '{vis(msg)}',
                  "load_unchanged.py": 'load: %s\\n" % (datetime.datetime.now().strftime("%H:%M:%S"), vis(msg))',
                  "dump.py": 'dump: %s\\n" % (datetime.datetime.now().strftime("%H:%M:%S"), vis(msg))',
                  "ask_terminal.py": 'The tool took the recommended answer: %s\\n" % vis(line)'}
        for f, s in logged.items():
            self.assertIn(s, open(os.path.join(SRC, f)).read(), f)
        # the known sites: each is in a script whose print is the helper's
        sites = {"settings_stage.py": ['print("settings plan: group %s, %s pass', 'print("decided by the tool: %s." % line)',
                                       'print("group %s: kept as the pre-upgrade pass left it'],
                 "indexer_stage.py": ['print(f"  {outcome:16} {kind}/{name}: {why}")'],
                 "next_flow.py": ['print("a question is open: which Wazuh 4.x settings go to %s"'],
                 "mig_helper.py": ['print("  %s (%s): %s" % (str(it.get("ref")']}
        for f, ss in sites.items():
            t = open(os.path.join(SRC, f)).read()
            for s in ss:
                self.assertIn(s, t, f)
        sh = open(os.path.join(SRC, "migrate.sh")).read()
        self.assertIn('vis1() { # vis1 TEXT...', sh)
        for s in ('Dashboards not loaded: $(vis1 "${why:-', 'own Wazuh agent ($(vis1 "$id"), $(vis1 "$name")) holds',
                  'own Wazuh agent ($(vis1 "$name")) is not enrolled again'):
            self.assertIn(s, sh)


class TheGuideAnswersTheExperienceTeam(unittest.TestCase):
    """RC 3 (Experience team): what the guide left out or said wrong, page by page."""

    def test_the_ssh_question_at_a_terminal_and_without_one(self):
        g = guide("clusterized")
        w = g[g.index("## SSH"):g.index("## What each node gives")]
        self.assertIn("At a terminal, the tool asks once for the SSH user, private key and port this master uses to reach the "
                      "other nodes, also when its output goes to a pipe or a file (`| tee`). With `--no-prompt`, or with no "
                      "terminal at all (cron, a CI job, `ssh` without `-t`), it stops with exit code 3 and names the "
                      "`ssh-access` entry to fill in", w)
        t = guide("troubleshooting")
        self.assertIn("The questions are asked at the terminal the tool runs in, also when its output goes to a pipe or a file "
                      "(`| tee`). Without any terminal (cron, a CI job, `ssh` without `-t`)", t)

    def test_the_ruleset_report_rows(self):
        t = re.sub(r"\s+", " ", guide("troubleshooting"))
        self.assertIn("It names the rules converted, the rules to set up by hand and those left out", t)
        self.assertIn("A rule left out that raised the level of the Wazuh 4.x rule or group it builds on (`<if_sid>`, "
                      "`<if_group>`), or asked more of it (a user, an address, a field), has its own row, \"Left out: their "
                      "level or condition is lost\", which says what changes: its alert is lost, and those events get a "
                      "finding only from one of Wazuh 5.0.4's own rules, if one matches them, at that rule's level. Set those "
                      "up again if you need them; the To do later list names them too.", t)
        self.assertNotIn("gives these events at its own level", t)      # a finding is not sure: 5.0.4 may have no rule for them

    def test_the_export_screen_is_the_terminal_one(self):
        g = guide("export")
        w = g[g.index("## What you see"):]
        self.assertTrue(w.startswith("## What you see At a terminal, the screen is short: ```"), w[:80])
        self.assertIn("When the output goes to a file or a pipe (`sudo ./wazuh-migrate.sh export | tee export.log`), or with "
                      "`--verbose`, every line is printed with its time, so the same run takes about a hundred lines", w)
        self.assertIn("(NEW-HOST: the address of your Wazuh 5.0.4 machine, or of a safe machine if you install Wazuh 5.0.4 on "
                      "this one)", w)
        self.assertIn("Then, on Wazuh 5.0.4 (the new machine, or this one once Wazuh 4.x is removed and Wazuh 5.0.4 installed)", w)

    def test_the_token_by_hand_on_a_cluster(self):
        g = guide("upgrade-agents-by-hand")
        self.assertIn("On a cluster, make it on the master, with `IP` the master's own address, also for an agent that reports "
                      "to a worker", g)
        self.assertIn("For an agent that reports to a worker, `wazuh-agent-auth --certs-only` then exits with code 6 and asks "
                      "to point the agent to the master. This is expected: the CA is the same on every node", g)
        self.assertLess(g.index("## 4. Make an enrollment token"), g.index("the master's own address"))

    def test_the_agent_000_token_is_one_time_and_revoked_if_unused(self):
        g = guide("agent-000")
        self.assertEqual(g.count("--create-enrollment-token --address IP --max-uses 1 >"), 2)
        self.assertNotIn("--create-enrollment-token --address IP >", g)
        self.assertIn("/var/wazuh-manager/bin/wazuh-manager-authd --revoke-enrollment-token ID", g)
        self.assertIn("`--list-enrollment-tokens` lists them", g)

    def test_where_to_run_the_import_after_copying_the_file_back(self):
        for page in ("all-in-one", "clusterized"):
            g = guide(page)
            self.assertIn("Copy the file back to your home", g, page)
            self.assertIn("in the folder where you put `wazuh-migrate.sh` (for example `/root`), run the command the export "
                          "printed: the import finds the file in your home", g, page)
            self.assertNotIn("run the import in its folder", g, page)

    def test_the_same_host_rollback(self):
        g = guide("all-in-one")
        w = g[g.index("## Same host"):]
        self.assertIn("To go back, remove Wazuh 5.0.4 first, with the Wazuh 5.0.4 installation assistant (`sudo bash "
                      "wazuh-install-5.0.4.sh -u`), install 4.x again, then restore your backup with the [Wazuh 4.x restore "
                      "guide](https://documentation.wazuh.com/4.14/migration-guide/restoring/wazuh-central-components.html). "
                      "What Wazuh 4.x indexed between the backup and the export is lost", w)

    def test_the_three_names_of_the_old_alerts(self):
        g = guide("old-alerts")
        w = g[:g.index("## ")]
        for n in ("`wazuh-legacy-4x-alerts-YYYY.MM`", "`wazuh-findings-v5-legacy-4x`", "`wazuh-findings-v5*-legacy-4x`"):
            self.assertEqual(w.count(n), 1, n)
        self.assertIn("Three names stand for the same old alerts", w)

    def test_the_kept_package_location(self):
        g = guide("upgrade-agents")
        self.assertIn("The tool writes the location as `<task-manager><wpk_repository>` in `/etc/wazuh-manager/wazuh-manager.conf` "
                      "on every Wazuh 5.0.4 manager node, and leaves it there", g)
        self.assertIn("remove that line on each manager node and restart the manager there", g)
        self.assertIn("`/root/wazuh-migrate/import/fleet/packages-location`", g)


class ASecondImportSaysWhatIsNewAndWhatWasThere(_ScreensLab):
    """RC 3 test (slot 10): a second import of a later file said "Agents done (1)" and "Old alerts done (2,655)": neither
    what it added nor what Wazuh 5.0.4 already had. After an earlier import, the lines say both: the agents the identity
    stage inserted and those already registered, the alerts the loader created and those already there."""

    def test_the_second_file(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertIn("  Agents        done (3)", out.splitlines())          # a first import: as before
        self.assertIn("  Old alerts    done (5)", out.splitlines())
        newer_4x(self.lab, "second")
        self.lab.set_world(lambda w: w["v5"]["agents"].pop("002"))       # one agent no longer on Wazuh 5.0.4
        f2, _ = self.export()
        rc, out = self.lab.import_(f2, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertIn("  Agents        done (3: 1 new, 2 already there)", out.splitlines())
        self.assertIn("  Old alerts    done (6: 1 new, 5 already there)", out.splitlines())
        rep = open(self.home5("report.md")).read()
        self.assertIn("- Agents: 3 agents with their IDs and keys (1 new, 2 already there), ", rep)
        self.assertIn("- Old alerts: 6 alert(s) (1 new, 5 already there), kept ", rep)


class CtrlCAfterPartsFoundUnchanged(_ScreensLab):
    """RC 3 test (slot 10): file B imported over file A, stopped, then run again and stopped with Ctrl-C: the screen said
    "Settings unchanged" and "Your rules unchanged", the stop line "your rules: loaded, not switched on yet. Not loaded
    yet: settings", and the rerun never said the rules were on. The stop line counts the parts an earlier run of this file
    found unchanged, and the rules line says whether they are on."""

    def test_the_stop_line_matches_the_screen(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        o = os.path.join(self.lab.v4root, "var", "ossec")        # a new alert on Wazuh 4.x; the rules as they were
        with open(os.path.join(o, "logs", "alerts", "alerts.json"), "a") as a_:
            a_.write(json.dumps({"rule": {"id": "100100"}, "id": "b-1"}) + "\n")
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("b-1"))
        f2, _ = self.export()
        rc, out = self.lab.import_(f2, "--passphrase-file", self.pf, FAKE_HISTORY_FAIL="1", **SHORT)
        self.assertNotEqual(rc, 0, out)
        self.assertIn("  Your rules    unchanged (switched on)", out.splitlines())
        rc, scr = self.lab.tty(self.lab.v5root, ["import", f2, "--passphrase-file", self.pf],
                               [(r"Loading your old alerts|  Agents        ", "\x03")], FAKE_HISTORY_SLEEP="40")
        self.assertEqual(rc, 130, scr)
        self.assertIn("  Settings      unchanged", scr)
        self.assertIn("  Your rules    unchanged (switched on)", scr)
        stop = [l for l in scr.splitlines() if l.startswith("Stopped (Ctrl-C)")]
        self.assertEqual(len(stop), 1, scr)
        self.assertIn("settings (already there, unchanged)", stop[0])
        self.assertIn("your rules (already there, unchanged)", stop[0])
        self.assertNotIn("not switched on", stop[0])
        self.assertNotRegex(stop[0], r"Not loaded yet: [^.]*\b(settings|your rules)\b")


class AskOnAFileAlreadyImported(_ScreensLab):
    """RC 3 test (slot 13): the same import run again with --ask asked nothing, skipped every step and said "done", with
    no word that --ask changed nothing. The screen says so in one line; the report says when --ask works."""

    def test_nothing_was_asked(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("Nothing was asked", out)
        rep = open(self.home5("report.md")).read()
        self.assertIn("run the first import of a file with --ask: a later run asks only for the steps not done yet). The "
                      "answers are kept in ", rep)
        self.assertRegex(" ".join(rep.split()), r"To bring back a rule left out, change its answer there, under \"ruleset\" > "
                                                r"\"stock\", then run: sudo \S+ import \S+ --only ruleset\.")
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, "--ask", **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertIn("Nothing was asked: every step of this file was done by an earlier run.", out.splitlines())
        self.assertLess(out.index("Nothing was asked"), out.index("Import finished"))

    def test_a_first_import_with_ask_says_nothing_of_it(self):
        """guard"""
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, "--ask", **SHORT)
        self.assertIn("Question 1 of ", out)       # it asks (no terminal here: it stops at the questions)
        self.assertNotIn("Nothing was asked", out)
