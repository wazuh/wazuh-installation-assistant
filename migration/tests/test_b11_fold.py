"""B11 fold (2026-11-30): the E23-cluster-rpm findings before the manual test: the progress of the old alerts on one
line (F3), every setting to set up again in the "To do later" list (F2), the ruleset tool's folder note off the screen
(F4), the agents' To-do lines with the command at the end (F8), the old alerts older than the 4.x retention on the part's
line (F9), a rule the tool left out said as the tool's (F1), report.json refreshed from the run's trust audit (F7), the
agent 000 settings without the log files a 4.x package sets (F6), and the README (F5, S1). Each case fails on the tree
before the fold unless
marked guard."""
import io
import json
import os
import pty
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

import helpers
import test_e14_fold as E14
import test_e18_fold as E18
import test_b10_fold as B10

SRC = helpers.SRC
README = B10.README
SHORT = B10.SHORT
CONSOLE = os.path.join(SRC, "console.py")


def feed_console(lines, tty, env=None, pause=0.02):
    """console.py --short fed the lines, its stdout a pseudo-terminal (tty) or a pipe: (screen bytes, log text)."""
    d = tempfile.mkdtemp(prefix="b11-console-")
    try:
        log = os.path.join(d, "run.log")
        e = dict(os.environ, **(env or {}))
        if tty:
            m, s = pty.openpty()
            p = subprocess.Popen([sys.executable, CONSOLE, log, "--short"], stdin=subprocess.PIPE, stdout=s, env=e)
            os.close(s)
        else:
            p = subprocess.Popen([sys.executable, CONSOLE, log, "--short"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=e)
        for l in lines:
            p.stdin.write((l + "\n").encode())
            p.stdin.flush()
            time.sleep(pause)
        p.stdin.close()
        out = b""
        if tty:
            while True:
                try:
                    c = os.read(m, 4096)
                except OSError:
                    break
                if not c:
                    break
                out += c
            os.close(m)
            p.wait(timeout=30)
        else:
            out = p.stdout.read()
            p.wait(timeout=30)
        return out.decode(errors="replace").replace("\r\n", "\n"), open(log).read()
    finally:
        shutil.rmtree(d, True)


COPY = ["[2026-11-30T01:40:00Z] run 1: 40 files to write, 0 already finished"] + \
       ["[2026-11-30T01:40:00Z] dump: wrote wazuh-alerts-4.x-2026.11.%02d.ndjson docs=1 bytes=1" % i for i in range(40)] + \
       ["[2026-11-30T01:40:01Z] PART Old alerts: done (101,967)"]


# ================================================================================================ F3
class TheProgressIsOneLineF3(unittest.TestCase):
    """F3: "Copying/Loading your old alerts: N %" printed 11 and 12 lines for a 5 s copy."""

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


# ================================================================================================ F2
class EverySettingToSetUpAgainF2(B10._B10):
    """F2: "To do later" listed only syslog; email alerts, the webhook integration and active response were said only in
    the settings report."""

    def test_one_line_names_every_setting_to_set_up_again(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        lines = B10.screen_lines(out)
        self.assertEqual(lines[10], "  1. %s" % B10.B11_REDO)
        self.assertNotIn("Syslog output was not migrated", out)
        rep = open(self.home5("report.md")).read()
        self.assertIn("1. %s" % B10.B11_REDO, rep)

    def test_unit_names_and_the_rows_another_line_covers(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "b11_report_f2", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="b11-f2-")
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "reports"))
        os.makedirs(os.path.join(d, "b", "v4", "config"))
        open(os.path.join(d, "b", "v4", "config", "ossec.conf"), "w").write(
            "<ossec_config><integration><name>slack</name><hook_url>x</hook_url></integration></ossec_config>")
        open(os.path.join(d, "reports", "settings-report.md"), "w").write("\n".join([
            "| 4.x setting | What happened | What to do |", "|---|---|---|",
            "| ossec.conf: global > email_notification, smtp_server | not carried: Wazuh 5.x does this another way | if you used it, set it up again on Wazuh 5.x (mail forwarding and reporting) |",
            "| ossec.conf: ruleset > list | not carried: Wazuh 5.x does this another way | if you used it, set it up again on Wazuh 5.x (the rules part of this import) |",
            "| ossec.conf: localfile > log_format, location | not carried: Wazuh 5.x does this another way | if you used it, set it up again on Wazuh 5.x (the agents' own configuration) |",
            "| ossec.conf: email_alerts > email_to | not carried: Wazuh 5.x does this another way | if you used it, set it up again on Wazuh 5.x (mail forwarding and reporting) |",
            "| ossec.conf: integration > name, hook_url | not carried: Wazuh 5.x does this another way | if you used it, set it up again on Wazuh 5.x (the dashboard's notifications) |",
            "| ossec.conf: active-response > command | not carried: Wazuh 5.x does this another way | if you used it, set it up again on Wazuh 5.x (Wazuh 5.x active response) |",
            "| ossec.conf: logging > log_format | carried as it was | nothing |"]) + "\n")
        names = R.settings_redo(d, os.path.join(d, "b"))
        self.assertEqual(names, ["email alerts", "the integration (slack)", "active response"])
        self.assertEqual(R.redo_line(names), "Email alerts, the integration (slack) and active response were not migrated: set them up "
                                             "again in Wazuh 5.x if you need them.")
        self.assertEqual(R.redo_line(["syslog output"]), "Syslog output was not migrated: set it up again in Wazuh 5.x if you need it.")


# ================================================================================================ F4
class TheRulesetFolderNoteIsInTheLogF4(B10._B10):
    """F4: "The ruleset tool folder at ... could be changed by users other than root, so the tool uses a copy" on the
    import's short screen: nothing a person can act on."""

    def test_the_note_goes_to_the_log_and_the_report(self):
        f, _ = self.export()
        os.chmod(self.lab.rmig, os.stat(self.lab.rmig).st_mode | 0o002)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("could be changed by users other than root", out)
        rep = open(self.home5("report.md")).read()
        self.assertIn("could be changed by users other than root, so the tool uses a copy of it that only root can change", rep)


# ================================================================================================ F8
class TheAgentLinesEndWithTheCommandF8(unittest.TestCase):
    """F8: "...then run: sudo ... --agents-moved 003 (mgr2.acme.lab is not in the certificate); it stays on 4.x until then":
    the command mid-sentence, and a word the person does not need."""

    def test_unit_every_agent_line_ends_with_its_command(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "b11_report_f8", extra_path=SRC)
        t = R.todo_agent("003", "acme-w-01", "change its manager address to 198.51.100.13 and run again with --agents-moved 003 "
                         "(mgr2.acme.lab is not in the certificate); it stays on 4.x until then", "./wazuh-migrate.sh")
        self.assertEqual(t, "003 (acme-w-01) uses the name mgr2.acme.lab: change its manager address to 198.51.100.13, then run: "
                            "sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 003")
        for words in ("not upgraded, still on Wazuh 4.x: it did not check in before the request ran out; run the upgrade again once it is connected",
                      "not connected, still on 4.x: its upgrade waits for it to connect (run again once it is back)",
                      "not upgraded, still on Wazuh 4.x: its installer stopped; most often the address it uses for the manager is not in the "
                      "Wazuh 5.x certificate; its upgrade log on the agent says why (x). Next: fix what that log says (most often: point it "
                      "at an address in the Wazuh 5.x certificate), then run again with --agents-moved 002"):
            t = R.todo_agent("002", "db-01", words, "./wazuh-migrate.sh")
            self.assertRegex(t, r"run: sudo \./wazuh-migrate\.sh import --upgrade-agents( --agents-moved 002)?$")
            self.assertNotIn("certificate", t)


# ================================================================================================ F9
class TheOldAlertsLineSaysWhatWasNotKeptF9(unittest.TestCase):
    """F9: "Old alerts done (97515)" after an export of 102,206: 4,691 older than the 4.x retention were said only in the
    report."""

    def test_unit_the_part_line(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "b11_report_f9", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="b11-f9-")
        self.addCleanup(shutil.rmtree, d, True)
        json.dump({"carried": True, "summary": "97515 alert(s), kept 90 days from the newest day of each month, as on Wazuh 4.x; "
                   "the oldest month, 2026-09, is deleted on 2026-12-29; not loaded: 4691 alert(s) of 2026.08, older than the "
                   "retention 4.x had: to load them, run the same command again with --alerts-retention and a longer time"},
                  open(os.path.join(d, "alerts.json"), "w"))
        json.dump({"carried": True, "summary": "4176 archived event(s), kept 365 days"}, open(os.path.join(d, "archives.json"), "w"))
        old = dict(os.environ)
        os.environ.update(PARTNOTES=d, BUNDLE_DIR=d, IMPORT_HOME=d, STATE=d)
        try:
            self.assertEqual(R.import_status("alerts"), "done (97,515; 4,691 older than your 4.x retention were not kept)")
            self.assertEqual(R.import_status("archives"), "done (4,176)")
        finally:
            os.environ.clear()
            os.environ.update(old)


# ================================================================================================ F1
class ARuleTheToolLeftOutIsTheToolsF1(unittest.TestCase):
    """F1: ruleset-report.md said "Left out, as you chose" for rule 100300, which nobody was asked about; its decisions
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
        open(os.path.join(d, "report.md"), "w").write(E18.LAB_REPORT.replace("{D}", d))
        json.dump({"items": [{"kind": "rule", "ref": "rule:100300", "state": "DECISION"}]}, open(os.path.join(d, "report.json"), "w"))
        flow = os.path.join(d, "answers.json")
        json.dump({"ruleset": {"stock": {"rule:5716": {"leave_out": True, "used_by": ["rule:100300"], "decided_by": "tool-recommended"}}}},
                  open(flow, "w"))
        from unittest import mock
        with mock.patch.object(self.MH, "ruleset_kinds", lambda w: {"covered": {}}):
            t = open(self.MH.person_report(d, flow)).read()
        self.assertIn("| Left out by the tool (recommended) | 1 | Each builds on a Wazuh 4.x rule that Wazuh 5.x does not have: rule "
                      "100300 (on the 4.x rule 5716).", t)
        self.assertNotIn("as you chose", t)


# ================================================================================================ F7
class ReportJsonRefreshedF7(unittest.TestCase):
    """F7: an agent upgraded by this run kept its 4.x address under "dialed" in import/fleet/report.json."""

    def test_unit_dialed_from_the_trust_audit(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "b11_report_f7", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="b11-f7-")
        self.addCleanup(shutil.rmtree, d, True)
        rj, tr = os.path.join(d, "report.json"), os.path.join(d, "trust-audit.txt")
        json.dump({"agents": {"002": {"name": "acme-m-01", "state": "upgraded", "dialed": ["198.51.100.14"]},
                              "003": {"name": "acme-w-01", "state": "skipped", "dialed": ["mgr2.acme.lab"]}}, "totals": {}}, open(rj, "w"))
        open(tr, "w").write("002 acme-m-01              v5.0.0    active        verification_mode=full, CA /var/ossec/etc/certs/root-ca.pem, "
                            "dials 198.51.100.13\n003 acme-w-01              v4.14.11  active        4.x agent: verifies nothing by design "
                            "(legacy channel)\n0 agent(s) on 5.x accept any manager certificate\n")
        R.cmd_fleet_refresh(rj, tr)
        a = json.load(open(rj))["agents"]
        self.assertEqual((a["002"]["dialed"], a["002"]["dialed_4x"]), (["198.51.100.13"], ["198.51.100.14"]))
        self.assertIn("on Wazuh 5.0.0, active", a["002"]["now"])
        self.assertEqual(a["003"], {"name": "acme-w-01", "state": "skipped", "dialed": ["mgr2.acme.lab"]})   # a 4.x agent: as it was

    def test_the_upgrade_step_refreshes_it(self):
        src = open(os.path.join(SRC, "migrate.sh")).read()
        body = re.search(r"\nag_trust\(\) \{.*?\n  cat \"\$IMPORT_HOME/fleet/trust-audit\.txt\"; \}", src, re.S).group(0)
        self.assertIn('report.py" fleet-refresh "$IMPORT_HOME/fleet/report.json" "$IMPORT_HOME/fleet/trust-audit.txt"', body)


# ================================================================================================ F6
class Agent000WithoutPackageLogsF6(unittest.TestCase):
    """F6: on a Red Hat manager the report listed audit.log, which the 4.x rpm package sets (the stock reference is the
    Ubuntu one): pasting it gave "Log file '/var/log/audit/audit.log' is duplicated"."""

    def test_unit_a_log_some_4x_package_sets_is_not_listed(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "b11_report_f6", extra_path=SRC)
        stock = "<ossec_config><localfile><log_format>syslog</log_format><location>/var/ossec/logs/active-responses.log</location></localfile></ossec_config>"
        conf = stock.replace("</ossec_config>", "<localfile><log_format>audit</log_format><location>/var/log/audit/audit.log</location></localfile>"
                             "<localfile><log_format>syslog</log_format><location>/var/log/secure</location></localfile>"
                             "<localfile><log_format>syslog</log_format><location>/opt/app/app.log</location></localfile></ossec_config>")
        own = R.own_settings(conf, stock)
        self.assertEqual(len(own), 1, own)
        self.assertIn("/opt/app/app.log", own[0][1])


# ================================================================================================ E23-cluster-deb
class TheUpgradeWaitSaysAChangeOnceD3(unittest.TestCase):
    """D3: the upgrade wait repeated "Agents upgraded: 2 of 3; waiting for 004 ..." 14 times."""
    W = ("2026-11-30T07:%02d:00Z waiting for 1 agent(s): 004 (acme-w-02) requested, due by 2026-11-30T08:02:00Z; the manager offers "
         "an upgrade to a 4.x agent on its poll, every 900s")

    def screen(self, tty):
        class Out:
            def isatty(self):
                return tty

        class S:
            stamp, out, lines, placed, logged = False, Out(), [], [], []

            def say(self, t, *a, **k):
                self.lines.append(t)

            def inplace(self, t):
                self.placed.append(t)

            def note(self, t):
                self.logged.append(t)
        s = S()
        s.lines, s.placed, s.logged = [], [], []
        return s

    def test_without_a_terminal_the_same_line_once_then_after_ten_minutes(self):
        C = helpers.load(CONSOLE, "b11_console_d3", extra_path=SRC)
        s = self.screen(False)
        a = C.Agents(s)
        a.line("upgrade plan: 1 agent(s) to upgrade in this run; 3 in all, 2 already on 5.x, 0 never connected")
        for m in range(5):
            a.last = 0
            a.line(self.W % m)
        self.assertEqual(len(s.lines), 2, s.lines)            # the first line (with the reason), then the short one once
        a.said_t -= 601
        a.last = 0
        a.line(self.W % 30)
        self.assertEqual(len(s.lines), 3, s.lines)            # again after ten minutes

    def test_in_a_terminal_in_place(self):
        C = helpers.load(CONSOLE, "b11_console_d3t", extra_path=SRC)
        s = self.screen(True)
        a = C.Agents(s)
        for m in range(5):
            a.last = 0
            a.line(self.W % m)
        self.assertEqual(s.lines, [])
        self.assertEqual(len(s.placed), 2, s.placed)
        self.assertIn("waiting for 004", s.placed[-1])


class TheReportToDoAfterTheUpgradeD2(B10._B10):
    """D2: after --upgrade-agents, import/report.md still said "Point your agents ..., then run --upgrade-agents"."""

    def setUp(self):
        super().setUp()
        f, _ = self.export()
        self.import_(f)

    def test_the_import_s_agent_line_gives_way_to_the_upgrade_s_list(self):
        rep = open(self.home5("report.md")).read()
        self.assertRegex(rep, r"\d\. Point your agents to ")
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.import_("--upgrade-agents", "--quiet", FAKE_NEVER="003", FAKE_NAME_AGENTS="001:mgr2.acme.lab")
        self.assertEqual(rc, 0, out)
        rep = open(self.home5("report.md")).read()
        self.assertNotRegex(rep, r"\d\. Point your agents to ")
        self.assertIn('The agents: see "Agent upgrade" below.', rep)
        self.assertRegex(rep, r"### To do later \(agents\)\n\n1\. 001 \(web-01\) uses the name mgr2\.acme\.lab: ")


class ToDoOnlyWhatAPersonDoesD4D5D6(unittest.TestCase):
    def setUp(self):
        self.R = helpers.load(os.path.join(SRC, "report.py"), "b11_report_d4", extra_path=SRC)

    def test_d4_a_setting_5x_sets_itself_is_not_a_to_do(self):
        d = {"settings": {"ossec.conf:/ossec_config/remote[1]/queue_size": {"action": "omit", "decided_by": "tool",
                                                                           "question": {"option": "remote/queue_size"}}},
             "nodes": {"w": {"settings": {"ossec.conf:/ossec_config/syslog_output[1]": {"action": "omit", "question": {"option": "syslog_output"}}}}}}
        names = []
        self.assertEqual(self.R.settings_left(d, names), [])
        self.assertEqual(names, ["syslog output"])

    def test_d5_d6_the_import_end(self):
        src = open(os.path.join(SRC, "report.py")).read()
        self.assertNotIn('todo.append("New events are not archived', src)
        self.assertIn("Wazuh 5.x does not watch its manager machines as 4.x did (agent 000 on %s)", src)


class TheWorkerSettingsReportSaysTheToolDecided(unittest.TestCase):
    """E23-cluster-deb 3e: settings-report-<worker>.md said "left out, as you chose" for remote > queue_size, an answer the
    tool took (its entry is under "nodes")."""

    def test_unit_report_applied(self):
        src = open(os.path.join(SRC, "migrate.sh")).read()
        py = re.search(r"report_applied\(\) \{.*?<<'PY'\n(.*?)\nPY\n", src, re.S).group(1)
        d = tempfile.mkdtemp(prefix="b11-3e-")
        self.addCleanup(shutil.rmtree, d, True)
        rep, out, dec = (os.path.join(d, x) for x in ("report.md", "copy.md", "decisions.json"))
        open(rep, "w").write("# Migration report\n\n| Option id | Classification | Value | Action |\n|---|---|---|---|\n"
                             "| ossec.conf:/ossec_config/remote[1]/queue_size | dropped_without_replacement | x | Decision applied: omit |\n")
        json.dump({"settings": {}, "nodes": {"worker": {"settings": {"ossec.conf:/ossec_config/remote[1]/queue_size":
                                                                   {"action": "omit", "decided_by": "tool"}}}}}, open(dec, "w"))
        r = subprocess.run([sys.executable, "-I", "-", rep, out, "cluster", dec], input=py, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        t = open(out).read()
        self.assertIn("remote > queue_size", t)
        self.assertNotIn("as you chose", t)


class D9RetentionWords(unittest.TestCase):
    def test_no_comma_before_the_parenthesis(self):
        src = open(os.path.join(SRC, "migrate.sh")).read()
        self.assertNotIn('kept="(Wazuh 4.x deleted none', src)
        self.assertIn('kept="as Wazuh 5.x does by default (Wazuh 4.x deleted none', src)


# ================================================================================================ E23-aio-same
DF_STUB = """#!/bin/bash
last="${@: -1}"
case "$last" in
  *full*) echo "Filesystem 1-blocks Used Available Capacity Mounted on"
          if [[ " $* " == *" -PB1 "* ]]; then echo "/dev/fake 67108864 66060288 1048576 99% /fullfs"
          else echo "/dev/fake 65536 64512 1024 99% /fullfs"; fi;;
  *) exec /usr/bin/env -u WM_NONE df "$@";;
esac
"""


class AFullFolderIsRefusedBeforeTheStopA1(B10._B10):
    """A1: an export into a full folder stopped Wazuh 4.x, copied a minute, then failed with gpg's "No space left on
    device", Wazuh 4.x left stopped."""

    def test_the_full_folder_is_refused_and_nothing_is_stopped(self):
        stub = os.path.join(self.lab.tmp, "stub-bin")
        os.makedirs(stub)
        real = shutil.which("df")
        open(os.path.join(stub, "df"), "w").write(DF_STUB.replace("exec /usr/bin/env -u WM_NONE df", "exec %s" % real))
        os.chmod(os.path.join(stub, "df"), 0o755)
        full = os.path.join(self.lab.tmp, "full")
        os.makedirs(full)
        rc, out = self.lab.export("--passphrase-file", self.pf, "-o", os.path.join(full, "w.tar.gz.gpg"),
                                  PATH=stub + ":" + self.lab.bin + ":" + os.environ["PATH"])
        self.assertEqual(rc, 2, out)
        self.assertIn("not enough free disk in %s for the file" % full, out)
        self.assertEqual(self.stopped4(), [])                        # Wazuh 4.x still runs
        self.assertFalse(os.path.exists(os.path.join(full, "w.tar.gz.gpg")))

    def test_a_write_that_fails_later_says_it_plainly(self):
        src = open(os.path.join(SRC, "migrate.sh")).read()
        self.assertIn('is full. Free some space there, or choose another place (-o FILE), then run the same command again."', src)


# ================================================================================================ README
class ReadmeF5S1(unittest.TestCase):
    def test_agent_000_steps_as_they_worked(self):
        t = open(README).read()
        sec = t.split("#### The manager's own machine (agent 000)")[1].split("####")[0]
        self.assertIn("ignores\n   `WAZUH_MANAGER`", sec)
        self.assertIn("/var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address IP > /root/own.token", sec)
        self.assertIn("/var/ossec/bin/wazuh-agent-auth --token-file /root/own.token", sec)
        self.assertIn("umask 077", sec)
        self.assertNotIn("not checked on a lab yet", sec)
        self.assertIn("systemctl enable --now wazuh-agent", sec)          # A2: started after a reboot too

    def test_hand_upgrade_token_file_root_only(self):
        t = open(README).read()
        sec = t.split("#### Upgrading an agent by hand")[1].split("####")[0]
        self.assertRegex(sec, r"umask 077\n\s*/var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address IP --no-credential > /root/agent\.token")

    def test_readme_says_what_the_fold_changed(self):
        t = open(README).read()
        self.assertIn("one line updated in place", t)
        self.assertIn("4,691 older than your\n4.x retention were not kept", t)
        self.assertIn("uses the name mgr2.acme.lab: change its manager\naddress to 192.0.2.51, then run: sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 003", t)
        self.assertIn("Left out by the tool (recommended)", t)
        self.assertIn("The wait's line is said again only when it changes", t)
        self.assertIn("asks nothing of you and is in the report only", t)


if __name__ == "__main__":
    unittest.main()
