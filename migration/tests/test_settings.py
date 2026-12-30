"""The settings: the converter's plan and its questions, the decisions file, the stock reference of each 4.x release, the
group files and the settings report."""
from unittest import mock
import contextlib
import fakehost
import filecmp
import glob
import hashlib
import helpers
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

from cases import (_ScreensLab, _C as _CL, _Lab, _Tmp, ask_module, REDO_LINE, BASE, cluster_v4, DAY_WAIT, DEFAULT, DUP,
    FX, H_2 as H, H_11, H_12, INDEX5, installed_cluster_base, INTERNAL, Lines, NF_5 as NF, NF_6, NODE_NAME,
    quiet_2 as quiet, screen_lines, SHORT, SRC, SS_2 as SS, SS_4, SS_5, SS_6, SS_7, SSHD_RULES, STOCK, SYSLOG, Tmp,
    TOPOLOGY, DOCS, guide)


class ApiYamlHostListIsKeptAsInstalled(_ScreensLab):
    """RC3 (distributed report): a 4.x api.yaml with host as a list (`host: ['0.0.0.0', '::']`) was refused by the
    settings reader ("Unsupported YAML scalar"), which asked a question about the whole file that no answer closed: every
    answer was refused and the default run stopped too. A list on one line, or one "- item" per line, is now one value:
    host keeps the value the Wazuh 5.0.4 install set, as for a single address."""

    def run_with(self, text):
        p = os.path.join(self.lab.v4root, "var/ossec/api/configuration/api.yaml")
        open(p, "a").write(text)
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, NX_PROMPT="", NX_QUIET="0")
        self.assertEqual(rc, 0, out[-3000:])
        self.assertNotIn("api.yaml:/$syntax", out)
        sr = open(self.home5("reports", "settings-report.md")).read()
        row = [l for l in sr.splitlines() if l.startswith("| api.yaml") and "host" in l]
        self.assertTrue(row, sr)
        return row, sr

    def test_a_list_on_one_line(self):
        row, _ = self.run_with("\nhost: ['0.0.0.0', '::']\n")
        # as for a single address: the install's own value stays (api.host-installed)
        self.assertEqual(row, ["| api.yaml: host | not carried: Wazuh 5.0.4 does this another way | nothing, unless you relied on it |"])

    def test_a_list_one_item_per_line(self):
        row, _ = self.run_with("\nhost:\n  - 0.0.0.0\n  - '::'\n")
        # as for a single address: the install's own value stays (api.host-installed)
        self.assertEqual(row, ["| api.yaml: host | not carried: Wazuh 5.0.4 does this another way | nothing, unless you relied on it |"])

    def test_unit_the_reader(self):
        C = helpers.load(os.path.join(SRC, "converter", "convert_manager_conf.py"), "b40_cmc", extra_path=os.path.join(SRC, "converter"))
        self.assertEqual(C.yaml_mapping(b"host: ['0.0.0.0', '::'] # both\nport: 55000\n"),
                         [(("host",), "['0.0.0.0', '::']", "['0.0.0.0', '::']", 1), (("port",), "55000", "55000", 2)])
        self.assertEqual(C.yaml_mapping(b"host:\n- 0.0.0.0\n- '::'\nhttps:\n  enabled: yes\n")[0],
                         (("host",), "[0.0.0.0, '::']", "[0.0.0.0, '::']", 2))
        for bad in (b"host: [a, [b]]\n", b"host: [a, {b: c}]\n", b"host:\n  - a: b\n", b"host:\n  - a\n  sub: x\n",
                    b"host: {a: b}\n", b"host: [a\n"):
            with self.assertRaises(C.InputError, msg=bad):
                C.yaml_mapping(bad)


class StockReferenceByVersion(_Lab):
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
        # One reference per 4.14.x, captured on a real all-in-one: 4.14.0 has its own
        self.assertIn("stock reference: stock-4.14.0-ubuntu24, made for this release (4.14.0) and system (ubuntu24)", src)
        self.assertIn("internal_options.conf: this manager's own (Wazuh 4.14.0's", src)
        self.assertEqual(open(os.path.join(into, "v4", "config", "stock", "internal_options.conf")).read(), open(io_).read())
        rc, out = self.import_(f)
        rep = open(os.path.join(self.lab.home(self.lab.v5root), "import", "reports", "settings-report.md")).read()
        row = [l for l in rep.splitlines() if "auth.timeout_seconds" in l]
        # not carried as the site's own; the Wazuh 4.x defaults are counted once, not listed one by one
        self.assertEqual(row, [])
        self.assertRegex(rep, r"\d+ other setting\(s\) had their Wazuh 4\.x default value, which Wazuh 5\.0\.\d+ does not need: nothing to do")   # the plain words


class NoQuestionByDefault(_ScreensLab):
    """The default run takes the tool's recommended answer for every question it can decide (the setting 5.x cannot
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
        self.assertIn("monitord.day_wait (a manager setting Wazuh 5.0.4 cannot use as it is): set it to 10 seconds", rep)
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
        self.assertIn("Question 1 of 2: a manager setting Wazuh 5.0.4 cannot use as it is", scr)
        d = json.load(open(self.home5("decisions.json")))
        day = next(e for k, e in d["settings"].items() if "day_wait" in k)
        self.assertNotIn("decided_by", day)                     # the person's own answer


class AutoAnswersUnit(unittest.TestCase):
    """Ask_terminal.run(auto=True)."""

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


class TheSettingsReportRows(_Lab):
    """Syslog rows "left out, as you chose" when the person was never asked (the tool decided: the only
    possible answer); white_list "Wazuh 5.0.4 has no such setting" beside "nothing: Wazuh 5.0.4 always does this"; email,
    integration and active-response field by field; "383 setting(s) had the Wazuh 4.x default value, which Wazuh 5.0.4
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
        self.assertIn("set it up again on Wazuh 5.0.4", syslog[0])

    def test_no_row_contradicts_itself_and_one_row_per_section(self):
        t, rows = self.report()
        for r in rows:
            self.assertFalse("has no such setting" in r and "always does this" in r, r)
        for sec in ("email_alerts", "integration", "active-response"):
            self.assertEqual(len([r for r in rows if "ossec.conf: %s >" % sec in r]), 1, sec)
        self.assertNotIn("which Wazuh 5.0.4 does not use", t)
        self.assertRegex(t, r"\d+ other setting\(s\) had their Wazuh 4\.x default value, which Wazuh 5\.0\.\d+ does not need")


class TheSettingRowsOfOneSettingAreOne(unittest.TestCase):
    """Global > white_list twice, "has no such setting" and "does this another way"."""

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


class EverySettingToSetUpAgain(_ScreensLab):
    """"To do later" listed only syslog; email alerts, the webhook integration and active response were said only in
    the settings report."""

    def test_one_line_names_every_setting_to_set_up_again(self):
        f, _ = self.export()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, **SHORT)
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"\n  \d\. Set up again, if you need them: 4 settings that the migration doesn't carry \(report\.md, item 1\)\n")   # J1: grouped
        self.assertNotIn("Syslog output was not migrated", out)
        rep = open(self.home5("report.md")).read()
        self.assertIn("1. %s" % REDO_LINE, rep)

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
            "| ossec.conf: global > email_notification, smtp_server | not carried: Wazuh 5.0.4 does this another way | if you used it, set it up again on Wazuh 5.0.4 (mail forwarding and reporting) |",
            "| ossec.conf: ruleset > list | not carried: Wazuh 5.0.4 does this another way | if you used it, set it up again on Wazuh 5.0.4 (the rules part of this import) |",
            "| ossec.conf: localfile > log_format, location | not carried: Wazuh 5.0.4 does this another way | if you used it, set it up again on Wazuh 5.0.4 (the agents' own configuration) |",
            "| ossec.conf: email_alerts > email_to | not carried: Wazuh 5.0.4 does this another way | if you used it, set it up again on Wazuh 5.0.4 (mail forwarding and reporting) |",
            "| ossec.conf: integration > name, hook_url | not carried: Wazuh 5.0.4 does this another way | if you used it, set it up again on Wazuh 5.0.4 (the dashboard's notifications) |",
            "| ossec.conf: active-response > command | not carried: Wazuh 5.0.4 does this another way | if you used it, set it up again on Wazuh 5.0.4 (Wazuh 5.0.4 active response) |",
            "| ossec.conf: logging > log_format | carried as it was | nothing |"]) + "\n")
        names = R.settings_redo(d, os.path.join(d, "b"))
        self.assertEqual(names, ["email alerts", "the integration (slack)", "active response"])
        self.assertEqual(R.redo_line(names), "Email alerts, the integration (slack) and active response were not migrated: set them up "
                                             "again in Wazuh 5.0.4 if you need them.")
        self.assertEqual(R.redo_line(["syslog output"]), "Syslog output was not migrated: set it up again in Wazuh 5.0.4 if you need it.")


class DecisionsCarryTheirQuestion(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="of1-settings-")
        self.v4 = os.path.join(self.t, "v4")
        shutil.copytree(os.path.join(FX, "e1x-aio"), self.v4)
        self.answers = json.load(open(os.path.join(self.v4, "decisions.json")))
        os.unlink(os.path.join(self.v4, "decisions.json"))
        self.dec = os.path.join(self.t, "decisions.json")
        del SS.REFUSED[:]

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def plan(self, mod):
        return quiet(mod.main, ["plan", "--v4", self.v4, "--stock", STOCK, "--base", BASE, "--decisions", self.dec,
                                "--work", os.path.join(self.t, "work")])

    def test_an_open_entry_carries_what_is_asked_the_range_and_each_answer(self):
        rc, out = self.plan(SS)
        self.assertEqual(rc, 3, out)
        q = json.load(open(self.dec))["settings"][DAY_WAIT]["question"]
        self.assertIn("would stop", q["asks"])
        self.assertEqual(q["allowed"], "an integer from 1 to 600 (the Wazuh 5.0.4 build's range table)")
        self.assertEqual(sorted(q["answers"]), ["keep", "omit", "replace"])
        self.assertIn("open: settings / %s: Read by" % DAY_WAIT, out)


    def answer_keep(self):
        a = dict(self.answers)
        a[DAY_WAIT] = {"action": "keep", "reason": "we want 4.x's value"}      # 4.x's value is out of 5.0's range
        json.dump({"settings": a}, open(self.dec, "w"))

    def test_a_refused_answer_says_why_points_at_the_entry_and_reopens_it(self):
        self.answer_keep()
        rc, out = self.plan(SS)
        self.assertEqual(rc, 3, out)
        self.assertIn("REFUSED ANSWER in %s: settings / %s: the converter refused this answer: Decision value does not satisfy" % (self.dec, DAY_WAIT), out)
        e = json.load(open(self.dec))["settings"][DAY_WAIT]
        self.assertIsNone(e["action"])
        self.assertEqual(e["refused"]["answer"]["action"], "keep")
        self.assertIn("range", e["question"]["asks"])
        others = [k for k in self.answers if k != DAY_WAIT]
        self.assertTrue(all(json.load(open(self.dec))["settings"][k]["action"] for k in others))   # the other answers stand


    def test_an_answer_without_a_reason_is_taken(self):
        # A reason is optional; before, this answer was refused by name
        a = dict(self.answers)
        a[DAY_WAIT] = {"action": "replace", "value": "10", "reason": " "}
        json.dump({"settings": a}, open(self.dec, "w"))
        rc, out = self.plan(SS)
        self.assertNotIn("every answer needs a non-empty", out)
        self.assertEqual(json.load(open(self.dec))["settings"][DAY_WAIT]["action"], "replace")


class DefaultGroupPassWithNeverConnected(unittest.TestCase):
    AGENTS = [{"id": "000", "group": []}, {"id": "001", "status": "never_connected", "group": ["default"]},
              {"id": "002", "version": "Wazuh v5.0.4", "status": "active", "group": ["default", "acme-linux"]}]

    def groups(self, mod_ss, mod_h):
        t = tempfile.mkdtemp(prefix="of1-groups-")
        try:
            g = os.path.join(t, "groups4")
            shutil.copytree(os.path.join(FX, "groups"), g)
            v = json.dumps(mod_h.group_versions_of(self.AGENTS))
            rc, out = quiet(mod_ss.main, ["groups", "--phase", "post-upgrade", "--groups", g, "--decisions", os.path.join(t, "d.json"),
                                          "--work", os.path.join(t, "w"), "--shared", os.path.join(t, "shared"), "--versions", v, "--dry-run"])
            return rc, out, json.loads(out.strip().splitlines()[-1])
        finally:
            shutil.rmtree(t, ignore_errors=True)

    def test_default_gets_its_pass_when_only_never_connected_agents_are_below_5(self):
        rc, out, res = self.groups(SS, H)
        self.assertIn("default", [x["group"] for x in res["applied"]], out)
        self.assertNotIn("default", res["left"])
        self.assertIn("never-connected agent(s) ['001'] do not hold the post-upgrade pass back", out)


    def test_an_agent_that_reported_4x_still_holds_the_group(self):
        self.AGENTS = self.AGENTS + [{"id": "003", "version": "Wazuh v4.14.10", "status": "disconnected", "group": ["default"]}]
        rc, out, res = self.groups(SS, H)
        self.assertIn("default", res["left"], out)

    def test_the_api_query_asks_for_the_status(self):
        self.assertIn("select=id,version,group,status", open(os.path.join(SRC, "mig_helper.py")).read())


class StockRolesByMeaning(unittest.TestCase):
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


class TheDecisionsFileForgetsTheRefusedKey(_CL):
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


class TheSettingsReportReadsPlainly(_Lab):
    """"$topology > standalone"; "white_list" three times; the switched-off cluster section setting by
    setting; day_wait twice with contradicting lines; last line "stock reference: stock-4.14.11-ubuntu24"."""

    def test_no_internal_names_no_repeats_one_cluster_row(self):
        f, _ = self.export()
        self.import_(f)
        t = open(os.path.join(self.lab.home(self.lab.v5root), "import", "reports", "settings-report.md")).read()
        rows = [l for l in t.splitlines() if l.startswith("| ") and not l.startswith("| 4.x setting")]
        self.assertEqual(len(rows), len(set(rows)))
        for x in ("$topology", "stock reference:", "Stock 4.x reference", "ossec.conf: cluster > "):
            self.assertNotIn(x, t)
        self.assertIn("| ossec.conf: cluster (", t)
        keys = [r.split(" | ")[0].split(": ", 1)[-1] for r in rows if r.startswith("| internal_options.conf: ")]
        local = [r.split(" | ")[0].split(": ", 1)[-1] for r in rows if r.startswith("| local_internal_options.conf: ")]
        self.assertFalse(set(keys) & set(local))


class SettingsStageRecordsUploads(unittest.TestCase):
    def test_the_pass_records_what_it_uploaded_by_exact_name(self):
        t = tempfile.mkdtemp()
        try:
            shutil.copytree(os.path.join(helpers.fixture_dir("settings"), "groups"), os.path.join(t, "groups4"))
            shared, work = os.path.join(t, "shared"), os.path.join(t, "w")
            for g in os.listdir(os.path.join(t, "groups4")):
                os.makedirs(os.path.join(shared, g))
            ups = []
            with mock.patch.object(SS_4, "upload_group_conf", lambda g, data: ups.append(g) or (200, {"error": 0})):
                rc, out = quiet(SS_4.main, ["groups", "--phase", "pre-upgrade", "--groups", os.path.join(t, "groups4"),
                                          "--decisions", os.path.join(t, "d.json"), "--work", work, "--shared", shared])
            self.assertEqual(rc, 0, out)
            rec = json.load(open(os.path.join(work, "uploaded.json")))
            self.assertEqual(sorted(rec), sorted(ups))           # every upload, and only uploads (default's file is not one)
            self.assertNotIn("default", rec)
            f = os.path.join(work, rec["c4-audit"]["agent_conf"])
            self.assertNotIn("prefilter_cmd", open(f).read())
            self.assertEqual(rec["c4-audit"]["sha256"], hashlib.sha256(open(f, "rb").read()).hexdigest())
        finally:
            shutil.rmtree(t, ignore_errors=True)


class SettingsAnswersForQuestionsNoLongerAsked(unittest.TestCase):
    """The master's plan against its installed base stopped on "1 question open:
    cluster/node_name" although the installed node_name equals 4.x's: the pre-copy's answer was sent again, refused
    ("Unused decision ids"), the entry reopened, and no answer could close it (the master's listeners stayed closed)."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="e5-settings-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.v4 = cluster_v4(os.path.join(self.t, "v4"))
        self.groups = os.path.join(self.t, "groups4")
        shutil.copytree(os.path.join(FX, "groups"), self.groups)
        self.dec = os.path.join(self.t, "decisions.json")
        self.answers = json.load(open(os.path.join(FX, "e1x-aio", "decisions.json")))

    def plan(self, ss, base, label):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = ss.main(["plan", "--v4", self.v4, "--stock", STOCK, "--base", base, "--decisions", self.dec,
                          "--work", os.path.join(self.t, "work-" + label), "--groups", self.groups])
        return rc, buf.getvalue()

    def precopy_answered(self, ss):
        rc, out = self.plan(ss, BASE, "pre")
        self.assertEqual(rc, 3, out)
        d = json.load(open(self.dec))
        self.assertIn(NODE_NAME, list(d["settings"]))             # the shipped (all-in-one) base asks these two
        self.assertIn(TOPOLOGY, list(d["settings"]))
        d["settings"].update(self.answers)
        d["settings"][NODE_NAME].update({"action": "keep", "reason": "this is wazuh-1's own file"})
        d["settings"][TOPOLOGY].update({"action": "keep", "reason": "the 5.0 node is a cluster node"})
        json.dump(d, open(self.dec, "w"))

    def ss(self, tree):
        return helpers.load(os.path.join(tree, "settings_stage.py"), "e5_ss_%d" % abs(hash(tree)))

    def test_the_installed_plan_passes_with_the_precopy_answers_held_back(self):
        ss = self.ss(SRC)
        self.precopy_answered(ss)
        rc, out = self.plan(ss, installed_cluster_base(os.path.join(self.t, "base-inst")), "inst")
        self.assertEqual(rc, 0, out)
        d = json.load(open(self.dec))
        self.assertEqual(d["settings"][NODE_NAME]["action"], "keep")            # kept in the file, unused
        self.assertNotIn("refused", d["settings"][NODE_NAME])


    def test_a_question_the_installed_plan_does_ask_still_closes_with_its_answer(self):
        ss = self.ss(SRC)
        self.precopy_answered(ss)
        d = json.load(open(self.dec))
        d["settings"][NODE_NAME].update({"action": "omit", "reason": "the 5.0 node keeps its installed name"})
        json.dump(d, open(self.dec, "w"))
        rc, out = self.plan(ss, installed_cluster_base(os.path.join(self.t, "base-other"), node_name="wazuh-9"), "other")
        self.assertEqual(rc, 0, out)                                             # asked (wrong node), answered, closed
        self.assertNotIn("refused", json.load(open(self.dec))["settings"][NODE_NAME])
        d["settings"][NODE_NAME].update({"action": None})
        json.dump(d, open(self.dec, "w"))
        rc, out = self.plan(ss, installed_cluster_base(os.path.join(self.t, "base-other2"), node_name="wazuh-9"), "other2")
        self.assertEqual(rc, 3, out)                                             # and without an answer it stays open

    def stale_open_entry(self, tree):
        ss = self.ss(tree)
        self.precopy_answered(ss)
        d = json.load(open(self.dec))
        d["settings"][NODE_NAME].update({"action": None, "refused": {"why": "an older tool's loop"}})
        json.dump(d, open(self.dec, "w"))
        return self.plan(ss, installed_cluster_base(os.path.join(self.t, "base-inst")), "inst")

    def test_an_open_entry_this_run_does_not_ask_does_not_stop_it(self):
        rc, out = self.stale_open_entry(SRC)
        self.assertEqual(rc, 0, out)



class SettingsQuestionsSayEverything(unittest.TestCase):
    """The settings answers were refused twice for reasons the question did not give (a missing "reason";
    "value": 10 where the question says "an integer"), and one removed section (syslog_output) was four questions."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="f7-settings-")
        self.v4 = os.path.join(self.t, "v4")
        shutil.copytree(os.path.join(FX, "e1x-aio"), self.v4)
        os.unlink(os.path.join(self.v4, "decisions.json"))
        self.groups = os.path.join(self.t, "groups4")
        shutil.copytree(os.path.join(FX, "groups"), self.groups)
        self.dec = os.path.join(self.t, "decisions.json")
        self.addCleanup(shutil.rmtree, self.t, True)
        SS_5.REFUSED[:] = []          # one process per run in the tool; one module for every case here

    def plan(self):
        return quiet(SS_5.main, ["plan", "--v4", self.v4, "--stock", STOCK, "--base", BASE, "--decisions", self.dec,
                               "--work", os.path.join(self.t, "work"), "--groups", self.groups])

    def test_one_removed_section_is_one_question_answered_once(self):
        rc, out = self.plan()
        self.assertEqual(rc, 3, out)
        d = json.load(open(self.dec))
        syslog = [k for k in d["settings"] if "syslog_output" in k]
        self.assertEqual(syslog, [SYSLOG], out)                       # one entry for the section, not format/level/port/server
        self.assertEqual(len(d["settings"][SYSLOG]["covers"]), 4)
        self.assertEqual(list(d["settings"][SYSLOG]["question"]["answers"]), ["omit"])
        qs = NF.open_questions(d)
        # The section's only answer is applied by the tool (decided_by "tool"); day_wait alone is asked
        self.assertEqual(len([q for q in qs if q[0] == "settings"]), 1, qs)
        self.assertEqual((d["settings"][SYSLOG]["action"], d["settings"][SYSLOG]["decided_by"]), ("omit", "tool"))
        d["settings"][DAY_WAIT].update(action="replace", value=10, reason="in range")   # a JSON number, as the question says
        json.dump(d, open(self.dec, "w"))
        rc, out = self.plan()
        self.assertEqual(rc, 0, out)                                    # every answer taken in one round
        self.assertNotIn("REFUSED", out)

    def test_the_how_line_names_the_reason_and_numbers(self):
        self.plan()
        d = json.load(open(self.dec))
        hows = {q[1]: q[3] for q in NF.open_questions(d) if q[0] == "settings"}
        self.assertIn('"reason"', hows[DAY_WAIT])
        self.assertIn('are optional', hows[DAY_WAIT])                 # A reason is optional
        self.assertIn('10 or "10"', hows[DAY_WAIT])
        self.assertNotIn(SYSLOG, hows)                                # One possible answer, not asked

    def test_a_section_answer_without_a_reason_is_taken_as_the_section(self):
        # Reasons are optional; before, this answer was refused once as the section
        self.plan()
        d = json.load(open(self.dec))
        d["settings"][SYSLOG].update(action="omit", reason="")
        d["settings"][DAY_WAIT].update(action="replace", value=10, reason="")
        json.dump(d, open(self.dec, "w"))
        rc, out = self.plan()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("REFUSED ANSWER", out)
        d = json.load(open(self.dec))
        self.assertEqual(d["settings"][SYSLOG]["action"], "omit")
        self.assertFalse([k for k in d["settings"] if k.startswith(SYSLOG + "/")])


class StockQuestionsNameCandidates(unittest.TestCase):
    """"fill integration and selection" for stock/rule:5716 and stock/rule:80700, with no 5.0 integration or
    field named anywhere (the answers came from rmig's own example). The question now names the 4.x decoder and
    groups, the 5.0 integrations whose names match (to check), the selection's form and where the 5.0 fields are."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="f7-stock-")
        self.addCleanup(shutil.rmtree, self.t, True)
        os.makedirs(os.path.join(self.t, "src", "ruleset", "rules"))
        open(os.path.join(self.t, "src", "ruleset", "rules", "0095-sshd_rules.xml"), "w").write(SSHD_RULES)
        os.makedirs(os.path.join(self.t, "rmig", "rmig", "data"))
        json.dump(INDEX5, open(os.path.join(self.t, "rmig", "rmig", "data", "stock5-index.json"), "w"))
        open(os.path.join(self.t, "rmig", "rmig", "data", "wcs-fields.csv"), "w").write("field\nprocess.name\n")
        self.flow = os.path.join(self.t, "decisions.json")
        json.dump({"ruleset": {"version": 1, "review": None, "stock": {
            "rule:5716": {"integration": None, "selection": None, "used_by": ["rule:100300"]},
            "rule:80700": {"integration": None, "selection": None, "used_by": ["rule:100500"]}}}}, open(self.flow, "w"))

    def test_candidates_reach_the_question(self):
        quiet(H_11.ruleset_hints, self.flow, os.path.join(self.t, "src"), os.path.join(self.t, "rmig"))
        d = json.load(open(self.flow))
        self.assertNotIn("hints", d["ruleset"])                         # rmig's section stays rmig's
        self.assertEqual(d["ruleset-hints"]["stock/rule:5716"]["candidates"][:2], ["system-auth", "normalized-authentication"])
        self.assertEqual(d["ruleset-hints"]["stock/rule:80700"]["candidates"], ["auditd"])
        qs = {q[1]: q for q in NF.open_questions(d)}
        self.assertIn("system-auth", qs["stock/rule:5716"][2])
        self.assertIn("decoder sshd", qs["stock/rule:5716"][2])
        self.assertIn('"selection"', qs["stock/rule:5716"][3])
        self.assertIn("wcs-fields.csv", qs["stock/rule:5716"][3])
        self.assertIn("auditd", qs["stock/rule:80700"][2])

    def test_every_open_question_is_printed_with_its_how_line(self):
        quiet(H_11.ruleset_hints, self.flow, os.path.join(self.t, "src"), os.path.join(self.t, "rmig"))
        rc, out = quiet(NF.cmd_question, self.flow)
        self.assertEqual(rc, 0)
        self.assertIn("QUESTION: the stock 4.x rule:5716", out)
        self.assertIn('section "ruleset", "stock/rule:80700"', out)      # the second question, with its own how
        self.assertIn('section "ruleset", "review"', out)
        self.assertEqual(out.count("how:"), 3, out)


class NoQuestionWithOneAnswer(Tmp):
    def test_a_removed_section_is_decided_by_the_tool_and_said_in_one_line(self):
        dec = os.path.join(self.t, "d.json")
        p = self.plan(dec)
        self.assertEqual(p.returncode, 3, p.stdout)                       # day_wait is still a real question
        self.assertIn("decided by the tool: syslog output in ossec.conf: Wazuh 5.0.4 has none; it is left out. Set it up again on Wazuh 5.0.4 if you need it.", p.stdout)
        e = json.load(open(dec))["settings"]["ossec.conf:/ossec_config[3]/syslog_output[1]"]
        self.assertEqual((e["action"], e["decided_by"]), ("omit", "tool"))
        opened = [q for q in NF_6.open_questions(json.load(open(dec)))]
        self.assertEqual([i for _, i, _, _ in opened], ["local_internal_options.conf:/line[21]/monitord.day_wait"])

    def test_an_answer_without_a_reason_is_taken(self):
        dec = os.path.join(self.t, "d.json")
        self.plan(dec)
        d = json.load(open(dec))
        k = "local_internal_options.conf:/line[21]/monitord.day_wait"
        d["settings"][k].update(action="replace", value=10, reason="")
        json.dump(d, open(dec, "w"))
        p = self.plan(dec)
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertNotIn("REFUSED", p.stdout)
        self.assertIn("are optional", NF_6.open_questions({"settings": {"x": {"action": None, "question": {"asks": "a"}}}})[0][3])

    def test_the_question_says_what_the_setting_does_and_the_4x_default(self):
        dec = os.path.join(self.t, "d.json")
        self.plan(dec)
        q = json.load(open(dec))["settings"]["local_internal_options.conf:/line[21]/monitord.day_wait"]["question"]
        self.assertEqual((q["value_4x"], q["recommended"], q["path_4x"]), ("0", "10", "/var/ossec/etc/local_internal_options.conf"))
        self.assertIn("rotating", q["what"])


class StockProposal(Tmp):
    def test_a_grouping_rule_gets_its_integration_a_rule_with_conditions_does_not(self):
        os.makedirs(os.path.join(self.t, "ruleset", "rules"))
        open(os.path.join(self.t, "ruleset", "rules", "r.xml"), "w").write(SSHD_RULES)
        rules = H_12._stock4_rules(self.t)
        c, dec, _ = H_12.stock_candidates("rule:80700", rules, INDEX5["integrations"])
        self.assertEqual(H_12.stock_proposal("rule:80700", rules, c, dec)["selection"], {"wazuh.integration.name": "auditd"})
        c, dec, _ = H_12.stock_candidates("rule:5716", rules, INDEX5["integrations"])
        self.assertIsNone(H_12.stock_proposal("rule:5716", rules, c, dec))   # <match>: the tool cannot tell


class DayWaitSaysSeconds(Tmp):
    """Question 2: "Amount of seconds to wait ..." (the 4.x comment) with "set it to 10" read as ten of something
    unnamed. The 5.0 source: wazuh_modules.manager_task_log_day_wait is seconds past local midnight (task_manager.h),
    read as std::chrono::seconds; the 5.0 docs (logging.rst) say the same."""

    def test_the_question_says_seconds_in_plain_words(self):
        dec = os.path.join(self.t, "d.json")
        self.plan(dec)
        out = io.StringIO()
        rc = ask_module().run("./wazuh-migrate.sh", [dec], inp=Lines(""), out=out)
        self.assertEqual(rc, 0, out.getvalue())
        o = out.getvalue()
        self.assertIn("What it does: how many seconds after midnight the manager waits before it closes the day's log files "
                      "(it packs them away and starts new ones)", re.sub(r" +", " ", o))   # Plainer words (labels are aligned)
        self.assertNotIn("manager_task_log_day_wait", o)                    # No 5.x setting name on screen
        self.assertIn("it must be between 1 and 600 seconds", o)
        self.assertIn("1) set it to 10 seconds (recommended: the 4.x default)", o)
        self.assertNotIn("Amount of seconds", o)
        self.assertEqual(json.load(open(dec))["settings"]["local_internal_options.conf:/line[21]/monitord.day_wait"]["value"], "10")


class OneQuestionPerDuplicateInCustomerWords(unittest.TestCase):
    """A duplicate option (remote/queue_size twice) was two questions, one per copy, each saying
    "Duplicate child; reconcile a working copy before rerunning"; the removed syslog_output section said "The guide
    points to remote-syslog-output.md ... Select an alternative with the owners". One question per duplicate now, and
    both say what happens and what the answer does, in the person's words."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="f8-settings-")
        self.v4 = os.path.join(self.t, "v4")
        shutil.copytree(os.path.join(FX, "e1x-aio"), self.v4)
        os.unlink(os.path.join(self.v4, "decisions.json"))
        conf = os.path.join(self.v4, "ossec.conf")
        text = open(conf).read()
        self.assertIn("    <queue_size>262144</queue_size>\n", text)
        open(conf, "w").write(text.replace("    <queue_size>262144</queue_size>\n",
                                           "    <queue_size>262144</queue_size>\n    <queue_size>131072</queue_size>\n", 1))
        self.groups = os.path.join(self.t, "groups4")
        shutil.copytree(os.path.join(FX, "groups"), self.groups)
        self.dec = os.path.join(self.t, "decisions.json")
        self.addCleanup(shutil.rmtree, self.t, True)
        SS_6.REFUSED[:] = []

    def plan(self):
        return quiet(SS_6.main, ["plan", "--v4", self.v4, "--stock", STOCK, "--base", BASE, "--decisions", self.dec,
                               "--work", os.path.join(self.t, "work"), "--groups", self.groups])

    def test_one_question_for_both_copies_answered_once(self):
        rc, out = self.plan()
        self.assertEqual(rc, 3, out)
        d = json.load(open(self.dec))
        dups = [k for k in d["settings"] if "queue_size" in k]
        self.assertEqual(dups, [DUP], out)
        self.assertEqual(len(d["settings"][DUP]["covers"]), 2)
        self.assertEqual(list(d["settings"][DUP]["question"]["answers"]), ["omit"])
        for k, e in d["settings"].items():
            if e.get("action") is None:
                e.update(action="omit", reason="r") if "day_wait" not in k else e.update(action="replace", value=10, reason="r")
        json.dump(d, open(self.dec, "w"))
        rc, out = self.plan()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("REFUSED", out)

    def test_the_questions_are_in_customer_words(self):
        rc, out = self.plan()
        d = json.load(open(self.dec))
        # Both have one possible answer: applied by the tool, the question kept in the entry, one line in the output
        qs = {k: d["settings"][k]["question"]["asks"] for k in (DUP, SYSLOG)}
        self.assertEqual({d["settings"][k].get("decided_by") for k in (DUP, SYSLOG)}, {"tool"})
        self.assertIn("sets remote/queue_size 2 times where Wazuh 5.0.4 accepts it once", qs[DUP])
        self.assertIn("Wazuh 5.0.4 has no syslog_output section", qs[SYSLOG])
        self.assertIn("decided by the tool: remote/queue_size in ossec.conf is set more than once", out)
        for text in (qs[DUP], qs[SYSLOG], out):
            self.assertEqual(INTERNAL.findall(text), [], text)


SYSLOG_REMOTE = ("  <remote>\n    <connection>syslog</connection>\n    <port>514</port>\n    <protocol>udp</protocol>\n"
                 "    <allowed-ips>198.51.100.29/24</allowed-ips>\n  </remote>\n")
LISTENER_ENTRY = "ossec.conf:/ossec_config[1]/remote[2]"


class ARepeatedSectionIsNeverAQuestionNoAnswerCloses(unittest.TestCase):
    """QA: a second <remote> (syslog) or a second <global> block made the settings part fail: the converter marked the
    whole repeated section as a duplicate and never used an answer for it, so every answer was refused ("Unused decision
    ids") and no wazuh-manager.conf was written; the stage then said "0 question(s) open" over that unfinished candidate.
    Now the first secure <remote> is carried as usual, the syslog one is one question whose only answer (omit) the tool
    takes and the To do list names, and an option set in two <global> blocks is one duplicate that omit closes."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="b20-repeat-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.v4 = os.path.join(self.t, "v4")
        shutil.copytree(os.path.join(FX, "e1x-aio"), self.v4)
        os.unlink(os.path.join(self.v4, "decisions.json"))
        conf = os.path.join(self.v4, "ossec.conf")
        text = open(conf).read()
        text = text.replace("  </remote>\n", "  </remote>\n\n" + SYSLOG_REMOTE, 1)
        text = text.replace("</ossec_config>", "  <global>\n    <agents_disconnection_time>20m</agents_disconnection_time>\n  </global>\n</ossec_config>", 1)
        open(conf, "w").write(text)
        self.dec = os.path.join(self.t, "decisions.json")
        SS_6.REFUSED[:] = []
        SS_6.DECIDED[:] = []

    def plan(self):
        return quiet(SS_6.main, ["plan", "--v4", self.v4, "--stock", STOCK, "--base", BASE, "--decisions", self.dec,
                                 "--work", os.path.join(self.t, "work")])

    def answer_day_wait(self):
        d = json.load(open(self.dec))
        d["settings"][DAY_WAIT].update(action="replace", value=10, reason="r")
        json.dump(d, open(self.dec, "w"))

    def test_the_only_question_left_is_a_real_one_and_the_second_round_ends(self):
        rc, out = self.plan()
        self.assertEqual(rc, 3, out)
        self.assertNotIn("REFUSED", out)
        d = json.load(open(self.dec))["settings"]
        self.assertEqual([k for k, e in d.items() if e.get("action") is None], [DAY_WAIT], out)
        e = d[LISTENER_ENTRY]
        self.assertEqual((e["action"], e["decided_by"], len(e["covers"])), ("omit", "tool", 4))
        self.assertIn("decided by the tool: the syslog listener of the 4.x ossec.conf (a <remote> receiving syslog on port 514/udp): "
                      "it is left out. Wazuh 5.0.4 has no syslog listener.", out)
        # an option in two <global> sections is carried as 4.x reads it (the last value): no decision about it
        self.assertNotIn("agents_disconnection_time", out)
        self.answer_day_wait()
        rc, out = self.plan()
        self.assertEqual(rc, 0, out)
        self.assertIn("0 question(s) open", out)
        self.assertNotIn("REFUSED", out)

    def test_the_candidate_is_written_with_the_secure_listener_only(self):
        self.plan()
        self.answer_day_wait()
        cand = os.path.join(self.t, "cand")
        rc, out = quiet(SS_6.main, ["convert", "--v4", self.v4, "--stock", STOCK, "--base", BASE, "--decisions", self.dec, "--out", cand])
        self.assertEqual(rc, 0, out)
        conf = open(os.path.join(cand, "wazuh-manager.conf")).read()
        self.assertIn("<port>1514</port>", conf)
        self.assertNotIn("514</port>\n      <protocol>udp", conf)
        self.assertNotIn("syslog", conf)
        self.assertEqual(conf.count("<remote>"), 1)

    def test_the_entries_an_earlier_tool_left_do_not_block(self):
        """The decisions file of a run with the earlier tool: one grouped entry per repeated option, answered omit, and a
        reopened entry per copy. A rerun with this tool ends."""
        old = {"settings": {}}
        for opt in ("connection", "port", "protocol"):
            ids = ["ossec.conf:/ossec_config[1]/remote[%d]/%s[1]" % (n, opt) for n in (1, 2)]
            old["settings"]["ossec.conf:/ossec_config/remote/" + opt] = {"action": "omit", "reason": "r", "decided_by": "tool", "covers": ids}
            for i in ids:
                old["settings"][i] = {"action": None, "reason": "", "refused": {"answer": {"action": "omit"}, "why": "Unused decision ids"}}
        old["settings"][DAY_WAIT] = {"action": "replace", "value": "10", "reason": "r"}
        json.dump(old, open(self.dec, "w"))
        rc, out = self.plan()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("REFUSED", out)

    def test_a_refused_covering_answer_reopens_its_entry_and_is_never_taken_again(self):
        """The stage's own guard: a converter that refuses the answer of an entry covering several ids (as the earlier
        converter did) leaves that entry open, with the refused answer beside it; never "0 question(s) open" over a
        conversion that did not finish, and the tool does not take the same answer again (it looped 30 times)."""
        fake = os.path.join(self.t, "fake_converter.py")
        open(fake, "w").write(textwrap_fake())
        d = {}
        rc, out, opened = quiet(SS_6.two_pass, ["python3", fake], d, "settings", os.path.join(self.t, "w"), "manager")[0]
        self.assertEqual(rc, 2)
        self.assertEqual(opened, ["ossec.conf:/ossec_config/remote/port"])
        e = d["settings"]["ossec.conf:/ossec_config/remote/port"]
        self.assertIsNone(e["action"])
        self.assertIn("Unused decision ids", e["refused"]["why"])
        self.assertEqual([k for k in d["settings"] if "[" in k], [])        # no entry per copy that the grouped one hides

    def test_the_to_do_names_the_syslog_listener_and_what_to_do(self):
        self.plan()
        d = json.load(open(self.dec))
        rep = helpers.load(os.path.join(SRC, "report.py"), "b20_report_listener", extra_path=SRC)
        lines = rep.listeners_left(d)
        self.assertEqual(lines, ["The syslog listener of the 4.x ossec.conf (a <remote> receiving syslog on port 514/udp) was not "
                                 "migrated. Wazuh 5.0.4 has no syslog listener. To keep receiving those logs, send them to a syslog "
                                 "server (rsyslog, for example) that writes them to a file, and read that file with a Wazuh agent; point the devices that "
                                 "sent syslog to Wazuh 4.x (port 514/udp) at that syslog server."])
        self.assertEqual(rep.settings_left(d, []), [])       # said once, not again as "the remote settings"


SECOND_BLOCK = "<ossec_config>\n  <global>\n    <agents_disconnection_time>%s</agents_disconnection_time>\n  </global>\n</ossec_config>\n"


def report_applied(t, report_md, decisions):
    """migrate.sh's report_applied alone, on a converter report.md: the settings report a person reads."""
    text = open(os.path.join(SRC, "migrate.sh")).read()
    fn = text[text.index("report_applied() {"):text.index("\nim_settings() {")]
    out = os.path.join(t, "copy.md")
    dec = os.path.join(t, "decisions-applied.json")
    with open(dec, "w") as f:
        json.dump(decisions, f)
    p = subprocess.run(["bash", "-c", fn + "\nreport_applied \"$1\" \"$2\"", "x", report_md, out], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, env=dict(os.environ, BUNDLE_DIR=t, MIGRATION_DECISIONS=dec))
    if not os.path.exists(out):
        raise AssertionError(p.stdout.decode())
    with open(out) as f:
        return f.read()


class ASettingInTwoBlocksIsCarriedAsWazuh4xUsesIt(unittest.TestCase):
    """QA (E32): agents_disconnection_time 15m in the first <ossec_config> block and 20m in a second one; Wazuh 4.x used
    20m. The import decided "omit" ("set more than once"), Wazuh 5.0.4 ran with its own 15m, nothing was in the To do list,
    and the settings report said "Wazuh 5.0.4 has no such setting". Now the last value is carried, under the usual Wazuh
    5.0.4 rules, and every word about it is true."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="b21-twoblocks-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.v4 = os.path.join(self.t, "v4")
        shutil.copytree(os.path.join(FX, "e1x-aio"), self.v4)
        os.unlink(os.path.join(self.v4, "decisions.json"))
        self.dec = os.path.join(self.t, "decisions.json")
        SS_6.REFUSED[:] = []
        SS_6.DECIDED[:] = []

    def second_block(self, value):
        with open(os.path.join(self.v4, "ossec.conf"), "a") as f:
            f.write(SECOND_BLOCK % value)

    def convert(self):
        rc, out = quiet(SS_6.main, ["plan", "--v4", self.v4, "--stock", STOCK, "--base", BASE, "--decisions", self.dec,
                                    "--work", os.path.join(self.t, "work")])
        self.assertEqual(rc, 3, out)
        d = json.load(open(self.dec))
        self.assertEqual([k for k, e in d["settings"].items() if e.get("action") is None], [DAY_WAIT], out)
        d["settings"][DAY_WAIT].update(action="replace", value=10, reason="r")
        json.dump(d, open(self.dec, "w"))
        cand = os.path.join(self.t, "cand")
        rc, out2 = quiet(SS_6.main, ["convert", "--v4", self.v4, "--stock", STOCK, "--base", BASE, "--decisions", self.dec, "--out", cand])
        self.assertEqual(rc, 0, out2)
        return cand, out + out2

    def test_the_last_value_is_carried_and_nothing_is_decided_about_it(self):
        self.second_block("25m")
        cand, out = self.convert()
        conf = open(os.path.join(cand, "wazuh-manager.conf")).read()
        self.assertEqual(re.findall(r"<agents_disconnection_time>([^<]*)<", conf), ["25m"])
        self.assertNotIn("set more than once", out)
        rows = [l for l in open(os.path.join(cand, "report.md")).read().splitlines() if "agents_disconnection_time" in l]
        self.assertEqual(len(rows), 2, rows)
        self.assertIn("| dropped_without_replacement |", rows[0])
        self.assertIn("Set again in a later <global> section", rows[0])
        self.assertIn("| carried_as_is |", rows[1])
        self.assertIn("this is the last value, the one Wazuh 4.x uses", rows[1])

    def test_a_last_value_under_the_5x_minimum_is_raised_as_any_other(self):
        self.second_block("20s")
        cand, out = self.convert()
        conf = open(os.path.join(cand, "wazuh-manager.conf")).read()
        self.assertEqual(re.findall(r"<agents_disconnection_time>([^<]*)<", conf), ["15m"])
        self.assertIn("agents_disconnection_time 20s raised to 15m", out)
        rows = [l for l in open(os.path.join(cand, "report.md")).read().splitlines() if "agents_disconnection_time" in l]
        self.assertEqual([("raised_to_default" in r, "Set again in a later" in r) for r in rows], [(False, True), (True, False)], rows)

    def test_the_settings_report_says_the_last_value_and_never_no_such_setting(self):
        self.second_block("25m")
        cand, _ = self.convert()
        text = report_applied(self.t, os.path.join(cand, "report.md"), json.load(open(self.dec)))
        rows = [l for l in text.splitlines() if "agents_disconnection_time" in l]
        self.assertEqual(rows, ["| ossec.conf: global > agents_disconnection_time | carried as it was (the value of the last "
                                "<global> section, the one Wazuh 4.x used) | nothing |"])
        self.assertNotIn("has no such setting", "\n".join(rows))

    def test_a_duplicate_inside_one_section_is_said_truly_and_in_the_to_do(self):
        """Set twice inside one section, it is still not carried: the row says why and the To do list names it."""
        ids = ["ossec.conf:/ossec_config[1]/remote[1]/queue_size[%d]" % n for n in (1, 2)]
        md = os.path.join(self.t, "report.md")
        with open(md, "w") as f:
            f.write("# Migration report\n\nStatus: candidate.\n\nAll input values are masked.\n\n"
                    "| Option id | Classification | Guide section | Action left to user |\n|---|---|---|---|\n"
                    + "".join("| %s | needs_decision | g | Duplicate child; reconcile a working copy before rerunning. Decision applied: "
                              "omit; verify in the 5.0 lab. |\n" % i for i in ids))
        d = {"settings": {"ossec.conf:/ossec_config/remote/queue_size": {
            "action": "omit", "reason": "the only possible answer", "decided_by": "tool", "covers": ids,
            "question": {"option": "/ossec_config/remote/queue_size", "file": "ossec.conf", "rule": "xml.duplicate"}}}}
        text = report_applied(self.t, md, d)
        rows = [l for l in text.splitlines() if "queue_size" in l]
        self.assertEqual(len(rows), 1, rows)
        self.assertNotIn("has no such setting", rows[0])
        self.assertIn("set more than once in one section, which Wazuh 5.0.4 does not accept, so Wazuh 5.0.4 keeps its own value", rows[0])
        rep = helpers.load(os.path.join(SRC, "report.py"), "b21_report_dup", extra_path=SRC)
        self.assertEqual(rep.settings_left(d, []), [
            "The setting remote/queue_size is set more than once in one section of ossec.conf, which Wazuh 5.0.4 does not "
            "accept: it was not migrated, and Wazuh 5.0.4 uses its own value. Set it again in Wazuh 5.0.4 if you need it."])

    def test_the_guide_says_the_last_value_is_carried(self):
        page = open(os.path.join(DOCS, "guide", "migration", "import.md")).read()
        self.assertNotIn("is one setting, as Wazuh 4.x reads it", page)
        self.assertIn("A setting written in two `<ossec_config>` blocks is carried as Wazuh 4.x uses it: the value of the last block", page)


BAD_XML = "<agent_config>\n  <localfile>\n    <location>/var/log/broken.log\n  </localfile>\n</agent_config>\n"


class OneBrokenGroupFileNeverHoldsTheAgentsBack(unittest.TestCase):
    """QA: one group whose agent.conf is not well-formed XML (edited by hand; 4.x keeps and serves it) asked a question
    that every answer failed ("Unused decision ids", 30 rounds) and no agent was registered. Omit is now the only answer
    and closes it: the group is carried and its agents assigned without that file, the other groups as usual, and the To
    do list names the group and what to fix."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="b20-badxml-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.v4 = os.path.join(self.t, "v4")
        shutil.copytree(os.path.join(FX, "e1x-aio"), self.v4)
        os.unlink(os.path.join(self.v4, "decisions.json"))
        self.groups = os.path.join(self.t, "groups4")
        shutil.copytree(os.path.join(FX, "groups"), self.groups)
        os.makedirs(os.path.join(self.groups, "bad-xml"))
        with open(os.path.join(self.groups, "bad-xml", "agent.conf"), "w") as f:
            f.write(BAD_XML)
        self.dec = os.path.join(self.t, "decisions.json")
        SS_6.REFUSED[:] = []
        SS_6.DECIDED[:] = []

    def plan(self):
        return quiet(SS_6.main, ["plan", "--v4", self.v4, "--stock", STOCK, "--base", BASE, "--decisions", self.dec,
                                 "--work", os.path.join(self.t, "work"), "--groups", self.groups])

    def test_the_group_question_is_closed_by_the_tool_and_the_plan_ends(self):
        rc, out = self.plan()
        self.assertEqual(rc, 3, out)
        with open(self.dec) as f:
            d = json.load(f)
        for phase in ("groups-pre-upgrade", "groups-post-upgrade"):
            e = d[phase]["bad-xml"]["agent.conf:/$syntax"]
            self.assertEqual((e["action"], e["decided_by"]), ("omit", "tool"))
        self.assertEqual(out.count("decided by the tool: group bad-xml, agent.conf is not well-formed XML (line 4): the group is "
                                   "carried and its agents assigned, without that file"), 1, out)
        d["settings"][DAY_WAIT].update(action="replace", value=10, reason="r")
        with open(self.dec, "w") as f:
            json.dump(d, f)
        rc, out = self.plan()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("REFUSED", out)

    def test_the_group_pass_carries_the_other_groups_and_leaves_that_file_out(self):
        self.plan()
        shared = os.path.join(self.t, "shared")
        os.makedirs(shared)
        rc, out = quiet(SS_6.main, ["groups", "--phase", "pre-upgrade", "--groups", self.groups, "--decisions", self.dec,
                                    "--work", os.path.join(self.t, "gw"), "--shared", shared, "--dry-run"])
        self.assertEqual(rc, 0, out)
        res = json.loads(out.strip().splitlines()[-1])
        self.assertEqual({a["group"]: a["actions"] for a in res["applied"]}["bad-xml"], [])
        self.assertIn(["upload", "agent.conf"], {a["group"]: a["actions"] for a in res["applied"]}["acme-web"])

    def test_the_cleaner_takes_omit_and_refuses_keep(self):
        conf = os.path.join(self.groups, "bad-xml", "agent.conf")
        for action, want in (("omit", 0), ("keep", 1)):
            dec = os.path.join(self.t, action + ".json")
            with open(dec, "w") as f:
                json.dump({"agent.conf:/$syntax": {"action": action, "reason": "r"}}, f)
            p = subprocess.run(["python3", os.path.join(SRC, "converter", "clean_agent_conf.py"), conf, "--phase", "pre-upgrade",
                                "--out", os.path.join(self.t, "o-" + action), "--decisions", dec], capture_output=True, text=True)
            self.assertEqual(p.returncode, want, p.stdout + p.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.t, "o-omit", "agent.conf")))

    def test_the_to_do_names_the_group_and_what_to_fix(self):
        self.plan()
        with open(self.dec) as f:
            d = json.load(f)
        rep = helpers.load(os.path.join(SRC, "report.py"), "b20_report_groups", extra_path=SRC)
        self.assertEqual(rep.group_files_left(d, "/root/wazuh-migrate/import"), [
            "The agent group bad-xml was carried without its agent.conf, which is not well-formed XML (line 4): its agents get the "
            "Wazuh 5.0.4 default group settings. Correct the file (a copy: /root/wazuh-migrate/import/groups4/bad-xml/agent.conf) "
            "and set it on the group in Wazuh 5.0.4 if you need what it set."])


def textwrap_fake():
    """A converter that asks about one option set in two <remote> blocks and refuses any answer for it, as the earlier
    converter did ("Unused decision ids")."""
    return (
        "import json, os, sys\n"
        "a = sys.argv[1:]\n"
        "out = a[a.index('--out') + 1]\n"
        "dec = json.load(open(a[a.index('--decisions') + 1])) if '--decisions' in a else {}\n"
        "if dec:\n"
        "    print('Conversion refused: Unused decision ids: check the input fingerprint and option paths.'); sys.exit(1)\n"
        "os.makedirs(out)\n"
        "ids = ['ossec.conf:/ossec_config[1]/remote[%d]/port[1]' % n for n in (1, 2)]\n"
        "rows = [dict(id=i, source='ossec.conf', option=i.split(':', 1)[1], rule='xml.duplicate', action='Duplicate', "
        "classification='needs_decision', resolved=False) for i in ids]\n"
        "json.dump({'options': rows}, open(os.path.join(out, 'report.json'), 'w'))\n"
        "json.dump({i: {'action': None, 'reason': ''} for i in ids}, open(os.path.join(out, 'decisions.required.json'), 'w'))\n"
        "sys.exit(2)\n")


class TheConvertersOwnTests(unittest.TestCase):
    def test_the_converters_own_tests_pass(self):
        p = subprocess.run(["python3", "-m", "unittest", "discover", "-s", "tests", "-t", "."], cwd=os.path.join(SRC, "converter"),
                           env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out = p.stdout.decode()
        self.assertEqual(p.returncode, 0, out[-2000:])
        self.assertIn("Ran 241 tests", out)


class PlanAndDecisions(_Tmp):
    def test_open_questions_become_entries_and_stop_the_run(self):
        rc, out = self.plan()
        self.assertEqual(rc, 3, out)
        d = json.load(open(self.dec))
        # C4's 5 exercise questions; the four options of the removed syslog_output section are one question
        sec = "ossec.conf:/ossec_config[3]/syslog_output[1]"
        self.assertEqual(sorted(d["settings"]), sorted([i for i in self.answers if not i.startswith(sec + "/")] + [sec]))
        self.assertEqual(sorted(d["settings"][sec]["covers"]), sorted(i for i in self.answers if i.startswith(sec + "/")))
        # The removed section has one possible answer, applied by the tool; every other entry is open
        self.assertEqual((d["settings"][sec]["action"], d["settings"][sec]["decided_by"]), ("omit", "tool"))
        self.assertTrue(all(e["action"] is None for k, e in d["settings"].items() if k != sec))
        self.assertIn("DECISIONS NEEDED", out)

    def test_answers_are_kept_and_the_plan_passes(self):
        self.plan()
        d = json.load(open(self.dec))
        d["settings"].update(self.answers)
        json.dump(d, open(self.dec, "w"))
        rc, out = self.plan()
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.load(open(self.dec))["settings"]["local_internal_options.conf:/line[21]/monitord.day_wait"]["action"], "replace")

    def test_an_answer_this_run_does_not_need_is_not_passed_to_the_converter(self):
        """The converter refuses unused decision ids; the flow keeps answers for questions another base raised."""
        d = {"settings": dict(self.answers, **{"ossec.conf:/ossec_config[9]/cluster[1]/key[1]": {"action": "omit", "reason": "x"}})}
        json.dump(d, open(self.dec, "w"))
        rc, out = self.plan()
        self.assertEqual(rc, 0, out)
        # without the filtering: the converter alone refuses the same file
        os.makedirs(os.path.join(self.t, "raw"))
        json.dump(d["settings"], open(os.path.join(self.t, "raw", "d.json"), "w"))
        rc2, txt = SS_7._run(SS_7.manager_args(self.v4, STOCK, BASE) + ["--decisions", os.path.join(self.t, "raw", "d.json"), "--out", os.path.join(self.t, "raw", "o")])
        self.assertEqual(rc2, 1)
        self.assertIn("Unused decision ids", txt)

    def test_convert_refuses_while_open_and_writes_the_merged_files_when_answered(self):
        out = os.path.join(self.t, "cand")
        rc, txt = quiet(SS_7.main, ["convert", "--v4", self.v4, "--stock", STOCK, "--base", BASE, "--decisions", self.dec, "--out", out])
        self.assertEqual(rc, 3)
        self.assertFalse(os.path.exists(out))
        d = json.load(open(self.dec))
        d["settings"].update(self.answers)
        json.dump(d, open(self.dec, "w"))
        rc, txt = quiet(SS_7.main, ["convert", "--v4", self.v4, "--stock", STOCK, "--base", BASE, "--decisions", self.dec, "--out", out])
        self.assertEqual(rc, 0, txt)
        self.assertIn("wazuh_modules.manager_task_log_day_wait=10", open(os.path.join(out, "wazuh-manager-internal-options.conf")).read())
        key = lambda p: re.search(r"<key>([^<]*)</key>", open(p).read()).group(1)     # The installed key stays
        self.assertEqual(key(os.path.join(out, "wazuh-manager.conf")), key(os.path.join(BASE, "wazuh-manager.conf")))


class StageCheckRestore(_Tmp):
    def _installed(self):
        inst = os.path.join(self.t, "installed")
        os.makedirs(inst)
        targets = {}
        for name in ("wazuh-manager.conf", "wazuh-manager-internal-options.conf", "api.yaml"):
            shutil.copy(os.path.join(BASE, name), os.path.join(inst, name))
            os.chmod(os.path.join(inst, name), 0o640)
            targets[name] = os.path.join(inst, name)
        cand = os.path.join(self.t, "cand")
        os.makedirs(cand)
        for name in targets:
            open(os.path.join(cand, name), "w").write("converted " + name + "\n")
        return inst, cand, targets

    def apply(self, cand, targets, check="true", validate=None):
        argv = ["apply", "--candidate", cand, "--saved", os.path.join(self.t, "saved"), "--targets", json.dumps(targets), "--check-cmd", check]
        if validate:
            argv += ["--validate-cmd", validate]
        return quiet(SS_7.main, argv)

    def test_a_failed_check_puts_the_saved_files_back_rule_22(self):
        inst, cand, targets = self._installed()
        rc, out = self.apply(cand, targets, check="false")
        self.assertEqual(rc, 1)
        self.assertIn("CHECK FAILED", out)
        for name, p in targets.items():
            self.assertTrue(filecmp.cmp(p, os.path.join(BASE, name), shallow=False), name)
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o640)

    def test_a_passing_check_leaves_the_converted_files_with_the_installed_mode(self):
        inst, cand, targets = self._installed()
        rc, out = self.apply(cand, targets)
        self.assertEqual(rc, 0, out)
        for name, p in targets.items():
            self.assertEqual(open(p).read(), "converted " + name + "\n")
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o640)

    def test_the_first_saved_copy_is_kept_on_a_rerun(self):
        inst, cand, targets = self._installed()
        self.apply(cand, targets)                 # staged; a kill before the restart, then the rerun
        rc, out = self.apply(cand, targets, check="false")
        self.assertIn("already saved", out)
        self.assertTrue(filecmp.cmp(targets["api.yaml"], os.path.join(BASE, "api.yaml"), shallow=False))

    def test_a_candidate_that_does_not_validate_is_never_staged(self):
        inst, cand, targets = self._installed()
        rc, out = self.apply(cand, targets, validate="false")
        self.assertEqual(rc, 1)
        self.assertTrue(filecmp.cmp(targets["wazuh-manager.conf"], os.path.join(BASE, "wazuh-manager.conf"), shallow=False))


class GroupPasses(_Tmp):
    def run_groups(self, phase, versions=None, dry=False):
        shared = os.path.join(self.t, "shared")
        for g in os.listdir(self.groups):
            os.makedirs(os.path.join(shared, g), exist_ok=True)
        argv = ["groups", "--phase", phase, "--groups", self.groups, "--decisions", self.dec, "--work", os.path.join(self.t, "w-" + phase),
                "--shared", shared] + (["--versions", json.dumps(versions)] if versions else []) + (["--dry-run"] if dry else [])
        uploads = []
        with mock.patch.object(SS_7, "upload_group_conf", lambda g, data: uploads.append((g, data)) or (200, {"error": 0})):
            rc, out = quiet(SS_7.main, argv)
        return rc, out, uploads, shared

    def test_pre_upgrade_removes_what_4x_refuses_and_carries_named_files(self):
        rc, out, uploads, shared = self.run_groups("pre-upgrade")
        self.assertEqual(rc, 0, out)
        up = dict(uploads)
        self.assertNotIn(b"prefilter_cmd", up["c4-audit"])                 # a 4.x agent refuses its whole configuration with it
        self.assertIn(b"system_audit", up["c4-audit"])                     # kept for 4.x agents until they upgrade
        self.assertNotIn("default", up)                                    # default's agent.conf is the identity import's
        self.assertTrue(os.path.exists(os.path.join(shared, "c4-audit", "c4_audit_rcl.txt")))
        self.assertTrue(os.path.exists(os.path.join(shared, "default", "rootkit_files.txt")))

    def test_post_upgrade_only_for_groups_whose_agents_all_run_5x(self):
        _, _, _, shared = self.run_groups("pre-upgrade")
        versions = {"acme-web": {"002": "Wazuh v4.14.10"}, "c4-audit": {"001": "Wazuh v5.0.4", "002": "Wazuh v5.0.4"},
                    "default": {"001": "Wazuh v5.0.4"}}
        rc, out, uploads, shared = self.run_groups("post-upgrade", versions)
        self.assertEqual(rc, 0, out)
        up = dict(uploads)
        self.assertNotIn("acme-web", up)
        self.assertIn("agents below 5.0: ['002']", out)
        self.assertNotIn(b"system_audit", up["c4-audit"])
        self.assertFalse(os.path.exists(os.path.join(shared, "default", "rootkit_files.txt")))   # listed for deletion

    def test_major_version(self):
        self.assertEqual([SS_7.major(v) for v in ("Wazuh v5.0.4", "v4.14.10", None, "")], [5, 4, None, None])


class StockReferencePacks(unittest.TestCase):
    """Each 4.14.x release's stock reference is one file (converter/refpack.py) that the export unpacks: every file in
    it has its size and sha256, and unpacked it is the folder of the same name the tool shipped before, byte for byte
    (the 5.0 base, the converter's golden outputs and the test fixtures are packed the same way)."""
    RP = helpers.load(os.path.join(helpers.SRC, "converter", "refpack.py"), "refpack_packs")
    CONV = os.path.join(helpers.SRC, "converter")

    def test_every_release_has_its_pack(self):
        releases = json.load(open(os.path.join(helpers.SRC, "manifest", "builds.json")))["source_4x_tested"]
        self.assertEqual(len(releases), 12)
        for v in releases:
            files = self.RP.read(os.path.join(self.CONV, "refs", "stock-%s-ubuntu24.txt" % v))
            self.assertEqual(sorted(files), ["api.yaml", "cluster.json", "default-agent.conf", "default-group-files.txt",
                                             "internal_options.conf", "local_internal_options.conf", "ossec.conf"], v)
        self.assertEqual(len(self.RP.read(os.path.join(self.CONV, "refs", "base-5.0.0-aio.txt"))), 6)
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        p = os.path.join(t, "cut.txt")
        open(p, "wb").write(open(os.path.join(self.CONV, "refs", "stock-4.14.0-ubuntu24.txt"), "rb").read()[:-100])
        with self.assertRaisesRegex(ValueError, "cut short|sha256"):
            self.RP.read(p)



if __name__ == "__main__":
    unittest.main()


class TheDisconnectionTimeFitsWazuh500Agents(_Lab):
    """The wazuh-ansible 4.x role writes <agents_disconnection_time>20s; carried "as it was", the upgraded Wazuh 5.0.4
    agents (one keep-alive written about once a minute) showed as disconnected most of the time. A window under 3
    minutes is set to the Wazuh 5.0.4 default (15m), and the settings report and the report say so; a longer one is
    carried as it was."""

    def run_with(self, value):
        conf = os.path.join(self.lab.v4root, "var", "ossec", "etc", "ossec.conf")
        t = open(conf).read()
        open(conf, "w").write(re.sub(r"<agents_disconnection_time>[^<]*</agents_disconnection_time>",
                                     "<agents_disconnection_time>%s</agents_disconnection_time>" % value, t))
        f, _ = self.export()
        self.import_(f)
        home = os.path.join(self.lab.home(self.lab.v5root), "import")
        now = open(os.path.join(self.lab.v5root, "etc", "wazuh-manager", "wazuh-manager.conf")).read()
        rows = [l for l in open(os.path.join(home, "reports", "settings-report.md")).read().splitlines() if "agents_disconnection_time" in l]
        return re.search(r"<agents_disconnection_time>([^<]*)</agents_disconnection_time>", now).group(1), rows, open(os.path.join(home, "report.md")).read()

    def test_twenty_seconds_becomes_the_wazuh_500_default(self):
        value, rows, report = self.run_with("20s")
        self.assertEqual(value, "15m")
        self.assertEqual(len(rows), 1, rows)
        self.assertIn("set to the Wazuh 5.0.4 default: the Wazuh 4.x value is too short for Wazuh 5.0.4 agents, which keep alive "
                      "about once a minute, and would show them disconnected (15m instead of 20s) | nothing |", rows[0])
        self.assertIn("agents_disconnection_time 20s is set to 15m, the Wazuh 5.0.4 default: Wazuh 5.0.4 agents keep alive about "
                      "once a minute, so a time under 3 minutes shows connected agents as disconnected", re.sub(r"\s+", " ", report))

    def test_a_long_enough_time_is_carried_as_it_was(self):
        for v in ("3m", "20m"):
            value, rows, report = self.run_with(v)
            self.assertEqual(value, v)
            self.assertIn("carried as it was", rows[0])
            self.assertNotIn("agents_disconnection_time", report)


class EnrollmentKeepsTheWazuh500Rule(_Lab):
    """A 4.x install enrolls without a password by default (<use_password>no</use_password>). The settings step put it
    over Wazuh 5.0.4's "yes" before the agents were written, so any agent could enroll without a password and take an ID
    the import needs (the image's own agent did). Wazuh 5.0.4 keeps its rule: the settings report says so, and the To do
    list says what it means and how a new agent enrolls. A 4.x install with a password keeps it, as before."""

    def run_with(self, use_password):
        conf = os.path.join(self.lab.v4root, "var", "ossec", "etc", "ossec.conf")
        t = open(conf).read()
        open(conf, "w").write(re.sub(r"<use_password>[^<]*</use_password>", "<use_password>%s</use_password>" % use_password, t))
        f, _ = self.export()
        rc, out = self.import_(f)
        home = os.path.join(self.lab.home(self.lab.v5root), "import")
        now = open(os.path.join(self.lab.v5root, "etc", "wazuh-manager", "wazuh-manager.conf")).read()
        rows = [l for l in open(os.path.join(home, "reports", "settings-report.md")).read().splitlines() if "use_password" in l]
        return re.search(r"<auth>.*?<use_password>([^<]*)</use_password>", now, re.S).group(1), rows, \
            re.sub(r"\s+", " ", open(os.path.join(home, "report.md")).read()), out

    def test_without_a_password_on_4x_wazuh_500_keeps_asking_for_one(self):
        value, rows, report, out = self.run_with("no")
        self.assertEqual(value, "yes")
        self.assertEqual(len(rows), 1, rows)
        self.assertIn("kept the Wazuh 5.0.4 rule: an agent needs a password or a token to enroll", rows[0])
        line = ("Wazuh 4.x let new agents enroll without a password; Wazuh 5.0.4 keeps asking for one. Your agents already "
                "registered are not affected. A new agent enrolls with the password in /etc/wazuh-manager/authd.pass, or with "
                "a one-time token: sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address <the "
                "manager's address your agents use> --max-uses 1")
        self.assertIn(line, report)
        self.assertEqual(report.count(line), 1)

    def test_a_rerun_after_a_stop_keeps_the_line(self):
        """A run that stopped after the settings (here at the agents) deletes the file's decrypted copy at its end, the
        settings folder with it; the run that goes on skips the settings step, and its To do list lost the line."""
        conf = os.path.join(self.lab.v4root, "var", "ossec", "etc", "ossec.conf")
        t = open(conf).read()
        open(conf, "w").write(re.sub(r"<use_password>[^<]*</use_password>", "<use_password>no</use_password>", t))
        f, _ = self.export()
        rc, out = self.import_(f, ok=False, FAKE_IDENTITY_FAIL="1")
        self.assertEqual(rc, 4, out)
        self.assertFalse(os.path.isdir(os.path.join(self.lab.home(self.lab.v5root), "import", "file", "settings")))
        rc, out = self.import_(f)
        report = re.sub(r"\s+", " ", open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read())
        for text in (re.sub(r"\s+", " ", out), report):
            self.assertIn("Wazuh 4.x let new agents enroll without a password; Wazuh 5.0.4 keeps asking for one.", text)

    def test_with_a_password_on_4x_nothing_changes(self):
        value, rows, report, out = self.run_with("yes")
        self.assertEqual(value, "yes")
        self.assertNotIn("kept the Wazuh 5.0.4 rule", "\n".join(rows))
        self.assertNotIn("let new agents enroll without a password", report)


REGISTRY_CONF = ('<agent_config os="Windows">\n  <syscheck>\n'
                 '    <windows_registry arch="both" tags="mig">HKEY_LOCAL_MACHINE\\Software\\MigTest</windows_registry>\n'
                 '    <registry_ignore arch="64bit">HKEY_LOCAL_MACHINE\\Security\\Policy\\Secrets</registry_ignore>\n'
                 '    <registry_ignore type="sregex">\\Enum$</registry_ignore>\n'
                 '    <frequency>3600</frequency>\n  </syscheck>\n</agent_config>\n')


class RegistryMonitoringNeverLoopsTheQuestions(unittest.TestCase):
    """Experience Quality: a group agent.conf with <windows_registry arch="both"> asked two questions after the agent
    upgrade; the recommended answer for the attribute (leave it out) was refused by the cleaner, the question came back
    with the same recommended answer, 30 times, and --upgrade-agents stopped (exit 3). Wazuh 5.0.4 agents read
    windows_registry with arch, and registry_ignore with arch and type: carried, nothing asked. An attribute the tool does
    not know can only be kept, so that is its one answer, taken by the tool; and an answer the cleaner refused is never
    recommended again."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="b22-registry-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.groups = os.path.join(self.t, "groups4")
        os.makedirs(os.path.join(self.groups, "windows"))
        self.conf = os.path.join(self.groups, "windows", "agent.conf")
        with open(self.conf, "w") as f:
            f.write(REGISTRY_CONF)
        self.dec = os.path.join(self.t, "decisions.json")
        self.shared = os.path.join(self.t, "shared")
        os.makedirs(self.shared)
        SS_6.REFUSED[:] = []
        SS_6.DECIDED[:] = []

    def groups_pass(self):
        return quiet(SS_6.main, ["groups", "--phase", "post-upgrade", "--groups", self.groups, "--decisions", self.dec,
                                 "--work", os.path.join(self.t, "gw"), "--shared", self.shared, "--dry-run"])

    def test_registry_monitoring_is_carried_without_a_question(self):
        rc, out = self.groups_pass()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("DECISIONS NEEDED", out)
        res = json.loads(out.strip().splitlines()[-1])
        self.assertEqual(res["applied"][0]["actions"], [["upload", "agent.conf"]])
        cleaned = open(glob_one(os.path.join(self.t, "gw", "post-upgrade-windows-*", "agent.conf"))).read()
        self.assertIn('<windows_registry arch="both" tags="mig">HKEY_LOCAL_MACHINE\\Software\\MigTest</windows_registry>', cleaned)
        self.assertIn('<registry_ignore arch="64bit">', cleaned)
        self.assertIn('<registry_ignore type="sregex">', cleaned)

    def test_an_attribute_the_tool_does_not_know_is_kept_by_the_tool_in_one_pass(self):
        with open(self.conf, "w") as f:
            f.write(REGISTRY_CONF.replace('arch="both" tags="mig"', 'arch="both" future_attr="x"'))
        rc, out = self.groups_pass()
        self.assertEqual(rc, 0, out)
        d = json.load(open(self.dec))
        e = d["groups-post-upgrade"]["windows"]["agent.conf:/agent_config[1]/syscheck[1]/windows_registry[1]/@future_attr"]
        self.assertEqual((e["action"], e["decided_by"]), ("keep", "tool"))
        self.assertEqual(list(e["question"]["answers"]), ["keep"])
        self.assertIn("decided by the tool: group windows, syscheck/windows_registry/@future_attr in agent.conf: an attribute the "
                      "tool does not know for Wazuh 5.0.4 agents; it is kept as it is", out)
        self.assertNotIn("REFUSED", out)

    def test_a_group_question_never_offers_a_value_the_cleaner_refuses(self):
        q = SS_6.question("groups-post-upgrade", {"option": "/agent_config[1]/future[1]", "source": "agent.conf",
                                                  "rule": "agent.unknown", "action": "Unspecified option"})
        self.assertEqual(sorted(q["answers"]), ["keep", "omit"])

    def test_a_refused_answer_is_never_recommended_again(self):
        ask = ask_module()
        e = {"action": None, "question": {"option": "/agent_config[1]/syscheck[1]/x[1]/@a", "file": "agent.conf",
                                          "answers": {"keep": "k", "omit": "o"}, "asks": "?"},
             "refused": {"answer": {"action": "omit"}, "why": "the converter refused this answer"}}
        q = ask.settings_q(e, "agent.conf:/agent_config[1]/syscheck[1]/x[1]/@a", "windows", "")
        labels = [c["label"] for c in q.choices]
        self.assertFalse(any(l.startswith("leave it out") for l in labels), labels)
        self.assertIsNone(ask.decidable(q))        # asked at the terminal (or left open without one), never looped
        e["refused"] = None
        q = ask.settings_q(e, "agent.conf:/agent_config[1]/syscheck[1]/x[1]/@a", "windows", "")
        self.assertTrue(ask.decidable(q)["label"].startswith("leave it out"))     # guard: the usual default otherwise

    def test_the_rounds_end_with_the_tools_answers(self):
        """The whole loop as --upgrade-agents runs it: the group pass, then the tool's recommended answers, then the pass
        again: done in at most two rounds, never the 30 of the report."""
        with open(self.conf, "w") as f:
            f.write(REGISTRY_CONF.replace("<frequency>", "<future_option>1</future_option>\n    <frequency>"))
        ask = ask_module()
        for n in range(3):
            rc, out = self.groups_pass()
            if rc == 0:
                break
            self.assertEqual(rc, 3, out)
            r = ask.run("import --upgrade-agents", [self.dec], out=io.StringIO(), auto=True, can_ask=False)
            self.assertEqual(r, 0)
        self.assertEqual(rc, 0, out)
        self.assertLessEqual(n, 1)


QA_FIM_GROUPS = {
    "pci_scope": '<agent_config>\n  <syscheck>\n    <directories check_all="yes" report_changes="yes">/etc/pci</directories>\n'
                 '  </syscheck>\n</agent_config>\n',
    "fim-attrs": '<agent_config>\n  <syscheck>\n    <frequency>3600</frequency>\n'
                 '    <directories check_all="yes" report_changes="yes">/etc/pci</directories>\n'
                 '    <directories check_all="yes" whodata="yes" recursion_level="3" tags="pci-cde">/opt/cardholder</directories>\n'
                 '    <ignore type="sregex">.log$|.swp$</ignore>\n  </syscheck>\n</agent_config>\n',
}


class CommonFimAttributesNeverLoopAndAreCarried(unittest.TestCase):
    """QA: a group agent.conf with report_changes, whodata, recursion_level or tags in <directories>, or <ignore
    type="sregex">, looped on the tool's own refused "omit" 30 times (exit 3). The attributes are kept by the tool in one
    pass, and the FIM ignore entry is carried (the default run used to leave it out): the group file is the 4.x one."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="b23-fim-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.groups = os.path.join(self.t, "groups4")
        for g, body in QA_FIM_GROUPS.items():
            os.makedirs(os.path.join(self.groups, g))
            with open(os.path.join(self.groups, g, "agent.conf"), "w") as f:
                f.write(body)
        self.dec = os.path.join(self.t, "decisions.json")
        self.shared = os.path.join(self.t, "shared")
        os.makedirs(self.shared)
        SS_6.REFUSED[:] = []
        SS_6.DECIDED[:] = []

    def groups_pass(self):
        return quiet(SS_6.main, ["groups", "--phase", "post-upgrade", "--groups", self.groups, "--decisions", self.dec,
                                 "--work", os.path.join(self.t, "gw"), "--shared", self.shared, "--dry-run"])

    def test_the_groups_are_carried_as_they_were_in_one_pass(self):
        ask = ask_module()
        for n in range(3):
            rc, out = self.groups_pass()
            self.assertNotIn("REFUSED", out)
            if rc == 0:
                break
            ask.run("import --upgrade-agents", [self.dec], out=io.StringIO(), auto=True, can_ask=False)
        self.assertEqual((rc, n), (0, 0), out)
        for g, body in QA_FIM_GROUPS.items():
            self.assertEqual(open(glob_one(os.path.join(self.t, "gw", "post-upgrade-%s-*" % g, "agent.conf"))).read(), body)
        # B24: the attributes are ones the Wazuh 5.0.4 agent reads: carried, no entry and no "does not know" line
        d = json.load(open(self.dec)).get("groups-post-upgrade") or {} if os.path.exists(self.dec) else {}
        self.assertEqual(d.get("fim-attrs") or {}, {})
        self.assertNotIn("does not know", out)

    def test_no_answer_the_tool_takes_is_one_the_cleaner_refuses(self):
        """every answer the tool writes for these groups is one the cleaner takes: nothing refused or reopened, and no
        question is left whose default leaves an option out"""
        rc, out = self.groups_pass()
        self.assertEqual(rc, 0, out)
        for ents in ((json.load(open(self.dec)).get("groups-post-upgrade") or {}) if os.path.exists(self.dec) else {}).values():
            for e in ents.values():
                self.assertEqual(list(e["question"]["answers"]), ["keep"])
                self.assertNotIn("refused", e)


# B24: a group agent.conf with every syscheck option and attribute the Wazuh 5.0.4 agent reads (wazuh/wazuh 5.0.4,
# src/config/src/syscheck-config.c), Linux and Windows, and one with an option it does not read
FIM_GROUPS = {
    "fim-linux": '<agent_config os="Linux">\n  <syscheck>\n    <disabled>no</disabled>\n    <frequency>43200</frequency>\n'
                 '    <scan_time>10pm</scan_time>\n    <scan_day>saturday</scan_day>\n'
                 '    <file_limit>\n      <enabled>yes</enabled>\n      <entries>100000</entries>\n    </file_limit>\n'
                 '    <directories check_all="yes" check_sum="yes" check_sha1sum="yes" check_md5sum="yes" check_sha256sum="yes" '
                 'check_size="yes" check_owner="yes" check_group="yes" check_perm="yes" check_mtime="yes" check_inode="yes" '
                 'check_device="yes" check_attrs="no" follow_symbolic_link="yes" realtime="yes" report_changes="yes" '
                 'restrict=".conf$" recursion_level="5" tags="pci" diff_size_limit="10MB">/etc</directories>\n'
                 '    <directories whodata="yes">/opt/cardholder</directories>\n'
                 '    <ignore>/etc/mtab</ignore>\n    <ignore type="sregex">.log$|.swp$</ignore>\n'
                 '    <nodiff>/etc/ssl/private.key</nodiff>\n    <nodiff type="sregex">.key$</nodiff>\n'
                 '    <skip_nfs>yes</skip_nfs>\n    <skip_dev>yes</skip_dev>\n    <skip_sys>yes</skip_sys>\n    <skip_proc>yes</skip_proc>\n'
                 '    <process_priority>10</process_priority>\n    <max_eps>50</max_eps>\n'
                 '    <max_files_per_second>100</max_files_per_second>\n    <notify_first_scan>no</notify_first_scan>\n'
                 '    <restart_audit>no</restart_audit>\n'
                 '    <whodata>\n      <restart_audit>yes</restart_audit>\n      <audit_key>k1,k2</audit_key>\n'
                 '      <startup_healthcheck>yes</startup_healthcheck>\n      <provider>audit</provider>\n'
                 '      <queue_size>16384</queue_size>\n    </whodata>\n'
                 '    <synchronization>\n      <enabled>yes</enabled>\n      <interval>5m</interval>\n'
                 '      <integrity_interval>1h</integrity_interval>\n    </synchronization>\n'
                 '    <diff>\n      <disk_quota>\n        <enabled>yes</enabled>\n        <limit>1GB</limit>\n      </disk_quota>\n'
                 '      <file_size>\n        <enabled>yes</enabled>\n        <limit>50MB</limit>\n      </file_size>\n'
                 '      <nodiff>/etc/shadow</nodiff>\n      <nodiff type="sregex">.pem$</nodiff>\n    </diff>\n'
                 '  </syscheck>\n</agent_config>\n',
    "fim-windows": '<agent_config os="Windows">\n  <syscheck>\n    <windows_audit_interval>300</windows_audit_interval>\n'
                   '    <registry_limit>\n      <enabled>yes</enabled>\n      <entries>50000</entries>\n    </registry_limit>\n'
                   '    <diff>\n      <registry_nodiff arch="both">HKEY_LOCAL_MACHINE\\SOFTWARE\\MigTest\\Secret</registry_nodiff>\n'
                   '      <registry_nodiff type="sregex">secret$</registry_nodiff>\n    </diff>\n  </syscheck>\n</agent_config>\n',
}
FIM_UNREAD = ("fim-unread", '<agent_config>\n  <syscheck>\n    <frequency>3600</frequency>\n'
                            '    <future_fim_option>yes</future_fim_option>\n  </syscheck>\n</agent_config>\n')
FIM_UNREAD_TODO = ("Agent group fim-unread: syscheck/future_fim_option was left out of its agent.conf for Wazuh 5.0.4 agents. "
                   "Check it, and set it on the group in Wazuh 5.0.4 if your agents need it.")


class EveryFimOptionTheAgentReadsIsCarried(unittest.TestCase):
    """B24: in a group agent.conf, the syscheck options the Wazuh 5.0.4 agent reads but the tool did not know (nodiff,
    skip_nfs, scan_time, file_limit, diff, synchronization, whodata, restart_audit...) were questions whose default left
    them out, and the attributes it reads printed "does not know ... Check it". Every one is carried as it is, in one pass,
    nothing asked or said; an option it does not read is still left out, and the To do later names it."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="b24-fim-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.dec = os.path.join(self.t, "decisions.json")
        self.shared = os.path.join(self.t, "shared")
        os.makedirs(self.shared)
        SS_6.REFUSED[:] = []
        SS_6.DECIDED[:] = []

    def groups(self, items):
        d = os.path.join(self.t, "groups4")
        for g, body in items:
            os.makedirs(os.path.join(d, g))
            with open(os.path.join(d, g, "agent.conf"), "w") as f:
                f.write(body)
        return d

    def groups_pass(self, groups, phase):
        SS_6.DECIDED[:] = []
        return quiet(SS_6.main, ["groups", "--phase", phase, "--groups", groups, "--decisions", self.dec,
                                 "--work", os.path.join(self.t, "gw-" + phase), "--shared", self.shared, "--dry-run"])

    def test_the_groups_are_carried_as_they_were_in_one_pass(self):
        groups = self.groups(FIM_GROUPS.items())
        for phase in ("pre-upgrade", "post-upgrade"):
            rc, out = self.groups_pass(groups, phase)
            self.assertEqual(rc, 0, out)
            self.assertNotIn("does not know", out)
            self.assertNotIn("decided by the tool", out)
            for g, body in FIM_GROUPS.items():
                self.assertEqual(open(glob_one(os.path.join(self.t, "gw-" + phase, "%s-%s-*" % (phase, g), "agent.conf"))).read(), body)
        d = json.load(open(self.dec)) if os.path.exists(self.dec) else {}
        for sec in ("groups-pre-upgrade", "groups-post-upgrade"):
            self.assertEqual({g: e for g, e in (d.get(sec) or {}).items() if e}, {}, sec)

    def test_an_option_the_agent_does_not_read_is_left_out_and_named_in_the_to_do(self):
        groups = self.groups([FIM_UNREAD])
        rc, out = self.groups_pass(groups, "post-upgrade")
        self.assertEqual(rc, 3, out)
        ask_module().run("import --upgrade-agents", [self.dec], out=io.StringIO(), auto=True, can_ask=False)
        d = json.load(open(self.dec))
        (k, e), = d["groups-post-upgrade"]["fim-unread"].items()
        self.assertEqual((k.rsplit("/", 1)[-1], e["action"], e["decided_by"]), ("future_fim_option[1]", "omit", "tool-recommended"))
        rc, out = self.groups_pass(groups, "post-upgrade")
        self.assertEqual(rc, 0, out)
        got = open(sorted(glob.glob(os.path.join(self.t, "gw-post-upgrade", "post-upgrade-fim-unread-*", "agent.conf")),
                          key=os.path.getmtime)[-1]).read()
        self.assertNotIn("future_fim_option", got)
        self.assertIn("<frequency>3600</frequency>", got)
        rep = helpers.load(os.path.join(SRC, "report.py"), "b24_report_groups", extra_path=SRC)
        self.assertIn(FIM_UNREAD_TODO, rep.settings_left(d, []))
        self.assertIn(FIM_UNREAD_TODO, rep.settings_left(d))
        self.assertIn("A group setting the tool does not know for Wazuh 5.0.4 agents.** The settings they read are carried as "
                      "they are, file integrity monitoring (`<syscheck>`) included", guide("import"))


def glob_one(pattern):
    import glob
    found = sorted(glob.glob(pattern))
    assert len(found) == 1, (pattern, found)
    return found[0]


class PackageLogFilesAreStock(unittest.TestCase):
    """The stock reference is the Ubuntu (deb) package's ossec.conf; the rpm package (RHEL, Amazon Linux) writes a
    <localfile> for /var/log/audit/audit.log instead of /var/log/dpkg.log, so the settings report said that stock line
    was the person's ("if you used it, set it up again"). A <localfile> that only names a log file a 4.x Linux package
    sets counts as stock, as the agent 000 To do line already treats it."""

    def test_a_package_log_file_is_stock_and_the_persons_own_is_not(self):
        conv = os.path.join(SRC, "converter")
        MC = helpers.load(os.path.join(conv, "migration_common.py"), "b25_mc", extra_path=conv)
        C4 = helpers.load(os.path.join(conv, "c4_ext.py"), "b25_c4", extra_path=conv)
        empty = tempfile.mkdtemp(prefix="b25-stock-")
        self.addCleanup(shutil.rmtree, empty, True)
        st = C4.Stock(empty, MC.parse_xml, None)

        def block(x):
            return MC.parse_xml("<ossec_config>%s</ossec_config>" % x)[0].children[0]
        self.assertTrue(st.block_is_stock(block("<localfile><log_format>audit</log_format><location>/var/log/audit/audit.log"
                                                "</location></localfile>")))
        self.assertTrue(st.block_is_stock(block("<localfile><log_format>syslog</log_format><location>/var/log/dpkg.log"
                                                "</location></localfile>")))
        for own in ("<localfile><log_format>syslog</log_format><location>/var/log/acme/app.log</location></localfile>",
                    "<localfile><log_format>audit</log_format><location>/var/log/audit/audit.log</location>"
                    "<only-future-events>no</only-future-events></localfile>",
                    "<syscheck><log_format>audit</log_format><location>/var/log/audit/audit.log</location></syscheck>"):
            self.assertFalse(st.block_is_stock(block(own)), own)


class EachManagerModuleHasItsLine(unittest.TestCase):
    """aws-s3, docker-listener, osquery and command ran on the 4.x manager: the To-do said "the wodle settings were not
    migrated", not which source nor where it goes. Now one line per module switched on, saying that a Wazuh 5.0.4 agent
    runs it (a 5.0.4 manager runs none); the modules with another place (syscollector, SCA) and the ones off are not named."""

    CONF = ('<ossec_config><wodle name="aws-s3"><disabled>no</disabled><bucket type="cloudtrail"><name>b</name></bucket></wodle>'
            '<wodle name="osquery"><disabled>yes</disabled></wodle><wodle name="syscollector"><disabled>no</disabled></wodle>'
            '<!-- <wodle name="azure-logs"><disabled>no</disabled></wodle> -->'
            '<wodle name="command"><command>/bin/true</command></wodle></ossec_config>')

    def test_one_line_per_module_on(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "b26_report_modules", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="modules-")
        self.addCleanup(shutil.rmtree, d, True)
        def write(p, text):
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(text)
        write(os.path.join(d, "v4", "config", "ossec.conf"), self.CONF)
        write(os.path.join(d, "nodes", "worker-1", "v4", "config", "ossec.conf"),
              '<ossec_config><wodle name="gcp-pubsub"><enabled>yes</enabled></wodle><wodle name="aws-s3"></wodle></ossec_config>')
        lines = R.modules_todo(d)
        self.assertEqual([re.match(r"The (\S+) module", l).group(1) for l in lines], ["aws-s3", "command", "gcp-pubsub"])
        self.assertEqual(lines[0], "The aws-s3 module ran on your Wazuh 4.x manager and was not migrated: a Wazuh 5.0.4 manager "
                                   "runs no such module, so its events are not collected until a Wazuh 5.0.4 agent runs it (the "
                                   "same <wodle name=\"aws-s3\"> block in that agent's ossec.conf).")
        named = []
        R.settings_left({"settings": {"ossec.conf:/ossec_config[1]/wodle[1]": {"action": "omit", "question": {
            "option": "/ossec_config/wodle", "allowed": "omit only: Wazuh 5.0.4 has no such section"}}}}, named)
        self.assertNotIn("the wodle settings", named)


_CONV = os.path.join(SRC, "converter")
CAC_B29 = helpers.load(os.path.join(_CONV, "clean_agent_conf.py"), "b29_clean_agent_conf", extra_path=_CONV)
MC_B29 = sys.modules.get("migration_common") or helpers.load(os.path.join(_CONV, "migration_common.py"), "migration_common", extra_path=_CONV)
RP_B29 = helpers.load(os.path.join(SRC, "report.py"), "b29_report_settings", extra_path=SRC)
SS_B29 = helpers.load(os.path.join(SRC, "settings_stage.py"), "b29_settings_stage", extra_path=SRC)

WINDOWS_GROUP = b'''<agent_config os="Windows">
  <!-- set by the SOC -- do not change & keep -->
  <active-response>
    <disabled>yes</disabled>
  </active-response>
  <sca>
    <enabled>no</enabled>
    <scan_on_start>no</scan_on_start>
    <policies>
      <policy enabled="no">etc/shared/cis_win.yml</policy>
    </policies>
  </sca>
  <localfile>
    <location>Security</location>
    <log_format>eventchannel</log_format>
    <query>Event/System[EventID != 4624]</query>
  </localfile>
  <localfile>
    <location>System</location>
    <log_format>eventchannel</log_format>
    <query><QueryList><Query Id="0"><Select Path="System">*[System[(Level=1)]]</Select></Query></QueryList></query>
  </localfile>
  <localfile>
    <log_format>full_command</log_format>
    <command>netstat -an && echo done</command>
    <frequency>360</frequency>
    <alias>netstat</alias>
    <only-future-events max-size="5MB">yes</only-future-events>
  </localfile>
</agent_config>
'''


def clean_b29(data, phase="post-upgrade", decisions=None):
    CAC_B29.PHASE["value"] = phase
    CAC_B29.CARRY_FILES.clear()
    rep = CAC_B29.Report(decisions or {})
    return CAC_B29.clean(data, rep), rep


class TheAgentUpgradeKeepsWhatTheAgentsRead(unittest.TestCase):
    """--upgrade-agents rewrote the group files with the tool's recommended answers: SCA switched off came back on, an
    event query went (every event of the channel), a command log source lost its <command> (the API refused the group
    file on every run). The log collection, SCA and active-response options the Wazuh 5.0.4 agent reads are carried as
    they are, never asked."""

    def test_a_windows_group_is_carried_byte_for_byte(self):
        out, rep = clean_b29(WINDOWS_GROUP)
        self.assertEqual(out, WINDOWS_GROUP)
        asked = [(r["option"], r["classification"]) for r in rep.rows if r["classification"] in (MC_B29.DECIDE, MC_B29.UNKNOWN)]
        self.assertEqual(asked, [])

    def test_options_5x_does_not_read_are_still_removed(self):
        """guard"""
        g = WINDOWS_GROUP.replace(b"<scan_on_start>no</scan_on_start>", b"<scan_on_start>no</scan_on_start>\n    <day>1</day>")
        g = g.replace(b"  <!-- set by the SOC -- do not change & keep -->\n", b"").replace(b" && ", b"; ")   # XML any reader takes
        out, _ = clean_b29(g)
        self.assertNotIn(b"<day>", out)
        self.assertIn(b"<enabled>no</enabled>", out)


class ValidXmlIsReadAs4xReadsIt(unittest.TestCase):
    """A "--" inside a comment or a bare "&" (a <command> with "&&"), both read by Wazuh 4.x, made the manager settings a
    question no answer closes (expat refuses them), and a group's whole agent.conf was left out."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="b29-xml-")
        self.addCleanup(shutil.rmtree, self.t, True)

    def test_a_group_file_keeps_its_bytes_and_its_cuts_land_where_they_should(self):
        g = (b'<agent_config>\n  <!-- old -- note -->\n  <localfile>\n    <log_format>full_command</log_format>\n'
             b'    <command>a && b & c</command>\n  </localfile>\n  <rootcheck>\n    <check_files>yes</check_files>\n'
             b'    <disabled>no</disabled>\n  </rootcheck>\n</agent_config>\n')
        out, rep = clean_b29(g)
        self.assertIsNotNone(out, [r for r in rep.rows if r["rule"] == "agent.syntax"])
        self.assertEqual(out, g.replace(b"<check_files>yes</check_files>", b""))

    def test_the_manager_settings_are_converted(self):
        v4 = os.path.join(self.t, "v4")
        shutil.copytree(os.path.join(FX, "e1x-aio"), v4)
        os.unlink(os.path.join(v4, "decisions.json"))
        conf = os.path.join(v4, "ossec.conf")
        text = open(conf).read().replace("<!-- Policy monitoring -->", "<!-- Policy monitoring -- set by hand & kept -->", 1)
        text = text.replace("<connection>secure</connection>", "<connection>secure</connection><!-- a -- b -->", 1)
        open(conf, "w").write(text)
        dec = os.path.join(self.t, "decisions.json")
        SS_B29.REFUSED[:] = []
        SS_B29.DECIDED[:] = []
        rc, out = quiet(SS_B29.main, ["plan", "--v4", v4, "--stock", STOCK, "--base", BASE, "--decisions", dec, "--work", os.path.join(self.t, "work")])
        d = json.load(open(dec))["settings"]
        self.assertFalse([k for k in d if k.endswith("/$syntax")], out)
        self.assertEqual([k for k, e in d.items() if e.get("action") is None], [DAY_WAIT], out)


class AnAddressNotOnThisMachineIsLeftOut(unittest.TestCase):
    """<remote><local_ip> was copied to new machines, where the Wazuh 5.0.4 manager cannot open its agent port on it, and
    every run failed. An address that is not one of this machine's is left out (the tool answers the one possible
    "omit"), and "To do later" says where to set one."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="b29-localip-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.v4 = os.path.join(self.t, "v4")
        shutil.copytree(os.path.join(FX, "e1x-aio"), self.v4)
        os.unlink(os.path.join(self.v4, "decisions.json"))
        conf = os.path.join(self.v4, "ossec.conf")
        text = open(conf).read().replace("<port>1514</port>", "<port>1514</port>\n    <local_ip>192.0.2.77</local_ip>", 1)
        open(conf, "w").write(text)
        self.base = os.path.join(self.t, "base")
        shutil.copytree(BASE, self.base)
        self.dec = os.path.join(self.t, "decisions.json")
        SS_B29.REFUSED[:] = []
        SS_B29.DECIDED[:] = []

    def run_stage(self, addresses):
        open(os.path.join(self.base, "host-addresses.txt"), "w").write(addresses + "\n")
        rc, out = quiet(SS_B29.main, ["plan", "--v4", self.v4, "--stock", STOCK, "--base", self.base, "--decisions", self.dec,
                                      "--work", os.path.join(self.t, "work")])
        self.assertEqual(rc, 3, out)
        d = json.load(open(self.dec))
        d["settings"][DAY_WAIT].update(action="replace", value=10, reason="r")
        json.dump(d, open(self.dec, "w"))
        cand = os.path.join(self.t, "cand")
        rc, out2 = quiet(SS_B29.main, ["convert", "--v4", self.v4, "--stock", STOCK, "--base", self.base, "--decisions", self.dec, "--out", cand])
        self.assertEqual(rc, 0, out + out2)
        return open(os.path.join(cand, "wazuh-manager.conf")).read(), json.load(open(self.dec)), out + out2

    def test_an_address_of_another_machine_is_left_out_and_named(self):
        conf, d, out = self.run_stage("10.0.0.5 fe80::1")
        self.assertNotIn("192.0.2.77", conf)
        e = d["settings"]["ossec.conf:/ossec_config[1]/remote[1]/local_ip[1]"]
        self.assertEqual((e["action"], e["decided_by"]), ("omit", "tool"))
        self.assertIn("not an address of this machine", out)
        lines = RP_B29.listeners_left(d)
        self.assertEqual(len([l for l in lines if "local_ip" in l]), 1, lines)
        self.assertIn("listens for agents on every address of this machine", " ".join(lines))

    def test_an_address_of_this_machine_is_carried(self):
        """guard: the same machine"""
        conf, d, _ = self.run_stage("10.0.0.5 192.0.2.77")
        self.assertIn("192.0.2.77", conf)
        self.assertNotIn("ossec.conf:/ossec_config[1]/remote[1]/local_ip[1]", d["settings"])


class TheApiPortStaysAsInstalled(unittest.TestCase):
    """A 4.x api.yaml `port` other than 55000 was carried to Wazuh 5.0.4 (its schema accepts it), while the import, the
    agents step and --upgrade-agents call the Server API on the port the 5.0.4 install set: every import stopped at the
    settings, and the run again failed the same way. The port is left as the install set it, as `host` is, and the
    settings report row says so."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="b30-apiport-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.v4 = os.path.join(self.t, "v4")
        shutil.copytree(os.path.join(FX, "e1x-aio"), self.v4)
        os.unlink(os.path.join(self.v4, "decisions.json"))
        self.dec = os.path.join(self.t, "decisions.json")
        SS_B29.REFUSED[:] = []
        SS_B29.DECIDED[:] = []

    def run_stage(self, port):
        if port:
            with open(os.path.join(self.v4, "api.yaml"), "a") as f:
                f.write("port: %s\n" % port)
        rc, out = quiet(SS_B29.main, ["plan", "--v4", self.v4, "--stock", STOCK, "--base", BASE, "--decisions", self.dec,
                                      "--work", os.path.join(self.t, "work")])
        self.assertEqual(rc, 3, out)
        d = json.load(open(self.dec))
        d["settings"][DAY_WAIT].update(action="replace", value=10, reason="r")
        json.dump(d, open(self.dec, "w"))
        cand = os.path.join(self.t, "cand")
        rc, out2 = quiet(SS_B29.main, ["convert", "--v4", self.v4, "--stock", STOCK, "--base", BASE, "--decisions", self.dec, "--out", cand])
        self.assertEqual(rc, 0, out + out2)
        return cand, json.load(open(self.dec))

    def test_the_installed_port_is_kept(self):
        cand, d = self.run_stage(55001)
        api = open(os.path.join(cand, "api.yaml")).read()
        self.assertNotIn("55001", api)
        self.assertNotRegex(api, r"(?m)^port:")
        self.assertEqual([k for k in d["settings"] if "port" in k.split(":", 1)[-1] and k.startswith("api.yaml")], [])   # nothing asked
        rows = [l for l in open(os.path.join(cand, "report.md")).read().splitlines() if l.startswith("| api.yaml:/port |")]
        self.assertEqual(len(rows), 1, rows)
        self.assertIn("| dropped_with_replacement |", rows[0])

    def test_the_settings_report_row_says_the_installed_value_is_kept(self):
        cand, d = self.run_stage(55001)
        text = report_applied(self.t, os.path.join(cand, "report.md"), d)
        rows = [l for l in text.splitlines() if l.startswith("| api.yaml: port ")]
        self.assertEqual(rows, ["| api.yaml: port | not carried: Wazuh 5.0.4 keeps the value its install wrote | nothing |"])

    def test_an_api_yaml_without_a_port_has_no_port_row(self):
        """guard"""
        cand, d = self.run_stage(None)
        self.assertNotIn("api.yaml:/port", open(os.path.join(cand, "report.md")).read())


class TheLocalIpRowSaysWhatTheToDoSays(unittest.TestCase):
    """The settings report said "remote > local_ip | not carried: Wazuh 5.0.4 has no such setting" while the To do list
    (rightly) said to set remote > legacy > local_ip. The row says what the To do list says."""

    setUp = AnAddressNotOnThisMachineIsLeftOut.setUp
    run_stage = AnAddressNotOnThisMachineIsLeftOut.run_stage

    def test_the_row_says_where_to_set_it(self):
        conf, d, out = self.run_stage("10.0.0.5 fe80::1")
        text = report_applied(self.t, os.path.join(self.t, "cand", "report.md"), d)
        rows = [l for l in text.splitlines() if "local_ip" in l]
        self.assertEqual(rows, ["| ossec.conf: remote > local_ip | not carried: Wazuh 5.0.4 listens for agents on every address of "
                                "this machine | to bind it to one, set remote > legacy > local_ip in /etc/wazuh-manager/wazuh-manager.conf, "
                                "then restart the manager |"])
        todo = " ".join(RP_B29.listeners_left(d))
        self.assertIn("set remote > legacy > local_ip in /etc/wazuh-manager/wazuh-manager.conf, then restart the manager", todo)


class TheLocalIpToDoIsOneSentence(unittest.TestCase):
    """The To do line for a <remote><local_ip> that is not an address of this machine read "The address the agent listener
    of the 4.x ossec.conf was bound to (<remote><local_ip>), which is not an address of this machine was not migrated.":
    not a whole sentence. It is one plain sentence now, with the settings report row's words."""

    setUp = AnAddressNotOnThisMachineIsLeftOut.setUp
    run_stage = AnAddressNotOnThisMachineIsLeftOut.run_stage

    def test_the_to_do_line_is_one_sentence_with_the_rows_words(self):
        conf, d, out = self.run_stage("10.0.0.5 fe80::1")
        row = [l for l in report_applied(self.t, os.path.join(self.t, "cand", "report.md"), d).splitlines() if "local_ip" in l][0]
        what, todo = [c.strip() for c in row.strip("|").split("|")][1:3]
        lines = [l for l in RP_B29.listeners_left(d) if "local_ip" in l]
        self.assertEqual(lines, ["The agent listener address in the 4.x ossec.conf (<remote><local_ip>) is not an address of this "
                                 "machine, so it was %s; %s." % (what, todo)])
        self.assertEqual(lines[0].count(". "), 0, lines[0])
        self.assertNotIn("was not migrated", lines[0])


class TheLineAfterTheRestoreSaysWhetherTheApiAnswered(unittest.TestCase):
    """After the manager did not come up on the converted settings and the installed files were put back, the screen said
    "the Server API did not come back" whatever the check after the restore found (the API answered on the installed
    port). The line says whether it answered."""

    def run_restart(self, after_restore_up):
        t = tempfile.mkdtemp(prefix="b32-restart-")
        self.addCleanup(shutil.rmtree, t, True)
        for d in ("state", "bundle/settings/saved"):
            os.makedirs(os.path.join(t, d))
        open(os.path.join(t, "state", "T_settings_staged"), "w").write("x\n")
        open(os.path.join(t, "bundle", "settings", "saved", "saved.json"), "w").write("{}\n")
        open(os.path.join(t, "bundle", "settings", "targets.json"), "w").write("{}\n")
        text = open(os.path.join(SRC, "migrate.sh")).read()
        fn = text[text.index("im_restart() {"):text.index("\n# --- ruleset")]      # the function alone, as migrate.sh has it
        # the first check fails (the converted settings), the one after the restore as the case says
        stubs = ('systemctl() { :; }\npython3() { echo "restore $*" >> "$STATE/calls"; }\n'
                 'manager5_up() { n=$(cat "$STATE/up" 2>/dev/null || echo 0); echo $((n + 1)) > "$STATE/up"; '
                 '[ "$n" = 1 ] && [ "$AFTER" = up ]; }\n')
        p = subprocess.run(["bash", "-c", stubs + fn + "\nim_restart; echo \"rc=$?\""], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           env=dict(os.environ, STATE=os.path.join(t, "state"), BUNDLE_DIR=os.path.join(t, "bundle"), HERE=SRC,
                                    AFTER="up" if after_restore_up else "down"))
        out = p.stdout.decode()
        self.assertIn("restore", open(os.path.join(t, "state", "calls")).read())
        self.assertIn("putting the installed files back", out)
        self.assertIn("rc=1", out)
        return out

    def test_it_answers_after_the_restore(self):
        out = self.run_restart(True)
        self.assertIn("the installed files are back and the Server API answers again", out)
        self.assertNotIn("did not come back", out)

    def test_it_does_not_answer_after_the_restore(self):
        out = self.run_restart(False)
        self.assertIn("the installed files are back, but the Server API does not answer on them either", out)
        self.assertNotIn("answers again", out)


class TemporaryFilesFollowNoLink(unittest.TestCase):
    """The identity stage (durable_write) and the settings stage (_place) wrote a temporary file of a fixed name beside
    the file they replace (api.yaml.g5tmp, agent.conf.migtmp), in folders such as the shared group folders: a symbolic
    link placed at that name was followed, and the file it pointed to written as root. The temporary file now has a name
    nobody can guess and is created by the write alone; a link is never followed."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="b32-tmp-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.victim = os.path.join(self.t, "victim")
        open(self.victim, "w").write("untouched\n")

    def plant(self, name):
        os.symlink(self.victim, name)

    def check(self, dst, want):
        self.assertEqual(open(self.victim).read(), "untouched\n")
        self.assertFalse(os.path.islink(dst))
        self.assertEqual(open(dst).read(), want)
        self.assertEqual(sorted(os.listdir(self.t)), sorted(["victim", os.path.basename(dst)] + self.planted))

    def test_the_identity_stage_write(self):
        IS = helpers.load(os.path.join(SRC, "identity_stage.py"), "b32_identity_stage", extra_path=SRC)
        dst = os.path.join(self.t, "api.yaml")
        open(dst, "w").write("old\n")
        self.planted = ["api.yaml.tmp", "api.yaml.g5tmp"]
        for n in self.planted:
            self.plant(os.path.join(self.t, n))
        IS.durable_write(dst, "new\n")
        IS.durable_write(dst, "newer\n", os.stat(dst), ".g5tmp")
        self.check(dst, "newer\n")

    def test_the_settings_stage_place(self):
        src = os.path.join(self.t, "..", os.path.basename(self.t) + "-src")
        open(src, "w").write("<agent_config/>\n")
        self.addCleanup(os.unlink, src)
        dst = os.path.join(self.t, "agent.conf")
        self.planted = ["agent.conf.migtmp"]
        self.plant(os.path.join(self.t, "agent.conf.migtmp"))
        st = os.stat(self.victim)
        SS_B29._place(src, dst, {"uid": st.st_uid, "gid": st.st_gid, "mode": 0o640})
        self.check(dst, "<agent_config/>\n")
        self.assertEqual(os.stat(dst).st_mode & 0o777, 0o640)


def report_applied_v4(t, report_md, decisions, v4):
    """report_applied as the import calls it, with the 4.x settings folder."""
    text = open(os.path.join(SRC, "migrate.sh")).read()
    fn = text[text.index("report_applied() {"):text.index("\nim_settings() {")]
    out = os.path.join(t, "copy-v4.md")
    dec = os.path.join(t, "decisions-applied.json")
    with open(dec, "w") as f:
        json.dump(decisions, f)
    p = subprocess.run(["bash", "-c", fn + "\nreport_applied \"$1\" \"$2\" \"$3\"", "x", report_md, out, v4], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, env=dict(os.environ, BUNDLE_DIR=t, MIGRATION_DECISIONS=dec))
    if not os.path.exists(out):
        raise AssertionError(p.stdout.decode())
    with open(out) as f:
        return f.read()


class AnotherApiPortIsSaidForTheScripts(unittest.TestCase):
    """QA: the settings report said "nothing" to do for a Wazuh 4.x Server API on port 55001, while every script or
    integration that called it there has to use 55000 now. The row's last column says so, and so does "To do later"."""

    setUp = TheApiPortStaysAsInstalled.setUp
    run_stage = TheApiPortStaysAsInstalled.run_stage

    ROW = ("| api.yaml: port | not carried: Wazuh 5.0.4 keeps the value its install wrote | scripts or integrations that called the "
           "Wazuh 4.x Server API on port 55001 now use port 55000: change them |")

    def test_the_row_says_what_changes_for_the_scripts(self):
        cand, d = self.run_stage(55001)
        text = report_applied_v4(self.t, os.path.join(cand, "report.md"), d, self.v4)
        self.assertEqual([l for l in text.splitlines() if l.startswith("| api.yaml: port ")], [self.ROW])

    def test_the_same_port_stays_nothing(self):
        """guard"""
        cand, d = self.run_stage(55000)
        text = report_applied_v4(self.t, os.path.join(cand, "report.md"), d, self.v4)
        for l in text.splitlines():
            if l.startswith("| api.yaml: port "):
                self.assertTrue(l.endswith("| nothing |"), l)

    def test_to_do_later_says_it_once(self):
        RP = helpers.load(os.path.join(SRC, "report.py"), "b34_report_port", extra_path=SRC)
        home = os.path.join(self.t, "home")
        os.makedirs(os.path.join(home, "reports"))
        for n in ("settings-report-master.md", "settings-report-worker.md"):
            with open(os.path.join(home, "reports", n), "w") as f:
                f.write("| 4.x setting | What happened | What to do |\n|---|---|---|\n" + self.ROW + "\n")
        self.assertEqual(RP.port_todo(home), ["Scripts or integrations that called the Wazuh 4.x Server API on port 55001 now "
                                              "use port 55000: change them."])


class NeverConnectedAgentsInACleanedGroupAreSaid(unittest.TestCase):
    """QA: agents that never connected do not hold back a group's post-upgrade pass, so the pass removed the Wazuh 4.x-only
    files of default (the rootcheck files) although 6,000 such agents are in it. That stays, and is said: the agent
    upgrade's "To do later" names each such group with the count, and says to install such an agent as Wazuh 5.0.4."""

    AGENTS = [{"id": "000", "group": []}, {"id": "001", "status": "never_connected", "group": ["default"]},
              {"id": "003", "status": "never_connected", "group": ["default"]},
              {"id": "002", "version": "Wazuh v5.0.4", "status": "active", "group": ["default", "acme-web"]}]

    def run_pass(self, mod_ss, agents=None):
        t = tempfile.mkdtemp(prefix="b34-groups-")
        self.addCleanup(shutil.rmtree, t, True)
        g = os.path.join(t, "groups4")
        shutil.copytree(os.path.join(FX, "groups"), g)
        shared = os.path.join(t, "shared")
        shutil.copytree(os.path.join(FX, "groups"), shared)
        v = json.dumps(H.group_versions_of(agents or self.AGENTS))
        with mock.patch.object(mod_ss, "upload_group_conf", lambda *x: (200, {"error": 0})):
            rc, out = quiet(mod_ss.main, ["groups", "--phase", "post-upgrade", "--groups", g, "--decisions", os.path.join(t, "d.json"),
                                          "--work", os.path.join(t, "w"), "--shared", shared, "--versions", v])
        self.assertEqual(rc, 0, out)
        return t, shared

    def test_the_group_and_its_count_are_recorded_and_said(self):
        t, shared = self.run_pass(SS)
        self.assertFalse(os.path.exists(os.path.join(shared, "default", "rootkit_files.txt")))    # the pass still runs
        rec = json.load(open(os.path.join(t, "w", "never-connected.json")))
        self.assertEqual(list(rec), ["default"])
        self.assertEqual(rec["default"]["never_connected"], 2)
        self.assertIn("rootkit_files.txt", rec["default"]["removed"])
        RP = helpers.load(os.path.join(SRC, "report.py"), "b34_report_nc", extra_path=SRC)
        home = os.path.join(t, "home")
        os.makedirs(home)
        os.rename(os.path.join(t, "w"), os.path.join(home, "groups-post"))
        lines = RP.never_connected_todo(home)
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("The Wazuh 4.x-only files of the group default were removed for the Wazuh 5.0.4 agents, although agents "
                      "that never connected are in it (default: 2 agents that never connected, %d files removed)" % len(rec["default"]["removed"]), lines[0])
        self.assertIn("connects later as a Wazuh 4.x agent gets its group without those files: install it as a Wazuh 5.0.4 agent", lines[0])

    def test_a_group_without_never_connected_agents_is_not_said(self):
        """guard"""
        t, _ = self.run_pass(SS, [{"id": "002", "version": "Wazuh v5.0.4", "status": "active", "group": ["default"]}])
        self.assertEqual(json.load(open(os.path.join(t, "w", "never-connected.json"))), {})


class StateFilesAreNotWrittenThroughAFixedName(unittest.TestCase):
    """The decisions file and other state files were written through FILE.tmp: a link placed at that name made a root
    run write the JSON into the file the link names (created, mode 0600) and put the link in FILE's place. They are
    written through a random name created by the call alone (no link followed), 0600 from the start, then renamed."""

    def writers(self):
        nf = helpers.load(os.path.join(helpers.SRC, "next_flow.py"), "b37_nf_tmp")
        ss = helpers.load(os.path.join(helpers.SRC, "settings_stage.py"), "b37_ss_tmp", extra_path=helpers.SRC)
        mh = helpers.load(os.path.join(helpers.SRC, "mig_helper.py"), "b37_mh_tmp", extra_path=helpers.SRC)
        return (("next_flow.save", nf.save), ("settings_stage.write_decisions", ss.write_decisions),
                ("mig_helper.durable_json", mh.durable_json))

    def test_a_link_at_the_old_name_is_not_followed(self):
        for what, fn in self.writers():
            d = tempfile.mkdtemp(prefix="b37-tmp-")
            self.addCleanup(shutil.rmtree, d, True)
            path, target = os.path.join(d, "decisions.json"), os.path.join(d, "elsewhere", "planted.json")
            os.makedirs(os.path.dirname(target))
            os.symlink(target, path + ".tmp")
            old = os.umask(0o022)
            try:
                fn(path, {"a": 1})
            finally:
                os.umask(old)
            self.assertFalse(os.path.exists(target), what)
            self.assertFalse(os.path.islink(path), what)
            self.assertEqual(json.load(open(path)), {"a": 1}, what)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600, what)
            self.assertEqual(sorted(os.listdir(d)), ["decisions.json", "decisions.json.tmp", "elsewhere"], what)   # nothing else left
