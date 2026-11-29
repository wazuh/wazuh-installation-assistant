"""F7 fold (2026-11-25 night): the user flow to its target. An all-in-one with no fault reaches MIGRATION FINISHED in
3 commands and 2 answer rounds, a cluster in 4 and 3; every question says all its answer needs; going back, a killed
install, a stopped agent and the verification after going back no longer cost commands or need an environment
variable. Each case was run against the tree before the fold too: see the
fold's evidence."""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

import helpers

SRC = helpers.SRC
FX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "settings")
SS = helpers.load(os.path.join(SRC, "settings_stage.py"), "settings_stage_f7")
NF = helpers.load(os.path.join(SRC, "next_flow.py"), "next_flow_f7")
BASE = os.path.join(SRC, "converter", "refs", "base-5.0.0-aio")
STOCK = os.path.join(SRC, "converter", "refs", "stock-4.14.10-ubuntu24")
SYSLOG = "ossec.conf:/ossec_config[3]/syslog_output[1]"
DAY_WAIT = "local_internal_options.conf:/line[21]/monitord.day_wait"


def quiet(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        r = fn(*a, **k)
    return r, buf.getvalue()


class SettingsQuestionsSayEverythingF7(unittest.TestCase):
    """E7-aio U1: the settings answers were refused twice for reasons the question did not give (a missing "reason";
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
        SS.REFUSED[:] = []          # one process per run in the tool; one module for every case here

    def plan(self):
        return quiet(SS.main, ["plan", "--v4", self.v4, "--stock", STOCK, "--base", BASE, "--decisions", self.dec,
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
        # F9: the section's only answer is applied by the tool (decided_by "tool"); day_wait alone is asked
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
        self.assertIn('are optional', hows[DAY_WAIT])                 # F9: a reason is optional
        self.assertIn('10 or "10"', hows[DAY_WAIT])
        self.assertNotIn(SYSLOG, hows)                                # F9: one possible answer, not asked

    def test_a_section_answer_without_a_reason_is_taken_as_the_section(self):
        # F9: reasons are optional; before, this answer was refused once as the section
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




H = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_f7")
SSHD_RULES = """<group name="syslog,sshd,">
  <rule id="5700" level="0" noalert="1">
    <decoded_as>sshd</decoded_as>
    <description>SSHD messages grouped.</description>
  </rule>
  <rule id="5716" level="5">
    <if_sid>5700</if_sid>
    <match>^Failed</match>
    <group>authentication_failed,pci_dss_10.2.4,gdpr_IV_35.7.d,</group>
  </rule>
</group>
<group name="audit,">
  <rule id="80700" level="0">
    <decoded_as>auditd</decoded_as>
  </rule>
</group>
"""
INDEX5 = {"integrations": {"system-auth": {"decoders": ["decoder/system-auth/0"]}, "auditd": {"decoders": ["decoder/auditd/0", "decoder/auditd-syscall/0"]},
                           "normalized-authentication": {"decoders": []}, "anthropic": {"decoders": ["decoder/anthropic-audit/0"]},
                           "apache-http": {"decoders": ["decoder/apache-access/0"]}, "cisco-ftd": {"decoders": ["decoder/cisco-ftd-authentication/0"]}}}


class StockQuestionsNameCandidatesF7(unittest.TestCase):
    """E7-aio U1: "fill integration and selection" for stock/rule:5716 and stock/rule:80700, with no 5.0 integration or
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
        quiet(H.ruleset_hints, self.flow, os.path.join(self.t, "src"), os.path.join(self.t, "rmig"))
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
        quiet(H.ruleset_hints, self.flow, os.path.join(self.t, "src"), os.path.join(self.t, "rmig"))
        rc, out = quiet(NF.cmd_question, self.flow)
        self.assertEqual(rc, 0)
        self.assertIn("QUESTION: the stock 4.x rule:5716", out)
        self.assertIn('section "ruleset", "stock/rule:80700"', out)      # the second question, with its own how
        self.assertIn('section "ruleset", "review"', out)
        self.assertEqual(out.count("how:"), 3, out)



TOC = helpers.load(os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_one_command.py"), "test_one_command_f7")
ALL_RUN = TOC.ALL_RUN


class _OneCommand(unittest.TestCase):
    def setUp(self):
        self.sh = helpers.Shell(os.path.join(SRC, "migrate.sh"))
        self.addCleanup(self.sh.close)
        self.dec = os.path.join(self.sh.bundle, "decisions.json")
        self.files = os.path.join(self.sh.tmp, "inputs")
        os.makedirs(os.path.join(self.files, "rm", "rmig"))
        for f in ("files.tar", "id.py"):
            open(os.path.join(self.files, f), "w").close()

    def env(self, extra=None):
        e = {"V4_INSTALL_FILES_TAR": os.path.join(self.files, "files.tar"), "IDENTITY_TOOL": os.path.join(self.files, "id.py"),
             "RMIG_DIR": os.path.join(self.files, "rm"), "CLUSTER_HOME": os.path.join(self.sh.tmp, "cluster-home"),
             "WM_SELF": "./wazuh-migrate.sh"}
        e.update(extra or {})
        return e

    def next(self, extra=None, pre=""):
        return self.sh.run(pre + TOC.STUB + "cmd_next", env=self.env(extra))

    def children(self):
        p = os.path.join(self.sh.bundle, "children.log")
        return open(p).read().splitlines() if os.path.exists(p) else []

    def answer(self, f):
        d = json.load(open(self.dec))
        f(d)
        json.dump(d, open(self.dec, "w"))












E2 = helpers.load(os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_e2_fold.py"), "test_e2_fold_f7")




F6 = helpers.load(os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_f6_fold.py"), "test_f6_fold_f7")




CODES = re.compile(r"(\([A-Z][a-z]+, 20\d\d-\d\d-\d\d\)|\(decision \d|\bdecision \d+[a-z]?\)|\(rule \d|\brule \d+[;)]|C4 converter|\bC4:|\bOF1\b|\bK5:|\(R1:)")


def shipped_strings(tree):
    """(file, line, text) of every quoted string a person can see: bash lines that are not comments, and Python lines
    that print, log, refuse or describe an option (docstrings and comments are not messages)."""
    out = []
    for root, _, files in os.walk(tree):
        if "__pycache__" in root or os.path.join("converter", "tests") in root or os.path.join("converter", "evidence") in root:
            continue
        for fn in files:
            p = os.path.join(root, fn)
            if not (fn.endswith(".sh") or fn.endswith(".py")):
                continue
            for n, l in enumerate(open(p, errors="replace"), 1):
                s = l.strip()
                if s.startswith("#") or s.startswith('"""') or (fn.endswith(".py") and not re.search(r"\b(print|log|SystemExit|die|help=|bad|warn|ok)\s*\(|help=", l)):
                    continue
                code = re.sub(r"\s#\s.*$", "", l)
                for q in re.findall(r'"((?:[^"\\]|\\.)*)"', code) + re.findall(r"'((?:[^'\\]|\\.)*)'", code):
                    if CODES.search(q):
                        out.append((os.path.relpath(p, tree), n, q[:120]))
    return out


class NoNamesOrDesignCodesInMessagesF7(unittest.TestCase):
    """E7-aio gap 10: a person's name and a date in the assess WARN, "settings stage (C4 converter)", "decision 3",
    "decision 11", "rule 14", "rule 9" in what the person reads. None is left in the shipped messages."""

    def test_the_tree_has_none(self):
        self.assertEqual(shipped_strings(SRC), [])




CL1 = helpers.load(os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_cl1_cluster.py"), "test_cl1_cluster_f7")




if __name__ == "__main__":
    unittest.main()
