"""F8 fold (2026-11-25 night): the last fold before the test day. What the person reads at the pre-copy stop of a
cluster: one decisions file named (the controller's), no environment variable, no instruction of the ruleset tool's
own, one question per duplicate option, customer wording for the removed sections, and a later command that does not
print the whole assessment again. Each case was run against the tree before the fold too: see the fold's evidence."""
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
SS = helpers.load(os.path.join(SRC, "settings_stage.py"), "settings_stage_f8")
NF = helpers.load(os.path.join(SRC, "next_flow.py"), "next_flow_f8")
BASE = os.path.join(SRC, "converter", "refs", "base-5.0.0-aio")
STOCK = os.path.join(SRC, "converter", "refs", "stock-4.14.10-ubuntu24")
SYSLOG = "ossec.conf:/ossec_config[3]/syslog_output[1]"
DUP = "ossec.conf:/ossec_config/remote/queue_size"
F6 = helpers.load(os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_f6_fold.py"), "test_f6_fold_f8")
CL1 = helpers.load(os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_cl1_cluster.py"), "test_cl1_cluster_f8")
INTERNAL = re.compile(r"RMIG_DECISIONS|RMIG_DIR|RM-[A-Z]-[A-Z]|run plan again|\(rmig's|rmig's decisions\.json|\"action\": null|"
                      r"reconcile a working copy|with the owners|\.md but")


def quiet(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        r = fn(*a, **k)
    return r, buf.getvalue()


FAKE_RMIG = r'''import json, os, sys
a = sys.argv[1:]
w = a[a.index("--workdir") + 1]
os.makedirs(w, exist_ok=True)
json.dump({"version": 1, "stock": {"rule:5716": {"integration": None, "selection": None, "used_by": ["rule:100300"]}},
           "fields": {"x.y": {"action": None, "required": False}}}, open(os.path.join(w, "decisions.json"), "w"))
open(os.path.join(w, "report.md"), "w").write("""# Ruleset migration report

## Review before activate (mandatory)

Most detection is in stock. The review is mandatory: `activate` stops (`RM-P-REVIEW-PENDING`) until decisions.json has `"review": "accepted"`.

| Custom rules | Count | Recommendation |
|---|---:|---|
| Migrate | 1 | Built in out/ (a silencer as part of the rule it silences). Apply, verify, then activate. |
| Needs your decision | 1 | Answer the entries of decisions.json, then run plan again. |
| Manual recipe | 0 | Follow the recipe of each one (out/recipes/). |

## Summary
""")
print("migrate: questions open")
sys.exit(1)
'''


def helpers_write(p, text):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(text)






class OneQuestionPerDuplicateInCustomerWordsF8(unittest.TestCase):
    """E9-cluster-deb 4: a duplicate option (remote/queue_size twice) was two questions, one per copy, each saying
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
        SS.REFUSED[:] = []

    def plan(self):
        return quiet(SS.main, ["plan", "--v4", self.v4, "--stock", STOCK, "--base", BASE, "--decisions", self.dec,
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
        # F9: both have one possible answer: applied by the tool, the question kept in the entry, one line in the output
        qs = {k: d["settings"][k]["question"]["asks"] for k in (DUP, SYSLOG)}
        self.assertEqual({d["settings"][k].get("decided_by") for k in (DUP, SYSLOG)}, {"tool"})
        self.assertIn("sets remote/queue_size 2 times where 5.x accepts it once", qs[DUP])
        self.assertIn("5.x has no syslog_output section", qs[SYSLOG])
        self.assertIn("decided by the tool: remote/queue_size in ossec.conf is set more than once", out)
        for text in (qs[DUP], qs[SYSLOG], out):
            self.assertEqual(INTERNAL.findall(text), [], text)


class VersionSaysWhereTheRulesetToolIsAskedF8(unittest.TestCase):
    """E9-cluster-deb 5: --version said "the run asks for RMIG_DIR", an environment variable the person never sets."""

    def test_version(self):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        out = os.path.join(t, "wazuh-migrate.sh")
        p = subprocess.run(["bash", os.path.join(SRC, "build-wazuh-migrate.sh"), "--out", out], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(p.returncode, 0, p.stdout.decode())
        v = subprocess.run(["bash", out, "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.decode()
        self.assertIn("the run asks where the ruleset tool is", v)
        self.assertNotIn("RMIG_DIR", v)
        self.assertNotIn("IDENTITY_TOOL", v)


class TheInputQuestionNamesNoVariableF8(unittest.TestCase):
    """The question for a missing input said "(or set RMIG_DIR in the environment)": the decisions file is the answer."""

    def test_input_question(self):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        dec = os.path.join(t, "decisions.json")
        rc, _ = quiet(NF.cmd_inputs, dec, "RMIG_DIR=" + os.path.join(t, "nowhere"))
        self.assertEqual(rc, 3)
        e = NF.flow_entry(NF.load(dec), "inputs", "RMIG_DIR")
        self.assertNotIn("RMIG_DIR", e["answer"] + e["question"])





# ======================================================================== E8-cluster-rpm (ran 9e745af5; each checked here)
TOC = helpers.load(os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_one_command.py"), "test_one_command_f8")
ALL_RUN = TOC.ALL_RUN
CLUSTER_RUN = "phase.assess phase.precopy phase.freeze phase.verify_bundle phase.indexers phase.master phase.import phase.open phase.workers phase.verify phase.history"











# ======================================================================== E9-aio (tree 2b920fd6, the fold's base)
BS = helpers.load(os.path.join(SRC, "bundle_secrets.py"), "bundle_secrets_f8")
FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "fleet_upgrade_f8")
H8 = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_f8")










class LeaksTheE9RunsSawF8(unittest.TestCase):
    """E9-aio item 4: "(rules 21, 22)" in an outage step's name, RMIG_DIR in --version, "(RMIG_DECISIONS still names a
    file of its own)" at the first stop, BUNDLE_DIR at the end of the way back, HISTORY_LOAD=after-open. The F7 sweep of
    shipped strings now looks for these too."""

    MORE = re.compile(r"\(rules? \d+(, ?\d+)+\)|HISTORY_LOAD=|RMIG_DECISIONS still|asks for RMIG_DIR|new BUNDLE_DIR|"
                      r"state_dir and bundle_dir|'\$0 --inventory|or set %s in the environment")

    def test_none(self):
        F7 = helpers.load(os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_f7_fold.py"), "test_f7_fold_f8")
        F7.CODES = re.compile(F7.CODES.pattern + "|" + self.MORE.pattern)
        self.assertEqual(F7.shipped_strings(SRC), [])




class ProgressLinesSayWhoAndUntilWhenF8(unittest.TestCase):
    """E9-aio item 6 (U9 b): the stop came 17 minutes after the agent left, while the run waited for another agent's
    900 s poll, and the progress lines did not say so. Each line names every agent waited for and when its request is
    due, and when an agent that is not connected is left for a later run."""

    def test_line(self):
        t = 1_000_000
        play = {"003": {"state": "requested", "name": "acme-w-01", "requests": [{"t": t - 100}]},
                "002": {"state": "waiting-for-agent", "name": "acme-m-01", "requests": [{"t": t - 50}]}}
        line = FU.progress_line(play, ["003", "002"], {"poll_interval": 900}, 180, 0, t)
        self.assertIn("003 (acme-w-01) requested, requested 100s ago, due by %s" % FU.iso(t - 100 + 900), line)
        self.assertIn("002 (acme-m-01) not connected", line)
        self.assertIn("left for a later run once the others are done (by %s at the latest), then 180s more" % FU.iso(t + 800), line)


if __name__ == "__main__":
    unittest.main()
