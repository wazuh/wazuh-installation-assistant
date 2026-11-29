"""F11 (fold, 2026-11-26): the real-terminal all-in-one check. Each case fails on the tree before this fold unless it says it is a guard."""
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

import helpers
import test_f9_ux as U9
import test_one_command as OC

SRC = helpers.SRC
NF = helpers.load(os.path.join(SRC, "next_flow.py"), "next_flow_f11")


def build(tree, out, umask, *extra):
    p = subprocess.run(["bash", "-c", 'umask %s; exec bash "$@"' % umask, "build", os.path.join(tree, "build-wazuh-migrate.sh"),
                        "--out", out] + list(extra), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert p.returncode == 0, p.stdout.decode()
    return hashlib.sha256(open(out, "rb").read()).hexdigest()


def payload(path):
    """The payload of a built file, as the launcher reads it (the base64 after the marker line)."""
    import base64
    text = open(path).read()
    return base64.b64decode(text.split("__WAZUH_MIGRATE_PAYLOAD__\n", 1)[1])


def userns_root():
    """True when `unshare -r` gives a root-equivalent shell here (uid 0 in a user namespace: tar then behaves as root's)."""
    try:
        return subprocess.run(["unshare", "-r", "id", "-u"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=10).stdout.strip() == b"0"
    except (OSError, subprocess.SubprocessError):
        return False


# ------------------------------------------------------------------------------------------------ item 1 (G1)
class OnePayloadWhateverTheBuildersUmask(unittest.TestCase):
    """E11 G1: the build packed the builder's modes (umask 002: files 664, folders 775) and the run, as root, refused its
    own embedded identity tool as group-writable."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="f11-")
        self.addCleanup(shutil.rmtree, self.t, True)

    def test_umask_002_and_022_build_the_same_file_and_no_payload_entry_is_group_or_other_writable(self):
        a = build(SRC, os.path.join(self.t, "a.sh"), "002")
        b = build(SRC, os.path.join(self.t, "b.sh"), "022")
        self.assertEqual(a, b)
        with tarfile.open(fileobj=io.BytesIO(payload(os.path.join(self.t, "a.sh"))), mode="r:gz") as tf:
            bad = ["%s %o" % (m.name, m.mode) for m in tf.getmembers() if m.mode & 0o022 and not m.issym()]
        self.assertEqual(bad, [])


class TheBuiltFilesIdentityToolPassesTheRootCheck(unittest.TestCase):
    """E11 G1, end to end: the built file (identity tool embedded, built under umask 002) is extracted by its own launcher
    and the S1 M6 check (next_flow.unsafe, as root refuses group-writable too) runs on what it extracted. The unit tests
    ran the check as a user (others only) on files they made themselves, so they missed it."""

    STUB = r'''#!/usr/bin/env bash
here=$(cd "$(dirname "$0")" && pwd); top=$(dirname "$here")
echo "TOP=$top"
echo "WRITABLE=$(find "$top" -perm /022 ! -type l | tr '\n' ' ')"
python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import next_flow; print("UNSAFE=%s" % (next_flow.unsafe(sys.argv[2]) or ""))' "$here" "$WM_IDENTITY_TOOL"
'''

    @classmethod
    def setUpClass(cls):
        cls.t = tempfile.mkdtemp(prefix="f11-")
        tree = os.path.join(cls.t, "src")
        shutil.copytree(SRC, tree, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        open(os.path.join(tree, "migrate.sh"), "w").write(cls.STUB)       # what runs the check, from the extracted tree
        ident = os.path.join(cls.t, "wazuh-migrate-identity.py")
        open(ident, "w").write("print('the identity tool stand-in')\n")
        os.chmod(ident, 0o664)                                             # as a checkout under umask 002 leaves it
        mf = os.path.join(tree, "manifest", "builds.json")
        m = json.load(open(mf))
        m["identity_tool"]["sha256"] = hashlib.sha256(open(ident, "rb").read()).hexdigest()
        json.dump(m, open(mf, "w"))
        cls.out = os.path.join(cls.t, "wazuh-migrate.sh")
        build(tree, cls.out, "002", "--identity", ident)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.t, True)

    def run_file(self, *prefix):
        home = tempfile.mkdtemp(prefix="home-", dir=self.t)
        os.chmod(home, 0o700)
        p = subprocess.run(list(prefix) + ["bash", "-c", 'umask 002; exec bash "$0"', self.out], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, env=dict(os.environ, WAZUH_MIGRATE_TMP=home))
        out = p.stdout.decode()
        self.assertEqual(p.returncode, 0, out)
        got = dict(l.split("=", 1) for l in out.splitlines() if re.match(r"^(TOP|WRITABLE|UNSAFE)=", l))
        return got, out

    def test_as_a_user_under_umask_002_no_extracted_file_is_group_or_other_writable(self):
        got, out = self.run_file()
        self.assertEqual(got["WRITABLE"].strip(), "", out)
        self.assertEqual(got["UNSAFE"], "", out)

    @unittest.skipUnless(userns_root(), "needs unshare -r (a user namespace) for a root-equivalent extraction")
    def test_as_root_the_embedded_identity_tool_passes_the_check(self):
        got, out = self.run_file("unshare", "-r")
        self.assertEqual(got["WRITABLE"].strip(), "", out)
        # above the tool's own folder, this test machine's folders are not root's (a real run has /root): only a
        # refusal inside the extracted folder is the tool's
        self.assertFalse(got["UNSAFE"].startswith(got["TOP"]), out)


# ------------------------------------------------------------------------------------------------ item 2 (G2)


# ------------------------------------------------------------------------------------------------ item 3 (G3)


# ------------------------------------------------------------------------------------------------ items 4, 5, 7 (G4, G5, G6)


class AnswersInTheRunsLog(U9.Tmp):
    """E11 G5 at the prompt itself: with WM_ANSWER_LOG, every question line and every typed answer goes to that file;
    Enter is written as "(Enter)"."""

    def test_questions_and_answers_are_copied_to_the_log(self):
        dec = os.path.join(self.t, "d.json")
        self.plan(dec)
        logf = os.path.join(self.t, "run-01.log")
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"WM_ANSWER_LOG": logf}):
            rc = U9.ask_module().run("./wazuh-migrate.sh", [dec], inp=U9.Lines("2", "30"), out=out)
        self.assertEqual(rc, 0, out.getvalue())
        log = open(logf).read()
        self.assertIn("Question 1 of 1: a manager setting 5.x cannot use as it is", log)
        self.assertIn("Your choice [1]: 2\n", log)
        self.assertIn("New value, in seconds: 30\n", log)
        self.assertIn("Answers saved in", log)


# ------------------------------------------------------------------------------------------------ item 6 (day_wait)
class DayWaitSaysSeconds(U9.Tmp):
    """E11 question 2: "Amount of seconds to wait ..." (the 4.x comment) with "set it to 10" read as ten of something
    unnamed. The 5.0 source: wazuh_modules.manager_task_log_day_wait is seconds past local midnight (task_manager.h),
    read as std::chrono::seconds; the 5.0 docs (logging.rst) say the same."""

    def test_the_question_says_seconds_in_plain_words(self):
        dec = os.path.join(self.t, "d.json")
        self.plan(dec)
        out = io.StringIO()
        rc = U9.ask_module().run("./wazuh-migrate.sh", [dec], inp=U9.Lines(""), out=out)
        self.assertEqual(rc, 0, out.getvalue())
        o = out.getvalue()
        self.assertIn("What it does: how many seconds after midnight the manager waits before it closes the day's log files "
                      "(it packs them away and starts new ones)", o)            # B3: plainer words (E15)
        self.assertNotIn("manager_task_log_day_wait", o)                    # B3: no 5.x setting name on screen
        self.assertIn("it must be between 1 and 600 seconds", o)
        self.assertIn("1) set it to 10 seconds (recommended: the 4.x default)", o)
        self.assertNotIn("Amount of seconds", o)
        self.assertEqual(json.load(open(dec))["settings"]["local_internal_options.conf:/line[21]/monitord.day_wait"]["value"], "10")


if __name__ == "__main__":
    unittest.main()


# ------------------------------------------------------------------------------------------------ the cluster check (E11-cluster-deb)




class AgentUpgradeProgressOnTheConsoleC3(unittest.TestCase):
    """E11-cluster C3: 28 minutes of silence on the console during the agent upgrade (the log had a line a minute)."""

    def test_a_line_per_upgraded_agent_and_the_wait_at_most_every_two_minutes(self):
        lines = ["wait limit: 13:08 (--max-wait 21600s)", "  wave 0 (one canary per operating system): 002, 004", "  wave 1: 003"]   # B3: the run's own limit
        for i in range(5):
            lines.append("2026-11-26T12:%02d:12Z waiting for 2 agent(s): 002 (acme-m-01) requested, requested %ds ago, due by "
                         "2026-11-26T13:08:11Z; 004 (acme-win-01) requested, due by 2026-11-26T13:08:11Z; the manager offers an "
                         "upgrade to a 4.x agent on its poll, every 900s" % (49 + i, 60 * i))
        lines.append("2026-11-26T12:59:44Z [002] upgraded: reports v5.0.0, active")
        log = os.path.join(tempfile.mkdtemp(prefix="f11-con-"), "run.log")
        self.addCleanup(shutil.rmtree, os.path.dirname(log), True)
        p = subprocess.run([sys.executable, os.path.join(SRC, "console.py"), log], input="\n".join(lines) + "\n",
                           stdout=subprocess.PIPE, universal_newlines=True)
        self.assertEqual([re.sub(r"^\d\d:\d\d:\d\d ", "", l) for l in p.stdout.splitlines()],   # F12 wording, with the time
                         ["   Agents upgraded: 0 of 3; waiting for 002, 004, then 003: a Wazuh 4.x agent "
                          "gets its upgrade when it next checks in, every 15 min; this run stops waiting at 13:08 at the latest",   # B4 (E16 D4, A7)
                          "   Agents upgraded: 1 of 3"])
        self.assertIn("waiting for 2 agent(s)", open(log).read())




class WordingC5(U9.Tmp):
    """E11-cluster C5: a review line with 0, "Nothing to do: 1 (tuning and content 4.x never loads)", "Not taken: … is not
    there (a file).", and a choice to name 5.0 integrations and fields with no hint how."""

    def test_the_review_prints_no_zero_line_and_says_what_needs_nothing(self):
        A = U9.ask_module()
        q = A.review_q({"stock": {}}, {"review": {"migrate": 5, "covered": 0, "recipe": 1, "not_applicable": 1,
                                                  "report": "/r.md", "recipes": "/rec"}}, "")
        text = "\n".join("%s: %s" % f for f in q.facts)
        self.assertNotIn("Covered by 5.0", text)
        self.assertNotIn("Nothing to do", text)
        self.assertIn("Not needed: 1 custom item(s) with nothing to migrate: a rule that only groups other rules", text)

    def test_a_missing_key_file_reads_plainly(self):
        A = U9.ask_module()
        ok, why = A.check_file("file", "key file")("/nonexistent/id_ed25519")
        self.assertEqual((ok, why), (False, "that key file does not exist: /nonexistent/id_ed25519"))

    def test_no_5_0_names_are_typed_at_the_prompt(self):
        A = U9.ask_module()
        e = {"integration": None, "selection": None, "used_by": ["rule:100300"]}
        q = A.stock_q({}, "rule:5716", e, {"candidates": ["system-auth"], "proposal": None}, "")
        labels = [c["label"] for c in q.choices]
        self.assertFalse(any("yourself" in l and not l.startswith("stop here") for l in labels), labels)
        self.assertTrue(labels[-1].startswith("stop here, so someone who knows Wazuh 5.x can say which events match"))   # B4 (E16 A8) wording
        self.assertEqual(q.choices[-1]["result"], A.STOP)
        self.assertFalse(any(c["ask"] for c in q.choices))


