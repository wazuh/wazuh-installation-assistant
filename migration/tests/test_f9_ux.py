"""F9: usable by a person with no idea of the inside (the user layer at the one command), the TD05 SSH item (G1) and the
security review's items (S1: H1, H2, M1, M3 to M6, L1, L5, L6, L9, L10)."""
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

import helpers

SRC = helpers.SRC
NF = helpers.load(os.path.join(SRC, "next_flow.py"), "next_flow_f9")
H = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_f9")
BS = helpers.load(os.path.join(SRC, "bundle_secrets.py"), "bundle_secrets_f9")
FX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "settings")
BASE = os.path.join(SRC, "converter", "refs", "base-5.0.0-aio")
STOCK = os.path.join(SRC, "converter", "refs", "stock-4.14.10-ubuntu24")


def shipped(ext):
    for r, _, fs in os.walk(SRC):
        if "/converter/tests" in r or "/converter/evidence" in r or "__pycache__" in r:
            continue
        for f in fs:
            if f.endswith(ext):
                yield os.path.join(r, f)


def ask_module():
    sys.path.insert(0, SRC)
    try:
        return helpers.load(os.path.join(SRC, "ask_terminal.py"), "ask_terminal_f9")
    finally:
        sys.path.remove(SRC)


PRIVATE_KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n"

class Lines:
    """What the person types, one line each; the end of the list is the end of input."""

    def __init__(self, *lines):
        self.lines = list(lines)

    def __call__(self):
        return (self.lines.pop(0) + "\n") if self.lines else ""


class Tmp(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="f9-")
        self.addCleanup(shutil.rmtree, self.t, True)

    def plan(self, dec):
        return subprocess.run([sys.executable, os.path.join(SRC, "settings_stage.py"), "plan", "--v4", os.path.join(FX, "e1x-aio"),
                               "--stock", STOCK, "--base", BASE, "--decisions", dec, "--work", os.path.join(self.t, "w"),
                               "--groups", os.path.join(FX, "groups")], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


# ------------------------------------------------------------------------------------------------ design 3 and 4
class NoQuestionWithOneAnswerF9(Tmp):
    def test_a_removed_section_is_decided_by_the_tool_and_said_in_one_line(self):
        dec = os.path.join(self.t, "d.json")
        p = self.plan(dec)
        self.assertEqual(p.returncode, 3, p.stdout)                       # day_wait is still a real question
        self.assertIn("decided by the tool: syslog output in ossec.conf: 5.x has none; it is left out. Set it up again on 5.x if you need it.", p.stdout)
        e = json.load(open(dec))["settings"]["ossec.conf:/ossec_config[3]/syslog_output[1]"]
        self.assertEqual((e["action"], e["decided_by"]), ("omit", "tool"))
        opened = [q for q in NF.open_questions(json.load(open(dec)))]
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
        self.assertIn("are optional", NF.open_questions({"settings": {"x": {"action": None, "question": {"asks": "a"}}}})[0][3])

    def test_the_question_says_what_the_setting_does_and_the_4x_default(self):
        dec = os.path.join(self.t, "d.json")
        self.plan(dec)
        q = json.load(open(dec))["settings"]["local_internal_options.conf:/line[21]/monitord.day_wait"]["question"]
        self.assertEqual((q["value_4x"], q["recommended"], q["path_4x"]), ("0", "10", "/var/ossec/etc/local_internal_options.conf"))
        self.assertIn("rotating", q["what"])


# ------------------------------------------------------------------------------------------------ design 1, 2, 5, 7


class StockProposalF9(Tmp):
    def test_a_grouping_rule_gets_its_integration_a_rule_with_conditions_does_not(self):
        import test_f7_fold as F7
        os.makedirs(os.path.join(self.t, "ruleset", "rules"))
        open(os.path.join(self.t, "ruleset", "rules", "r.xml"), "w").write(F7.SSHD_RULES)
        rules = H._stock4_rules(self.t)
        c, dec, _ = H.stock_candidates("rule:80700", rules, F7.INDEX5["integrations"])
        self.assertEqual(H.stock_proposal("rule:80700", rules, c, dec)["selection"], {"wazuh.integration.name": "auditd"})
        c, dec, _ = H.stock_candidates("rule:5716", rules, F7.INDEX5["integrations"])
        self.assertIsNone(H.stock_proposal("rule:5716", rules, c, dec))   # <match>: the tool cannot tell


# ------------------------------------------------------------------------------------------------ design 6


# ------------------------------------------------------------------------------------------------ G1 (TD05)
class SshAnswerCorrectedF9(Tmp):
    def setUp(self):
        super().setUp()
        self.inv = os.path.join(self.t, "inventory.json")
        self.dec = os.path.join(self.t, "decisions.json")
        json.dump({"ssh": {"user": None, "key": None}, "nodes": [{"name": "wazuh-1", "role": "master", "address": "10.0.0.21"}]}, open(self.inv, "w"))
        self.key = os.path.join(self.t, "k")
        open(self.key, "w").write(PRIVATE_KEY)

    def answer(self, **kw):
        d = json.load(open(self.dec))
        d["ssh-access"][0].update(kw)
        json.dump(d, open(self.dec, "w"))

    def test_a_corrected_answer_replaces_the_one_in_the_inventory(self):
        self.assertEqual(NF.cmd_ssh(self.inv, self.dec), 3)
        self.answer(user="ec2-user", key="/nonexistent/key", port=2200)
        self.assertEqual(NF.cmd_ssh(self.inv, self.dec), 3)                # the key does not exist: asked again
        e = json.load(open(self.dec))["ssh-access"][0]
        self.assertIn("does not exist", e["refused"]["why"])
        self.assertIsNone(e["key"])
        self.answer(key=self.key)
        self.assertEqual(NF.cmd_ssh(self.inv, self.dec), 0)
        self.assertEqual(json.load(open(self.inv))["ssh"], {"user": "ec2-user", "key": self.key, "port": 2200})
        other = os.path.join(self.t, "k2")
        open(other, "w").write(PRIVATE_KEY)
        self.answer(key=other)                                              # corrected later: the new answer wins
        self.assertEqual(NF.cmd_ssh(self.inv, self.dec), 0)
        self.assertEqual(json.load(open(self.inv))["ssh"]["key"], other)

    def test_a_key_the_nodes_refuse_reopens_the_question(self):
        """B2: the cluster's own check (migrate.sh cl_reach) tries the answer on every node at once; a refused key is
        asked again with why (next_flow.py ssh-refused, which replaced ssh-assess)."""
        self.assertEqual(NF.cmd_ssh(self.inv, self.dec), 3)
        self.answer(user="ec2-user", key=self.key)
        self.assertEqual(NF.cmd_ssh(self.inv, self.dec), 0)
        self.assertEqual(NF.cmd_ssh_refused(self.dec, "the key was refused by wazuh-1 (10.0.0.21)"), 0)
        self.assertEqual(NF.cmd_open(self.dec), 0)
        self.assertEqual(NF.cmd_ssh(self.inv, self.dec), 3)                 # asked again, with why
        self.assertIn("the key was refused by wazuh-1", json.load(open(self.dec))["ssh-access"][0]["question"])
        self.answer(key=self.key)
        self.assertEqual(NF.cmd_ssh(self.inv, self.dec), 0)

    def test_a_public_key_or_another_file_is_refused(self):
        NF.cmd_ssh(self.inv, self.dec)
        pub = os.path.join(self.t, "k.pub")
        open(pub, "w").write("ssh-ed25519 AAAA fake\n")
        for k, why in ((pub, "is a public key"), (os.path.join(self.t, "inventory.json"), "is not an SSH private key")):
            self.answer(user="root", key=k)
            self.assertEqual(NF.cmd_ssh(self.inv, self.dec), 3)
            self.assertIn(why, json.load(open(self.dec))["ssh-access"][0]["refused"]["why"])

    def test_a_user_that_is_no_login_name_is_refused(self):
        NF.cmd_ssh(self.inv, self.dec)
        self.answer(user="root -oProxyCommand=x", key=self.key)
        self.assertEqual(NF.cmd_ssh(self.inv, self.dec), 3)


# ------------------------------------------------------------------------------------------------ S1


if __name__ == "__main__":
    unittest.main()


# ------------------------------------------------------------------------------------------------ the 5.0 nightly's WPK check


# ------------------------------------------------------------------------------------------------ TD08 and TD03 items


