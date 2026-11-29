"""The tool moved to the ruleset tool's merged commit 7976ef5422cdf677b702bf774645b0f6f4be9218 (was 1c2e672a94), plus the two items the breaker guard test added (E4-breaker:
the guard default recorded, and the assess warning on a small 5.0 indexer heap).

Every case that is a change is meant to fail without it.

The ruleset cases run the real rmig, offline, at the new commit, on a small custom ruleset written here (the auditd rules of rmig's own
CoveredTest: 200111 has the MITRE technique of an enabled stock 5.0 rule) against the 4.14.10 stock ruleset of a real
bundle."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

import helpers
from test_e2_cluster import NodeSteps, write

SRC = helpers.SRC
RMIG = helpers.env_dir("MIG_TEST_RMIG_DIR")                  # the real rmig (see helpers.needs)
STOCK = helpers.env_dir("MIG_TEST_STOCK_RULESET")           # the 4.14.10 stock ruleset (see helpers.needs)
NEEDS_RMIG = helpers.needs(rmig=RMIG)
NEEDS_RULESET = helpers.needs(rmig=RMIG, stock=STOCK)         # the real rmig on the stock ruleset
NEEDS_STOCK = helpers.needs(stock=STOCK)
NEW = "7976ef5422cdf677b702bf774645b0f6f4be9218"
H = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_r1")

OSSEC_CONF = """<ossec_config>
  <ruleset>
    <decoder_dir>ruleset/decoders</decoder_dir>
    <rule_dir>ruleset/rules</rule_dir>
    <rule_exclude>0215-policy_rules.xml</rule_exclude>
    <decoder_dir>etc/decoders</decoder_dir>
    <rule_dir>etc/rules</rule_dir>
  </ruleset>
</ossec_config>
"""
AUDITD_DEC = """<decoder name="auditd-execve">
  <prematch>^type=EXECVE</prematch>
</decoder>
<decoder name="auditd-execve1">
  <parent>auditd-execve</parent>
  <regex>argc=(\\d+) a0="(\\S+)"</regex>
  <order>audit.argc, audit.execve.a0</order>
</decoder>
"""
AUDITD_RULES = """<group name="auditd,">
  <rule id="200110" level="3">
    <decoded_as>auditd-execve</decoded_as>
    <description>An execve call (auditd).</description>
  </rule>
  <rule id="200111" level="10">
    <if_sid>200110</if_sid>
    <field name="audit.execve.a0">tar</field>
    <description>A tar archive was created.</description>
    <mitre><id>T1560</id></mitre>
  </rule>
</group>
"""


def custom_etc(base):
    write(os.path.join(base, "etc", "ossec.conf"), OSSEC_CONF)
    write(os.path.join(base, "etc", "decoders", "auditd.xml"), AUDITD_DEC)
    write(os.path.join(base, "etc", "rules", "auditd.xml"), AUDITD_RULES)
    os.makedirs(os.path.join(base, "etc", "lists"), exist_ok=True)


def flow(sh):
    p = os.path.join(sh.bundle, "decisions.json")
    return json.load(open(p)) if os.path.exists(p) else {}


def set_flow(sh, d):
    write(os.path.join(sh.bundle, "decisions.json"), json.dumps(d))


class _Ruleset(unittest.TestCase):
    """migrate.sh's ruleset_build in the sandbox, with the real rmig."""

    def shell(self, tree):
        sh = helpers.Shell(os.path.join(tree, "migrate.sh"))
        self.addCleanup(sh.close)
        custom_etc(os.path.join(sh.bundle, "ruleset-src"))
        os.symlink(STOCK, os.path.join(sh.bundle, "ruleset-src", "ruleset"))
        return sh

    def build(self, sh, env=None):
        e = {"RMIG_DIR": RMIG}
        e.update(env or {})
        rc, out = sh.run('MIGRATION_DECISIONS=$BUNDLE_DIR/decisions.json; ruleset_build "$BUNDLE_DIR/ruleset-migration" 5.0; echo "rc=$?"', env=e, timeout=120)
        return int(re.findall(r"rc=(\d+)", out)[-1]), out

    def rdec(self, sh):
        return json.load(open(os.path.join(sh.bundle, "ruleset-migration", "decisions.json")))

    def report(self, sh):
        return json.load(open(os.path.join(sh.bundle, "ruleset-migration", "report.json")))


# ================================================================================================ 1. the pin


# ================================================================================================ 2. mandatory review




# ================================================================================================ 3. covered rules


# ================================================================================================ 4. detector cap


# ================================================================================================ 5. --findings




# ================================================================================================ 6. exit codes


# ================================================================================================ 7. Windows backslashes
class WindowsBackslashesInTheHistory7(unittest.TestCase):
    """CONSTRUCTED ALERT: no 4.x Windows alert with a path value is kept in the evidence of RD2, E5-aio or E5-cluster-*
    (RD2's Windows pairs are Security logon and account events; the E5 runs had no Windows agent). The doubling itself is
    confirmed by the 4.14.10 stock rules, which match four backslashes in PCRE2 for one separator on win.* fields
    (ruleset/rules/0860-sysmon_id_13.xml of the E2-rpm bundle), and by rmig's collapse_doubled_backslash."""

    ALERT = {"timestamp": "2026-11-20T10:00:00.000+0000", "rule": {"id": "61603", "level": 3, "groups": ["windows", "windows_security"]},
             "decoder": {"name": "windows_eventchannel"}, "agent": {"id": "020", "name": "win-1"}, "full_log": "{\"win\": \"C:\\\\\\\\x\"}",
             "data": {"win": {"system": {"eventID": "4688", "channel": "Security", "computer": "WIN-1",
                                         "providerName": "Microsoft-Windows-Security-Auditing"},
                              "eventdata": {"targetUserName": "NT AUTHORITY\\\\SYSTEM", "image": "C:\\\\Windows\\\\System32\\\\cmd.exe"}},
                      "other": "C:\\\\kept"}}

    def spec(self, tree):
        s = json.load(open(os.path.join(tree, "history-loader-map.json")))
        # constructed rules: a path field as Threat Intel's Windows map would fill it, and a non-Windows source
        s["rules"].append({"id": "r9001", "target": "process.executable", "operation": "copy", "sources": ["data.win.eventdata.image"],
                           "when": {"terms": {"rule.groups": ["windows"]}}, "semantic": "constructed for R1"})
        s["rules"].append({"id": "r9002", "target": "file.path", "operation": "copy", "sources": ["data.other"],
                           "when": {"terms": {"rule.groups": ["windows"]}}, "semantic": "constructed for R1"})
        return s

    def convert(self, tree):
        lm = helpers.load(os.path.join(tree, "loader_map.py"), "lm_r1_%d" % abs(hash(tree)), extra_path=tree)
        return lm.LoaderMapper("wazuh", True, {}, spec=self.spec(tree)).convert(json.loads(json.dumps(self.ALERT)), "i", "d")

    def test_windows_fields_get_one_backslash_and_the_legacy_alert_keeps_two(self):
        o = self.convert(SRC)
        self.assertEqual(o["process"]["executable"], "C:\\Windows\\System32\\cmd.exe")
        self.assertEqual(o["user"]["target"]["name"], "NT AUTHORITY\\SYSTEM")
        self.assertEqual(o["legacy"]["alert"]["data"]["win"]["eventdata"]["image"], "C:\\\\Windows\\\\System32\\\\cmd.exe")
        self.assertEqual(o["file"]["path"], "C:\\\\kept")                       # not a win.* source: unchanged
        self.assertEqual(o["message"], self.ALERT["full_log"])                  # full_log is not a win.* field


    @NEEDS_STOCK
    def test_the_stock_4x_rules_confirm_the_doubling(self):
        txt = open(os.path.join(STOCK, "rules", "0860-sysmon_id_13.xml")).read()
        self.assertIn('<field name="win.eventdata.targetObject" type="pcre2">(?i)System\\\\\\\\CurrentControlSet', txt)


# ================================================================================================ 9, 10. breaker guard, heap
class TheGuardDefaultIsKept9(unittest.TestCase):
    def test_the_default_stays_at_85_percent_read_every_5_s_and_no_breaker_mode(self):
        txt = open(os.path.join(SRC, "history_load.py")).read()
        self.assertRegex(txt, r'"--breaker-max", type=float, default=0\.85')
        self.assertIn("limit=0.85, every_s=5.0", txt)
        self.assertNotIn("--breaker-mode", txt)
        # the guard itself is as it was (history_load.py changed since only by taking the old loader's helpers in)
        # (F7 took the design codes "(decision 10)" and "OF1" out of the messages; the code is compared without them)
        code = lambda t: [re.sub(r" ?\(decision 10\)|OF1 \(decision 10\): |OF1: ", "", l.split("  #")[0].rstrip()) for l in t.splitlines() if "breaker" in l.lower() and not l.strip().startswith("#")]




if __name__ == "__main__":
    unittest.main()
