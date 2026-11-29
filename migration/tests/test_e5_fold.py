"""The E5 fold: the three E5 runs (E5-aio, E5-cluster-rpm, E5-cluster-deb) folded into the
tool. Section A: the runs' own fixes, reconciled where both cluster runs fixed the same bug. Section B: the gaps the
runs found."""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock

import helpers
from test_e2_cluster import NodeSteps, tgz, write

SRC = helpers.SRC


def bash(code, env=None, timeout=60):
    r = subprocess.run(["bash", "-c", code], env=dict(os.environ, **(env or {})), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    return r.returncode, r.stdout.decode(errors="replace")


class _Node(unittest.TestCase):
    def node(self, tree=SRC, src=None):
        n = NodeSteps(tree, src)
        self.addCleanup(n.close)
        return n


# ================================================================================================ A1: v5cred


# ================================================================================================ A2: assess on a cluster
from test_cl1_cluster import Cluster, FAKE_SSH  # noqa: E402

FAKE_SSH_HOSTS = FAKE_SSH.replace('if [ -n "${FAIL_PAT:-}" ] && [[ "$cmd" == *$FAIL_PAT* ]]; then',
                                  'if [ -n "${FAIL_PAT:-}" ] && [[ "$cmd" == *$FAIL_PAT* ]] && { [ -z "${FAIL_HOSTS:-}" ] || [[ " $FAIL_HOSTS " == *" $host "* ]]; }; then')
assert FAKE_SSH_HOSTS != FAKE_SSH


class _C(unittest.TestCase):
    def cluster(self, tree=SRC, **over):
        c = Cluster(tree, **over)
        write(os.path.join(c.t, "fakessh"), FAKE_SSH_HOSTS, 0o755)    # FAIL_HOSTS: only these nodes fail FAIL_PAT
        self.addCleanup(c.close)
        return c

    @staticmethod
    def first(calls, host, text):
        for k, x in enumerate(calls):
            if x.startswith(host + " ") and text in x:
                return k
        return None




# ================================================================================================ A3: a step that ended alone


ASSISTANT5 = r"""#!/usr/bin/env bash
# a stand-in for the 5.0 assistant: the package "installed" is a file under $FAKE; refuses as the real one does
echo "assistant $*" >> "$FAKE/assistant.calls"
case "$1" in
  -wm) if [ -e "$FAKE/installed-wazuh-manager" ]; then echo "ERROR: Wazuh manager components are already installed. Use option -o"; exit 1; fi
       echo "5.0.0-1" > "$FAKE/installed-wazuh-manager"
       [ -z "${FAIL_AFTER_PKG:-}" ] || { echo "ERROR: wazuh-manager could not be started"; exit 1; }
       echo "INFO: Installation finished";;
  -g)  if [ -e wazuh-install-files.tar ]; then echo "ERROR: File $PWD/wazuh-install-files.tar already exists"; exit 1; fi
       echo "generated $(date +%s%N)" > wazuh-install-files.tar; mkdir -p wazuh-ca; echo "fake ca key" > wazuh-ca/root-ca.key
       [ -z "${FAIL_G:-}" ] || { echo "ERROR: -g failed half way"; exit 1; }
       echo "INFO: Configuration files created";;
esac
exit 0
"""




# ================================================================================================ A4: settings answers
FX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "settings")
CONV = os.path.join(SRC, "converter")
STOCK = os.path.join(CONV, "refs", "stock-4.14.10-ubuntu24")
AIO_BASE = os.path.join(CONV, "refs", "base-5.0.0-aio")
NODE_NAME = "ossec.conf:/ossec_config[1]/cluster[1]/node_name[1]"
TOPOLOGY = "ossec.conf:/$topology/mismatch"


def cluster_v4(dst, node_name="wazuh-1", node_type="master"):
    """The e1x-aio 4.x files as a node of a two-manager cluster (cluster enabled, a real master address)."""
    shutil.copytree(os.path.join(FX, "e1x-aio"), dst)
    os.unlink(os.path.join(dst, "decisions.json"))
    p = os.path.join(dst, "ossec.conf")
    t = open(p).read()
    t = t.replace("<node_name>node01</node_name>", "<node_name>%s</node_name>" % node_name).replace("<node_type>master</node_type>", "<node_type>%s</node_type>" % node_type)
    t = t.replace("<key></key>", "<key>" + "a1b2c3d4" * 4 + "</key>").replace("<node>NODE_IP</node>", "<node>10.0.0.11</node>")
    t = t.replace("<disabled>yes</disabled>\n  </cluster>", "<disabled>no</disabled>\n  </cluster>")
    open(p, "w").write(t)
    return dst


def installed_cluster_base(dst, node_name="wazuh-1", node_type="master"):
    """What the 5.0 install writes on a cluster node (by hand here: the shipped base with its <cluster> rewritten)."""
    shutil.copytree(AIO_BASE, dst)
    p = os.path.join(dst, "wazuh-manager.conf")
    t = open(p).read()
    t = t.replace("<node_name>node01</node_name>", "<node_name>%s</node_name>" % node_name).replace("<node_type>master</node_type>", "<node_type>%s</node_type>" % node_type)
    t = t.replace("<bind_addr>127.0.0.1</bind_addr>", "<bind_addr>0.0.0.0</bind_addr>").replace("<node>127.0.0.1</node>", "<node>10.0.0.11</node>")
    open(p, "w").write(t)
    return dst


class SettingsAnswersForQuestionsNoLongerAskedA4(unittest.TestCase):
    """E5-cluster-deb 05 = E5-cluster-rpm 07: the master's plan against its installed base stopped on "1 question open:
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
        rc, out = self.plan(ss, AIO_BASE, "pre")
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



# ================================================================================================ A5: agents-node.sh raw
ARGV_PRINTER = "import json, sys\nprint('ARGV ' + json.dumps(sys.argv[1:]))\n"


def fake_src(tree, t, **replace):
    """A copy of a tree's src/ with some files replaced (a stand-in program), for a node step that calls them."""
    d = os.path.join(t, "fsrc")
    shutil.copytree(tree, d, ignore=shutil.ignore_patterns("__pycache__"))
    for name, text in replace.items():
        write(os.path.join(d, name.replace("__", "/")), text)
    return d




# ================================================================================================ A6: decisions.json


# ================================================================================================ A7: the way back's node steps


ASSISTANT4 = r"""#!/usr/bin/env bash
# a stand-in for the 4.x assistant: refuses an installed component unless -o, as the real one does
readonly wazuh_version="4.14.10"   # F6 fold: the version line the tool checks (it installs 4.14.10-1 below)
echo "assistant4 $*" >> "$FAKE/assistant.calls"
case "$1" in --wazuh-server) pk="wazuh-manager filebeat";; --wazuh-indexer) pk=wazuh-indexer;; --wazuh-dashboard) pk=wazuh-dashboard;; *) exit 0;; esac
over=0; for a in "$@"; do [ "$a" = -o ] && over=1; done
for p in $pk; do if [ -e "$FAKE/installed-$p" ] && [ "$over" = 0 ]; then echo "ERROR: Wazuh components ($p) are already installed. Use option -o|--overwrite"; exit 1; fi; done
for p in $pk; do case "$p" in filebeat) echo 7.10.2-1 > "$FAKE/installed-$p";; *) echo 4.14.10-1 > "$FAKE/installed-$p";; esac; done
echo "INFO: Installation finished"
"""




# ================================================================================================ A8: the frozen fingerprint
H = helpers.load(os.path.join(SRC, "mig_helper.py"), "e5_helper")


def nested_idx(refuse_count=False):
    """_cat/indices counts nested sub-documents (2,261 for 2,241 alerts, RD3's ms-graph evidence), _count the alerts."""
    def idx(method, path, pw, body=None, **k):
        if path.startswith("/_cat/indices/"):
            return 200, [{"index": "wazuh-alerts-4.x-2026.11.25", "docs.count": "2261"}, {"index": "wazuh-alerts-4.x-2026.11.24", "docs.count": "10"},
                         {"index": "wazuh-states-vulnerabilities-x", "docs.count": "7"}]
        if path.endswith("/_count"):
            if refuse_count:
                return 403, {"error": "no"}
            return 200, {"count": {"/wazuh-alerts-4.x-2026.11.25/_count": 2241, "/wazuh-alerts-4.x-2026.11.24/_count": 10}[path]}
        raise AssertionError(path)
    return idx


class FingerprintCountsAlertsNotNestedDocsA8(unittest.TestCase):
    """E5-aio 01: phase 4 refused bundle A, "551790 alerts at the freeze; the dump manifest has ... 551770": the RD3 fold
    moved dump.py to _count, but the frozen fingerprint (indices()) still read _cat/indices docs.count. No test before."""

    def test_the_alert_indices_are_counted_with_count(self):
        with mock.patch.object(H, "idx", nested_idx()):
            r = H.indices("pw", "wazuh-*")
        self.assertEqual(r["wazuh-alerts-4.x-2026.11.25"], 2241)               # what dump.py's manifest holds
        self.assertEqual(r["wazuh-alerts-4.x-2026.11.24"], 10)
        self.assertEqual(r["wazuh-states-vulnerabilities-x"], 7)              # other indices keep docs.count

    def test_a_refused_count_is_an_error_not_a_number(self):
        with mock.patch.object(H, "idx", nested_idx(refuse_count=True)):
            self.assertIn("_error", H.indices("pw", "wazuh-*"))



# ================================================================================================ B9 and B16: the way back






# ================================================================================================ B10 to B12: raw at the finish
VERIFICATION_MD = """# Verification

| Result | Rules |
|---|---:|
| `REPRODUCED` | 4 |
| `NOT_REPRODUCED` | 1 |
| `SILENCED` | 0 |
| `NOT_SILENCED` | 0 |
| `NO_SAMPLE` | 1 |

| 4.x rule | Result | Oracle | Samples | Matched | Detector | Detail |
|---|---|---|---:|---:|---|---|
| 100201 | `REPRODUCED` | logtest (test) | 20 | 20 |  |  |
| 100202 | `NO_SAMPLE` | logtest (test) | 0 | 0 |  | a level 0 rule has no alerts: give its lines in samples/100202.log |
| 100300 | `NOT_REPRODUCED` | logtest (normalization: standard, detection: test) | 8 | 0 |  | the server reported no match |
"""


def rmig_state(space="custom", activated=True, detectors=True):
    return json.dumps({"version": 1, "last_activate": "2026-11-25T14:12:00+00:00" if activated else None, "set_aside": {},
                       "detectors": {"wazuh4-acmeshop-1": {"id": "d1", "rules": ["s1", "s2"]}} if detectors else {},
                       "resources": {"r1": {"type": "rule", "integration": "wazuh4-acmeshop", "space": space, "title": "100201"},
                                     "r2": {"type": "rule", "integration": "wazuh4-acmeshop", "space": space, "title": "100300"},
                                     "d1": {"type": "decoder", "integration": "wazuh4-acmeshop", "space": space, "title": "acmeshop"}}})










# ================================================================================================ B13: a second finish






# ================================================================================================ B14: the cluster history in processes




# ================================================================================================ B15: a cluster base for the pre-copy


# ================================================================================================ B17: the gate and --agents


# ================================================================================================ B18: enrollment without a password


# ================================================================================================ B19: the retention WARNING's measure
from test_f4_retention import ms, DELETE_90  # noqa: E402




# ================================================================================================ B20: the controller's mask
MASK_LINES = ["kept (checked: none of the carried secret values, no private key and no credential hash in them): history/manifest.json, journal.ndjson",
              "    Password: S3cr3t.x", "X=1 WAZUH_API_PASSWORD=abc Y=2 token: zz", '{"password": "a b", "user": "u"}',
              "  indexer_password: 'q w'", "use the Filebeat Keystore username and password."]




# ================================================================================================ B21: small items






if __name__ == "__main__":
    unittest.main()
