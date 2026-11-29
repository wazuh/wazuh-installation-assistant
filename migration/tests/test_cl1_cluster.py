"""CL1: the cluster flow as a product command.

Item 0, the fixes found elsewhere and applied first: E4-rpm fix 01 (identity stage resumes after a cut between the carried
rbac.db and the service password reset), E4-breaker fixes 02 and 03 (a 4.x source without an enrollment password), RD3
(dump.py counts each index with _count, not _cat/indices docs.count). Items 1 to 6: the cluster command
(migrate-cluster.sh), no lab values, deb and rpm, parity with the all-in-one on the master, the guide's four unchecked
points and E4-cluster's new gaps."""
import contextlib
import gzip
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import helpers
from test_e2_cluster import NodeSteps, tgz, write
from test_f4_retention import FakeOpenSearch, Served

SRC = helpers.SRC
IS = helpers.load(os.path.join(SRC, "identity_stage.py"), "cl1_identity_stage", extra_path=SRC)


# =============================================================================================== item 0: pending fixes
class IdentityResumesAfterARbacCutE4Rpm01(unittest.TestCase):
    """E4-rpm fix 01: a reboot 0.25 s after the stage wrote the carried rbac.db back left 'wazuh' on its 4.x password;
    every rerun stopped on 'API login as wazuh failed: HTTP 401'."""

    class Api:
        def __init__(self, err):
            self.err = err

        def authenticate(self):
            if self.err:
                raise SystemExit(self.err)

    def test_a_401_to_the_published_password_is_recognised_and_other_failures_still_stop(self):
        self.assertTrue(IS.published_login_refused(self.Api('API login as wazuh failed: HTTP 401 b\'{"title": "Unauthorized"}\'')))
        self.assertFalse(IS.published_login_refused(self.Api(None)))
        with self.assertRaises(SystemExit):
            IS.published_login_refused(self.Api("API login as wazuh failed: connection refused"))

    def test_the_resume_resets_the_service_passwords_before_the_preflight(self):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        open(os.path.join(t, "rbac.db.pre-migration"), "w").close()
        calls = []

        class Stop(Exception):
            pass

        def preflight(*a, **k):
            calls.append("preflight")
            raise Stop()
        args = mock.Mock(with_rbac=True, with_password=False, workers=4, state=os.path.join(t, "state"), limit_mode="raise", bundle=t)
        with mock.patch.object(IS, "RBAC_DB", os.path.join(t, "rbac.db")), \
                mock.patch.object(IS, "Api", lambda *a, **k: self.Api("API login as wazuh failed: HTTP 401 x")), \
                mock.patch.object(IS, "read_api_yaml_limit", lambda: (300, None)), mock.patch.object(IS, "load_bundle", lambda b: ({}, {}, {})), \
                mock.patch.object(IS, "reset_service_passwords", lambda st: calls.append("reset") or True), \
                mock.patch.object(IS, "preflight", preflight), mock.patch.object(IS, "log", lambda *a: None):
            with self.assertRaises(Stop):
                IS.cmd_run(args)
        self.assertEqual(calls, ["reset", "preflight"])





class NestedDocs(FakeOpenSearch):
    """A 4.x index whose template maps fields as nested (ms-graph evidence): _cat/indices docs.count counts every nested
    sub-document too, _count counts the alerts."""

    def route(self, method, parts, raw):
        if parts and parts[0] == "_cat":
            return 200, [{"index": n, "pri": "1", "docs.count": str(3 * len(self.idx[n]["docs"])), "store.size": "1"} for n in self.match(parts[2])]
        return super().route(method, parts, raw)


class DumpCountsAlertsNotNestedDocsRD3(unittest.TestCase):
    """RD3: dump.py took each index's expected count from _cat/indices docs.count; with nested sub-documents the history
    proof could never pass (1034 alerts, 1054 expected) and `on` refused."""

    def dump(self, tree):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        s = Served(NestedDocs({"wazuh-alerts-4.x-2026.11.20": (None, 4)}))
        self.addCleanup(s.close)
        out = os.path.join(t, "b")
        r = subprocess.run([sys.executable, os.path.join(tree, "dump.py"), "--url", s.url, "--user", "admin", "--password-env", "P",
                            "--out", out, "--workers", "1"], env=dict(os.environ, P="pw", PYTHONDONTWRITEBYTECODE="1"),
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout.decode())
        m = json.load(open(os.path.join(out, "manifest.json")))
        run = json.load(open(os.path.join(out, "runs", "run-001.json")))
        return m["indices"]["wazuh-alerts-4.x-2026.11.20"]["docs_expected"], run["count_start"]["wazuh-alerts-4.x-2026.11.20"]

    def test_the_expected_count_is_the_number_of_alerts(self):
        self.assertEqual(self.dump(SRC), (4, 4))



# =============================================================================================== item 1: one command
FAKE_SSH = r"""#!/usr/bin/env bash
# a stand-in for ssh: the node and the command into $CALLS; stdin consumed; FAIL_PAT/FAIL_RC make a matching command fail
while [ $# -gt 0 ]; do case "$1" in -i|-p|-o) shift 2;; *@*) host=${1#*@}; shift; break;; *) shift;; esac; done
cmd="$*"
[ -t 0 ] || cat > /dev/null
echo "$host $cmd" >> "$CALLS"
if [ -n "${FAIL_PAT:-}" ] && [[ "$cmd" == *$FAIL_PAT* ]]; then echo "FATAL: refused (fake)"; exit "${FAIL_RC:-1}"; fi
case "$cmd" in
  *"cat "*client.keys*) echo "001 agent-1 any 0123456789abcdef";;
  *"find . -type f"*) echo "$FP";;
  *"cat "*decisions.json*) [ -n "${DECISIONS:-}" ] && echo "$DECISIONS";;
  *"cat "*wazuh-install-files.tar*) echo "TAR-CONTENT";;
  *cluster_control*) printf '%b' "${CLUSTER_CONTROL:-NAME TYPE VERSION ADDRESS\nwazuh-1 master 4.14.11 10.0.0.11\nwazuh-2 worker 4.14.11 10.0.0.12\n}";;   # F6 fold: the back-master gate
  *run-step.sh*) echo "step ok";;
esac
exit 0
"""


def src_fp(tree):
    # E5 fold (one fingerprint form): the tool's own form since the fold, "src/<path>" in C-locale order; a tree before the
    # fold (PRE) prints the "./<path>" form, so both are given: the fake node answers what the tree under test asks for
    sed = "" if os.path.exists(os.path.join(tree, "migrate-cluster.sh")) and "FP_CMD=" not in open(os.path.join(tree, "migrate-cluster.sh")).read() else " | sed 's#  \\./#  src/#'"
    out = subprocess.run(("cd %s && find . -type f ! -path '*/__pycache__/*' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum" + sed + " | sha256sum | cut -c1-16") % tree,
                         shell=True, capture_output=True, text=True).stdout.strip()
    return out


def v5_config_for(nodes):
    """A 5.0 config.yml naming the inventory's nodes with their addresses (the assistant's shape)."""
    out = ["nodes:"]
    for sec, roles in (("indexer", ("indexer",)), ("manager", ("master", "worker")), ("dashboard", ("dashboard",))):
        ns = [n for n in nodes if n.get("role") in roles]
        if ns:
            out.append("  %s:" % sec)
            for n in ns:
                out += ["    - name: %s" % n["name"], '      ip: "%s"' % n.get("address", "")]
                if sec == "manager":
                    out.append("      node_type: %s" % n["role"])
    return "\n".join(out) + "\n"


class Cluster:
    """A controller sandbox: inventory, key, inputs and a fake SSH; runs src/migrate-cluster.sh."""
    NODES = [{"name": "node-1", "role": "indexer", "address": "10.0.0.1"}, {"name": "node-2", "role": "indexer", "address": "10.0.0.2"},
             {"name": "wazuh-1", "role": "master", "address": "10.0.0.11"}, {"name": "wazuh-2", "role": "worker", "address": "10.0.0.12"},
             {"name": "dashboard", "role": "dashboard", "address": "10.0.0.21"}]

    def __init__(self, tree=SRC, **over):
        self.t = tempfile.mkdtemp(prefix="cl1-")
        self.tree = tree
        p = lambda *x: os.path.join(self.t, *x)
        for f in ("v4tar", "v4.sh", "v5.sh", "config.yml", "idtool.py"):
            write(p("in", f), "x\n")
        os.makedirs(p("in", "rmig"))
        # R1: the inventory check reads the ruleset tool for what this tool passes it (a stand-in naming the three)
        for rel, token in (("reasons.py", "RM-P-REVIEW-PENDING"), ("cli.py", "--findings"), (os.path.join("api", "commands.py"), "--engine-limit")):
            write(p("in", "rmig", "rmig", rel), "# %s\n" % token)
        write(p("key"), "k\n", 0o600)
        write(p("fakessh"), FAKE_SSH, 0o755)
        self.calls = p("calls")
        open(self.calls, "w").close()
        self.inv = {"ssh": {"user": "root", "key": p("key")}, "state_dir": p("st"),
                    "inputs": {"v4_install_files": p("in", "v4tar"), "v4_assistant": p("in", "v4.sh"), "v5_assistant": p("in", "v5.sh"),
                               "v5_config": p("in", "config.yml"), "identity_tool": p("in", "idtool.py"), "ruleset_tool": p("in", "rmig")},
                    "nodes": [dict(n) for n in self.NODES], "settings": {}}
        self.inv.update(over)
        # F6 fold: assess checks the 5.0 config.yml against the inventory (a placeholder no longer passes)
        if open(p("in", "config.yml")).read() == "x\n":
            write(p("in", "config.yml"), v5_config_for(self.inv["nodes"]))
        self.save()
        self.env = dict(os.environ, CALLS=self.calls, FP=src_fp(tree), MIG_SSH=p("fakessh"), REGISTRY_WAIT="0", REGISTRY_TRIES="2")

    def save(self):
        write(os.path.join(self.t, "inv.json"), json.dumps(self.inv))

    def run(self, *args, **env):
        open(self.calls, "w").close()
        e = dict(self.env, **env)
        r = subprocess.run(["bash", os.path.join(self.tree, "migrate-cluster.sh"), "--inventory", os.path.join(self.t, "inv.json")] + list(args),
                           env=e, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
        return r.returncode, r.stdout.decode(errors="replace"), [" ".join(x.replace("\\,", ",").split()) for x in open(self.calls).read().splitlines()]

    @staticmethod
    def steps(calls):
        """(node address, node step and its arguments) of every run-step.sh call, in order."""
        out = []
        for c in calls:
            m = re.search(r"run-step\.sh \S+ (\S+)(.*)$", c)
            if m:
                out.append((c.split()[0], (m.group(1) + m.group(2)).strip()))
        return out

    def close(self):
        shutil.rmtree(self.t, ignore_errors=True)


class _C(unittest.TestCase):
    def cluster(self, tree=SRC, **over):
        c = Cluster(tree, **over)
        self.addCleanup(c.close)
        return c

    def index(self, steps, node, text):
        for i, (n, s) in enumerate(steps):
            if n == node and s.startswith(text):
                return i
        self.fail("no step %r on %s in %s" % (text, node, steps))








# =============================================================================================== item 2: no lab values
LAB_ONLY = {"watch-manager.sh", "watch-agent.sh", "import-kill.sh", "import-sigkill.sh", "import-master.sh", "import-finish.sh",
            "crash-during-rpm-post.sh", "fail-service.sh", "agent-guard.sh"}




# =============================================================================================== item 3: deb and rpm


# =============================================================================================== item 4: parity on the master




# =============================================================================================== item 5: the guide's four points




# =============================================================================================== item 6: E4-cluster's gaps


class SecretDigestsAreOwnerOnlyGap8(unittest.TestCase):
    def test_mode_600(self):
        for tree, want in ((SRC, 0o600),):
            bs = helpers.load(os.path.join(tree, "bundle_secrets.py"), "cl1_bs_%d" % (want or 0))
            t = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, t, True)
            old = os.umask(0o022)
            try:
                bs.record_digests(t, {"x": "a" * 20})
            finally:
                os.umask(old)
            m = os.stat(os.path.join(t, "state", "secret-digests.json")).st_mode & 0o777
            if want:
                self.assertEqual(m, want)
            else:
                self.assertEqual(m, 0o644)

    def test_the_ca_key_message_does_not_claim_what_the_key_signs(self):
        self.assertNotIn("signs this deployment's certificates", open(os.path.join(SRC, "bundle_secrets.py")).read())


# =============================================================================================== E4-deb (coordinator's addition)
H = helpers.load(os.path.join(SRC, "mig_helper.py"), "cl1_helper")
HL = helpers.load(os.path.join(SRC, "history_load.py"), "cl1_history_load", extra_path=SRC)




class OneDeadlineForTheWholeLoadNF2(unittest.TestCase):
    class Clock:
        t = 0.0

        def now(self):
            return self.t

    def test_a_queued_file_stops_at_once_when_the_indexer_has_been_away_for_the_wait(self):
        c = self.Clock()
        with mock.patch.object(HL, "CLOCK", c.now), mock.patch.object(HL, "SLEEP", lambda s: None), mock.patch.object(HL, "DOWN", HL.Down()), \
                mock.patch("sys.stdout", io.StringIO()):
            HL.not_ready(ConnectionRefusedError(111, "refused"), 0.0, 2, 60, {})        # the first process, at 0 s
            c.t = 61.0
            with self.assertRaises(RuntimeError):                                       # a file queued behind it, its own t0 now
                HL.not_ready(ConnectionRefusedError(111, "refused"), 61.0, 2, 60, {})


    def test_the_summary_is_wall_clock_not_the_sum_of_the_processes(self):
        d = HL.Down()
        d.since(0.0)
        d.since(3.0)                       # a second process, the same outage
        d.answered(18.0)
        d.answered(18.5)                   # the other process sees the answer too: counted once
        self.assertEqual(d.total(), 18.0)

    def test_the_record_is_shared_with_forked_processes(self):
        import multiprocessing
        d = HL.Down(shared=True)
        p = multiprocessing.get_context("fork").Process(target=d.since, args=(5.0,))
        p.start()
        p.join()
        self.assertEqual(d.since(9.0), 5.0)

    def test_the_stop_is_one_line(self):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        write(os.path.join(t, "manifest.json"), json.dumps({"indices": {}}))

        def boom(*a):
            raise RuntimeError("the indexer did not answer for 60 s (x): the load stops here and resumes with the same command")
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", ["history_load.py", "apply", "--bundle", t]), mock.patch.object(HL, "cmd_apply", boom), \
                mock.patch.object(HL, "Api", lambda a: None), contextlib.redirect_stdout(buf):
            with self.assertRaises(SystemExit) as e:
                HL.main()
        self.assertEqual(e.exception.code, 1)
        self.assertEqual(buf.getvalue().strip().splitlines(), ["ERROR the indexer did not answer for 60 s (x): the load stops here and resumes with the same command"])


class AgentsWaitForABrieflyDisconnectedAgentNF5(unittest.TestCase):
    FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "cl1_fleet")

    def settle(self, mod):
        reads = [[{"id": "004", "status": "disconnected", "lastKeepAlive": "2026-11-25T10:03:20+00:00"}],
                 [{"id": "004", "status": "active", "lastKeepAlive": "2026-11-25T10:04:15+00:00"}]]
        clock = {"t": 0}
        a = mock.Mock(agents=None, groups=None, pending_wait=120)
        kw = {"_now": lambda: 1795600000 + 0} if "_now" in mod.fleet_settled.__code__.co_varnames else {}
        import datetime
        now = datetime.datetime(2026, 11, 25, 10, 3, 42, tzinfo=datetime.timezone.utc).timestamp()
        if kw:
            kw["_now"] = lambda: now
        with mock.patch.object(mod, "fleet", lambda *x: reads.pop(0) if len(reads) > 1 else reads[0]), mock.patch.object(mod, "log", lambda *x: None):
            return mod.fleet_settled(None, a, _sleep=lambda s: clock.__setitem__("t", clock["t"] + s), _clock=lambda: clock["t"], **kw)

    def test_an_agent_disconnected_with_a_recent_keepalive_is_waited_for(self):
        agents, left, waited = self.settle(self.FU)
        self.assertEqual(agents[0]["status"], "active")
        self.assertEqual((left, waited), ([], 10))



class FeedWaitWritesEachLineNF1a(unittest.TestCase):
    def first_output(self, tree):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        import time
        log = write(os.path.join(t, "m.log"), time.strftime("%Y/%m/%d %H:%M:%S") + " wazuh-manager-modulesd: content-updater: INFO: Starting feed download\n")
        o = open(os.path.join(t, "out"), "w")
        p = subprocess.Popen([sys.executable, os.path.join(tree, "mig_helper.py"), "feed-wait", log, "5", "", "1"], stdout=o, stderr=subprocess.STDOUT)
        time.sleep(2)
        seen = open(os.path.join(t, "out")).read()
        p.kill()
        p.wait()
        o.close()
        return seen

    def test_progress_is_in_the_log_while_it_waits(self):
        self.assertIn("feed-wait:", self.first_output(SRC))



# =============================================================================================== E4-rpm (coordinator's addition)




class IdentityJournalIsSyncedRpm5(unittest.TestCase):
    def test_each_line_is_on_disk_before_the_stage_goes_on(self):
        for mod, want in ((IS, True),):
            t = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, t, True)
            st = mod.State(t)
            calls = []
            real = os.fsync
            with mock.patch.object(mod.os, "fsync", lambda fd: calls.append(fd) or real(fd)):
                st.journal(event="x")
            self.assertEqual(bool(calls), want, mod)


class WindowsReportKeysRpm6(unittest.TestCase):
    def test_removed_blocks_are_named(self):
        txt = open(os.path.join(SRC, "agent", "agent-conf-5x.ps1")).read()
        self.assertNotIn("$rx -replace '[^a-z_ -]'", txt)
        for k in ("'client_buffer'", "'wodle cis-cat'", "'wodle osquery'"):
            self.assertIn(k, txt)


# =============================================================================================== design decision: raw at the finish


# =============================================================================================== PERF1 (coordinator's addition)




if __name__ == "__main__":
    unittest.main()
