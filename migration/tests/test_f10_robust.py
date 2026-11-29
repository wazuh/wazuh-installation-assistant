"""F10 (fold, 2026-11-26): no false alarms after a crash. After a crash, a reboot or a stopped indexer the same command
recovers; on the way it said things that read as data loss or as a dead end (AFTER-TEST-DAY items 22, 23, 29 to 32).
Each case fails on the tree before this fold unless it says it is a guard."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import types
import unittest
from unittest import mock

import helpers

SRC = helpers.SRC
H = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_f10r")
HL = helpers.load(os.path.join(SRC, "history_load.py"), "history_load_f10r", extra_path=SRC)
FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "fleet_upgrade_f10r")
E2 = helpers.load(os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_e2_fold.py"), "test_e2_fold_f10r")
sys.path.insert(0, SRC)
try:
    CONSOLE = helpers.load(os.path.join(SRC, "console.py"), "console_f10r")
finally:
    sys.path.remove(SRC)


def quiet(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        r = fn(*a, **k)
    return r, buf.getvalue()


def holder(lockpath, secs):
    """A process that holds lockpath (flock, its pid written in it) for secs seconds: a run left by a kill -9."""
    code = textwrap.dedent('''
        import fcntl, os, sys, time
        f = open(sys.argv[1], "a+"); fcntl.flock(f, fcntl.LOCK_EX); f.seek(0); f.truncate(); f.write("%d\\n" % os.getpid()); f.flush()
        print("held", flush=True); time.sleep(float(sys.argv[2]))
    ''')
    p = subprocess.Popen([sys.executable, "-c", code, lockpath, str(secs)], stdout=subprocess.PIPE)
    assert p.stdout.readline().strip() == b"held"
    return p


def old_version_run(tmp, script, args, secs):
    """A process of an older version that holds no lock: a script named like the tool's, with its arguments."""
    d = tempfile.mkdtemp(dir=tmp)
    s = os.path.join(d, script)
    open(s, "w").write("import time, sys\ntime.sleep(float(sys.argv[-1]))\n")
    return subprocess.Popen([sys.executable, s] + list(args) + [str(secs)])


# ------------------------------------------------------------------------------------------------ item 29




class _ShellCase(unittest.TestCase):
    def setUp(self):
        self.sh = helpers.Shell(os.path.join(SRC, "migrate.sh"))
        self.addCleanup(self.sh.close)
        self.flag = os.path.join(self.sh.tmp, "started")
        # the indexer unit: stopped until "systemctl start wazuh-indexer"
        self.sh.stub("systemctl", textwrap.dedent('''
            case "$1" in
              show) if [ -e %(f)s ]; then echo LoadState=loaded; echo ActiveState=active
                    else echo LoadState=loaded; echo ActiveState=${UNIT_STATE:-inactive}; fi;;
              start) touch %(f)s;;
            esac''') % {"f": self.flag})

    def fake_idx(self, name, answers_after):
        """A bash function standing for idx4/idx5: GET /_cluster/health answers green once the unit was started and
        `answers_after` calls were made (before that: a refused connection, exit 7). Other calls answer {}."""
        n = os.path.join(self.sh.tmp, name + ".n")
        return textwrap.dedent('''
            %(name)s() { local c; c=$(cat %(n)s 2>/dev/null || echo 0); echo $((c + 1)) > %(n)s
              if [ "$2" = /_cluster/health ]; then
                if [ -e %(f)s ] || [ "${INDEXER_RUNS:-}" = 1 ]; then [ "$c" -ge %(after)d ] && { echo '{"status":"green"}'; return 0; }; fi
                echo "curl: (7) Failed to connect to 127.0.0.1 port 9200 after 0 ms: Couldn't connect to server" >&2; return 7
              fi
              [ -e %(f)s ] || [ "${INDEXER_RUNS:-}" = 1 ] || { echo "curl: (7) Failed to connect" >&2; return 7; }
              echo "$1 $2" >> %(calls)s; echo '{}'; }
            sleep() { :; }
        ''') % {"name": name, "n": n, "f": self.flag, "after": answers_after, "calls": self.sh.calls}




# ------------------------------------------------------------------------------------------------ item 22




# ------------------------------------------------------------------------------------------------ item 30
class StoppedIndexerDuringTheLoadAfterCrash(unittest.TestCase):
    """TD01b U4a: `systemctl stop wazuh-indexer` during the history load; the load waited 30 minutes, then the rerun
    refused once on a red cluster right after a manual start."""

    class Clock:
        t = 0.0

        def now(self):
            return self.t

    def run_not_ready(self, unit, at):
        c = self.Clock()
        with mock.patch.object(HL, "CLOCK", c.now), mock.patch.object(HL, "SLEEP", lambda s: None), \
                mock.patch.object(HL, "DOWN", HL.Down()), mock.patch.object(HL, "INDEXER_UNIT", unit, create=True), \
                mock.patch("sys.stdout", io.StringIO()):
            HL.not_ready(ConnectionRefusedError(111, "refused"), 0.0, 2, 1800, {})
            c.t = at
            HL.not_ready(ConnectionRefusedError(111, "refused"), 0.0, 2, 1800, {})

    def test_a_stopped_service_of_this_host_stops_the_load_within_a_minute_in_plain_words(self):
        with self.assertRaises(RuntimeError) as e:
            self.run_not_ready(lambda: "stopped", 61.0)
        self.assertIn("the indexer on this host is stopped", str(e.exception))
        self.assertIn("nothing is lost", str(e.exception))
        self.assertIn("Run the same command: it starts the indexer", str(e.exception))

    def test_a_restarting_or_remote_indexer_is_still_waited_for(self):   # guard: a restart is not a stop
        self.run_not_ready(lambda: None, 61.0)
        self.run_not_ready(None, 61.0)
        self.run_not_ready(lambda: "stopped", 30.0)

    def test_this_hosts_address_is_local_and_another_is_not(self):
        self.assertTrue(HL.url_is_local("https://127.0.0.1:9200"))
        self.assertFalse(HL.url_is_local("https://192.0.2.10:9200"))      # TEST-NET-1, never this host

    def test_a_red_cluster_right_after_a_start_is_waited_for_not_refused(self):
        seen = []

        def api(method, path, body=None, timeout=600):
            seen.append(path)
            if path.startswith("/_cluster/health?wait_for_status=yellow"):
                return 200, {"status": "green", "number_of_data_nodes": 1, "active_shards": 10, "unassigned_shards": 0, "initializing_shards": 0}
            if path == "/_cluster/health":
                return 200, {"status": "red", "number_of_data_nodes": 1, "active_shards": 2, "unassigned_shards": 8, "initializing_shards": 0}
            if path.startswith("/_cluster/settings"):
                return 200, {"defaults": {"cluster.max_shards_per_node": "1000"}}
            if path.startswith("/_nodes/stats/fs"):
                return 200, {"nodes": {"n1": {"fs": {"total": {"available_in_bytes": 10 ** 12}}}}}
            if path.startswith("/_cat/indices"):
                return 200, []
            return 404, {}

        b = types.SimpleNamespace(months=["2026.10"], man={"indices": {}}, skipped=[])
        a = types.SimpleNamespace(cluster_name="wazuh", red_wait=300)
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            self.assertEqual(HL.precheck(api, b, a), "wazuh")
        self.assertIn("waiting up to 300 s for yellow or green", buf.getvalue())
        self.assertNotIn("REFUSE", buf.getvalue())


# ------------------------------------------------------------------------------------------------ item 31
class EarlierAgentUpgradeRunAfterCrash(unittest.TestCase):
    """TD01b cut 11: kill -9 in the agents step left fleet-upgrade.py running; reruns failed on its lock for 16 minutes
    ("another fleet-upgrade run holds ...lock") with no pid and no advice."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="f10r-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.state = os.path.join(self.t, "upgrade-state.json")

    def run_until_state(self):
        """FU.run up to the moment it reads its state (after the lock): returns the seconds it took and what it said."""
        a = types.SimpleNamespace(state=self.state)
        buf = io.StringIO()

        class Reached(Exception):
            pass

        def reached(_):
            raise Reached()

        t0 = time.time()
        with mock.patch.object(FU, "load_state", reached), mock.patch.object(FU, "LOCK_POLL_S", 0.2, create=True), \
                mock.patch("sys.stdout", buf):
            try:
                FU.run(None, a, {})
            except Reached:
                pass
        return time.time() - t0, buf.getvalue()

    def test_the_rerun_names_the_earlier_run_waits_for_it_and_goes_on(self):
        p = holder(self.state + ".lock", 1.5)
        self.addCleanup(p.kill)
        secs, out = self.run_until_state()
        self.assertIn("an earlier run is still upgrading agents (pid %d): waiting for it" % p.pid, out)
        self.assertIn("the earlier run ended after", out)
        self.assertGreaterEqual(secs, 1.0)
        self.assertEqual(open(self.state + ".lock").read().strip(), str(os.getpid()))   # the pid of the run that holds it now

    def test_a_run_of_an_older_version_without_a_lock_is_found_by_its_command_line(self):
        p = old_version_run(self.t, "fleet-upgrade.py", ["run", "--state", self.state], 1.5)
        self.addCleanup(p.kill)
        time.sleep(0.3)
        secs, out = self.run_until_state()
        self.assertIn("an earlier run is still upgrading agents (pid %d): waiting for it" % p.pid, out)
        self.assertGreaterEqual(secs, 0.8)


class LauncherKeepsTheFolderALiveProcessRunsFrom(unittest.TestCase):
    """TD01b cut 11: the rerun's launcher deleted the temporary folder the orphaned agent upgrade ran from (its .pid
    named the killed launcher)."""

    def test_a_dead_runs_folder_is_kept_while_a_process_runs_from_it(self):
        t = tempfile.mkdtemp(prefix="f10r-")
        self.addCleanup(shutil.rmtree, t, True)
        out = os.path.join(t, "wazuh-migrate.sh")
        p = subprocess.run(["bash", os.path.join(SRC, "build-wazuh-migrate.sh"), "--out", out], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(p.returncode, 0, p.stdout.decode())
        home = os.path.join(t, "home")
        for name in ("orphan", "dead"):
            d = os.path.join(home, ".wazuh-migrate." + name)
            os.makedirs(os.path.join(d, "src"))
            open(os.path.join(d, ".pid"), "w").write("%d\n" % (2 ** 22 + 7))
            open(os.path.join(d, "src", "fleet-upgrade.py"), "w").write("import time\ntime.sleep(30)\n")
        orphan = subprocess.Popen([sys.executable, os.path.join(home, ".wazuh-migrate.orphan", "src", "fleet-upgrade.py")])
        self.addCleanup(orphan.kill)
        time.sleep(0.3)
        p = subprocess.run(["bash", out, "--help"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=dict(os.environ, WAZUH_MIGRATE_TMP=home))
        self.assertEqual(p.returncode, 0, p.stdout.decode())
        self.assertEqual(sorted(os.listdir(home)), [".wazuh-migrate.orphan"])


# ------------------------------------------------------------------------------------------------ item 23


# ------------------------------------------------------------------------------------------------ item 32


# ------------------------------------------------------------------------------------------------ the quiet console
class WaitLinesReachTheQuietConsole(unittest.TestCase):
    def test_what_the_tool_waits_for_or_starts_is_shown(self):
        for line in ("the indexer is not answering yet (it may be starting): waiting for it, up to 300 s",
                     "the indexer on this host is stopped (wazuh-indexer): starting it",
                     "the indexer is not answering yet: nothing is lost; run the same command in a minute",
                     "2026-11-26T11:55:32Z an earlier run is still upgrading agents (pid 68534): waiting for it",
                     "10:03:58 dump: an earlier run is still copying the alert history (pid 4242): waiting for it",
                     "2026-11-26T12:11:12Z the earlier run ended after 960 s: going on from what it left"):
            self.assertTrue(CONSOLE.shown(line), line)
        self.assertFalse(CONSOLE.shown("indexer custom roles   CARRIED   4.x ['acme_alerts_ro']"))


if __name__ == "__main__":
    unittest.main()
