"""The tool itself: the one-file build and its launcher, Python versions, the build manifest, reruns after a crash, and
the way back to 4.x."""
from unittest import mock
import hashlib
import base64
import secrets
import helpers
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
import types
import unittest
import unittest.mock

from cases import (bash, build, CONSOLE_2 as CONSOLE, FU_11 as FU, HL_5 as HL, holder, LM, old_version_run, payload,
    pep701_fstrings, py_files, SRC, userns_root, write)


class InPlaceCodeIsGone(unittest.TestCase):
    """The in-place migration's own commands and phases are not in the tool any more (the snapshot keeps them)."""

    def test_no_removal_install_outage_or_going_back(self):
        text = open(os.path.join(SRC, "migrate.sh")).read()
        for word in ("rp_remove4x", "rp_install5", "cmd_back", "confirm-no-return", "phase_freeze", "V4_PACKAGES_CACHE",
                     "guard_resume", "POINT OF NO RETURN", "wazuh-install.sh -u", "op_listeners", "precopy"):
            self.assertNotIn(word, text)
        for f in ("snap_consolidate.py", "snapshot_repo.py", "migrate-cluster.sh"):
            self.assertFalse(os.path.exists(os.path.join(SRC, f)), f)

    def test_the_commands_are_export_and_import(self):
        p = subprocess.run(["bash", os.path.join(SRC, "migrate.sh"), "back"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        self.assertEqual(p.returncode, 2)
        self.assertIn("unknown command back: use export or import", p.stdout.decode())
        p = subprocess.run(["bash", os.path.join(SRC, "migrate.sh"), "--help"], stdout=subprocess.PIPE, timeout=60)
        h = p.stdout.decode()
        for x in ("export [--only PARTS] [-o FILE] [--passphrase-file FILE]", "import FILE [--only PARTS]", "import --upgrade-agents",
                  "agents users settings ruleset dashboards alerts archives"):
            self.assertIn(x, h)
        p = subprocess.run(["bash", os.path.join(SRC, "migrate.sh"), "--version"], stdout=subprocess.PIPE, timeout=60)
        self.assertRegex(p.stdout.decode(), r"wazuh-migrate [0-9a-f]{16} \(tool fingerprint, LC_ALL=C form\)\nexport format 1 \(all-in-one\) and 2 \(cluster\);")


class PythonFloor(unittest.TestCase):
    def test_no_312_only_fstring_anywhere_in_src(self):
        self.assertEqual([b for p in py_files(SRC) for b in pep701_fstrings(p)], [])



class StoppedIndexerDuringTheLoadAfterCrash(unittest.TestCase):
    """`systemctl stop wazuh-indexer` during the history load; the load waited 30 minutes, then the rerun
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


class EarlierAgentUpgradeRunAfterCrash(unittest.TestCase):
    """Kill -9 in the agents step left fleet-upgrade.py running; reruns failed on its lock for 16 minutes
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
    """The rerun's launcher deleted the temporary folder the orphaned agent upgrade ran from (its .pid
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




class OnePayloadWhateverTheBuildersUmask(unittest.TestCase):
    """The build packed the builder's modes (umask 002: files 664, folders 775) and the run, as root, refused its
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
    """End to end: the built file (identity tool embedded, built under umask 002) is extracted by its own launcher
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


class Python38(unittest.TestCase):
    def test_every_python_file_parses_with_the_38_grammar(self):
        import ast
        bad = []
        for r, _, fs in os.walk(SRC):
            for f in fs:
                if f.endswith(".py"):
                    p = os.path.join(r, f)
                    try:
                        t = ast.parse(open(p).read(), feature_version=(3, 8))
                    except SyntaxError as e:
                        bad.append("%s: %s" % (p, e))
                        continue
                    for n in ast.walk(t):   # 3.9+ library calls the grammar check does not see
                        if isinstance(n, ast.Attribute) and n.attr in ("removeprefix", "removesuffix", "is_relative_to"):
                            bad.append("%s:%d uses %s (3.9+)" % (p, n.lineno, n.attr))
                        anns = []
                        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            anns = [x.annotation for x in n.args.args + n.args.kwonlyargs if x.annotation] + ([n.returns] if n.returns else [])
                        elif isinstance(n, ast.AnnAssign):
                            anns = [n.annotation]
                        for an in anns:     # evaluated at definition time on 3.8: list[str] and X | Y raise there
                            for m in ast.walk(an):
                                if (isinstance(m, ast.Subscript) and isinstance(m.value, ast.Name) and m.value.id in ("list", "dict", "set", "tuple", "type")) \
                                        or (isinstance(m, ast.BinOp) and isinstance(m.op, ast.BitOr)):
                                    bad.append("%s:%d annotation needs 3.9+/3.10+" % (p, n.lineno))
        self.assertEqual(bad, [])


class Manifest(unittest.TestCase):
    def test_map_checksum_recorded_equals_the_shipped_map(self):
        import hashlib
        m = json.load(open(os.path.join(SRC, "manifest", "builds.json")))
        self.assertEqual(m["field_map"]["sha256"], hashlib.sha256(open(os.path.join(SRC, "history-loader-map.json"), "rb").read()).hexdigest())
        self.assertEqual(LM.MAP_SHA256, m["field_map"]["sha256"])


# ------------------------------------------------------------------------------------------------ the one-file build carries the ruleset tool; the guide; the parallel runner
_STAND_IN = helpers.RMIG_STAND_IN
_HERE = os.path.dirname(os.path.abspath(__file__))
_COMMIT = "0123abcd" * 5
_NO_RULESET_SOURCE = {"RMIG_SRC_DIR": None, "RMIG_SRC_COMMIT": None, "INTELLIGENCE_DATA_TOKEN": None, "GITHUB_TOKEN": None,
                     "GH_TOKEN": None, "RMIG_REF": None}


def _run(cmd, env=None, cwd=None):
    e = dict(os.environ)
    for k, v in (env or {}).items():
        if v is None:
            e.pop(k, None)
        else:
            e[k] = v
    p = subprocess.run(cmd, env=e, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
    return p.returncode, p.stdout.decode(errors="replace")


def _build_with(out, **env):
    return _run(["bash", os.path.join(SRC, "build-wazuh-migrate.sh"), "--out", out], env)


def _payload_tar(path):
    text = open(path).read()
    return tarfile.open(fileobj=io.BytesIO(base64.b64decode(text.split("__WAZUH_MIGRATE_PAYLOAD__\n", 1)[1])))


def _tmpdir(case):
    t = tempfile.mkdtemp(prefix="release-")
    case.addCleanup(shutil.rmtree, t, True)
    return t


def _stub(folder, name, body):
    os.makedirs(folder, exist_ok=True)
    p = os.path.join(folder, name)
    with open(p, "w") as f:
        f.write("#!/bin/sh\n" + body)
    os.chmod(p, 0o755)
    return folder


_MOD_A = "\n".join([
    "import unittest",
    "class Passing(unittest.TestCase):",
    "    def test_one(self): pass",
    "    def test_two(self): pass",
    "class Skipping(unittest.TestCase):",
    "    @unittest.skip('not here')",
    "    def test_skipped(self): pass", ""])
_MOD_B = "\n".join([
    "import unittest",
    "class Mixed(unittest.TestCase):",
    "    def test_ok(self): pass",
    "    def test_fails(self): self.assertEqual(1, 2)", ""])


class TheFileCarriesTheRulesetTool(unittest.TestCase):
    """The ruleset tool is embedded at build time: the build, --version and --self-test name its commit, and the payload
    holds its rmig/ folder and where it came from."""

    def test_a_local_folder_is_embedded_and_named(self):
        t = _tmpdir(self)
        out = os.path.join(t, "wazuh-migrate.sh")
        rc, log = _build_with(out, RMIG_SRC_DIR=_STAND_IN, RMIG_SRC_COMMIT=_COMMIT)
        self.assertEqual(rc, 0, log)
        named = "wazuh/intelligence-data tools/ruleset-migration at commit %s (local folder)" % _COMMIT
        self.assertIn("ruleset tool %s, embedded" % named, log)
        rc, v = _run(["bash", out, "--version"])
        self.assertEqual(rc, 0, v)
        self.assertIn("ruleset tool %s: embedded" % named, v)
        self.assertNotIn("asks where the ruleset tool is", v)
        self.assertNotIn("RMIG_DIR", v)
        rc, st = _run(["bash", out, "--self-test"])
        self.assertEqual(rc, 0, st)
        self.assertRegex(st, r"ruleset tool: .*%s.*, fingerprint [0-9a-f]{16} matches" % _COMMIT)
        self.assertIn("self-test passed", st)
        tf = _payload_tar(out)
        names = tf.getnames()
        self.assertIn("ruleset-tool/rmig/__main__.py", names)
        self.assertIn("ruleset-tool/NOTICE", names)
        self.assertFalse([n for n in names if "__pycache__" in n or n.endswith(".pyc")], names)
        src = tf.extractfile("ruleset-tool/SOURCE").read().decode()
        self.assertIn("commit %s\n" % _COMMIT, src)
        self.assertIn("from local folder\n", src)

    def test_a_ruleset_tool_that_lacks_what_the_tool_uses_writes_no_file(self):
        t = _tmpdir(self)
        old = os.path.join(t, "old-rmig")
        shutil.copytree(_STAND_IN, old)
        open(os.path.join(old, "rmig", "api", "commands.py"), "w").write("OPTIONS = []\n")
        out = os.path.join(t, "wazuh-migrate.sh")
        rc, log = _build_with(out, RMIG_SRC_DIR=old, RMIG_SRC_COMMIT=_COMMIT)
        self.assertEqual(rc, 1, log)
        self.assertIn("the ruleset tool could not be embedded", log)
        self.assertIn("--engine-limit", log)
        self.assertIn("No file was written.", log)
        self.assertFalse(os.path.exists(out) or os.path.exists(out + ".part"))

    def test_without_a_token_or_a_folder_the_build_stops_and_writes_no_file(self):
        t = _tmpdir(self)
        bin_ = _stub(os.path.join(t, "bin"), "gh", "exit 1\n")         # a gh that is not logged in
        out = os.path.join(t, "wazuh-migrate.sh")
        rc, log = _build_with(out, **dict(_NO_RULESET_SOURCE, PATH=bin_ + ":" + os.environ["PATH"]))
        self.assertEqual(rc, 1, log)
        self.assertIn("the ruleset tool could not be embedded: no GitHub token", log)
        self.assertIn("INTELLIGENCE_DATA_TOKEN", log)
        self.assertFalse(os.path.exists(out) or os.path.exists(out + ".part"))


class TheTokenStaysInTheEnvironment(unittest.TestCase):
    """The fetch gives the token to git through GIT_ASKPASS and the environment: never on a command line, in a file or
    in the build's output; no git configuration of the builder (credential store, URL rewrites) is used."""

    def test_the_token_reaches_git_only_through_the_askpass_helper(self):
        t = _tmpdir(self)
        token = "tok-" + secrets.token_hex(16)            # generated here: no real token is ever used by the tests
        calls, asked = os.path.join(t, "calls.log"), os.path.join(t, "asked.txt")
        bin_ = _stub(os.path.join(t, "bin"), "git",
                    'printf "%%s|GCG=%%s|NOSYS=%%s\\n" "$*" "$GIT_CONFIG_GLOBAL" "$GIT_CONFIG_NOSYSTEM" >> %s\n'
                    'case " $* " in *" fetch "*)\n'
                    '  "$GIT_ASKPASS" "Username for \'https://github.com\': " > %s\n'
                    '  "$GIT_ASKPASS" "Password for \'https://x-access-token@github.com\': " >> %s\n'
                    '  echo "fatal: Authentication failed" >&2; exit 128;;\n'
                    'esac\nexit 0\n' % (calls, asked, asked))
        out = os.path.join(t, "wazuh-migrate.sh")
        rc, log = _build_with(out, **dict(_NO_RULESET_SOURCE, PATH=bin_ + ":" + os.environ["PATH"], INTELLIGENCE_DATA_TOKEN=token,
                                    RMIG_REF="v9.9"))
        self.assertEqual(rc, 1, log)
        self.assertIn("git could not fetch tools/ruleset-migration of wazuh/intelligence-data at v9.9", log)
        self.assertIn("fatal: Authentication failed", log)
        self.assertNotIn(token, log)
        with open(calls) as fh:
            c = fh.read()
        self.assertNotIn(token, c)
        self.assertIn("fetch -q --depth 1 --filter=blob:none origin v9.9|", c)
        self.assertIn("config credential.helper |", c)
        self.assertIn("sparse-checkout set tools/ruleset-migration|", c)
        self.assertTrue(all("|GCG=/dev/null|NOSYS=1" in l for l in c.splitlines()), c)
        with open(asked) as fh:
            self.assertEqual(fh.read(), "x-access-token\n%s\n" % token)
        self.assertFalse(os.path.exists(out) or os.path.exists(out + ".part"))


class TheRunUsesTheEmbeddedRulesetTool(unittest.TestCase):
    """The run takes the ruleset tool the file carries (the launcher names it in WM_RMIG_DIR); RMIG_DIR, when given, is
    another copy; migrate.sh --version names the embedded commit, and from the source tree says none is carried."""

    def rmig_dir(self, **env):
        line = [l for l in open(os.path.join(SRC, "migrate.sh")) if l.startswith("RMIG_DIR=")]
        self.assertEqual(len(line), 1)
        return _run(["bash", "-c", line[0] + 'echo "$RMIG_DIR"'], dict({"RMIG_DIR": None, "WM_RMIG_DIR": None}, **env))[1].strip()

    def test_the_default_is_the_files_own_copy(self):
        self.assertEqual(self.rmig_dir(WM_RMIG_DIR="/root/.wazuh-migrate.x/ruleset-tool"), "/root/.wazuh-migrate.x/ruleset-tool")
        self.assertEqual(self.rmig_dir(WM_RMIG_DIR="/root/.wazuh-migrate.x/ruleset-tool", RMIG_DIR="/opt/rmig"), "/opt/rmig")

    def test_the_launcher_names_its_copy(self):
        t = _tmpdir(self)
        out = os.path.join(t, "wazuh-migrate.sh")
        rc, log = _build_with(out, RMIG_SRC_DIR=_STAND_IN, RMIG_SRC_COMMIT=_COMMIT)
        self.assertEqual(rc, 0, log)
        launcher = open(out).read().split("__WAZUH_MIGRATE_PAYLOAD__\n", 1)[0]
        self.assertIn('export WM_RMIG_DIR="$WM_DIR/ruleset-tool" WM_RMIG_COMMIT', launcher)
        self.assertIn('WM_RMIG_COMMIT="%s"' % _COMMIT, launcher)

    def test_version_from_the_source_tree(self):
        rc, v = _run(["bash", os.path.join(SRC, "migrate.sh"), "--version"], {"WM_RMIG_COMMIT": _COMMIT})
        self.assertEqual(rc, 0, v)
        self.assertIn("ruleset tool (rmig) commit %s;" % _COMMIT, v)
        rc, v = _run(["bash", os.path.join(SRC, "migrate.sh"), "--version"], {"WM_RMIG_COMMIT": None})
        self.assertIn("ruleset tool (rmig) commit not carried (run from the source tree);", v)

    def test_the_check_names_the_embedded_commit(self):
        t = _tmpdir(self)
        d = os.path.join(t, "ruleset-tool")
        shutil.copytree(_STAND_IN, d)
        open(os.path.join(d, "SOURCE"), "w").write("repository x\npath y\ncommit %s\nfrom z\n" % _COMMIT)
        rc, out = _run([sys.executable, os.path.join(SRC, "mig_helper.py"), "rmig-check", d])
        self.assertEqual(rc, 0, out)
        self.assertIn("at commit %s:" % _COMMIT[:12], out)
        self.assertNotIn("tested with", out)


class TheManifestPinsNoRulesetCommit(unittest.TestCase):
    """The build manifest says the ruleset tool is taken at build time; no commit is pinned there by hand."""

    def test_no_commit(self):
        m = json.load(open(os.path.join(SRC, "manifest", "builds.json")))
        r = m["ruleset_tool"]
        self.assertNotIn("commit", r)
        self.assertIn("taken at build time", r["embedded"])
        self.assertFalse(re.search(r"\b[0-9a-f]{40}\b", json.dumps(r)), r)


class TheParallelRunnerGivesTheSerialResult(unittest.TestCase):
    """run_parallel.py (one process per class) runs the same tests as a serial unittest run and ends with the same count
    and result, in unittest's own words."""

    def test_same_count_and_result(self):
        t = _tmpdir(self)
        shutil.copy(os.path.join(_HERE, "run_parallel.py"), t)
        open(os.path.join(t, "mod_a.py"), "w").write(_MOD_A)
        open(os.path.join(t, "mod_b.py"), "w").write(_MOD_B)
        env = {"PYTHONDONTWRITEBYTECODE": "1"}
        rcs, outs = _run([sys.executable, "-m", "unittest", "mod_a", "mod_b"], env, cwd=t)
        rcp, outp = _run([sys.executable, "run_parallel.py", "-j", "2", "--outcomes", "o.json", "mod_a", "mod_b"], env, cwd=t)
        self.assertEqual((rcs, rcp), (1, 1), outp)
        for out in (outs, outp):
            self.assertRegex(out, r"(?m)^Ran 5 tests in [\d.]+s$")
            self.assertRegex(out, r"(?m)^FAILED \(failures=1, skipped=1\)$")
        o = json.load(open(os.path.join(t, "o.json")))
        self.assertEqual(o, {"mod_a.Passing.test_one": "ok", "mod_a.Passing.test_two": "ok", "mod_a.Skipping.test_skipped": "skipped",
                             "mod_b.Mixed.test_ok": "ok", "mod_b.Mixed.test_fails": "FAIL"})
        rc, ids = _run([sys.executable, "run_parallel.py", "--list", "mod_a", "mod_b"], env, cwd=t)
        self.assertEqual(sorted(ids.split()), sorted(o))

    def test_all_passing_says_ok(self):
        t = _tmpdir(self)
        shutil.copy(os.path.join(_HERE, "run_parallel.py"), t)
        open(os.path.join(t, "mod_a.py"), "w").write(_MOD_A)
        rc, out = _run([sys.executable, "run_parallel.py", "mod_a"], {"PYTHONDONTWRITEBYTECODE": "1"}, cwd=t)
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"(?m)^Ran 3 tests in [\d.]+s$")
        self.assertRegex(out, r"(?m)^OK \(skipped=1\)$")


if __name__ == "__main__":
    unittest.main()


def _path_without(folder, *names):
    """A folder of links to every command on PATH but the names given (and python3* when "python3" is one): a PATH
    for a machine without them."""
    os.makedirs(folder)
    for d in os.environ["PATH"].split(os.pathsep):
        if not os.path.isdir(d):
            continue
        for n in os.listdir(d):
            f = os.path.join(d, n)
            if n in names or ("python3" in names and n.startswith("python3")) or os.path.lexists(os.path.join(folder, n)):
                continue
            if os.path.isfile(f) and os.access(f, os.X_OK):
                os.symlink(f, os.path.join(folder, n))
    return folder


class TheLauncherUnpacksWithoutTar(unittest.TestCase):
    """The Wazuh 5.0.0 manager image (and some minimal systems) has no tar and no gzip: the one file stopped at once,
    "tar: command not found", before anything ran. Without them the launcher unpacks itself with python3's tarfile:
    the python3 on the PATH, else the one Wazuh 5.0.0 (or 4.x) includes; --self-test passes both ways and says which."""

    STUB = r'''#!/usr/bin/env bash
top=$(dirname "$(cd "$(dirname "$0")" && pwd)")
echo "RAN $*"
echo "OPEN=$(find "$top" -perm /077 ! -type l | tr '\n' ' ')"
'''

    @classmethod
    def setUpClass(cls):
        cls.t = tempfile.mkdtemp(prefix="notar-")
        tree = os.path.join(cls.t, "src")
        shutil.copytree(SRC, tree, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        cls.out = os.path.join(cls.t, "wazuh-migrate.sh")
        build(tree, cls.out, "022")
        cls.stubbed = os.path.join(cls.t, "stubbed.sh")
        open(os.path.join(tree, "migrate.sh"), "w").write(cls.STUB)       # what reports the modes, from the unpacked tree
        build(tree, cls.stubbed, "022")
        cls.notar = _path_without(os.path.join(cls.t, "notar"), "tar", "gzip")
        cls.nopy = _path_without(os.path.join(cls.t, "nopy"), "tar", "gzip", "python3")
        cls.root5 = os.path.join(cls.t, "root5")
        os.makedirs(os.path.join(cls.root5, "var", "wazuh-manager", "framework", "python", "bin"))
        os.symlink(sys.executable, os.path.join(cls.root5, "var", "wazuh-manager", "framework", "python", "bin", "python3"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.t, True)

    def run_file(self, f, *args, **env):
        home = tempfile.mkdtemp(prefix="home-", dir=self.t)
        os.chmod(home, 0o700)
        return _run(["bash", f] + list(args), dict({"WAZUH_MIGRATE_TMP": home}, **env))

    def test_with_tar_the_self_test_says_so(self):
        rc, out = self.run_file(self.out, "--self-test")
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"payload: sha256 [0-9a-f]{64} matches; unpacked with tar\n")
        self.assertIn("self-test passed", out)

    def test_without_tar_the_python3_on_the_path_unpacks_it(self):
        rc, out = self.run_file(self.out, "--self-test", PATH=self.notar)
        self.assertEqual(rc, 0, out)
        self.assertIn("unpacked with python3 (%s; this machine has no tar or gzip)" % os.path.join(self.notar, "python3"), out)
        self.assertIn("scripts: every bash and Python file parses", out)
        self.assertIn("self-test passed", out)

    def test_without_tar_or_python3_on_the_path_the_wazuh_python_unpacks_it(self):
        py = os.path.join(self.root5, "var", "wazuh-manager", "framework", "python", "bin", "python3")
        rc, out = self.run_file(self.out, "--self-test", PATH=self.nopy, WM_ROOT=self.root5)
        self.assertEqual(rc, 0, out)
        self.assertIn("unpacked with python3 (%s; this machine has no tar or gzip)" % py, out)
        self.assertIn("self-test passed", out)

    def test_without_tar_and_any_python3_it_says_what_to_install(self):
        rc, out = self.run_file(self.out, "--self-test", PATH=self.nopy)
        self.assertEqual(rc, 1, out)
        self.assertIn("this machine has no tar (with gzip) and no python3 to unpack the tool: install tar and gzip, or python3", out)
        self.assertNotIn("command not found", out)

    def test_a_run_without_tar_unpacks_owner_only_files_and_runs_the_tool(self):
        for path in (None, self.notar):
            rc, out = self.run_file(self.stubbed, "export", "--only", "agents", **({"PATH": path} if path else {}))
            self.assertEqual(rc, 0, out)
            self.assertIn("RAN export --only agents", out)
            self.assertEqual(re.search(r"OPEN=(.*)", out).group(1).strip(), "", (path, out))
