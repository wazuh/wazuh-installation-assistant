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
        for x in ("export [OPTIONS]", "import [FILE] [OPTIONS]", "import --upgrade-agents",
                  "agents,users,settings,ruleset,dashboards,alerts,archives"):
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
                        if isinstance(n, ast.Attribute) and n.attr == "indent" and isinstance(n.value, ast.Name) and n.value.id == "ET":
                            bad.append("%s:%d uses ElementTree.indent (3.9+)" % (p, n.lineno))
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


class TheSettingsConverterIndentsOnPython38(unittest.TestCase):
    """ElementTree.indent came with Python 3.9; on 3.8 the converter's own steps give the same file. The fallback is
    checked against the expected file on every Python, and against ElementTree.indent where there is one."""
    XML = ("<ossec_config><global><jsonout_output>yes</jsonout_output><email_notification>no</email_notification>"
           "</global><!-- a comment --><remote><connection>secure</connection><port>1514</port></remote>"
           "<syscheck>  <directories check_all='yes'>/etc</directories>\n  <ignore>/etc/mtab</ignore></syscheck>"
           "<empty/><text>kept <b>mixed</b> tail</text></ossec_config>")
    CASES = (("  ", 0), ("\t", 0), ("    ", 2))

    @staticmethod
    def expected(space, level):
        """XML indented with space, from level (what ElementTree.indent gives on 3.9+): mixed content is left as it is."""
        i = ["\n" + space * (level + n) for n in range(3)]
        return ("<ossec_config>{1}<global>{2}<jsonout_output>yes</jsonout_output>{2}<email_notification>no</email_notification>"
                "{1}</global>{1}<!-- a comment -->{1}<remote>{2}<connection>secure</connection>{2}<port>1514</port>{1}</remote>"
                "{1}<syscheck>{2}<directories check_all=\"yes\">/etc</directories>{2}<ignore>/etc/mtab</ignore>{1}</syscheck>"
                "{1}<empty />{1}<text>kept <b>mixed</b> tail</text>{0}</ossec_config>").format(*i).encode()

    def setUp(self):
        import importlib.util
        import xml.etree.ElementTree as ET
        spec = importlib.util.spec_from_file_location("migration_common_py38", os.path.join(SRC, "converter", "migration_common.py"))
        self.MC = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.MC)
        self.ET = ET

    def parse(self):
        ET = self.ET
        return ET.fromstring(self.XML, ET.XMLParser(target=ET.TreeBuilder(insert_comments=True)))

    def without_elementtree_indent(self):
        """As on Python 3.8, where ElementTree has no indent (create: on 3.8 there is none to replace)."""
        return mock.patch.object(self.ET, "indent", None, create=True)

    def test_the_fallback_gives_the_expected_file(self):
        for space, level in self.CASES:
            got = self.parse()
            with self.without_elementtree_indent():
                self.MC.indent(got, space=space, level=level)
            self.assertEqual(self.ET.tostring(got), self.expected(space, level), (space, level))
        with self.without_elementtree_indent():
            self.assertEqual(self.MC.xml_bytes(self.parse()),
                             b"<?xml version='1.0' encoding='utf-8'?>\n" + self.expected("  ", 0) + b"\n")

    def test_the_same_output_without_elementtree_indent(self):
        std = getattr(self.ET, "indent", None)
        if std is None:
            self.skipTest("ElementTree.indent came with Python 3.9: test_the_fallback_gives_the_expected_file checks the fallback here")
        for space, level in self.CASES:
            want, got = self.parse(), self.parse()
            std(want, space=space, level=level)
            with self.without_elementtree_indent():
                self.MC.indent(got, space=space, level=level)
            self.assertEqual(self.ET.tostring(got), self.ET.tostring(want), (space, level))
            self.assertEqual(self.ET.tostring(want), self.expected(space, level), (space, level))
        want = self.parse()
        std(want, space="  ")
        with self.without_elementtree_indent():
            self.assertEqual(self.MC.xml_bytes(self.parse()), self.ET.tostring(want, encoding="utf-8", xml_declaration=True) + b"\n")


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
        named = "wazuh/intelligence-data tools/ruleset-migration 0.0.0-stand-in at commit %s (local folder), NOT the pinned version" % _COMMIT
        self.assertIn("ruleset tool %s" % named, log)
        rc, v = _run(["bash", out, "--version"])
        self.assertEqual(rc, 0, v)
        self.assertIn("ruleset tool %s" % named, v)
        self.assertTrue(v.splitlines()[1].endswith(": embedded"), v)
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
        self.assertIn("version 0.0.0-stand-in\n", src)
        self.assertIn("pin override\n", src)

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
        rc, v = _run(["bash", os.path.join(SRC, "migrate.sh"), "--version"], {"WM_RMIG_COMMIT": _COMMIT, "WM_RMIG_VERSION": "1.3.1",
                                                                               "WM_RMIG_PIN": "pinned"})
        self.assertEqual(rc, 0, v)
        self.assertIn("ruleset tool (rmig) 1.3.1 at commit %s, the pinned version;" % _COMMIT, v)
        rc, v = _run(["bash", os.path.join(SRC, "migrate.sh"), "--version"], {"WM_RMIG_COMMIT": _COMMIT, "WM_RMIG_VERSION": "0.1.0",
                                                                               "WM_RMIG_PIN": "override"})
        self.assertIn("ruleset tool (rmig) 0.1.0 at commit %s, NOT the pinned version 1.3.1 (tag rmig-v1.3.1, commit " % _COMMIT, v)
        rc, v = _run(["bash", os.path.join(SRC, "migrate.sh"), "--version"], {"WM_RMIG_COMMIT": None})
        self.assertIn("ruleset tool (rmig) not carried (run from the source tree; the build pins 1.3.1 (tag rmig-v1.3.1, commit ", v)

    def test_the_check_names_the_embedded_commit(self):
        t = _tmpdir(self)
        d = os.path.join(t, "ruleset-tool")
        shutil.copytree(_STAND_IN, d)
        open(os.path.join(d, "SOURCE"), "w").write("repository x\npath y\ncommit %s\nfrom z\n" % _COMMIT)
        rc, out = _run([sys.executable, os.path.join(SRC, "mig_helper.py"), "rmig-check", d])
        self.assertEqual(rc, 0, out)
        self.assertIn("at commit %s:" % _COMMIT[:12], out)
        self.assertNotIn("tested with", out)
        open(os.path.join(d, "SOURCE"), "a").write("version 1.0.0\n")
        rc, out = _run([sys.executable, os.path.join(SRC, "mig_helper.py"), "rmig-check", d])
        self.assertIn(" 1.0.0 at commit %s:" % _COMMIT[:12], out)


class TheManifestPinsTheRulesetTool(unittest.TestCase):
    """The build took the ruleset tool at main, so two builds of the same tree could carry different ones. The build
    manifest pins it as it pins the identity tool: version, tag, commit and content fingerprint."""

    def test_the_pin(self):
        m = json.load(open(os.path.join(SRC, "manifest", "builds.json")))
        r = m["ruleset_tool"]
        self.assertEqual((r["repository"], r["path"]), ("wazuh/intelligence-data", "tools/ruleset-migration"))
        self.assertEqual((r["version"], r["tag"]), ("1.3.1", "rmig-v1.3.1"))
        self.assertEqual(r["commit"], "eec36f428ab4bffee0e4fb683c6770e5ffacd6ad")
        self.assertRegex(r["fingerprint"], r"^[0-9a-f]{16}$")
        self.assertNotIn("no commit is pinned", json.dumps(r))
        self.assertIn("validated by QA", r["embedded"])


def _pinned_tree(case, commit=_COMMIT):
    """A copy of the source tree whose build manifest pins the stand-in at `commit` (its content fingerprint, as the
    build computes it): the build cases of the pin, without the private repository."""
    t = _tmpdir(case)
    src = os.path.join(t, "src")
    shutil.copytree(SRC, src, ignore=shutil.ignore_patterns("__pycache__"))
    rc, log = _run(["bash", os.path.join(src, "build-wazuh-migrate.sh"), "--out", os.path.join(t, "probe.sh")],
                   {"RMIG_SRC_DIR": _STAND_IN, "RMIG_SRC_COMMIT": commit})
    case.assertEqual(rc, 0, log)
    fp = re.findall(r"content fingerprint ([0-9a-f]{16})", log)[-1]
    p = os.path.join(src, "manifest", "builds.json")
    m = json.load(open(p))
    m["ruleset_tool"].update(version="0.0.0-stand-in", tag="rmig-v0.0.0-stand-in", commit=commit, fingerprint=fp)
    json.dump(m, open(p, "w"), indent=1)
    return t, src


def _fake_git(case, t, commit, content):
    """A git on PATH that 'fetches' `content` (a folder with rmig/) as tools/ruleset-migration at `commit`, and records
    the ref it was asked for."""
    log = os.path.join(t, "git.log")
    body = ('echo "$*" >> %s\n'
            'case " $* " in\n'
            '  *" checkout "*) mkdir -p tools && cp -a %s tools/ruleset-migration;;\n'
            '  *" rev-parse HEAD"*) echo %s;;\n'
            'esac\nexit 0\n' % (log, content, commit))
    return _stub(os.path.join(t, "bin"), "git", body), log


class TheBuildTakesThePinnedRulesetTool(unittest.TestCase):
    """The build fetched the ruleset tool at main: whatever main held that day went into the file. It now fetches the
    tag the manifest pins and refuses a copy whose commit or content differ; RMIG_REF and RMIG_SRC_DIR still take
    another one, for testing, and the file then says it is not the pinned version."""

    def test_the_default_build_fetches_the_pinned_tag_and_says_so(self):
        t, src = _pinned_tree(self)
        bin_, glog = _fake_git(self, t, _COMMIT, _STAND_IN)
        out = os.path.join(t, "wazuh-migrate.sh")
        rc, log = _run(["bash", os.path.join(src, "build-wazuh-migrate.sh"), "--out", out],
                       dict(_NO_RULESET_SOURCE, PATH=bin_ + ":" + os.environ["PATH"], INTELLIGENCE_DATA_TOKEN="x"))
        self.assertEqual(rc, 0, log)
        self.assertIn("origin rmig-v0.0.0-stand-in", open(glog).read())
        named = "0.0.0-stand-in at commit %s (tag rmig-v0.0.0-stand-in, the pinned version)" % _COMMIT
        self.assertIn(named, log)
        self.assertNotIn("WARNING", log)
        rc, v = _run(["bash", out, "--version"])
        self.assertIn(named + ": embedded", v)
        rc, st = _run(["bash", out, "--self-test"])
        self.assertEqual(rc, 0, st)
        self.assertIn("self-test passed", st)
        self.assertIn("pin pinned\n", _payload_tar(out).extractfile("ruleset-tool/SOURCE").read().decode())

    def test_a_tag_that_gives_other_content_is_refused(self):
        t, src = _pinned_tree(self)
        other = os.path.join(t, "moved")
        shutil.copytree(_STAND_IN, other)
        open(os.path.join(other, "rmig", "cli.py"), "a").write("# changed after the tag was pinned\n")
        for commit, content in ((_COMMIT, other), ("4567cdef" * 5, _STAND_IN)):
            bin_, _ = _fake_git(self, t, commit, content)
            out = os.path.join(t, "wazuh-migrate.sh")
            rc, log = _run(["bash", os.path.join(src, "build-wazuh-migrate.sh"), "--out", out],
                           dict(_NO_RULESET_SOURCE, PATH=bin_ + ":" + os.environ["PATH"], INTELLIGENCE_DATA_TOKEN="x"))
            self.assertEqual(rc, 1, log)
            self.assertIn("the ruleset tool could not be embedded: wazuh/intelligence-data tools/ruleset-migration at "
                          "rmig-v0.0.0-stand-in is now commit %s" % commit, log)
            self.assertIn("the manifest pins commit %s" % _COMMIT, log)
            self.assertIn("No file was written.", log)
            self.assertFalse(os.path.exists(out) or os.path.exists(out + ".part"))

    def test_another_ref_or_folder_is_embedded_and_said_not_pinned(self):
        t, src = _pinned_tree(self)
        other = os.path.join(t, "other")
        shutil.copytree(_STAND_IN, other)
        open(os.path.join(other, "rmig", "cli.py"), "a").write("# a branch under test\n")
        bin_, glog = _fake_git(self, t, "89abcdef" * 5, other)
        out = os.path.join(t, "wazuh-migrate.sh")
        rc, log = _run(["bash", os.path.join(src, "build-wazuh-migrate.sh"), "--out", out],
                       dict(_NO_RULESET_SOURCE, PATH=bin_ + ":" + os.environ["PATH"], INTELLIGENCE_DATA_TOKEN="x", RMIG_REF="main"))
        self.assertEqual(rc, 0, log)
        self.assertIn("origin main", open(glog).read())
        self.assertIn("WARNING: this build embeds a ruleset tool that is not the pinned version", log)
        self.assertIn("at commit %s (fetched at main), NOT the pinned version 0.0.0-stand-in (tag rmig-v0.0.0-stand-in, "
                      "commit %s)" % ("89abcdef" * 5, _COMMIT), log)
        rc, v = _run(["bash", out, "--version"])
        self.assertIn("NOT the pinned version", v)
        rc, log = _run(["bash", os.path.join(src, "build-wazuh-migrate.sh"), "--out", out], {"RMIG_SRC_DIR": other, "RMIG_SRC_COMMIT": _COMMIT})
        self.assertEqual(rc, 0, log)
        self.assertIn("(local folder), NOT the pinned version", log)          # the pinned commit with other content
        os.remove(out)
        rc, log = _run(["bash", os.path.join(src, "build-wazuh-migrate.sh"), "--out", out],
                       {"RMIG_SRC_DIR": other, "RMIG_SRC_COMMIT": _COMMIT, "RMIG_REQUIRE_PIN": "1"})
        self.assertEqual(rc, 1, log)
        self.assertIn("No file was written.", log)
        self.assertFalse(os.path.exists(out))
        rc, log = _run(["bash", os.path.join(src, "build-wazuh-migrate.sh"), "--out", out],
                       {"RMIG_SRC_DIR": _STAND_IN, "RMIG_SRC_COMMIT": _COMMIT, "RMIG_REQUIRE_PIN": "1"})
        self.assertEqual(rc, 0, log)
        self.assertIn("(tag rmig-v0.0.0-stand-in, the pinned version)", log)     # a local copy of the pinned one is pinned


class TheWorkflowsTakeThePinnedRulesetTool(unittest.TestCase):
    """The build workflow embedded the ruleset tool at main by default, and the pull request check tested against main.
    Both take the manifest's tag; the build workflow's reference, when given, overrides it and its summary says so."""

    def wf(self, name):
        for d in (os.environ.get("MIG_TEST_WORKFLOWS"), os.path.join(os.path.dirname(SRC), "export", "workflows"),
                  os.path.join(os.path.dirname(os.path.dirname(SRC)), ".github", "workflows")):
            if d and os.path.isfile(os.path.join(d, name)):
                return open(os.path.join(d, name)).read()
        self.skipTest("the workflows are not beside the tool")

    def test_the_build_workflow(self):
        w = self.wf("5_builder_migration_tool.yml")
        self.assertNotIn("default: '5.0.1'", w)
        self.assertEqual(w.count("default: ''"), 2)
        self.assertIn("ref: ${{ steps.rmig.outputs.ref }}", w)
        self.assertIn('["ruleset_tool"]', w)
        self.assertIn("RMIG_REQUIRE_PIN: ${{ steps.rmig.outputs.require_pin }}", w)
        self.assertIn("**Ruleset tool version**", w)
        self.assertIn("**Ruleset tool pin**", w)
        self.assertIn("override (not the pinned version)", w)

    def test_the_build_runs_no_unit_tests_only_a_smoke_test(self):
        """The build ran the unit tests on the build machine (as root, where they do not belong); they run on pull
        requests. The build only checks the file it built."""
        w = self.wf("5_builder_migration_tool.yml")
        self.assertNotIn("run_tests.sh", w)
        self.assertNotIn("unittest", w)
        self.assertIn("bash wazuh-migrate.sh --self-test", w)
        self.assertIn("bash wazuh-migrate.sh --version", w)
        self.assertIn("run_tests.sh", self.wf("5_check_migration_tool.yaml"))

    def test_the_pull_request_check(self):
        w = self.wf("5_check_migration_tool.yaml")
        self.assertNotIn("ref: main", w)
        self.assertIn("ref: ${{ steps.rmig.outputs.ref }}", w)
        self.assertIn('RMIG_REQUIRE_PIN: "1"', w)

    @staticmethod
    def matrix_entries(w):
        """Each entry of the check's matrix (from "- part:" to the next one) as {key: value}."""
        block = w[w.index("        include:\n"):w.index("\n    env:\n")]
        return [dict(re.findall(r"(?m)^\s*(\w+): (.+?)\s*$", "part: " + e)) for e in block.split("- part: ")[1:]]

    def test_the_pull_request_check_runs_every_test_file_once(self):
        """The check took an hour with every test file in one job: the files run in parallel jobs, each file of
        run_tests.sh in exactly one job, and one job builds the file. An entry on another Python runs again test files
        that have their job (an extra run, not their home) and builds nothing."""
        w = self.wf("5_check_migration_tool.yaml")
        entries = self.matrix_entries(w)
        every = re.search(r"(?m)^MODULES=\((.*)\)$", open(os.path.join(_HERE, "run_tests.sh")).read()).group(1).split()
        homes = [e for e in entries if "python" not in e]
        named = [m for e in homes for m in e["modules"].split()]
        self.assertEqual(sorted(named), sorted(every))
        self.assertEqual(len(set(e["part"] for e in entries)), len(entries))
        self.assertEqual([e.get("build") for e in entries].count("true"), 1)
        self.assertEqual(w.count("build: true"), 1)
        for e in entries:
            if "python" in e:
                self.assertNotIn("build", e, e)
                self.assertTrue(e["modules"].split(), e)
                self.assertLessEqual(set(e["modules"].split()), set(every), e)
                self.assertEqual(len(set(e["modules"].split())), len(e["modules"].split()), e)
        self.assertIn("run_tests.sh ${{ matrix.modules }}", w)

    def test_the_pull_request_check_runs_on_the_oldest_python_the_tool_takes(self):
        """The tool runs on Python 3.8 and the check ran only 3.12: a call that needs 3.9+ got in unseen. One entry runs
        the settings (the converters' own tests among them), import and tool tests on 3.8, the others on 3.12."""
        w = self.wf("5_check_migration_tool.yaml")
        old = [e for e in self.matrix_entries(w) if e.get("python") == "'3.8'"]
        self.assertEqual(len(old), 1, w)
        self.assertEqual(sorted(old[0]["modules"].split()), ["test_import", "test_settings", "test_tool"])
        self.assertIn("python-version: ${{ matrix.python || '3.12' }}", w)
        self.assertEqual(re.findall(r"(?m)^\s+python-version: (.+)$", w), ["${{ matrix.python || '3.12' }}"])

    def test_the_runner_takes_test_file_names(self):
        rc, out = _run(["bash", os.path.join(_HERE, "run_tests.sh"), "test_nothing"])
        self.assertEqual(rc, 2, out)
        self.assertIn("no test file test_nothing", out)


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
    """The Wazuh 5.0.1 manager image (and some minimal systems) has no tar and no gzip: the one file stopped at once,
    "tar: command not found", before anything ran. Without them the launcher unpacks itself with python3's tarfile:
    the python3 on the PATH, else the one Wazuh 5.0.1 (or 4.x) includes; --self-test passes both ways and says which."""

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

    def test_a_reference_file_that_is_not_in_the_tool_fails_the_self_test(self):
        """5.0.1 RC 1: the bump changed the name settings_stage.py reads, not the file; only the import found out"""
        tree = os.path.join(self.t, "no-ranges")
        shutil.copytree(SRC, tree, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        os.remove(os.path.join(tree, "converter", "ranges-5.0.0.json"))
        out = os.path.join(self.t, "no-ranges.sh")
        build(tree, out, "022")
        rc, st = self.run_file(out, "--self-test")
        self.assertEqual(rc, 1, st)
        self.assertIn("self-test FAILED: settings_stage.py reads converter/ranges-5.0.0.json, which is not in the file", st)
        self.assertNotIn("self-test passed", st)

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


# a python3 older than 3.8 (CentOS 7, RHEL 8, Amazon Linux 2): the version checks fail, anything else runs as 3.6 would
# fail at the first 3.7+ call; here it fails every call that is not the real interpreter's own work
_OLD_PY = r'''#!/bin/sh
case "$*" in *version_info*) echo 3.6; exit 1;; esac
echo "  File \"<old python>\", line 1: SyntaxError: invalid syntax" >&2; exit 1
'''


class TheLauncherFindsAPython38(unittest.TestCase):
    """Wazuh 4.x on CentOS 7, RHEL 8 or Amazon Linux 2, whose python3 is 3.6 or 3.7: the export stopped with an argparse
    traceback and --self-test said "a Python file does not parse". The launcher now takes a Python 3.8 or later: python3,
    else python3.8 to python3.13 on the PATH, else the one the Wazuh manager includes, put first on the PATH of the run;
    with none, the self-test and the run say what to install, and nothing is changed."""

    STUB = r'''#!/usr/bin/env bash
echo "RAN $*"
echo "PY=$(readlink "$(command -v python3)")"
'''

    @classmethod
    def setUpClass(cls):
        cls.t = tempfile.mkdtemp(prefix="oldpy-")
        tree = os.path.join(cls.t, "src")
        shutil.copytree(SRC, tree, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        cls.out = os.path.join(cls.t, "wazuh-migrate.sh")
        build(tree, cls.out, "022")
        open(os.path.join(tree, "migrate.sh"), "w").write(cls.STUB)
        cls.stubbed = os.path.join(cls.t, "stubbed.sh")
        build(tree, cls.stubbed, "022")
        cls.oldpy = _path_without(os.path.join(cls.t, "oldpy"), "python3")
        _stub(cls.oldpy, "python3", _OLD_PY.replace("#!/bin/sh\n", ""))
        cls.root4 = os.path.join(cls.t, "root4")
        cls.py4 = os.path.join(cls.root4, "var", "ossec", "framework", "python", "bin", "python3")
        os.makedirs(os.path.dirname(cls.py4))
        os.symlink(sys.executable, cls.py4)
        cls.py38 = os.path.join(cls.t, "py38")
        os.makedirs(cls.py38)
        os.symlink(sys.executable, os.path.join(cls.py38, "python3.9"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.t, True)

    def run_file(self, f, *args, **env):
        home = tempfile.mkdtemp(prefix="home-", dir=self.t)
        os.chmod(home, 0o700)
        return _run(["bash", f] + list(args), dict({"WAZUH_MIGRATE_TMP": home, "PATH": self.oldpy}, **env))

    def test_the_wazuh_4x_python_runs_the_tool(self):
        rc, out = self.run_file(self.out, "--self-test", WM_ROOT=self.root4)
        self.assertEqual(rc, 0, out)
        self.assertIn("python: %s (" % self.py4, out)
        self.assertIn("scripts: every bash and Python file parses", out)
        self.assertIn("self-test passed", out)
        rc, out = self.run_file(self.stubbed, "export", WM_ROOT=self.root4)
        self.assertEqual(rc, 0, out)
        self.assertIn("RAN export", out)
        self.assertIn("PY=%s\n" % self.py4, out)          # the python3 every step of the run calls

    def test_a_python3_dot_n_package_runs_the_tool(self):
        rc, out = self.run_file(self.out, "--self-test", PATH=self.py38 + ":" + self.oldpy)
        self.assertEqual(rc, 0, out)
        self.assertIn("python: %s (" % os.path.join(self.py38, "python3.9"), out)
        self.assertIn("self-test passed", out)

    def test_a_good_python3_on_the_path_is_left_as_it_is(self):
        rc, out = self.run_file(self.stubbed, "export", PATH=os.environ["PATH"], WM_ROOT=self.root4)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("PY=%s" % self.py4, out)

    def test_without_any_python_38_the_self_test_says_what_to_install(self):
        rc, out = self.run_file(self.out, "--self-test")
        self.assertEqual(rc, 1, out)
        self.assertIn("self-test FAILED: this machine has no Python 3.8 or later to run the tool (the file itself is whole: "
                      "its sha256 matches). Install a Python 3.8 or later package of this system: migration guide, "
                      "\"Requirements\"", out)
        self.assertNotIn("does not parse", out)
        self.assertNotIn("SyntaxError", out)


_ARRAY_EXP = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\[([@*])\]")


def _bash_files(tree):
    """Every bash file of the tool: *.sh, and any file whose first line runs bash."""
    out = []
    for r, ds, fs in os.walk(tree):
        ds[:] = [d for d in ds if d != "__pycache__"]
        for f in fs:
            p = os.path.join(r, f)
            try:
                first = open(p, "rb").readline()
            except OSError:
                continue
            if f.endswith(".sh") or (first.startswith(b"#!") and b"bash" in first):
                out.append(p)
    return sorted(out)


def _bash42_refused(text):
    """[(line, expansion)] of each ${a[@]...} or ${a[*]...} that bash 4.2 refuses under set -u when the array is empty
    ("a[@]: unbound variable"; bash 4.4 allows it): any form but the -, +, :- and :+ ones, unless it sits inside such a
    form of the same array (${a[@]+"${a[@]}"}, ${a[*]:+${a[*]%% *}}). ${#a[@]} and ${!a[@]} are allowed. Whole-line
    comments are left out."""
    text = "\n".join(" " * len(l) if l.lstrip().startswith("#") else l for l in text.split("\n"))

    def guard(m):
        r = text[m.end():m.end() + 2]
        return r[:1] in ("-", "+") or r in (":-", ":+")

    def close(i):
        depth = 0
        for j in range(i, len(text)):
            depth += {"{": 1, "}": -1}.get(text[j], 0)
            if depth == 0:
                return j
        return len(text)
    spans = [(m.start(), close(m.start() + 1), m.group(1)) for m in _ARRAY_EXP.finditer(text) if guard(m)]
    return [(text.count("\n", 0, m.start()) + 1, m.group(0)) for m in _ARRAY_EXP.finditer(text)
            if not guard(m) and not any(a < m.start() < b and n == m.group(1) for a, b, n in spans)]


class Bash42(unittest.TestCase):
    """Amazon Linux 2 and CentOS 7 have bash 4.2, which under set -u refuses "${a[@]}" and ${a[*]} on an empty array: the
    export of every all-in-one stopped there ("loc[@]: unbound variable"), with Wazuh 4.x already stopped. Every such
    expansion of the tool's bash files is guarded (${a[@]+"${a[@]}"}, ${a[*]-}), and no bash 4.3 or later feature is
    used. The whole suite was also run with the bash 4.2 of CentOS 7 first on the PATH."""

    def test_no_array_expansion_bash_42_refuses(self):
        files = _bash_files(SRC)
        self.assertIn(os.path.join(SRC, "migrate.sh"), files)
        self.assertIn(os.path.join(SRC, "cluster", "remote.sh"), files)
        self.assertIn(os.path.join(SRC, "build-wazuh-migrate.sh"), files)      # the one-file launcher is written there
        bad = ["%s:%d %s" % (os.path.relpath(p, SRC), n, x) for p in files for n, x in _bash42_refused(open(p).read())]
        self.assertEqual(bad, [])

    def test_the_check_finds_what_bash_42_refuses(self):
        for x in ('f "${a[@]}"', "echo ${a[*]}", 'x=" ${need[*]} "', 'b=("${a[@]}")', 'echo "${a[@]:1}"',
                  'echo "${a[*]%% *}"', 'echo "${a[@]/x/y}"', 'for x in "${a[@]}"; do :; done'):
            self.assertEqual(len(_bash42_refused(x)), 1, x)
        for x in ('f ${a[@]+"${a[@]}"}', "echo ${a[*]-}", 'echo "${a[*]:-none}"', 'echo "${#a[@]}"', 'echo "${!h[@]}"',
                  'echo "${a[*]:+${a[*]%% *}}"', '  # f "${a[@]}"', 'echo "$@" "${@:2}"', 'f ${b[@]+"${b[@]}"} ${c[@]+"${c[@]}"}'):
            self.assertEqual(_bash42_refused(x), [], x)
        self.assertEqual(_bash42_refused('f ${b[@]+"${a[@]}"}'), [(1, "${a[@]")])      # another array's guard does not count

    def test_a_subshell_is_told_by_its_process_id(self):
        """bash 4.2 leaves BASH_SUBSHELL at 0 in a process substitution: a `tail` that failed in `done < <(tail ...)` (the
        sweep at the end of an import, before its status file exists) said "Stopped: the tool met an error it did not
        expect" while the run went on. The error traps tell a subshell by its process ID; one in the main part still
        stops (with bash 4.2 first on the PATH this runs under it)."""
        text = open(os.path.join(SRC, "migrate.sh")).read()
        self.assertNotRegex(text, r"\$\{?BASH_SUBSHELL")
        trap = re.search(r"(?m)^STEP_ERR_TRAP=.*$", text).group(0)
        code = trap + "\nset -Eeuo pipefail; trap \"$STEP_ERR_TRAP\" ERR\n" \
            "f() { local l; while read -r l; do :; done < <(tail -n +1 /nonexistent/status 2>/dev/null); echo READ; }\n" \
            "f; ( false ) || echo SUBSHELL; false; echo NOT REACHED\n"
        probe = os.path.join(_tmpdir(self), "probe.sh")
        with open(probe, "w") as f:
            f.write(code)
        p = subprocess.run(["bash", probe], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
        out = p.stdout.decode()
        self.assertEqual(p.returncode, 1, out)
        self.assertEqual([l for l in out.splitlines() if l.startswith("STEP STOPPED")],
                         ['STEP STOPPED: the command "false" exited 1 (line 4 of probe.sh)'], out)
        self.assertIn("READ\nSUBSHELL\n", out)
        self.assertNotIn("NOT REACHED", out)

    def test_no_bash_43_or_later_feature(self):
        later = re.compile(r"\b(?:declare|local|typeset) -n\b|\$\{[A-Za-z_][A-Za-z0-9_]*(?:\[[^]]*\])?@[QEPAaKkUuL]\}|"
                           r"\b(?:mapfile|readarray)\b[^\n;|]* -d\b|\$\{[A-Za-z_][A-Za-z0-9_]*\[-[0-9]+\]\}|\bwait -[nfp]\b|"
                           r"\binherit_errexit\b|\blocal -\s|\bEPOCH(?:SECONDS|REALTIME)\b|\bSRANDOM\b|\bBASH_ARGV0\b")
        bad = []
        for p in _bash_files(SRC):
            for n, line in enumerate(open(p), 1):
                if not line.lstrip().startswith("#") and later.search(line):
                    bad.append("%s:%d %s" % (os.path.relpath(p, SRC), n, line.strip()[:120]))
        self.assertEqual(bad, [])
        for x in ("local -n ref=x", 'echo "${v@Q}"', "mapfile -t -d '' a < f", 'echo "${a[-1]}"', "wait -n", "shopt -s inherit_errexit"):
            self.assertTrue(later.search(x), x)


class GpgTwoZero(unittest.TestCase):
    """CentOS 7 and Amazon Linux 2 have gpg 2.0.22, which refused --pinentry-mode ("invalid option"), and Ubuntu 18.04's
    2.2.4 refused --no-symkey-cache: the export could not write its file. The options are given only to the gpg that
    knows them; the packet format is the same (gpg 2.4 opens a file gpg 2.0 wrote, checked on CentOS 7 and Amazon Linux 2)."""

    def args_with(self, version):
        t = _tmpdir(self)
        log = os.path.join(t, "args")
        _stub(os.path.join(t, "bin"), "gpg", 'case "$1" in --version) echo "gpg (GnuPG) %s"; echo "libgcrypt 1.5.3";; '
              '*) printf "%%s\\n" "$@" > "%s";; esac\n' % (version, log))
        with mock.patch.dict(os.environ, {"PATH": os.path.join(t, "bin") + os.pathsep + os.environ["PATH"]}):
            ef = helpers.load(os.path.join(SRC, "export_file.py"), "export_file_gpg_%s" % version.replace(".", "_"))
            g = ef.Gpg(t)
            try:
                g.popen(["--symmetric"], "a passphrase", stdout=subprocess.DEVNULL).wait()
            finally:
                g.close()
        return open(log).read().split()

    def test_gpg_20_gets_only_the_options_it_knows(self):
        a = self.args_with("2.0.22")
        self.assertNotIn("--pinentry-mode", a)
        self.assertNotIn("--no-symkey-cache", a)
        self.assertNotIn("--no-auto-key-retrieve", a)
        self.assertIn("--passphrase-fd", a)
        self.assertEqual(a[-1], "--symmetric")

    def test_gpg_224_gets_loopback_but_no_symkey_cache_option(self):
        a = self.args_with("2.2.4")
        self.assertIn("--pinentry-mode", a)
        self.assertNotIn("--no-symkey-cache", a)

    def test_a_current_gpg_gets_every_option(self):
        a = self.args_with("2.4.4")
        for o in ("--pinentry-mode", "loopback", "--no-symkey-cache", "--no-auto-key-retrieve", "--passphrase-fd"):
            self.assertIn(o, a)


class TheWazuh4RootCaIsTakenByNewPython(unittest.TestCase):
    """Python 3.13 and later turn on VERIFY_X509_STRICT in ssl.create_default_context(), and that check refuses a CA
    without the Key Usage extension. The root CA of the Wazuh 4.14 installation assistant has CA:TRUE and no Key Usage,
    so on Ubuntu 26.04 (Python 3.14) the export stopped at "users" with "CA cert does not include key usage extension".
    Every TLS context the tool builds clears that one flag; the chain is still checked against the CA."""
    LINE = 'verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)'

    @classmethod
    def setUpClass(cls):
        import ssl
        import threading
        import http.server
        cls.d = tempfile.mkdtemp(prefix="b43-x509-")
        ext = os.path.join(cls.d, "ext.cnf")
        open(ext, "w").write("[req]\ndistinguished_name=dn\n[dn]\n[ca]\nbasicConstraints=critical,CA:TRUE\nsubjectKeyIdentifier=hash\n"
                             "[srv]\nsubjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\n")

        def ossl(*a):
            p = subprocess.run(["openssl"] + list(a), cwd=cls.d, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            assert p.returncode == 0, p.stdout.decode(errors="replace")
        # as the 4.14 installation assistant makes it: CA:TRUE, no Key Usage
        ossl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Wazuh root CA 4.x", "-keyout",
             "root-ca.key", "-out", "root-ca.pem", "-config", ext, "-extensions", "ca")
        ossl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1", "-keyout", "srv.key", "-out", "srv.csr")
        ossl("x509", "-req", "-in", "srv.csr", "-CA", "root-ca.pem", "-CAkey", "root-ca.key", "-CAcreateserial", "-days", "2",
             "-out", "srv.pem", "-extfile", ext, "-extensions", "srv")
        cls.ca = os.path.join(cls.d, "root-ca.pem")
        assert "Key Usage" not in subprocess.run(["openssl", "x509", "-in", cls.ca, "-noout", "-text"],
                                                 stdout=subprocess.PIPE).stdout.decode()

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                b = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def log_message(self, *a):
                pass
        cls.srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        sc = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sc.load_cert_chain(os.path.join(cls.d, "srv.pem"), os.path.join(cls.d, "srv.key"))
        cls.srv.socket = sc.wrap_socket(cls.srv.socket, server_side=True)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = "https://127.0.0.1:%d" % cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        shutil.rmtree(cls.d, True)

    def call(self, mh):
        with mock.patch.dict(os.environ, {"MIG_IDX_URL": self.url, "MIG_IDX_CAFILE": self.ca}):
            return mh.idx("GET", "/", "x")

    def dump_call(self):
        d = helpers.load(os.path.join(SRC, "dump.py"), "dump_b43_x509", extra_path=SRC)
        c = d.Client(self.url, "admin", "x", cafile=self.ca)
        c._connect()
        c.conn.request("GET", "/")
        return c.conn.getresponse().status

    @unittest.skipUnless(sys.version_info >= (3, 13), "needs Python 3.13 or later, where create_default_context() turns on "
                         "VERIFY_X509_STRICT; this run has Python %d.%d (the case below forces the flag)" % sys.version_info[:2])
    def test_the_4x_root_ca_on_this_python(self):
        print("# Python %s" % sys.version.split()[0], file=sys.stderr)
        mh = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_b43_x509", extra_path=SRC)
        self.assertEqual(self.call(mh), (200, {"ok": True}))
        self.assertEqual(self.dump_call(), 200)

    def test_the_4x_root_ca_with_the_flag_python_313_turns_on(self):
        import ssl
        real = ssl.create_default_context

        def strict(*a, **k):        # what Python 3.13 and later do by default
            c = real(*a, **k)
            c.verify_flags |= ssl.VERIFY_X509_STRICT
            return c
        with mock.patch("ssl.create_default_context", strict):
            # the guard: with the flag on, this CA is refused, as on Ubuntu 26.04
            c = strict(cafile=self.ca)
            with self.assertRaises(OSError) as e:          # URLError wrapping the SSLError
                import urllib.request
                urllib.request.urlopen(self.url, context=c, timeout=10)
            self.assertIn("key usage", str(e.exception).lower())
            mh = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_b43_x509s", extra_path=SRC)
            self.assertEqual(self.call(mh), (200, {"ok": True}))
            self.assertEqual(self.dump_call(), 200)

    def test_another_ca_is_still_refused(self):
        other = os.path.join(self.d, "other.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=other",
                        "-keyout", os.path.join(self.d, "other.key"), "-out", other], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        mh = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_b43_x509o", extra_path=SRC)
        with mock.patch.dict(os.environ, {"MIG_IDX_URL": self.url, "MIG_IDX_CAFILE": other}):
            code, _ = mh.idx("GET", "/", "x")
        self.assertNotEqual(code, 200)

    def test_every_tls_context_clears_the_flag(self):
        """A static check, so a new site cannot miss it: every create_default_context() in the source, the Python embedded
        in migrate.sh included, is followed on the next line by the flag clear."""
        sites, missed = 0, []
        for root, _, files in os.walk(SRC):
            for f in files:
                if not f.endswith((".py", ".sh")):
                    continue
                with open(os.path.join(root, f), errors="replace") as h:
                    lines = h.read().splitlines()
                for i, l in enumerate(lines):
                    if "create_default_context(" in l and not l.lstrip().startswith("#"):
                        sites += 1
                        if i + 1 >= len(lines) or self.LINE not in lines[i + 1]:
                            missed.append("%s:%d" % (os.path.relpath(os.path.join(root, f), SRC), i + 1))
        self.assertGreaterEqual(sites, 11)
        self.assertEqual(missed, [])
