"""The fold of the three end-to-end runs (E2-rpm, E2-deb, E2-cluster) into src/, and the gaps they named that were
closed without a lab."""
import contextlib
import hashlib
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import tokenize
import types
import unittest
from unittest import mock

import helpers

SRC = helpers.SRC
MIGRATE = os.path.join(SRC, 'migrate.sh')

H = helpers.load(os.path.join(SRC, "mig_helper.py"), "e2_mig_helper")
IS = helpers.load(os.path.join(SRC, "identity_stage.py"), "e2_identity_stage")
SS = helpers.load(os.path.join(SRC, "settings_stage.py"), "e2_settings_stage")
FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "e2_fleet_upgrade")
BS = helpers.load(os.path.join(SRC, "bundle_secrets.py"), "e2_bundle_secrets")

CONF4 = "<agent_config>\n  <syscheck>\n    <prefilter_cmd>/usr/sbin/prelink -y</prefilter_cmd>\n  </syscheck>\n</agent_config>\n"
CLEANED = "<agent_config>\n  <syscheck>\n  </syscheck>\n</agent_config>\n"


def quiet(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        r = fn(*a, **k)
    return r, buf.getvalue()


def write(p, content):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb" if isinstance(content, bytes) else "w") as f:
        f.write(content)
    return p


# ------------------------------------------------------------------------------------------------ E2-rpm fix 01
def pep701_fstrings(path):
    """f-strings only Python 3.12 parses (PEP 701): a quote inside a replacement field that closes the enclosing literal
    on 3.8 to 3.11. ast.parse(feature_version=(3, 8)) on 3.12 accepts them, which is how indexer_stage.py line 144
    passed the merge's 3.8 check and failed on RHEL 9's Python 3.9."""
    if not hasattr(tokenize, "FSTRING_START"):
        return []           # before 3.12 the parser itself refuses them
    bad, stack = [], []

    def quote(s):
        s = s.lstrip("rRbBuUfF")
        return s[:3] if s[:3] in ('"""', "'''") else s[:1]
    with open(path) as f:
        for tok in tokenize.generate_tokens(f.readline):
            if tok.type == tokenize.FSTRING_START:
                q = quote(tok.string)
                if stack and q.startswith(stack[-1]):
                    bad.append("%s:%d" % (path, tok.start[0]))
                stack.append(q)
            elif tok.type == tokenize.FSTRING_END:
                stack.pop()
            elif tok.type == tokenize.STRING and stack and quote(tok.string).startswith(stack[-1]):
                bad.append("%s:%d" % (path, tok.start[0]))
    return bad


def py_files(root):
    return [os.path.join(r, f) for r, _, fs in os.walk(root) for f in fs if f.endswith(".py")]


class PythonFloorRpm01(unittest.TestCase):
    def test_no_312_only_fstring_anywhere_in_src(self):
        self.assertEqual([b for p in py_files(SRC) for b in pep701_fstrings(p)], [])



# ------------------------------------------------------------------------------------------------ E2-rpm fix 02, gap 7


# ------------------------------------------------------------------------------------------------ E2-rpm fix 03


# ------------------------------------------------------------------------------------------------ rpm 04-06 + deb 1-2




class SettingsStageRecordsUploads(unittest.TestCase):
    def test_the_pass_records_what_it_uploaded_by_exact_name(self):
        t = tempfile.mkdtemp()
        try:
            shutil.copytree(os.path.join(os.path.dirname(__file__), "fixtures", "settings", "groups"), os.path.join(t, "groups4"))
            shared, work = os.path.join(t, "shared"), os.path.join(t, "w")
            for g in os.listdir(os.path.join(t, "groups4")):
                os.makedirs(os.path.join(shared, g))
            ups = []
            with mock.patch.object(SS, "upload_group_conf", lambda g, data: ups.append(g) or (200, {"error": 0})):
                rc, out = quiet(SS.main, ["groups", "--phase", "pre-upgrade", "--groups", os.path.join(t, "groups4"),
                                          "--decisions", os.path.join(t, "d.json"), "--work", work, "--shared", shared])
            self.assertEqual(rc, 0, out)
            rec = json.load(open(os.path.join(work, "uploaded.json")))
            self.assertEqual(sorted(rec), sorted(ups))           # every upload, and only uploads (default's file is not one)
            self.assertNotIn("default", rec)
            f = os.path.join(work, rec["c4-audit"]["agent_conf"])
            self.assertNotIn("prefilter_cmd", open(f).read())
            self.assertEqual(rec["c4-audit"]["sha256"], hashlib.sha256(open(f, "rb").read()).hexdigest())
        finally:
            shutil.rmtree(t, ignore_errors=True)




# ------------------------------------------------------------------------------------------------ E2-deb fix 3
class LoaderWorkersDieWithTheirParentDeb03(unittest.TestCase):
    CODE = r'''
import concurrent.futures, importlib.util, multiprocessing, os, sys
init = None
if sys.argv[1] != "none":
    sys.path.insert(0, os.path.dirname(sys.argv[1]))
    spec = importlib.util.spec_from_file_location("hl", sys.argv[1]); hl = importlib.util.module_from_spec(spec); spec.loader.exec_module(hl)
    init = hl._die_with_parent
ex = concurrent.futures.ProcessPoolExecutor(1, mp_context=multiprocessing.get_context("fork"), initializer=init)
open(sys.argv[2], "w").write(str(ex.submit(os.getpid).result()))
os.kill(os.getpid(), 9)                  # the loader's parent dies hard (the OOM killer, a crash, --stop-after-files)
'''

    def worker_after_parent_kill(self, arg):
        # no pipe to the child: an orphaned worker holding it is exactly what hung migrate.sh (E2-deb G3)
        with tempfile.NamedTemporaryFile("r", delete=False) as f:
            pidfile = f.name
        subprocess.run([sys.executable, "-c", self.CODE, arg, pidfile], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60,
                       env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        pid = int(open(pidfile).read())
        os.unlink(pidfile)
        alive = True
        for _ in range(50):
            try:
                st = open("/proc/%d/status" % pid).read()
                alive = "\nState:\tZ" not in st
            except OSError:
                alive = False
            if not alive:
                break
            time.sleep(0.1)
        if alive:
            os.kill(pid, signal.SIGKILL)
        return alive

    def test_the_worker_dies_with_the_loader(self):
        self.assertFalse(self.worker_after_parent_kill(os.path.join(SRC, "history_load.py")))


    def test_the_loader_pool_uses_it(self):
        self.assertIn("initializer=_die_with_parent", open(os.path.join(SRC, "history_load.py")).read())


# ------------------------------------------------------------------------------------------------ E2-deb fix 4


# ------------------------------------------------------------------------------------------------ identity stage power cut
class IdentityStagePowerCut(unittest.TestCase):
    ORIGINAL = b"host: 0.0.0.0\nport: 55000\nhttps:\n  enabled: yes\n"

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.api_yaml = write(os.path.join(self.t, "api.yaml"), self.ORIGINAL)

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def patches(self, mod):
        return [mock.patch.object(mod, "API_YAML", self.api_yaml), mock.patch.object(mod, "restart_manager", lambda st, why: 0.0),
                mock.patch.object(mod, "log", lambda m: None)] + ([mock.patch.object(mod, "chown_like", lambda p, r: None)])

    def ctx(self, mod):
        st = contextlib.ExitStack()
        for p in self.patches(mod):
            st.enter_context(p)
        return st

    def test_state_and_saved_original_are_fsynced(self):
        with self.ctx(IS), mock.patch("os.fsync", wraps=os.fsync) as fs:
            st = IS.State(os.path.join(self.t, "st"))
            IS.raise_limit(st, 0)
        self.assertGreaterEqual(fs.call_count, 4)          # saved original, state, raised api.yaml, state again


    def _cut_after_raise(self, mod, emptied):
        """raise, then a power cut that empties `emptied` (paths under the state directory or 'api'): the run A picture."""
        with self.ctx(mod):
            st = mod.State(os.path.join(self.t, "st"))
            mod.raise_limit(st, 0)
        for e in emptied:
            open(self.api_yaml if e == "api" else os.path.join(self.t, "st", e), "w").close()
        return os.path.join(self.t, "st")

    def test_an_empty_saved_original_is_never_put_back(self):
        sd = self._cut_after_raise(IS, ["api.yaml.orig"])
        with self.ctx(IS):
            st = IS.State(sd)
            with self.assertRaises(SystemExit) as e:
                IS.put_back_yaml(st)
        self.assertIn("cannot be put back automatically", str(e.exception))
        self.assertTrue(open(self.api_yaml, "rb").read().startswith(IS.RAISED_MARK.encode()))   # left as it was, not emptied


    def test_a_damaged_original_with_an_unraised_live_file_is_saved_again(self):
        st_dir = os.path.join(self.t, "st")
        with self.ctx(IS):
            st = IS.State(st_dir)
            write(st.saved_yaml, b"")                     # the cut came before the raise reached the disk
            st.data["limit"] = {"saved_sha": "x"}
            IS.check_saved_original(st)
        self.assertEqual(open(os.path.join(st_dir, "api.yaml.orig"), "rb").read(), self.ORIGINAL)

    def test_the_raise_is_built_from_the_saved_original_not_an_emptied_live_file(self):
        sd = self._cut_after_raise(IS, ["api"])
        with self.ctx(IS):
            IS.raise_limit(IS.State(sd), 0)
        self.assertIn(b"port: 55000", open(self.api_yaml, "rb").read())


    def test_an_emptied_state_file_is_set_aside_not_a_traceback(self):
        sd = self._cut_after_raise(IS, ["state.json"])
        with self.ctx(IS):
            st = IS.State(sd)
        self.assertIn("damaged_state", st.data)
        pre = os.path.join(self.t, "st-pre")
        write(os.path.join(pre, "state.json"), "")




# ------------------------------------------------------------------------------------------------ E2-deb G11


class BundleSecretsSweep(unittest.TestCase):
    KEY = "0123456789abcdef0123456789abcdef01234567"

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.b = os.path.join(self.t, "bundle")
        write(os.path.join(self.b, "v4", "etc", "client.keys"), "001 ag1 any %s\n" % self.KEY)
        os.makedirs(os.path.join(self.b, "state"))
        self.work = os.path.join(self.t, "work")
        os.makedirs(self.work)

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def tgz(self, path, members):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with tarfile.open(path, "w:gz") as t:
            for name, data in members.items():
                i = tarfile.TarInfo(name)
                i.size = len(data)
                t.addfile(i, io.BytesIO(data))

    def sweep(self, **kw):
        return quiet(BS.sweep, self.b, [self.work], (), False, [self.t], **kw)

    def test_a_carried_value_inside_an_archive_is_found(self):
        """E2-rpm gap 5: values inside a gzip archive were not seen by the raw search."""
        self.tgz(os.path.join(self.b, "logs", "evidence.tar.gz"), {"x/log.txt": ("key %s\n" % self.KEY).encode()})
        rc, out = self.sweep()
        self.assertEqual(rc, 1, out)
        self.assertIn("key of agent 001 in %s:x/log.txt" % os.path.join(self.b, "logs", "evidence.tar.gz"), out)


    def test_an_installer_credentials_archive_in_the_work_directory_is_named_not_failed(self):
        self.tgz(os.path.join(self.work, "v5-install", "wazuh-install-files.tar"),
                 {"wazuh-install-files/wazuh-passwords.txt": b"x", "wazuh-install-files/admin-key.pem": b"-----BEGIN PRIVATE KEY-----\n"})
        rc, out = self.sweep()
        self.assertEqual(rc, 0, out)
        self.assertIn("v5-install/wazuh-install-files.tar (holds installer credentials", out)

    def test_cluster_bundle_values_are_read_from_the_rollback_archive(self):
        shutil.rmtree(os.path.join(self.b, "v4", "etc"))
        self.tgz(os.path.join(self.b, "v4", "rollback", "var-ossec.tar.gz"),
                 {"var/ossec/etc/client.keys": ("002 ag2 any %s\n" % self.KEY).encode(),
                  "var/ossec/etc/ossec.conf": b"<ossec_config><cluster><key>2123456789abcdef0123456789abcdef</key></cluster></ossec_config>",
                  "var/ossec/etc/authd.pass": b"enrollment-password-28-bytes\n"})
        vals = BS.carried_values(self.b)
        self.assertEqual(sorted(vals), ["4.x cluster key", "enrollment password", "key of agent 002"])

    def test_the_identity_stage_state_is_not_another_bundle(self):
        """E2-deb G7: the identity stage keeps its own journal.ndjson; it was named as another migration bundle."""
        write(os.path.join(self.b, "identity-stage", "journal.ndjson"), "{}\n")
        os.makedirs(os.path.join(self.b, "identity-stage", "state"))
        other = os.path.join(self.t, "bundle-a")
        write(os.path.join(other, "journal.ndjson"), "{}\n")
        os.makedirs(os.path.join(other, "state"))
        self.assertEqual(BS.other_bundles(self.b, [self.t]), [os.path.realpath(other)])


# ------------------------------------------------------------------------------------------------ E2-deb G8 (rule 14)
class FeedCompletionLineDebG8(unittest.TestCase):
    LINES = ["2026/11/24 11:06:01 wazuh-manager-modulesd:content-updater: INFO: IndexerDownloader: Consumer 'x' is ready. Starting feed download.",
             "2026/11/24 11:13:55 wazuh-manager-modulesd:content-updater: INFO: IndexerDownloader: Initial load download phase complete — 424972 documents, cursor: '1346239'",
             "2026/11/24 11:13:55 wazuh-manager-modulesd:vulnerability-scanner: INFO: CVE feed fully loaded — per-agent scans unblocked."]

    def test_the_completion_line_is_complete(self):
        t = time.mktime(time.strptime("2026/11/24 11:14:00", "%Y/%m/%d %H:%M:%S"))
        self.assertEqual(H.feed_load_state(self.LINES, t), ("complete", "2026/11/24 11:13:55"))

    def test_a_download_after_the_completion_is_a_new_load(self):
        later = self.LINES + ["2026/11/24 12:00:00 wazuh-manager-modulesd:content-updater: INFO: IndexerDownloader: Consumer 'x' is ready. Starting feed download."]
        t = time.mktime(time.strptime("2026/11/24 12:00:30", "%Y/%m/%d %H:%M:%S"))
        self.assertEqual(H.feed_load_state(later, t)[0], "loading")



# ------------------------------------------------------------------------------------------------ rule 14: wait for the feed


# ------------------------------------------------------------------------------------------------ E2-cluster gap 5
class CertificatePreflightPerNodeClusterGap5(unittest.TestCase):
    NODES = {"wazuh-1": {"ip": "198.51.100.13"}, "wazuh-2": {"ip": "198.51.100.12"}}
    SANS = {"wazuh-1": ["198.51.100.13", "wazuh-1"], "wazuh-2": ["198.51.100.12", "wazuh-2"]}

    def test_a_node_address_reaches_only_that_node(self):
        self.assertEqual(FU.nodes_reached("198.51.100.13", self.NODES, resolve=False), ["wazuh-1"])
        self.assertEqual(FU.cert_missing("198.51.100.13", self.SANS, self.NODES, resolve=False), [])

    def test_a_balancer_name_reaches_every_node(self):
        self.assertEqual(FU.nodes_reached("lb.example", self.NODES, resolve=False), ["wazuh-1", "wazuh-2"])
        self.assertEqual(FU.cert_missing("lb.example", self.SANS, self.NODES, resolve=False), ["wazuh-1", "wazuh-2"])

    def test_a_per_node_name_given_by_the_user(self):
        na = FU.parse_node_addresses(["wazuh-2=mgr2.example"])
        self.assertEqual(FU.nodes_reached("mgr2.example", self.NODES, na, resolve=False), ["wazuh-2"])

    def _preflight(self, mod):
        node = lambda name: {"type": "master", "ip": self.NODES[name]["ip"], "poll_interval": 900, "task_manager": {},
                             "remote": {"legacy": {"enabled": True}, "https": {"bind_addr": "0.0.0.0", "port": 1517, "verification_mode": "none"}},
                             "tls": {"available": True, "listener": {"sans": self.SANS[name], "seconds_until_expiry": 10 ** 9},
                                     "ca_bundle": {"chain_valid": True, "matches_active_leaf": True}}}
        mf = {"version": "v5.0.0", "nodes": {n: node(n) for n in self.NODES}}
        ka = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        agents = [{"id": "002", "name": "ag1", "version": "Wazuh v4.14.10", "status": "active", "lastKeepAlive": ka,
                   "os": {"platform": "ubuntu", "arch": "x86_64", "major": "24", "name": "Ubuntu", "version": "24.04"}}]
        facts = {"002": {"dialed": ["198.51.100.13"], "openssl": "3.0.13", "curl": "8.5"}}
        a = types.SimpleNamespace(target="v5.0.0", poll_interval=None, wpk_repo="repo", step_wpk_repo=None, agents=None, groups=None,
                                  package_type=None, step_version=None, include_stale=False, include_disconnected=False,
                                  allow_cert_mismatch=False, listener_host="h", api="https://localhost:55000", canary_key="platform",
                                  batch_size=50, macos_anchor_placed=False, node_address=None)
        with mock.patch.object(mod, "manager_facts", lambda api: mf), mock.patch.object(mod, "fleet", lambda api, *x: agents), \
                mock.patch.object(mod, "repo_has", lambda *x, **k: (True, "")), mock.patch.object(mod, "probe_listener", lambda *x: (True, "ok", "TLSv1.3")), \
                mock.patch.object(mod, "socket", types.SimpleNamespace(getaddrinfo=lambda *x: [], create_connection=None)):
            return mod.preflight(None, a, facts)["plan"]["002"]["skip"]

    def test_an_agent_dialling_its_own_node_is_not_skipped(self):
        self.assertIsNone(self._preflight(FU))



if __name__ == "__main__":
    unittest.main()
