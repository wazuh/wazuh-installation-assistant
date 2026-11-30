"""E17 fold (B5, 2026-11-27): the findings of E17-cluster-deb (C) and E17-aio-same (S), each with a case that fails on
the tree before the fold unless marked guard. The real loaders
run in-process against the in-memory indexer of test_b1 (now as the real ISM: an add on an index that has a policy is
refused, and a policy attached a moment ago shows in explain only after a delay); migrate.sh runs on the fake hosts."""
import contextlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

import helpers
import fakehost
import test_b1_export_import as B1
import test_e14_fold as E14

SRC = helpers.SRC
_Lab = E14._Lab
CON = helpers.load(os.path.join(SRC, "console.py"), "e17_console", extra_path=SRC)


def quiet(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        r = fn(*a, **k)
    return r, buf.getvalue()


# ================================================================================================ item 1 (C1, S1)
class RetentionAttachIsSafeToRepeatItem1(unittest.TestCase):
    """E17-cluster-deb C1: a first import stopped (exit 4) on "attaching the retention policy ... This index already has a
    policy", raw JSON on screen; E17-aio-same S1: the rerun after Ctrl-C stopped the same way. The run attached each
    month, then read ISM again before ISM showed it, and attached again."""
    HL = B1.HistoryLoadAdd.HL
    run_hl = B1.HistoryLoadAdd.run_hl
    total = B1.HistoryLoadAdd.total

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="e17-hl-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.mem = B1.MemIndexer()
        self.b = B1.history_bundle(os.path.join(self.t, "b1"), {"wazuh-alerts-4.x-2026.10.01": ["a1", "a2"],
                                                                "wazuh-alerts-4.x-2026.11.02": ["b1"]}, "bundle-1")

    def legacy(self):
        return sorted(n for n in self.mem.idx if n.startswith(self.HL.MAIN_PREFIX))

    def test_a_first_import_finishes_though_ism_shows_the_policy_late(self):
        rc, out = self.run_hl("apply", self.b, os.path.join(self.t, "s1"))
        self.assertEqual(rc, 0, out)
        self.assertNotIn("already has a policy", out)
        self.assertEqual({n: self.mem.attached.get(n) for n in self.legacy()}, dict.fromkeys(self.legacy(), self.HL.POLICY))
        rc, out = self.run_hl("prove", self.b, os.path.join(self.t, "s1"))
        self.assertEqual(rc, 0, out)

    def test_the_rerun_after_a_stop_finishes_and_each_month_is_on_this_runs_version(self):
        self.assertEqual(self.run_hl("apply", self.b, os.path.join(self.t, "s1"))[0], 0)
        for n in self.legacy():                 # attached by the stopped run a moment ago: ISM does not show it yet
            self.mem.hidden[n] = 3
        rc, out = self.run_hl("apply", self.b, os.path.join(self.t, "s1"))
        self.assertEqual(rc, 0, out)
        self.assertNotIn("ERROR", out)
        self.mem.ism_run()          # E18: ISM applies a move at its next check (the fake now does too)
        seq = self.mem.pol_seq[self.HL.POLICY]
        self.assertEqual({n: self.mem.att_seq.get(n) for n in self.legacy()}, dict.fromkeys(self.legacy(), seq))

    def test_a_month_under_someone_elses_rule_is_left_and_said(self):
        self.assertEqual(self.run_hl("apply", self.b, os.path.join(self.t, "s1"))[0], 0)
        n = self.HL.MAIN_PREFIX + "2026.10"
        self.mem.attached[n], self.mem.hidden[n] = "acme-hold", 0      # set by a person long ago: ISM shows it
        rc, out = self.run_hl("apply", self.b, os.path.join(self.t, "s1"))
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.mem.attached[n], "acme-hold")
        self.assertIn("FOREIGN %s acme-hold" % n, out)
        rc, out = self.run_hl("prove", self.b, os.path.join(self.t, "s1"))
        self.assertEqual(rc, 0, out)


class ArchivesRetentionIsSafeToRepeatItem1(unittest.TestCase):
    """The same for the archives (load_unchanged.py): a refused add was ignored, so a month the tool attached at an older
    version kept it; a month under someone else's rule had it removed."""
    LU = B1.ArchivesLoad.LU
    setUp = B1.ArchivesLoad.setUp
    run_lu = B1.ArchivesLoad.run_lu
    IDX = "wazuh-legacy-4x-archives-2026.11"

    def first(self):
        self.t2 = tempfile.mkdtemp(prefix="e17-lu-")
        self.addCleanup(shutil.rmtree, self.t2, True)
        b = B1.history_bundle(os.path.join(self.t2, "b1"), {"wazuh-archives-4.x-2026.11.01": ["x1"]}, "arch-1")
        rc, err = self.run_lu(b, os.path.join(self.t2, "s1"), "--add")
        self.assertEqual(rc, 0, err)
        return b

    def test_a_month_not_shown_yet_moves_to_the_new_retention(self):
        b = self.first()
        self.mem.hidden[self.IDX] = 3
        rc, err = self.run_lu(b, os.path.join(self.t2, "s2"), "--add", "--retention", "400d")
        self.assertEqual(rc, 0, err)
        self.mem.ism_run()          # E18: ISM applies a move at its next check (the fake now does too)
        self.assertEqual(self.mem.att_seq[self.IDX], self.mem.pol_seq["wazuh-legacy-4x-archives-retention"])

    def test_a_month_under_someone_elses_rule_is_left(self):
        b = self.first()
        self.mem.attached[self.IDX], self.mem.hidden[self.IDX] = "acme-hold", 0
        rc, err = self.run_lu(b, os.path.join(self.t2, "s2"), "--add")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.mem.attached[self.IDX], "acme-hold")


class NoRawJsonOnScreenItem1(_Lab):
    """C1: the indexer's answer was printed on screen as raw JSON, twice (the ERROR line and the stop's last lines)."""

    def test_the_console_cuts_an_answer_in_json(self):
        line = ('ERROR attaching the retention policy to wazuh-legacy-4x-alerts-2026.08: {"updated_indices": 0, "failures": true, '
                '"failed_indices": [{"index_name": "wazuh-legacy-4x-alerts-2026.08", "reason": "This index already has a policy"}]}')
        r = CON.Words()(line)
        text = r[1] if isinstance(r, tuple) else str(r)
        self.assertNotIn("{", text)
        self.assertIn("wazuh-legacy-4x-alerts-2026.08", text)

    def test_a_stop_shows_no_json(self):
        f, _ = self.export()
        rc, out = self.import_(f, "--quiet", ok=False, FAKE_HISTORY_FAIL="json")
        self.assertEqual(rc, 4, out)
        self.assertIn("Stopped", out)
        self.assertNotRegex(out, r'[{\[]\s*"')

# ================================================================================================ item 2 (S2, S3)
STOP_SCRIPT = r"""
import os, sys, time, json, threading
sys.path.insert(0, sys.argv[1]); sys.path.insert(0, sys.argv[2])
MARK = sys.argv[4]
import helpers, test_b1_export_import as B1
from unittest import mock
HL = helpers.load(os.path.join(sys.argv[2], "history_load.py"), "stop_hl", extra_path=sys.argv[2])
mem = B1.MemIndexer()
real = mem.handle
def slow(method, path, body):
    if path.split("?")[0].endswith("/_bulk"):
        time.sleep(0.4)
        with open(MARK, "a") as f:
            f.write("bulk\n")
    return real(method, path, body)
mem.handle = slow
docs = {"wazuh-alerts-4.x-2026.10.%02d" % d: ["a%d" % d] for d in range(1, 26)}
b = B1.history_bundle(os.path.join(sys.argv[3], "b"), docs, "bundle-1")
argv = ["history_load.py", "apply", "--bundle", b, "--state-dir", os.path.join(sys.argv[3], "s"), "--cluster-name", "wazuh",
        "--agent-ids", "not-carried", "--retention", "3650d", "--workers", "1", "--breaker-max", "0", "--add"]
tmpl = {"index_patterns": [HL.MAIN_PREFIX + "*"], "template": {"mappings": {"_meta": dict(HL.MARK)}}}
with mock.patch.object(sys, "argv", argv), mock.patch.object(HL, "Api", lambda a: mem), \
        mock.patch.object(HL, "build_template", lambda api, b, p, ids, reg=None: (dict(tmpl, template={"mappings": {"_meta": dict(HL.MARK, wazuh_migration_bundle=b.man["bundle_id"])}}), 1, {})), \
        mock.patch.object(HL, "url_is_local", lambda u: False):
    HL.main()
"""


class CtrlCStopsTheLoadAtOnceItem2(unittest.TestCase):
    """E17-aio-same S2: the Ctrl-C line came 76 s after the key and the loader went on loading (the pool ran every file it
    had queued); the next run found 80 % loaded."""

    def test_the_real_loader_stops_within_a_second_or_two(self):
        import signal
        import subprocess
        t = tempfile.mkdtemp(prefix="e17-stop-")
        self.addCleanup(shutil.rmtree, t, True)
        mark = os.path.join(t, "bulks")
        p = subprocess.Popen([sys.executable, "-c", STOP_SCRIPT, os.path.dirname(os.path.abspath(__file__)), SRC, t, mark],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        t0 = time.time()
        while not os.path.exists(mark) and time.time() - t0 < 60 and p.poll() is None:
            time.sleep(0.1)
        if not os.path.exists(mark):
            p.kill()
            self.fail("the load did not start: %s" % p.communicate()[0].decode(errors="replace")[-1500:])
        time.sleep(1.0)
        p.send_signal(signal.SIGINT)
        t1 = time.time()
        try:
            out, _ = p.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            p.kill()
            out, _ = p.communicate()
        took = time.time() - t1
        sent = sum(1 for _ in open(mark))
        self.assertLess(took, 3, out.decode(errors="replace")[-800:])
        self.assertLess(sent, 15, "the load went on after Ctrl-C: %d of 25 files sent" % sent)


class CtrlCSaysStoppingAtOnceItem2(_Lab):
    """S2: nothing on screen between the key and the stop line; S3: the command it gave dropped the file's folder."""

    def test_stopping_is_said_at_once_and_the_command_has_the_path_as_given(self):
        f, _ = self.export()
        self.import_(f, "--only", "agents,users,settings,ruleset,dashboards")
        given = os.path.join("..", os.path.basename(os.path.dirname(f)), os.path.basename(f))   # relative, with its folder
        if not os.path.exists(os.path.join(self.lab.tmp, given)):
            given = f
        rc, screen = self.lab.tty(self.lab.v5root, ["import", given, "--passphrase-file", self.pf],
                                  [(r"Loading your old alerts", "\x03")], FAKE_HISTORY_SLEEP="40", FAKE_HISTORY_SLOW_STOP="8")
        self.assertEqual(rc, 130, screen)
        self.assertRegex(screen, r"(?m)^Stopping \(Ctrl-C\)")
        self.assertRegex(screen, r"(?m)^Stopped \(Ctrl-C\)")
        # B10 (J-C): the short screen has no time on its lines; the run's log has both lines with theirs
        logs = os.path.join(self.lab.home(self.lab.v5root), "import", "logs")
        log = open(os.path.join(logs, sorted(x for x in os.listdir(logs) if re.match(r"^run-\d+\.log$", x))[-1])).read()
        m1 = re.search(r"\[\d{4}-\d\d-\d\dT(\d\d):(\d\d):(\d\d)Z\] \(console\) Stopping \(Ctrl-C\)", log)
        m2 = re.search(r"\[\d{4}-\d\d-\d\dT(\d\d):(\d\d):(\d\d)Z\] Stopped \(Ctrl-C\)", log)
        self.assertTrue(m1 and m2, log[-1500:])
        sec = lambda m: int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3))
        self.assertGreaterEqual((sec(m2) - sec(m1)) % 86400, 6, screen[-2500:])
        self.assertIn("run the same command again: sudo %s import %s" % (re.search(r"sudo (\S+) import", screen).group(1), given), screen)

# ================================================================================================ P1, P2 (E17-cluster-rpm)
FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "e17_fleet_upgrade", extra_path=SRC)


class NameAgentsAreNeverRequestedBlindP1(unittest.TestCase):
    """E17-cluster-rpm P1: --agents-moved requested 003, 004 and the Windows 005 still on their names: Wazuh 5.x answers 404
    to GET /agents/{id}/config/agent/client, so the check of B4 never ran; 005 upgraded and then refused the manager."""

    def preflight(self, platform="rhel", allow=False, moved=None):
        mf = {"version": "v5.0.0", "nodes": {"node01": {
            "type": "master", "ip": "198.51.100.11", "poll_interval": 900, "task_manager": {},
            "remote": {"legacy": {"enabled": True}, "https": {"bind_addr": "0.0.0.0", "port": 1517, "verification_mode": "none"}},
            "tls": {"available": True, "listener": {"sans": ["127.0.0.1", "198.51.100.11", "::1", "ip-198-51-100-11", "localhost"],
                                                    "seconds_until_expiry": 10 ** 9},
                    "ca_bundle": {"chain_valid": True, "matches_active_leaf": True}}}}}
        ka = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        agents = [{"id": "005", "name": "acme-win-01", "version": "Wazuh v4.14.11", "status": "active", "lastKeepAlive": ka, "os": (
            {"platform": "windows", "arch": "x86_64", "major": "10", "name": "Windows", "version": "10"} if platform == "windows" else
            {"platform": "rhel", "arch": "x86_64", "major": "9", "name": "Red Hat", "version": "9.4"})}]
        facts = {"005": {"dialed": ["mgr1.acme.lab"], "openssl": "3.0", "curl": "8.0"}}
        a = types.SimpleNamespace(target="v5.0.0", poll_interval=None, wpk_repo="repo", step_wpk_repo=None, agents=None, groups=None,
                                  package_type=None, step_version=None, include_stale=False, include_disconnected=False,
                                  allow_cert_mismatch=allow, listener_host="h", api="https://localhost:55000", canary_key="platform",
                                  batch_size=50, macos_anchor_placed=False, node_address=None, moved=moved)

        class Api:   # the real 5.x: the agent's own configuration cannot be read
            def call(self, method, path, *x, **k):
                return 404, {"title": "Not Found", "detail": "404: Not Found"}
        with mock.patch.dict(os.environ, {"FLEET_LOCAL_ADDRESSES": "198.51.100.11"}), \
                mock.patch.object(FU, "manager_facts", lambda api: mf), mock.patch.object(FU, "fleet", lambda api, *x: agents), \
                mock.patch.object(FU, "repo_has", lambda *x, **k: (True, "")), mock.patch.object(FU, "probe_listener", lambda *x: (True, "ok", "TLSv1.3")), \
                mock.patch.object(FU, "socket", types.SimpleNamespace(getaddrinfo=lambda *x: [], create_connection=None, gethostname=lambda: "n")):
            return FU.preflight(Api(), a, facts)["plan"]["005"]

    def test_a_bare_agents_moved_requests_no_agent_on_a_name(self):
        for platform in ("rhel", "windows"):
            e = self.preflight(platform, allow=True)
            self.assertIsNotNone(e["skip"], platform)

    def test_the_line_gives_one_address_and_the_command_with_the_agent(self):
        e = self.preflight()
        self.assertTrue(e["skip"].startswith("change its manager address to 198.51.100.11 and run again with --agents-moved 005"), e["skip"])   # B7 words
        self.assertNotIn(" or ip-172", e["skip"])
        self.assertLess(len(e["skip"]), 240)

    def test_an_agent_the_person_names_as_moved_is_requested(self):
        e = self.preflight("windows", moved="005,007")
        self.assertIsNone(e["skip"])
        self.assertTrue(any("you said its manager address was changed" in w for w in e["warn"]))


class AddressesOfAnEarlierFileAreKeptP2(_Lab):
    """E17-cluster-rpm P2: an export taken after the agents moved records no address; the import replaced the first file's
    record, and a plain --upgrade-agents then requested 004, still on its name."""

    def test_a_later_file_without_addresses_keeps_the_earlier_ones(self):
        self.lab.set_world(lambda w: w["v4"].__setitem__("dials", {i: ["mgr2.acme.lab"] for i in w["v4"]["agents"]}))
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v4"].__setitem__("dials", {}))
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("e17-p2"))
        f2, _ = self.export()
        self.import_(f2)
        kept = json.load(open(os.path.join(self.lab.home(self.lab.v5root), "import", "preflight", "fleet-facts.json")))["agents"]
        self.assertTrue(kept)
        self.assertEqual({i: e.get("dialed") for i, e in kept.items()}, {i: ["mgr2.acme.lab"] for i in kept})

# ================================================================================================ item 3 (S4, C2)
IS = helpers.load(os.path.join(SRC, "identity_stage.py"), "e17_identity_stage", extra_path=SRC)
RAW = "<agent_config>\n  <syscheck>\n    <prefilter_cmd>/usr/sbin/prelink -y</prefilter_cmd>\n    <directories>/etc/acme-audit</directories>\n  </syscheck>\n</agent_config>\n"
CLEAN = "<agent_config>\n  <syscheck>\n    <directories>/etc/acme-audit</directories>\n  </syscheck>\n</agent_config>\n"


class UnchangedGroupFilesAreNotSentAgainItem3(unittest.TestCase):
    """E17-aio-same S4, E17-cluster-deb C2: every later import with nothing changed restarted the manager once: the first
    identity run of a newer file got no record of the group files the pre-upgrade pass had cleaned, found acme-audit's
    cleaned file "different" from the 4.x one, sent the 4.x file again and restarted ("apply agent.conf of acme-audit")."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="e17-is-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.shared = os.path.join(self.t, "shared")
        os.makedirs(os.path.join(self.shared, "acme-audit"))
        open(os.path.join(self.shared, "acme-audit", "agent.conf"), "w").write(CLEAN)      # what the pass left on 5.x
        work = os.path.join(self.t, "groups-pre")
        os.makedirs(os.path.join(work, "out"))
        open(os.path.join(work, "out", "agent.conf"), "w").write(CLEAN)
        json.dump({"acme-audit": {"agent_conf": "out/agent.conf"}}, open(os.path.join(work, "uploaded.json"), "w"))
        self.record = os.path.join(work, "uploaded.json")
        self.state = os.path.join(self.t, "identity-stage")

    def expected(self, conf_record, raw=RAW):
        m = {"groups": [{"name": "acme-audit", "agent_conf": raw}]}
        a = types.SimpleNamespace(expected_conf=conf_record, state=self.state)
        f = getattr(IS, "expected_for", None) or (lambda a_, m_: IS.load_expected(a_.expected_conf))
        return m, f(a, m)

    def uploads(self, m, exp):
        calls = []

        class Api:
            def call(self, method, path, *x, **k):
                calls.append((method, path))
                return 200, {"error": 0}
        st = types.SimpleNamespace(will_write=lambda what: calls.append(("will_write", what)), journal=lambda **k: None)
        res = __import__("collections").Counter()
        with mock.patch.object(IS, "SHARED", self.shared):
            IS.do_groups(Api(), st, self.t, m, {"acme-audit"}, set(), res, exp)
        return calls

    def test_a_newer_file_with_the_same_group_files_sends_nothing(self):
        self.expected(self.record)                         # the earlier import: the pass's record given
        m, exp = self.expected(None)                       # the newer file's first identity run: no record in its folder
        self.assertEqual(self.uploads(m, exp), [])

    def test_a_changed_4x_group_file_is_still_sent(self):
        self.expected(self.record)
        m, exp = self.expected(None, raw=RAW.replace("/etc/acme-audit", "/etc/acme-audit2"))
        self.assertTrue(any(c[0] == "PUT" for c in self.uploads(m, exp)))

# ================================================================================================ item 4 (S5, C9)
class NoLineClaimsWorkNotDoneItem4(_Lab):
    """E17-aio-same S5: "Indexer users and roles created" with nothing written; the summary of a run that skipped every
    step said "the manager restarted once to take them". E17-cluster-deb C9: the rerun after a stop said the restarts of
    the stopped run."""

    def test_a_rerun_of_the_same_file_says_what_an_earlier_run_loaded_and_no_restart(self):
        f, _ = self.export()
        rc, out = self.import_(f)               # B10: the long output (the short screen leaves these lines to the report)
        self.assertIn("restarted once", out)                 # the first import inserted the agents (fake: one restart)
        rc, out = self.import_(f)
        self.assertNotIn("restarted", out)
        self.assertIn("Loaded by an earlier run of this file:", out)
        self.assertNotIn("Indexer users and roles created", out)

    def test_a_newer_file_with_the_same_users_does_not_say_created(self):
        f, _ = self.export()
        self.import_(f, "--quiet")
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("e17-s5"))
        f2, _ = self.export()
        rc, out = self.import_(f2, "--quiet")
        self.assertNotIn("Indexer users and roles created", out)
        self.assertNotIn("Your rules converted", out)

# ================================================================================================ item 5 (S6, C7)
BS = helpers.load(os.path.join(SRC, "bundle_secrets.py"), "e17_bundle_secrets", extra_path=SRC)


class TheDeletionCostsOneSyncPerFileItem5(unittest.TestCase):
    """E17-aio-same S6, E17-cluster-deb C7: deleting the unencrypted copy took 25-61 s on the labs' disks. Every part but
    the old alerts and archives went through `shred -u` per file: three passes and a rename per letter of the name, each
    synced (about 15 syncs per file; the copy of the 4.x ruleset is hundreds of files)."""

    def test_small_files_are_zeroed_with_one_fdatasync_each_and_no_shred(self):
        d = tempfile.mkdtemp(prefix="e17-bs-")
        self.addCleanup(shutil.rmtree, d, True)
        part = os.path.join(d, "ruleset-src", "ruleset", "rules")
        os.makedirs(part)
        for i in range(20):
            open(os.path.join(part, "0%03d-rules.xml" % i), "w").write("secret-%d " % i * 50)
        seen, synced, ran = [], [], []
        real_unlink, real_fds = os.unlink, os.fdatasync

        def unlink(p):
            if os.path.isfile(p):
                seen.append(open(p, "rb").read().strip(b"\0"))   # what is on the file when it goes
            return real_unlink(p)
        with mock.patch.object(BS.subprocess, "run", lambda *a, **k: ran.append(a) or types.SimpleNamespace(returncode=0)), \
                mock.patch.object(BS.os, "unlink", unlink), mock.patch.object(BS.os, "fdatasync", lambda fd: synced.append(fd) or real_fds(fd)), \
                mock.patch.object(BS.os, "sync", lambda: synced.append("sync")), mock.patch.object(BS.os, "fsync", lambda fd: synced.append(fd)):
            BS.shred(os.path.join(d, "ruleset-src"), bulk=False)
        self.assertEqual(ran, [])                          # no shred per file
        self.assertEqual(len(seen), 20)
        self.assertEqual(set(seen), {b""})                 # every file held only zeros when it was unlinked
        self.assertLessEqual(len(synced), 20)              # at most one sync per file
        self.assertNotIn("sync", synced)                   # never every program's data
        self.assertFalse(os.path.exists(os.path.join(d, "ruleset-src")))

# ================================================================================================ item 6 (C3)
class TheFirstImportSaysWhereToPointTheAgentsItem6(_Lab):
    """E17-cluster-deb C3: import 1 ended with "Agents: Agents management > Summary. 3 never connected." while the three
    agents were connected to Wazuh 4.x: no line on pointing them to the 5.x managers, no next command."""

    def test_agents_still_on_4x_get_where_to_point_and_the_next_command(self):
        f, _ = self.export()
        rc, out = self.import_(f, FAKE_NEVER="001 002 003")      # B10: the long output (the short screen: its To do list)
        self.assertRegex(out, r"Agents: Agents management > Summary\. 2 still report to Wazuh 4\.x: point the address they use to this "
                              r"machine[^;]*; 1 never connected\.")       # never-01 never connected on 4.x either
        self.assertIn("Next: once they show as connected in Wazuh 5.x, upgrade them to Wazuh 5.x: sudo", out)

# ================================================================================================ item 7 (C4, C5, C6, S8; P4, P5, P6, P7)
class _Screen:
    def __init__(self):
        self.lines, self.last = [], time.time()

    def say(self, text, kind="line", to_log=True):
        self.lines.append(text)
        self.last = time.time()


class TheWaitSaysWhyAndWhenItemC4P5(unittest.TestCase):
    """E17-cluster-deb C4: the reason was given once, then 14 lines "waiting for 003 (this run stops waiting at 02:22 at
    the latest)", 02:22 being tomorrow; "(agents that never connected are not counted)" with none such. E17-cluster-rpm
    P5: "1 of 1" then "1 of 4"; P4: a failed agent only left the "waiting for" list."""

    def agents(self):
        a = CON.Agents(_Screen())
        tomorrow = (int(time.time()) // 86400 + 1) * 86400 + 2 * 3600 + 22 * 60
        a.line("wait limit: 02:22 at %d (--max-wait 21600s)" % tomorrow)
        return a

    def wait(self, a, ids="003 (acme-w-01) requested"):
        a.last = 0
        a.line("2026-11-27T20:25:50Z waiting for 1 agent(s): %s, due by 2026-11-27T20:40:00Z; the manager offers an upgrade to "
               "a 4.x agent on its poll, every 900s" % ids)

    def test_every_wait_line_says_why_and_the_day(self):
        a = self.agents()
        a.line("upgrade plan: 1 agent(s) to upgrade in this run; 3 in all, 2 already on 5.x, 0 never connected")
        self.wait(a)
        self.wait(a)
        first, second = a.screen.lines
        # B10 (E22 item 6): with agents already on Wazuh 5.x, the line counts agents on Wazuh 5.x, as the last line does
        self.assertEqual(first, "   Agents on Wazuh 5.x: 2 of 3 (2 of them before this run); waiting for 003: a Wazuh 4.x agent gets "
                                "its upgrade when it next checks in, every 15 min; this run stops waiting tomorrow at 02:22 UTC at the latest")
        self.assertEqual(second, "   Agents on Wazuh 5.x: 2 of 3; waiting for 003 (it checks in every 15 min); this run stops waiting "
                                 "tomorrow at 02:22 UTC at the latest")

    def test_never_connected_is_said_only_when_there_are_some(self):
        a = self.agents()
        a.line("upgrade plan: 3 agent(s) to upgrade in this run; 3 in all, 0 already on 5.x, 1 never connected")
        self.wait(a)
        self.assertIn("Agents upgraded: 0 of 3 (1 that never connected is not counted)", a.screen.lines[0])

    def test_one_count_with_the_agents_an_earlier_run_upgraded(self):
        a = self.agents()
        a.line("upgrade plan: 1 agent(s) to upgrade in this run; 4 in all, 3 already on 5.x, 1 never connected")
        a.line("2026-11-27T21:18:00Z [004] upgraded: reports v5.0.0, active")
        self.assertTrue(a.screen.lines[-1].startswith("   Agents on Wazuh 5.x: 4 of 4"), a.screen.lines)

    def test_a_failed_agent_is_said_when_it_fails_in_plain_words(self):
        a = self.agents()
        a.line("upgrade plan: 2 agent(s) to upgrade in this run; 2 in all, 0 already on 5.x, 0 never connected")
        a.line("2026-11-27T20:47:54Z [004] failed: the agent reported upgrade result error 2: Upgrade failed; still on v4.14.11")
        self.assertIn("004 did not upgrade: its installer stopped and it stays on Wazuh 4.x", a.screen.lines[-1])
        self.assertNotIn("Upgrade failed", a.screen.lines[-1])


class NoSilenceOverAbout20sItemC6S8P7(unittest.TestCase):
    """E17-cluster-deb C6: 54 s with no line at the start of --upgrade-agents, the first "Still" line then said "35 s so
    far"; E17-aio-same S8: 45 s before "Agents registered"."""

    def test_a_still_line_after_20_seconds_with_the_time_since_the_phase_began(self):
        scr = _Screen()
        w = CON.Words()
        w("=== PHASE 4 agents BEGIN")
        waits = CON.Waits(scr, w)
        waits.tick()
        waits.phase_since = getattr(waits, "phase_since", 0) and time.time() - 54
        waits.started("agents: the manager uses the agent package repository the upgrade names")
        waits.since = time.time() - 35
        scr.last = time.time() - 21
        waits.tick()
        self.assertTrue(scr.lines, "no line after 21 s of silence")
        self.assertRegex(scr.lines[-1], r"\((54|55) s so far\)|pointing the manager")


class PlainAgentWordsItemC5P4(_Lab):
    """E17-cluster-deb C5: "upgraded to Wazuh 5.x, and it checks it talks to the real manager"; E17-cluster-rpm P4: "error 2:
    Upgrade failed" with no reason."""

    def test_the_last_lines_per_agent_are_plain(self):
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.import_("--upgrade-agents", "--quiet", FAKE_UPGRADE_FAIL="002", FAKE_NEVER="003")
        # B10 (J-C): each agent's line is in the report (and the long output); the short screen has the failed one in its list
        self.assertIn("  1. 002 (db-01): not upgraded, still on Wazuh 4.x: its installer stopped", out)
        out += open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read()
        self.assertIn("001 (web-01): upgraded to Wazuh 5.x and connected securely to your manager", out)    # E18 A5 words
        self.assertIn("002 (db-01): not upgraded, still on Wazuh 4.x: its installer stopped; most often the address", out)   # E18 R2
        self.assertNotIn("Upgrade failed", out)
        self.assertNotIn("real manager", out)

class Question2SaysWhatTheRulesDoS8(unittest.TestCase):
    """E17-aio-same S8: question 2 said "(events of authentication failed, sshd, syslog)" and never what the person's rule
    100300 does."""

    def test_both_rules_in_their_own_words(self):
        mh = helpers.load(os.path.join(SRC, "mig_helper.py"), "e17_mig_helper", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="e17-q2-")
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "ruleset", "rules"))
        os.makedirs(os.path.join(d, "etc", "rules"))
        open(os.path.join(d, "ruleset", "rules", "0095-sshd_rules.xml"), "w").write(
            '<group name="syslog,sshd,">\n  <rule id="5716" level="5">\n    <if_sid>5700</if_sid>\n    <match>Failed password</match>\n'
            '    <description>sshd: authentication failed.</description>\n    <group>authentication_failed,</group>\n  </rule>\n</group>\n')
        open(os.path.join(d, "etc", "rules", "local_rules.xml"), "w").write(
            '<group name="local,">\n  <rule id="100300" level="10">\n    <if_sid>5716</if_sid>\n    <srcip>10.0.0.0/8</srcip>\n'
            '    <description>ACME: failed SSH login from the office network.</description>\n  </rule>\n</group>\n')
        flow = os.path.join(d, "decisions.json")
        json.dump({"ruleset": {"stock": {"rule:5716": {"used_by": ["rule:100300"]}}}}, open(flow, "w"))
        quiet(mh.ruleset_hints, flow, d, os.path.join(d, "no-rmig"))
        h = json.load(open(flow))["ruleset-hints"]["stock/rule:5716"]
        A = helpers.load(os.path.join(SRC, "ask_terminal.py"), "e17_ask", extra_path=SRC)
        q = A.stock_q({}, "rule:5716", {"used_by": ["rule:100300"]}, h, "")
        text = "\n".join("%s: %s" % f for f in q.facts)
        self.assertIn('100300 ("ACME: failed SSH login from the office network") adds to the Wazuh 4.x rule 5716 '
                      '("sshd: authentication failed")', text)
        self.assertNotIn("syslog", text)

# ================================================================================================ item 8 (S7, C8)
class TheSettingsReportReadsPlainlyS7(_Lab):
    """E17-aio-same S7: "$topology > standalone"; "white_list" three times; the switched-off cluster section setting by
    setting; day_wait twice with contradicting lines; last line "stock reference: stock-4.14.11-ubuntu24"."""

    def test_no_internal_names_no_repeats_one_cluster_row(self):
        f, _ = self.export()
        self.import_(f)
        t = open(os.path.join(self.lab.home(self.lab.v5root), "import", "reports", "settings-report.md")).read()
        rows = [l for l in t.splitlines() if l.startswith("| ") and not l.startswith("| 4.x setting")]
        self.assertEqual(len(rows), len(set(rows)))
        for x in ("$topology", "stock reference:", "Stock 4.x reference", "ossec.conf: cluster > "):
            self.assertNotIn(x, t)
        self.assertIn("| ossec.conf: cluster (", t)
        keys = [r.split(" | ")[0].split(": ", 1)[-1] for r in rows if r.startswith("| internal_options.conf: ")]
        local = [r.split(" | ")[0].split(": ", 1)[-1] for r in rows if r.startswith("| local_internal_options.conf: ")]
        self.assertFalse(set(keys) & set(local))


class TheRulesetReportReadsPlainlyC8(unittest.TestCase):
    """E17-cluster-deb C8: the report the review question points to said "`activate` stops (`RM-P-REVIEW-PENDING`) until
    decisions.json has ...", "rmig"."""

    def test_the_review_points_to_a_report_in_plain_words(self):
        mh = helpers.load(os.path.join(SRC, "mig_helper.py"), "e17_mig_helper_c8", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="e17-c8-")
        self.addCleanup(shutil.rmtree, d, True)
        open(os.path.join(d, "report.md"), "w").write(
            "# Ruleset migration report\n\nSource: `etc`. Tool: rmig 0.1.0.\n\n## Review before activate (mandatory)\n\n"
            "Most detection of the usual sources is already in the 5.0 stock content. The review is mandatory: `activate` stops "
            "(`RM-P-REVIEW-PENDING`) until decisions.json has `\"review\": \"accepted\"`\n\n| Custom rules | Count | Recommendation |\n"
            "|---|---:|---|\n| Migrate | 5 | Built in out/ (a silencer as part of the rule it silences). Apply, verify, then activate. |\n"
            "| Needs your decision | 1 | Answer the entries of decisions.json, then run plan again. |\n\n## Summary\n\n| `AUTO` | 15 |\n")
        json.dump({"items": []}, open(os.path.join(d, "report.json"), "w"))
        with mock.patch.object(mh, "ruleset_kinds", lambda w: {"covered": {}}):
            s = mh.review_summary(d)
        text = open(s["report"]).read()
        for x in ("RM-P-REVIEW-PENDING", "decisions.json", "rmig", "`", "5.0"):
            self.assertNotIn(x, text)
        self.assertIn("| Migrated | 5 |", text)
        self.assertIn("the ruleset tool's full report: %s" % os.path.join(d, "report.md"), text)

class AnAgentOn5xThatDoesNotConnectIsNotToldToMoveP4(_Lab):
    """E17-cluster-rpm P4: import 2 told the person to point the Windows agent to 5.x: it was on 5.0.0 already, refusing
    the manager's certificate."""

    def test_the_last_lines_say_it_apart(self):
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        self.lab.import_("--upgrade-agents", "--quiet", FAKE_NEVER="003")
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["002"]))
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("e17-p4"))
        f2, _ = self.export()
        rc, out = self.import_(f2, FAKE_NEVER="003")    # B10: the long output; the short screen says it in its To do list
        self.assertIn("Agent 001 is on Wazuh 5.x but does not connect: the log on the agent (ossec.log) says why", out)
        where = out.split("Where to look")[-1]
        self.assertIn("1 on Wazuh 5.x but not connecting (001)", where)
        self.assertNotIn("disconnected until", where)


if __name__ == "__main__":
    unittest.main()
