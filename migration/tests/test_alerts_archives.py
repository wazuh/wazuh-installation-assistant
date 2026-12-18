"""The old alerts and the archives: the dump at export, the loads at import (history_load.py, load_unchanged.py), the
retention and its ISM policy, the field map, and the loader's guard."""
from unittest import mock
import contextlib
import datetime
import fakehost
import gzip
import helpers
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import types
import unittest
import unittest.mock

from cases import (_C as _CL, DOCS, _Kept, _Lab, _LoaderBundle, _Retention, AM, CORPUS, DATES, DAY, EVIDENCE,
    FakeIndexer, FakeISM_2 as FakeISM, FakeOpenSearch, FULL, H, H_8, history_bundle, HISTORY_LOAD, HL, HL_2, HL_3, HL_4,
    HL_6, LM, LOAD_UNCHANGED, LU_2 as LU, MemIndexer, NEEDS_STOCK, nested_idx, NestedDocs, PY39, quiet, quiet_2,
    restarting_indexer, SAMPLE, Served, SHIPPED, SRC, STOCK_2 as STOCK, STOP_SCRIPT, write)


class LiveIndexAndCounts(_Lab):
    """A live export marks today's index as still written and may hold a document twice: the export settles the file
    (the files' own documents counted, the cut said), the import loads it, and the count proof passes."""

    def test_a_live_export_loads_on_the_same_machine_and_says_what_it_left_out(self):
        f, out = self.export(FAKE_LIVE="1")
        self.assertIn("Old alerts: 5 alert(s) in 2 daily index(es), with their retention; alerts written after 2025-11-27 09:40 UTC "
                      "(about 2) are not in the file", out)
        rc, out = self.import_(f)
        self.assertEqual(sum(len(t["docs"]) for t in self.v5()["history"].values()), 5)     # the duplicate landed once
        self.assertTrue(self.v5()["alias"])
        self.assertIn("Old alerts: 5 alert(s), kept 90 days", out)

    def test_without_the_settle_the_import_stops_forever(self):
        """The cause, as the lab saw it: an unsettled live index is refused (real history_load verify), every run."""
        b = tempfile.mkdtemp(prefix="e14-")
        self.addCleanup(shutil.rmtree, b, True)
        os.makedirs(os.path.join(b, "data", "i"))
        os.makedirs(os.path.join(b, "runs"))
        with gzip.open(os.path.join(b, "data", "i", "r001-0.ndjson.gz"), "wb") as g:
            for d in ("a", "b", "a"):
                g.write(json.dumps({"_id": d}).encode() + b"\n{}\n")
        json.dump({"run": 1, "started": 1764236400, "done": True}, open(os.path.join(b, "runs", "run-001.json"), "w"))
        json.dump({"indices": {"i": {"docs_expected": 5, "complete": False, "files": [{"file": "data/i/r001-0.ndjson.gz"}]}}},
                  open(os.path.join(b, "manifest.json"), "w"))
        import contextlib, io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            H.bundle_settle(b)
        e = json.load(open(os.path.join(b, "manifest.json")))["indices"]["i"]
        self.assertEqual((e["docs_expected"], e["complete"], e["cut"]["after"], e["docs_counted_end"]), (2, True, 3, 5))
        self.assertIn("CUT 2025-11-27T09:40:00Z 3", out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()):
            H.bundle_settle(b)                                      # a second settle (the import's) changes nothing
        self.assertEqual(json.load(open(os.path.join(b, "manifest.json")))["indices"]["i"], e)


FIPS_SITE = r"""
# What Python does on a host in FIPS mode (OpenSSL's FIPS provider): blake2b with a digest size and md5 for security use
# are refused; md5 marked usedforsecurity=False, sha1 and sha256 work (seen on Amazon Linux 2023 with
# OPENSSL_FORCE_FIPS_MODE=1, the 4.14 OVA's system)
import hashlib
_md5, _new, _b2 = hashlib.md5, hashlib.new, hashlib.blake2b
def md5(*a, usedforsecurity=True, **k):
    if usedforsecurity:
        raise ValueError("[digital envelope routines] unsupported")
    try:
        return _md5(*a, usedforsecurity=False, **k)
    except TypeError:     # Python 3.8: the real md5 has no usedforsecurity (3.9+); the stand-in still takes it
        return _md5(*a, **k)
def blake2b(*a, **k):
    if "digest_size" in k:
        raise TypeError("'digest_size' is an invalid keyword argument for openssl_blake2b()")
    return _b2(*a, **k)
def new(name, *a, usedforsecurity=True, **k):
    if name.lower() == "md5" and usedforsecurity:
        raise ValueError("[digital envelope routines] unsupported")
    return _new(name, *a, **k)
hashlib.md5, hashlib.blake2b, hashlib.new = md5, blake2b, new
"""


def fips_python(test):
    """A folder whose sitecustomize.py makes every Python started with it on PYTHONPATH behave as on a FIPS host."""
    d = tempfile.mkdtemp(prefix="fips-")
    test.addCleanup(shutil.rmtree, d, True)
    with open(os.path.join(d, "sitecustomize.py"), "w") as f:
        f.write(FIPS_SITE)
    return d


class FipsHostsUseOnlyHashesFipsAllows(unittest.TestCase):
    """QA (4.14.11 OVA, FIPS on): the alerts export failed after Wazuh 4.x was stopped, on blake2b(digest_size=12) in the
    settle; the group checksums used md5 for security use and were dropped without a word. Every hash is FIPS-safe now,
    and the export and the import try them before anything is stopped or changed."""

    def run_py(self, code, *args):
        env = dict(os.environ, PYTHONPATH=fips_python(self), PYTHONDONTWRITEBYTECODE="1")
        return subprocess.run(["python3", "-c", code] + list(args), env=env, capture_output=True, text=True, cwd=SRC)

    def bundle(self):
        b = tempfile.mkdtemp(prefix="fips-bundle-")
        self.addCleanup(shutil.rmtree, b, True)
        os.makedirs(os.path.join(b, "data", "i"))
        with gzip.open(os.path.join(b, "data", "i", "r001-0.ndjson.gz"), "wb") as g:
            for d in ("a", "b", "a"):
                g.write(json.dumps({"_id": d}).encode() + b"\n{}\n")
        json.dump({"indices": {"i": {"docs_expected": 2, "files": [{"file": "data/i/r001-0.ndjson.gz"}]}}}, open(os.path.join(b, "manifest.json"), "w"))
        return b

    def test_the_emulation_refuses_what_a_fips_host_refuses(self):
        """guard: the stand-in behaves as the OVA did"""
        p = self.run_py("import hashlib; hashlib.blake2b(b'x', digest_size=12)")
        self.assertIn("'digest_size' is an invalid keyword argument for openssl_blake2b()", p.stderr)
        p = self.run_py("import hashlib; hashlib.md5(b'x')")
        self.assertIn("unsupported", p.stderr)

    def test_the_settle_counts_the_documents_on_a_fips_host(self):
        b = self.bundle()
        p = subprocess.run(["python3", os.path.join(SRC, "mig_helper.py"), "bundle-settle", b], capture_output=True, text=True,
                           env=dict(os.environ, PYTHONPATH=fips_python(self), PYTHONDONTWRITEBYTECODE="1"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("settled i: 2 document(s) in the file", p.stdout)

    def test_the_group_checksums_are_read_on_a_fips_host(self):
        d = tempfile.mkdtemp(prefix="fips-shared-")
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "web"))
        open(os.path.join(d, "web", "merged.mg"), "wb").write(b"#web\n")
        p = subprocess.run(["python3", os.path.join(SRC, "mig_helper.py"), "merged-sums", d], capture_output=True, text=True,
                           env=dict(os.environ, PYTHONPATH=fips_python(self), PYTHONDONTWRITEBYTECODE="1"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(json.loads(p.stdout), {"web": hashlib_md5(b"#web\n")})

    def test_the_hash_check_passes_on_a_fips_host_and_names_a_hash_that_fails(self):
        env = dict(os.environ, PYTHONPATH=fips_python(self), PYTHONDONTWRITEBYTECODE="1")
        p = subprocess.run(["python3", os.path.join(SRC, "mig_helper.py"), "hash-check"], capture_output=True, text=True, env=env)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        with open(os.path.join(env["PYTHONPATH"], "sitecustomize.py"), "a") as f:
            f.write("def md5(*a, **k):\n    raise ValueError('[digital envelope routines] unsupported')\nhashlib.md5 = md5\n")
        p = subprocess.run(["python3", os.path.join(SRC, "mig_helper.py"), "hash-check"], capture_output=True, text=True, env=env)
        self.assertEqual(p.returncode, 1)
        self.assertIn("REFUSED: this machine's Python cannot compute the md5 (group file checksums) hash the tool needs", p.stdout)

    def test_no_hash_a_fips_host_refuses_is_left_in_the_tool(self):
        bad = []
        for root, _, files in os.walk(SRC):
            if "/tests" in root or "__pycache__" in root:
                continue
            for f in files:
                if not f.endswith((".py", ".sh")):
                    continue
                text = open(os.path.join(root, f), errors="replace").read()
                for m in re.finditer(r"hashlib\.(blake2[bs]|md5|new)\(([^)]*)\)", text):
                    if m.group(1) in ("md5", "new") and "usedforsecurity=False" in m.group(2):
                        continue
                    if "except TypeError:" in text[max(0, m.start() - 200):m.start()]:
                        continue          # the fallback of a Python without the keyword, which has no FIPS restriction
                    bad.append("%s: %s" % (os.path.relpath(os.path.join(root, f), SRC), m.group(0)))
        self.assertEqual(bad, [])

    def test_the_export_and_the_import_check_the_hashes_before_anything_changes(self):
        text = open(os.path.join(SRC, "migrate.sh")).read()
        ex = text[text.index("ex_check() {"):text.index("\nex_out_check() {")]
        im = text[text.index("im_check() {"):text.index("\nim_open() {")]
        self.assertIn('"$HELPER" hash-check', ex)
        self.assertIn('"$HELPER" hash-check', im)


def hashlib_md5(b):
    import hashlib
    return hashlib.md5(b).hexdigest()


class AFipsHostExportsAndImportsItsAlerts(_Lab):
    """The whole run on a host that behaves as a FIPS host: the alerts are exported and loaded."""

    def test_export_and_import_with_alerts(self):
        d = fips_python(self)
        f, out = self.export(PYTHONPATH=d)
        self.assertIn("Old alerts: 5 alert(s) in 2 daily index(es)", out)
        rc, out = self.import_(f, PYTHONPATH=d)
        self.assertEqual(sum(len(t["docs"]) for t in self.v5()["history"].values()), 5)


class RetentionSaidWithARealOption(_Lab):
    def test_a_month_past_the_retention_is_said_and_a_longer_retention_loads_it(self):
        f, _ = self.export()
        rc, out = self.import_(f, FAKE_EXPIRED_MONTH="2026.10")
        # The deletion date of the oldest month loaded comes after "as on Wazuh 4.x"
        self.assertRegex(out, r"Old alerts: 2 alert\(s\), kept 90 days from the newest day of each month, as on Wazuh 4\.x; the oldest "
                              r"month, 2026-11, is deleted on \d{4}-\d\d-\d\d; not loaded: 3 alert\(s\) of 2026\.10, older than the retention"
                              r": to load them, run the same command again with --alerts-retention and a longer time, for example "
                              r"--alerts-retention 400d")
        self.assertEqual(sum(len(t["docs"]) for t in self.v5()["history"].values()), 2)
        rc, out = self.import_(f, "--alerts-retention", "400d", FAKE_EXPIRED_MONTH="2026.10")
        self.assertIn("Old alerts: 5 alert(s) (3 new, 2 already there), kept 400 days", out)     # the 2 of the first run counted once
        self.assertEqual(sum(len(t["docs"]) for t in self.v5()["history"].values()), 5)
        p = os.path.join(SRC, "migrate.sh")
        import subprocess
        h = subprocess.run(["bash", p, "--help"], stdout=subprocess.PIPE, timeout=60).stdout.decode()
        for x in ("--alerts-retention TIME", "--archives-retention TIME", "--packages LOCATION"):
            self.assertIn(x, h)


class ArchivesRetentionSaid(_Lab):
    def test_archives_4x_never_deleted_are_kept_and_said_with_how_to_delete_them(self):
        self.lab.set_world(lambda w: w["v4"]["retention"].__setitem__("archives", None))
        f, _ = self.export()
        rc, out = self.import_(f)
        self.assertIn("Archives: 4 archived event(s), every month kept, as on Wazuh 4.x, which deleted none (to delete them after a "
                      "time, run the same command again with --archives-retention, for example --archives-retention 365d)", out)


class HistoryLoadAdd(unittest.TestCase):
    """history_load.py --add, the real loader against the in-memory indexer: a second, newer bundle of the same 4.x adds
    the new alerts, sends again only the 4.x indices not loaded whole, and never duplicates."""
    HL = HISTORY_LOAD

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="b1-hl-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.mem = MemIndexer()

    def run_hl(self, cmd, bundle, state, add=True):
        HL = self.HL
        argv = ["history_load.py", cmd, "--bundle", bundle, "--state-dir", state, "--cluster-name", "wazuh", "--agent-ids", "not-carried",
                "--retention", "3650d", "--workers", "1", "--breaker-max", "0"] + (["--add"] if add else [])
        tmpl = ({"index_patterns": [HL.MAIN_PREFIX + "*"], "template": {"mappings": {"_meta": dict(HL.MARK)}}}, 1, {})
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(HL, "Api", lambda a: self.mem), \
                mock.patch.object(HL, "build_template", lambda api, b, p, ids, reg=None: (dict(tmpl[0], template={"mappings": {"_meta": dict(HL.MARK, wazuh_migration_bundle=b.man["bundle_id"])}}), 1, {})), \
                mock.patch.object(HL, "url_is_local", lambda u: False), mock.patch.object(HL, "ISM_POLL_S", 0.01, create=True), \
                contextlib.redirect_stdout(buf):
            try:
                HL.main()
                rc = 0
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else 1
        return rc, buf.getvalue()

    def total(self):
        return sum(len(i["docs"]) for n, i in self.mem.idx.items() if n.startswith(self.HL.MAIN_PREFIX))

    def test_a_newer_bundle_adds_only_what_is_new(self):
        b1 = history_bundle(os.path.join(self.t, "b1"), {"wazuh-alerts-4.x-2026.10.01": ["a1", "a2"], "wazuh-alerts-4.x-2026.11.02": ["b1"]}, "bundle-1")
        rc, out = self.run_hl("apply", b1, os.path.join(self.t, "s1"))
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.run_hl("prove", b1, os.path.join(self.t, "s1"))[0], 0)
        self.assertEqual(self.total(), 3)
        b2 = history_bundle(os.path.join(self.t, "b2"), {"wazuh-alerts-4.x-2026.10.01": ["a1", "a2"], "wazuh-alerts-4.x-2026.11.02": ["b1", "b2", "b3"],
                                                         "wazuh-alerts-4.x-2026.11.03": ["c1"]}, "bundle-2")
        sent = []
        real = self.mem.handle

        def count_sent(method, path, body):
            if path.split("?")[0].endswith("/_bulk"):
                sent.extend(json.loads(l)["create"]["_id"] for l in body.split(b"\n")[0::2] if l.strip())
            return real(method, path, body)
        self.mem.handle = count_sent
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"))
        self.assertEqual(rc, 0, out)
        self.assertIn("add: 1 of 3 4.x daily index(es) of this file are already loaded whole by an earlier import: not sent again", out)
        self.assertNotIn("wazuh-alerts-4.x-2026.10.01:a1", sent)          # the whole October index was not sent again
        self.assertEqual(self.total(), 6)
        ids = [i for n, x in self.mem.idx.items() for i in x["docs"]]
        self.assertEqual(len(ids), len(set(ids)))
        rc, out = self.run_hl("prove", b2, os.path.join(self.t, "s2"))
        self.assertEqual(rc, 0, out)
        self.assertIn("PROOF: OK", out)

    def test_without_add_an_earlier_imports_index_is_refused(self):
        b1 = history_bundle(os.path.join(self.t, "b1"), {"wazuh-alerts-4.x-2026.10.01": ["a1"]}, "bundle-1")
        self.assertEqual(self.run_hl("apply", b1, os.path.join(self.t, "s1"))[0], 0)
        b2 = history_bundle(os.path.join(self.t, "b2"), {"wazuh-alerts-4.x-2026.10.01": ["a1", "a2"]}, "bundle-2")
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), add=False)
        self.assertEqual(rc, 2)
        self.assertIn("REFUSE index wazuh-legacy-4x-alerts-2026.10 exists and was not created from this bundle", out)

    def test_add_still_refuses_an_index_this_tool_did_not_make(self):
        self.mem.idx["wazuh-legacy-4x-alerts-2026.10"] = {"docs": {}, "meta": {"managed_by": "someone-else"}, "settings": {}}
        b1 = history_bundle(os.path.join(self.t, "b1"), {"wazuh-alerts-4.x-2026.10.01": ["a1"]}, "bundle-1")
        rc, out = self.run_hl("apply", b1, os.path.join(self.t, "s1"))
        self.assertEqual(rc, 2)
        self.assertIn("exists and was not created from this bundle", out)


class EveryAlertIndexOfTheFileIsLoaded(unittest.TestCase):
    """QA: an alert index whose name has no day (wazuh-alerts-4.x-2026.10, a Filebeat rotation by month) was exported,
    left out at import without a word, and still counted as loaded on the screen and in the report, while the proof
    passed. Every alert index of the file is loaded now: a monthly one into its month, one without a date in its name
    into the month of its newest alert; the proof expects them; anything still left out is said with its count."""
    HL = HISTORY_LOAD
    setUp, run_hl, total = HistoryLoadAdd.setUp, HistoryLoadAdd.run_hl, HistoryLoadAdd.total

    def bundle(self, docs):
        b = history_bundle(os.path.join(self.t, "b"), docs, "bundle-1")
        return b

    def test_a_monthly_index_is_loaded_and_proven(self):
        b = self.bundle({"wazuh-alerts-4.x-2026.11.02": ["b1", "b2"], "wazuh-alerts-4.x-2026.10": ["m1", "m2", "m3"]})
        rc, out = self.run_hl("apply", b, os.path.join(self.t, "s"))
        self.assertEqual(rc, 0, out)
        self.assertNotIn("NOT LOADED", out)
        self.assertEqual(self.total(), 5)
        self.assertEqual(sorted(self.mem.idx[self.HL.MAIN_PREFIX + "2026.10"]["docs"]),
                         ["wazuh-alerts-4.x-2026.10:m%d" % i for i in (1, 2, 3)])
        rc, out = self.run_hl("prove", b, os.path.join(self.t, "s"))
        self.assertEqual(rc, 0, out)
        self.assertIn("documents: 5 = expected 5 (bundle 5)", out)

    def test_an_index_without_a_date_goes_to_the_month_of_its_newest_alert(self):
        # history_bundle's alerts carry "timestamp": "2026-11-02..."; a rollover name has no date at all
        b = self.bundle({"wazuh-alerts-4.x-2026.10.01": ["a1"], "wazuh-alerts-4.x-000001": ["r1", "r2"], "wazuh-alerts-4.x-2026.43": ["w1"]})
        bd = self.HL.Bundle(b)
        self.assertEqual((bd.month_of("wazuh-alerts-4.x-000001"), bd.month_of("wazuh-alerts-4.x-2026.43")), ("2026.11", "2026.11"))
        self.assertEqual((bd.skipped, bd.total()), ([], 4))
        rc, out = self.run_hl("apply", b, os.path.join(self.t, "s"))
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.total(), 4)
        self.assertEqual(self.run_hl("prove", b, os.path.join(self.t, "s"))[0], 0)

    def test_an_index_that_cannot_be_placed_is_said_with_its_count_never_counted(self):
        b = self.bundle({"wazuh-alerts-4.x-2026.10.01": ["a1"], "wazuh-alerts-4.x-old": ["x1", "x2"]})
        f = os.path.join(b, "data", "wazuh-alerts-4.x-old", "r001-0.ndjson.gz")
        with gzip.open(f, "wb") as g:            # alerts with no time at all
            for i in ("x1", "x2"):
                g.write(json.dumps({"_id": i}).encode() + b"\n" + json.dumps({"rule": {"id": "1"}}).encode() + b"\n")
        m = json.load(open(os.path.join(b, "manifest.json")))
        raw = open(f, "rb").read()
        m["indices"]["wazuh-alerts-4.x-old"]["files"][0].update(bytes=len(raw), sha256=__import__("hashlib").sha256(raw).hexdigest())
        json.dump(m, open(os.path.join(b, "manifest.json"), "w"))
        rc, out = self.run_hl("apply", b, os.path.join(self.t, "s"))
        self.assertEqual(rc, 0, out)
        self.assertIn("NOT LOADED wazuh-alerts-4.x-old: 2 alert(s): its name has no date and no alert in it has a readable @timestamp", out)
        rc, out = self.run_hl("prove", b, os.path.join(self.t, "s"))
        self.assertIn("documents: 1 = expected 1 (bundle 1)", out)

    def test_the_screen_count_leaves_out_what_was_not_loaded(self):
        text = open(os.path.join(SRC, "migrate.sh")).read()
        on = text[text.index("im_alerts_on() {"):text.index("\nim_archives() {")]
        self.assertIn('"$STATE/alerts.skipped"', on)
        self.assertIn("also not loaded:", on)


class ClosedIndices(FakeOpenSearch):
    """A 4.x indexer with closed indices: _cat lists them with status close; a closed index answers nothing until _open
    (refused for the names in no_open); _close closes it again."""

    def __init__(self, indices, closed, no_open=()):
        super().__init__(indices)
        self.closed, self.no_open, self.calls = set(closed), set(no_open), []

    def route(self, method, parts, raw):
        if parts and parts[0] == "_cat":
            return 200, [{"index": n, "status": "close" if n in self.closed else "open", "pri": "1",
                          "docs.count": None if n in self.closed else str(len(self.idx[n]["docs"])), "store.size": "1"}
                         for n in self.match(parts[2])]
        if len(parts) > 1 and parts[1] in ("_open", "_close"):
            self.calls.append((parts[1], parts[0]))
            if parts[1] == "_open":
                if parts[0] in self.no_open:
                    return 500, {"error": "too many shards"}
                self.closed.discard(parts[0])
            else:
                self.closed.add(parts[0])
            return 200, {"acknowledged": True}
        if parts and parts[0] in self.closed and len(parts) > 1:
            return 400, {"error": {"type": "index_closed_exception"}}
        if parts and parts[0] == "_stats" or (len(parts) > 1 and parts[1] == "_stats"):
            r = super().route(method, parts, raw)
            r[1]["indices"] = {k: v for k, v in r[1]["indices"].items() if k not in self.closed}
            return r
        return super().route(method, parts, raw)


class ClosedAlertIndicesAreCopiedOrSaid(unittest.TestCase):
    """QA: a closed alert index (closed to save memory, a common 4.x practice) was left out of the export, named nowhere:
    the dump listed open indices only. It is opened for the copy and closed again; one that cannot be opened is listed,
    and the export's To do says how to carry it."""

    def dump(self, fake, tree=SRC):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        s = Served(fake)
        self.addCleanup(s.close)
        out = os.path.join(t, "b")
        r = subprocess.run([sys.executable, os.path.join(tree, "dump.py"), "--url", s.url, "--user", "admin", "--password-env", "P",
                            "--out", out, "--workers", "1"], env=dict(os.environ, P="pw", PYTHONDONTWRITEBYTECODE="1"),
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        return r.returncode, r.stdout.decode(), json.load(open(os.path.join(out, "manifest.json")))

    def test_a_closed_index_is_copied_and_closed_again(self):
        fake = ClosedIndices({"wazuh-alerts-4.x-2026.10.10": (None, 3), "wazuh-alerts-4.x-2026.10.11": (None, 2)},
                             closed=["wazuh-alerts-4.x-2026.10.11"])
        rc, out, m = self.dump(fake)
        self.assertEqual(rc, 0, out)
        self.assertEqual(m["indices"]["wazuh-alerts-4.x-2026.10.11"]["docs_expected"], 2)
        self.assertEqual(m["closed"], {"reopened": ["wazuh-alerts-4.x-2026.10.11"], "left": []})
        self.assertEqual(fake.calls, [("_open", "wazuh-alerts-4.x-2026.10.11"), ("_close", "wazuh-alerts-4.x-2026.10.11")])
        self.assertIn("wazuh-alerts-4.x-2026.10.11: closed again", out)

    def test_one_that_cannot_be_opened_is_listed(self):
        fake = ClosedIndices({"wazuh-alerts-4.x-2026.10.10": (None, 3), "wazuh-alerts-4.x-2026.10.11": (None, 2)},
                             closed=["wazuh-alerts-4.x-2026.10.11"], no_open=["wazuh-alerts-4.x-2026.10.11"])
        rc, out, m = self.dump(fake)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("wazuh-alerts-4.x-2026.10.11", m["indices"])
        self.assertEqual(m["closed"]["left"], [{"index": "wazuh-alerts-4.x-2026.10.11",
                                                "why": "closed, and it could not be opened for the copy (HTTP 500)"}])
        self.assertIn("NOT COPIED wazuh-alerts-4.x-2026.10.11: it is closed and could not be opened", out)


class OnlyTheAskedIndexNamesAreWritten(unittest.TestCase):
    """dump.py made a path of every index name the indexer's answer gave: a name that was an absolute path (from a party
    on the path answering for a cluster's indexer node) was written outside --out. Only names of the patterns asked for,
    with no "/", are copied now; the others are named in the log and left out."""

    def test_names_outside_the_patterns_or_with_a_slash_are_left_out(self):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        bad = [os.path.join(t, "elsewhere"), "wazuh-alerts-4.x-2026.10.10/../../../escaped", "another-index"]

        class Hostile(FakeOpenSearch):
            def match(self, pats):          # every name, whatever was asked for
                return sorted(self.idx)
        fake = Hostile(dict({"wazuh-alerts-4.x-2026.10.10": (None, 3)}, **{n: (None, 2) for n in bad}))
        s = Served(fake)
        self.addCleanup(s.close)
        out = os.path.join(t, "b")
        r = subprocess.run([sys.executable, os.path.join(SRC, "dump.py"), "--url", s.url, "--user", "admin", "--password-env", "P",
                            "--out", out, "--workers", "1"], env=dict(os.environ, P="pw", PYTHONDONTWRITEBYTECODE="1"),
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        log = r.stdout.decode()
        self.assertEqual(r.returncode, 0, log)
        self.assertEqual(os.listdir(t), ["b"], log)          # nothing written outside --out
        self.assertEqual(list(json.load(open(os.path.join(out, "manifest.json")))["indices"]), ["wazuh-alerts-4.x-2026.10.10"])
        self.assertEqual(sorted(os.listdir(os.path.join(out, "data"))), ["wazuh-alerts-4.x-2026.10.10"])
        for n in bad:
            self.assertIn("NOT COPIED %s: the indexer gave this name, which is not one of wazuh-alerts-4.x-* or holds a /" % n, log)


class PagedOpenSearch(FakeOpenSearch):
    """A 4.x indexer that serves its documents by scroll pages (the body's size). drop_after: the scroll page with that
    number (1 = the first after the search) is served (the scroll moves on) and its connection closed before the answer,
    once, as a connection reset or a read timeout after the indexer answered."""

    def __init__(self, indices, drop_after=None):
        super().__init__(indices)
        self.drop_after, self.pages, self.scrolls = drop_after, 0, {}

    def route(self, method, parts, raw):
        body = json.loads(raw) if raw else {}
        if len(parts) == 2 and parts[1] == "_search":
            sid = "s%d" % len(self.scrolls)
            docs = self.idx[parts[0]]["docs"]
            self.scrolls[sid] = [docs, 0, int(body.get("size") or 10)]
            return self.page(sid)
        if parts == ["_search", "scroll"] and method == "POST":
            self.pages += 1
            r = self.page(body["scroll_id"])
            if self.pages == self.drop_after:
                self.drop_after = None
                return None, None
            return r
        return super().route(method, parts, raw)

    def page(self, sid):
        docs, pos, size = self.scrolls[sid]
        self.scrolls[sid][1] = pos + size
        return 200, {"_scroll_id": sid, "hits": {"hits": [{"_id": i, "_source": d} for i, d in docs[pos:pos + size]]}}


class DroppingServed(Served):
    """Served, where an answer (None, None) closes the connection without a word."""

    def __init__(self, fn):
        def wrapped(method, path, raw):
            code, obj = fn(method, path, raw)
            if code is None:
                raise ConnectionAbortedError("dropped")
            return code, obj
        super().__init__(wrapped)
        handler = self.srv.RequestHandlerClass
        do = handler._do

        def _do(h):
            try:
                do(h)
            except ConnectionAbortedError:
                h.close_connection = True
        handler.do_GET = handler.do_POST = handler.do_PUT = handler.do_DELETE = handler.do_HEAD = _do


class AScrollPageIsNeverAskedForTwice(unittest.TestCase):
    """A scroll page whose answer was lost after the indexer served it was asked for again: the same request returned
    the page after it, so one page of alerts was never written, and the file was taken as complete. The file is written
    again from the start now."""

    def test_a_lost_page_does_not_go_missing(self):
        fake = PagedOpenSearch({"wazuh-alerts-4.x-2026.10.10": (None, 7)}, drop_after=1)
        s = DroppingServed(fake)
        self.addCleanup(s.close)
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        out = os.path.join(t, "b")
        r = subprocess.run([sys.executable, os.path.join(SRC, "dump.py"), "--url", s.url, "--user", "admin", "--password-env", "P",
                            "--out", out, "--workers", "1", "--page", "2"], env=dict(os.environ, P="pw", PYTHONDONTWRITEBYTECODE="1"),
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        log = r.stdout.decode()
        self.assertEqual(r.returncode, 0, log)
        ent = json.load(open(os.path.join(out, "manifest.json")))["indices"]["wazuh-alerts-4.x-2026.10.10"]
        ids = set()
        for f in ent["files"]:
            with gzip.open(os.path.join(out, f["file"]), "rb") as g:
                ids |= {json.loads(l)["_id"] for k, l in enumerate(g) if k % 2 == 0}
        self.assertEqual(len(ids), 7, log)
        self.assertIn("again from the start", log)
        self.assertIsNone(fake.drop_after)        # the page was dropped once


class AnIndexWithFewerDocumentsThanItHeld(unittest.TestCase):
    """A complete index (not written during the copy) whose files held fewer documents than its count was accepted
    silently: the expected count was rewritten to what the files held. The export stops and names it now; the import of
    an older file with that shortfall loads it and says how many are not in the file."""

    def bundle(self):
        b = tempfile.mkdtemp(prefix="b49-short-")
        self.addCleanup(shutil.rmtree, b, True)
        os.makedirs(os.path.join(b, "data", "i"))
        with gzip.open(os.path.join(b, "data", "i", "r001-0.ndjson.gz"), "wb") as g:
            for d in ("a", "b", "c"):
                g.write(json.dumps({"_id": d}).encode() + b"\n{}\n")
        json.dump({"indices": {"i": {"docs_expected": 5, "complete": True, "files": [{"file": "data/i/r001-0.ndjson.gz"}]}}},
                  open(os.path.join(b, "manifest.json"), "w"))
        return b

    def test_the_export_stops_and_names_it(self):
        b = self.bundle()
        before = open(os.path.join(b, "manifest.json")).read()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = H.bundle_settle(b, "export")
        self.assertEqual(rc, 1, out.getvalue())
        self.assertIn("SHORT i 2 5", out.getvalue())
        self.assertEqual(open(os.path.join(b, "manifest.json")).read(), before)      # nothing changed

    def test_the_import_loads_it_and_keeps_the_shortfall(self):
        b = self.bundle()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = H.bundle_settle(b)
            H.bundle_settle(b)                                 # a second settle changes nothing
        self.assertEqual(rc, 0, out.getvalue())
        e = json.load(open(os.path.join(b, "manifest.json")))["indices"]["i"]
        self.assertEqual((e["docs_expected"], e["docs_counted_end"], e["missed"], e["complete"]), (3, 5, 2, True))
        self.assertNotIn("cut", e)
        self.assertIn("settled i: 3 document(s) in the file; 2 of the 5 the index held are not in it (the copy missed them)", out.getvalue())

    def test_the_import_says_it_on_the_part_line_and_in_the_summary(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "b49_report_missed", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="b49-missed-")
        self.addCleanup(shutil.rmtree, d, True)
        b = self.bundle()
        with contextlib.redirect_stdout(io.StringIO()):
            H.bundle_settle(b)
        t = open(os.path.join(SRC, "migrate.sh")).read()
        fn = t[t.index("\nmissed_words() {") + 1:t.index("\ncut_words() {")]
        r = subprocess.run(["bash", "-c", fn + '\nmissed_words "$1" "alert(s)"', "x", os.path.join(b, "manifest.json")],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        words = r.stdout.decode()
        self.assertEqual(words, "; 2 alert(s) the Wazuh 4.x indices held are not in the file (the export missed them), so they are not loaded")
        json.dump({"carried": True, "summary": "3 alert(s), kept 90 days" + words}, open(os.path.join(d, "alerts.json"), "w"))
        old = dict(os.environ)
        os.environ.update(PARTNOTES=d, BUNDLE_DIR=d, IMPORT_HOME=d, STATE=d)
        try:
            self.assertEqual(R.import_status("alerts"), "done (3; 2 not in the file: the export missed them)")
        finally:
            os.environ.clear()
            os.environ.update(old)


class TheExportStopsWhenTheCopyMissedAlerts(_Lab):
    def test_the_export_says_it_and_a_rerun_copies_again(self):
        rc, out = self.lab.export("--passphrase-file", self.pf, FAKE_DUMP_SHORT="2")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("Stopped: the copy of the Wazuh 4.x alert indices is not complete: 2 of the 5 alert(s) of "
                      "wazuh-alerts-4.x-2026.10.01 are not in it (a connection problem during the copy). No file was written.", out)
        self.assertIn("Run the same command again: the export copies every index again from the start", out)
        self.assertNotIn("something went wrong", out)
        # nothing of this run is left for the next one to take as copied: each export copies into a folder of its own
        home = self.lab.home(self.lab.v4root)
        self.assertEqual([d for d in os.listdir(home) if d.startswith("export-") and os.path.isdir(os.path.join(home, d, "bundle"))], [])
        f, out = self.export()
        self.assertIn("Old alerts: 5 alert(s) in 2 daily index(es)", out)


class LeftOutIndicesInTheExportsToDo(_Lab):
    """The export end to end: a closed index opened and closed again is said; one that could not be opened, and an alert
    index outside wazuh-alerts-4.x-* (a restored copy), are in the To do list and in report.md, with what to do."""

    def test_the_screen_and_the_report_say_them(self):
        def world(w):
            w["v4"]["reopened"] = ["wazuh-alerts-4.x-2026.10.01"]
            w["v4"]["closed_left"] = [{"index": "wazuh-alerts-4.x-2026.09.30", "why": "closed, and it could not be opened for the copy (HTTP 500)"}]
            w["v4"]["other_indices"] = [{"index": "wazuh-alerts-restored-2026.08.01", "status": "open", "docs.count": "7", "store.size": "2097152"}]
        self.lab.set_world(world)
        f, out = self.export()
        self.assertIn("The closed alert index wazuh-alerts-4.x-2026.10.01 was opened for the copy, then closed again.", out)
        closed = ("The closed alert index wazuh-alerts-4.x-2026.09.30 was not copied: closed, and it could not be opened for the copy "
                  "(HTTP 500). To carry it, open it on the Wazuh 4.x indexer (POST /wazuh-alerts-4.x-2026.09.30/_open), then export again.")
        other = ("The alert index wazuh-alerts-restored-2026.08.01 (7 alert(s), 2.0 MB) was not copied: the tool carries the indices "
                 "named wazuh-alerts-4.x-* only.")
        for line in (closed, other):
            self.assertIn(line, out)
        rep = [p for p in glob_reports(self.lab)]
        self.assertTrue(rep)
        text = open(rep[-1]).read()
        for line in (closed, other):
            self.assertIn(line, text)
        self.assertIn("not copied: wazuh-alerts-4.x-2026.09.30, wazuh-alerts-restored-2026.08.01 (see To do)", text)


class TheExportReportCountsEachKindOfIndexAndSaysTheReopenedOne(_Lab):
    """QA (E32): the export's report.md said "554044 alert(s) in 149 daily index(es)" with a monthly index among them, and
    the closed index opened for the copy and closed again was said on the screen and in the log, not in report.md."""

    def test_the_monthly_index_and_the_reopened_index_are_in_report_md(self):
        def world(w):
            w["v4"]["indices"]["wazuh-alerts-4.x-2026.09"] = ["m1", "m2"]
            w["v4"]["reopened"] = ["wazuh-alerts-4.x-2026.10.01"]
        self.lab.set_world(world)
        f, out = self.export()
        text = open(glob_reports(self.lab)[-1]).read()
        line = [l for l in text.splitlines() if l.startswith("- Old alerts: ")]
        self.assertEqual(line, ["- Old alerts: 7 alert(s) in 3 index(es) (2 daily, 1 monthly), with their retention; the closed index "
                                "wazuh-alerts-4.x-2026.10.01 was opened for the copy, then closed again"], text)
        self.assertNotIn("daily index(es)", line[0])

    def test_all_daily_indices_are_still_said_as_daily(self):
        """guard"""
        f, out = self.export()
        text = open(glob_reports(self.lab)[-1]).read()
        self.assertIn("- Old alerts: 5 alert(s) in 2 daily index(es), with their retention", text)
        self.assertNotIn("opened for the copy", text)


def glob_reports(lab):
    import glob
    return sorted(glob.glob(os.path.join(lab.home(lab.v4root), "export-*", "report.md")))


class AnIndexerOfAnotherBuild(unittest.TestCase):
    """E31-ansible: a Wazuh 5.0.1 indexer of another build (rc2) maps `message` as keyword where the tool was checked with
    match_only_text; the whole old-alerts load stopped on "ERROR: installed findings types differ from the tested map:
    ['message']". A field of the same kind (text or keyword) still takes every value: the alerts are loaded with the
    indexer's own type and the difference is said. Another kind (a date stored as text) or a missing field stops, in plain
    words, before anything is loaded."""
    HL = HISTORY_LOAD

    def build(self, change):
        t = tempfile.mkdtemp(prefix="b20-types-")
        self.addCleanup(shutil.rmtree, t, True)
        b = self.HL.Bundle(history_bundle(os.path.join(t, "b"), {"wazuh-alerts-4.x-2026.10.01": ["a1"]}, "bundle-1"))
        types = {k: {"type": v["type"]} for k, v in self.HL.LoaderMapper().spec["target_schema"].items()}
        change(types)
        buf = io.StringIO()
        with mock.patch.object(self.HL, "wcs_types", lambda api: (types, {})), contextlib.redirect_stdout(buf):
            body = self.HL.build_template(None, b, 1, True)[0]
        return body, buf.getvalue()

    def test_a_text_field_stored_as_keyword_loads_and_is_said(self):
        self.assertIn("message", self.HL.LoaderMapper().spec["target_schema"])
        body, out = self.build(lambda ty: ty.__setitem__("message", {"type": "keyword"}))
        leaf = body["template"]["mappings"]["properties"]["message"]
        self.assertEqual(leaf, {"type": "keyword", "ignore_above": 8191})
        self.assertIn("note: the Wazuh 5.0.1 indexer stores message as keyword", out)

    def test_a_lower_limit_of_the_indexer_is_raised_for_the_old_alerts(self):
        """E32-ansible: the rc2 indexer maps message as keyword with its own ignore_above 4096; the tool kept it, so a log
        line over 4096 characters stayed in the alert but was not searchable by message. The tool's own legacy indices
        now take 8191 (the longest that is never refused), said in one note."""
        body, out = self.build(lambda ty: ty.__setitem__("message", {"type": "keyword", "ignore_above": 4096}))
        self.assertEqual(body["template"]["mappings"]["properties"]["message"], {"type": "keyword", "ignore_above": 8191})
        self.assertIn("note: message keeps values up to 8191 characters searchable in the old alerts (the Wazuh 5.0.1 indexer's "
                      "own limit, 4096, would leave longer log lines in the alert but not searchable)", out)

    def test_a_higher_limit_of_the_indexer_is_kept(self):
        """guard: the indexer's own choice when it is already 8191 or more"""
        body, out = self.build(lambda ty: ty.__setitem__("message", {"type": "keyword", "ignore_above": 8191}))
        self.assertEqual(body["template"]["mappings"]["properties"]["message"], {"type": "keyword", "ignore_above": 8191})
        self.assertNotIn("keeps values up to", out)

    def test_another_kind_stops_in_plain_words(self):
        with self.assertRaises(SystemExit) as e:
            self.build(lambda ty: ty.__setitem__("@timestamp", {"type": "keyword"}))
        self.assertIn("STOP: the Wazuh 5.0.1 indexer is a different build from the one this tool was checked with: it stores "
                      "@timestamp as keyword, not date", str(e.exception))
        self.assertNotIn("tested map", str(e.exception))

    def test_the_import_says_what_helps(self):
        text = open(os.path.join(SRC, "migrate.sh")).read()
        body = text[text.index("im_alerts_load() {"):text.index("\nforeign_words() {")]
        self.assertIn("sed -n 's/^STOP: //p'", body)
        self.assertIn("To load the other parts meanwhile", body)


class ArchivesLoad(unittest.TestCase):
    """load_unchanged.py, the real loader, for the archives: monthly indices of their own, the retention policy, and a
    second, newer bundle with --add that duplicates nothing."""
    LU = LOAD_UNCHANGED

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="b1-lu-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.mem = MemIndexer()
        mem = self.mem

        class Client:
            def __init__(self, **k):
                pass

            def request(self, method, path, body=None, ok=(200,), retries=10, raw_body=None, ctype="application/json"):
                s, o = mem(method, path, raw_body if raw_body is not None else body)
                if s not in ok:
                    raise RuntimeError("%s %s -> HTTP %s: %s" % (method, path, s, o))
                return s, o
        self.Client = Client

    def run_lu(self, bundle, state, *extra):
        argv = ["load_unchanged.py", "--bundle", bundle, "--url", "https://x:9200", "--user", "admin", "--password-env", "LOADER_PW",
                "--state-dir", state, "--rollup", "month", "--rename", "wazuh-archives-4.x-=wazuh-legacy-4x-archives-",
                "--retention", "30d", "--retention-policy", "wazuh-legacy-4x-archives-retention"] + list(extra)
        err = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.dict(os.environ, {"LOADER_PW": "x"}), mock.patch.object(self.LU, "Client", self.Client), \
                mock.patch.object(self.LU, "ISM_POLL_S", 0.01, create=True), contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            try:
                self.LU.main()
                rc = 0
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else 1
        return rc, err.getvalue()

    def test_archives_go_to_their_own_monthly_indices_with_the_retention_and_a_second_bundle_adds(self):
        b1 = history_bundle(os.path.join(self.t, "b1"), {"wazuh-archives-4.x-2026.11.01": ["x1", "x2"], "wazuh-archives-4.x-2026.11.02": ["x3"]}, "arch-1")
        rc, err = self.run_lu(b1, os.path.join(self.t, "s1"), "--add")
        self.assertEqual(rc, 0, err)
        self.assertEqual(sorted(self.mem.idx), ["wazuh-legacy-4x-archives-2026.11"])
        self.assertEqual(len(self.mem.idx["wazuh-legacy-4x-archives-2026.11"]["docs"]), 3)
        self.assertEqual(self.mem.attached, {"wazuh-legacy-4x-archives-2026.11": "wazuh-legacy-4x-archives-retention"})
        pol = self.mem.policies["wazuh-legacy-4x-archives-retention"]
        self.assertEqual(pol["states"][0]["transitions"][0]["conditions"]["min_index_age"], "30d")
        self.assertEqual(pol["states"][1]["actions"], [{"delete": {}}])
        b2 = history_bundle(os.path.join(self.t, "b2"), {"wazuh-archives-4.x-2026.11.01": ["x1", "x2"], "wazuh-archives-4.x-2026.11.02": ["x3", "x4"]}, "arch-2")
        rc, err = self.run_lu(b2, os.path.join(self.t, "s2"), "--add")
        self.assertEqual(rc, 0, err)
        self.assertIn("made by an earlier import: this file adds to it", err)
        self.assertEqual(sorted(self.mem.idx["wazuh-legacy-4x-archives-2026.11"]["docs"]),
                         ["2026.11.01:x1", "2026.11.01:x2", "2026.11.02:x3", "2026.11.02:x4"])
        self.assertIn("1 created, 3 already there", err)

    def test_without_add_an_earlier_bundles_index_is_refused(self):
        b1 = history_bundle(os.path.join(self.t, "b1"), {"wazuh-archives-4.x-2026.11.01": ["x1"]}, "arch-1")
        self.assertEqual(self.run_lu(b1, os.path.join(self.t, "s1"))[0], 0)
        b2 = history_bundle(os.path.join(self.t, "b2"), {"wazuh-archives-4.x-2026.11.01": ["x1", "x2"]}, "arch-2")
        rc, err = self.run_lu(b2, os.path.join(self.t, "s2"))
        self.assertNotEqual(rc, 0)


class RetentionReachesMonthsNotStartedYet(_Retention):
    """Import 2 with --alerts-retention 400d ran a minute after import 1, before ISM's check
    (about every 5 minutes) started the months import 1 loaded. The tool read "its own policy, no version shown yet" as
    current and did not move them; ISM then started them on the policy as it was when attached (90 days). The screen
    said 400 days; August would have been deleted two days later."""

    def test_a_second_import_before_ism_started_the_months_moves_them_all(self):
        b1, b2 = self.bundles()
        self.assertEqual(self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")[0], 0)
        self.a_minute_later()                                                        # ISM has not run in between
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "400d")
        self.assertEqual(rc, 0, out)
        self.mem.ism_run()
        self.assertTrue(self.ages())
        self.assertEqual(self.ages(), dict.fromkeys(self.ages(), "400d"))

    def test_a_second_import_after_ism_started_the_months_moves_them_all(self):
        """guard: the case fixed earlier (ISM shows the version), with the more real fake"""
        b1, b2 = self.bundles()
        self.assertEqual(self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")[0], 0)
        self.mem.ism_run()
        self.assertEqual(self.run_hl("apply", b2, os.path.join(self.t, "s2"), "400d")[0], 0)
        self.mem.ism_run()
        self.assertEqual(self.ages(), dict.fromkeys(self.ages(), "400d"))

    def test_the_moved_months_are_named_for_the_screen(self):
        b1, b2 = self.bundles()
        self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")
        self.a_minute_later()
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "400d")
        later = sorted(set(re.findall(r"(?m)^LATER (\S+)$", out)))
        self.assertEqual(later, self.legacy(), out)

    def test_each_index_is_moved_once_in_a_run(self):
        """The log moved each index twice (the move shows in ISM only after its next check)"""
        b1, b2 = self.bundles()
        self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")
        self.mem.ism_run()
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "400d")
        moves = re.findall(r"(?m)^  (\S+): moved from the retention policy", out)
        self.assertTrue(moves, out)
        self.assertEqual(len(moves), len(set(moves)), out)

    def test_an_import_with_the_same_retention_moves_nothing(self):
        """The policy is written again on every import (a new version number, the same 90 days): nothing to move, and
        nothing said on screen."""
        b1, b2 = self.bundles()
        self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")
        self.mem.ism_run()
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "90d")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("moved from", out)
        self.assertNotRegex(out, r"(?m)^LATER ")

    def test_when_ism_refuses_the_move_on_a_month_not_started_it_is_attached_again(self):
        b1, b2 = self.bundles()
        self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")
        self.a_minute_later()
        real = self.mem.handle

        def refuse(method, path, body):
            if path.startswith("/_plugins/_ism/change_policy/"):
                n = path.split("?")[0].rsplit("/", 1)[1]
                if not self.mem.started.get(n):
                    return 200, {"updated_indices": 0, "failures": True, "failed_indices": [{"index_name": n, "reason": "not initialized"}]}
            return real(method, path, body)
        self.mem.handle = refuse
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "400d")
        self.assertEqual(rc, 0, out)
        self.mem.ism_run()
        self.assertEqual(self.ages(), dict.fromkeys(self.ages(), "400d"))
        rc, out = self.run_hl("prove", b2, os.path.join(self.t, "s2"), "400d")
        self.assertEqual(rc, 0, out)


class ArchivesRetentionReachesMonthsNotStartedYet(_Retention):
    """The same for the archives (load_unchanged.py): the lab's archives stayed on 365 days after import 2 asked 400."""
    setUp = ArchivesLoad.setUp
    IDX = "wazuh-legacy-4x-archives-%s" % datetime.date.today().strftime("%Y.%m")

    def run_lu(self, bundle, state, retention):
        return ArchivesLoad.run_lu(self, bundle, state, "--add", "--retention", retention)

    def bundle(self, name, ids):
        return history_bundle(os.path.join(self.t, name), {"wazuh-archives-4.x-%s.01" % datetime.date.today().strftime("%Y.%m"): ids}, name)

    def test_a_second_import_before_ism_started_the_month_moves_it(self):
        self.assertEqual(self.run_lu(self.bundle("a1", ["x1"]), os.path.join(self.t, "s1"), "365d")[0], 0)
        self.a_minute_later()
        rc, err = self.run_lu(self.bundle("a2", ["x1", "x2"]), os.path.join(self.t, "s2"), "400d")
        self.assertEqual(rc, 0, err)
        self.mem.ism_run()
        self.assertEqual(self.mem.runs_age(self.IDX), "400d")

    def test_the_same_retention_again_moves_nothing(self):
        """guard"""
        self.run_lu(self.bundle("a1", ["x1"]), os.path.join(self.t, "s1"), "365d")
        self.mem.ism_run()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc, err = self.run_lu(self.bundle("a2", ["x1", "x2"]), os.path.join(self.t, "s2"), "365d")
        self.assertEqual(rc, 0, err)
        self.assertNotIn("moved to the retention", err)


class RetentionScreenSaysWhatIsTrue(_Lab):
    """The screen said "kept 400 days" while the indexer ran 90 on eight months. It now says that the months loaded
    earlier get the new time within a few minutes (the indexer applies it by itself)."""

    def test_a_longer_retention_on_a_later_import_says_when_it_applies(self):
        f, _ = self.export()
        self.import_(f)                     # The long output (the short screen leaves these lines to the report)
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("e18-new"))
        f2, _ = self.export()
        rc, out = self.import_(f2, "--alerts-retention", "400d")
        self.assertIn("kept 400 days from the newest day of each month, as you set it", out)
        self.assertIn("2 months loaded earlier get it within a few minutes (the indexer applies it by itself)", out)

    def test_an_unchanged_retention_says_nothing_more(self):
        """guard"""
        f, _ = self.export()
        self.import_(f)
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("e18-new"))
        f2, _ = self.export()
        rc, out = self.import_(f2)
        self.assertNotIn("within a few minutes", out)


class TheOldestMonthGoingSoonIsSaid(_Lab):
    """"the oldest month, 2026-08, is deleted on 2026-11-29", two days after the import, with no hint
    how to keep it longer."""

    def test_a_month_deleted_within_a_week_gets_a_line_with_the_option(self):
        f, _ = self.export()
        days = (datetime.date.today() - datetime.date(2026, 10, 31)).days + 3      # the fake's oldest month ends 2026-10-31
        self.assertGreater(days, 0)
        rc, out = self.import_(f, "--alerts-retention", "%dd" % days)       # The long output
        self.assertRegex(out, r"the oldest month, 2026-10, is deleted on \d{4}-\d\d-\d\d\n\S* *That is within a week: to keep it "
                              r"longer, run the same command again with --alerts-retention and a longer time, for example "
                              r"--alerts-retention 400d\.")
        # And in the To do list, which the short screen shows
        self.assertRegex(out, r"  \d\. Your old alerts of 2026-10 are deleted on \d{4}-\d\d-\d\d, within a week: to keep them longer, run "
                              r"the same command again with --alerts-retention and a longer time, for example --alerts-retention 400d\.")

    def test_no_line_when_it_is_further_away(self):
        """guard"""
        f, _ = self.export()
        rc, out = self.import_(f, "--alerts-retention", "400d")
        self.assertNotIn("within a week", out)


class TheOldAlertsLineSaysWhatWasNotKept(unittest.TestCase):
    """"Old alerts done" after an export of 102,206: 4,691 older than the 4.x retention were said only in the
    report."""

    def test_unit_the_part_line(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "b11_report_f9", extra_path=SRC)
        d = tempfile.mkdtemp(prefix="b11-f9-")
        self.addCleanup(shutil.rmtree, d, True)
        json.dump({"carried": True, "summary": "97515 alert(s), kept 90 days from the newest day of each month, as on Wazuh 4.x; "
                   "the oldest month, 2026-09, is deleted on 2026-12-29; not loaded: 4691 alert(s) of 2026.08, older than the "
                   "retention 4.x had: to load them, run the same command again with --alerts-retention and a longer time"},
                  open(os.path.join(d, "alerts.json"), "w"))
        json.dump({"carried": True, "summary": "4176 archived event(s), kept 365 days"}, open(os.path.join(d, "archives.json"), "w"))
        old = dict(os.environ)
        os.environ.update(PARTNOTES=d, BUNDLE_DIR=d, IMPORT_HOME=d, STATE=d)
        try:
            self.assertEqual(R.import_status("alerts"), "done (97,515; 4,691 older than the retention (90 days) were not loaded)")
            self.assertEqual(R.import_status("archives"), "done (4,176)")
        finally:
            os.environ.clear()
            os.environ.update(old)


class RetentionWords(unittest.TestCase):
    def test_no_comma_before_the_parenthesis(self):
        src = open(os.path.join(SRC, "migrate.sh")).read()
        self.assertNotIn('kept="(Wazuh 4.x deleted none', src)
        self.assertIn('span="every month kept, as on Wazuh 4.x, which deleted none (to delete them', src)


class LoaderBacksOffBeforeTheBreakerDecision(_LoaderBundle):
    def test_the_load_pauses_while_the_parent_breaker_is_high(self):
        stats, fake, clock, out = self.load(HL, [0.97, 0.99, 0.60], [], breaker_max=0.85, breaker_wait_max=1800)
        first_bulk = next(e for e in fake.log if e[0] == "bulk")
        self.assertEqual([e[2] for e in fake.log if e[0] == "breaker"][:3], [0.97, 0.99, 0.60])
        self.assertGreaterEqual(first_bulk[1], 6.0)            # 2 s + 4 s of pause before anything was sent
        self.assertIn("parent at 97.0 % of its limit on node-1", out)
        self.assertEqual(len(fake.created), 5)
        self.assertEqual(stats["paused_s"], 6.0)


    def test_a_circuit_breaking_exception_is_retried_with_backoff(self):
        stats, fake, clock, out = self.load(HL, [0.10], ["cbe", "cbe", "item429"], breaker_max=0.85, breaker_wait_max=1800)
        self.assertNotIsInstance(stats, Exception, out)
        self.assertEqual(len(fake.created), 5)
        self.assertEqual(stats["refused_batches"], 2)
        self.assertEqual(stats["retried"], 1)
        self.assertEqual(clock.sleeps[:3], [1.0, 2.0, 4.0])      # doubling backoff, then the item retry


    def test_pressure_that_never_ends_stops_the_load_resumable(self):
        stats, fake, clock, out = self.load(HL, [0.99], [], breaker_max=0.85, breaker_wait_max=120)
        self.assertIsInstance(stats, RuntimeError)
        self.assertIn("resumes with the same command", str(stats))
        self.assertFalse(fake.created)

    def test_an_unreadable_breaker_does_not_stop_the_load(self):
        class NoStats(FakeIndexer):
            def __call__(self, method, path, body=None, timeout=600):
                if path.startswith("/_nodes/stats"):
                    return 403, {"error": "no permissions"}
                return super().__call__(method, path, body, timeout)
        with mock.patch("cases.FakeIndexer", NoStats):
            stats, fake, clock, out = self.load(HL, [0.10], [], breaker_max=0.85, breaker_wait_max=1800)
        self.assertEqual(len(fake.created), 5, (stats, out))
        self.assertIn("cannot read _nodes/stats/breaker (HTTP 403)", out)


class LoaderWaitsForARestartingIndexer(_LoaderBundle):
    """An indexer restart during the history load: the guard's breaker read raised ConnectionRefusedError and the load
    ended with a traceback. It is 'indexer not ready': wait and retry, same stop time."""

    def run_load(self, mod, down_breaker, down_bulk, wait_max=1800):
        fake_cls = restarting_indexer(down_breaker, down_bulk)
        with mock.patch("cases.FakeIndexer", fake_cls):
            try:
                return self.load(mod, [0.10], [], breaker_max=0.85, breaker_wait_max=wait_max)
            except ConnectionRefusedError as e:
                return e, None, None, ""

    def test_a_refused_breaker_read_waits_then_goes_on(self):
        stats, fake, clock, out = self.run_load(HL_2, 3, 0)
        self.assertNotIsInstance(stats, Exception, out)
        self.assertEqual(len(fake.created), 5)
        self.assertIn("indexer not ready (ConnectionRefusedError", out)
        self.assertEqual(stats["not_ready_s"], 2.0 + 4.0 + 8.0)

    def test_a_refused_bulk_is_sent_again(self):
        stats, fake, clock, out = self.run_load(HL_2, 0, 2)
        self.assertNotIsInstance(stats, Exception, out)
        self.assertEqual(len(fake.created), 5)
        self.assertEqual(len([e for e in fake.log if e[0] == "refused-bulk"]), 2)

    def test_an_indexer_that_never_comes_back_stops_the_load_resumable(self):
        stats, fake, clock, out = self.run_load(HL_2, 10 ** 6, 0, wait_max=120)
        self.assertIsInstance(stats, RuntimeError, out)
        self.assertIn("did not answer for 120 s", str(stats))
        self.assertIn("resumes with the same command", str(stats))
        self.assertFalse(fake.created)



class DumpCountsAlertsNotNestedDocs(unittest.TestCase):
    """Dump.py took each index's expected count from _cat/indices docs.count; with nested sub-documents the history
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



class OneDeadlineForTheWholeLoad(unittest.TestCase):
    class Clock:
        t = 0.0

        def now(self):
            return self.t

    def test_a_queued_file_stops_at_once_when_the_indexer_has_been_away_for_the_wait(self):
        c = self.Clock()
        with mock.patch.object(HL_3, "CLOCK", c.now), mock.patch.object(HL_3, "SLEEP", lambda s: None), mock.patch.object(HL_3, "DOWN", HL_3.Down()), \
                mock.patch("sys.stdout", io.StringIO()):
            HL_3.not_ready(ConnectionRefusedError(111, "refused"), 0.0, 2, 60, {})        # the first process, at 0 s
            c.t = 61.0
            with self.assertRaises(RuntimeError):                                       # a file queued behind it, its own t0 now
                HL_3.not_ready(ConnectionRefusedError(111, "refused"), 61.0, 2, 60, {})


    def test_the_summary_is_wall_clock_not_the_sum_of_the_processes(self):
        d = HL_3.Down()
        d.since(0.0)
        d.since(3.0)                       # a second process, the same outage
        d.answered(18.0)
        d.answered(18.5)                   # the other process sees the answer too: counted once
        self.assertEqual(d.total(), 18.0)

    def test_the_record_is_shared_with_forked_processes(self):
        import multiprocessing
        d = HL_3.Down(shared=True)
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
        with mock.patch.object(sys, "argv", ["history_load.py", "apply", "--bundle", t]), mock.patch.object(HL_3, "cmd_apply", boom), \
                mock.patch.object(HL_3, "Api", lambda a: None), contextlib.redirect_stdout(buf):
            with self.assertRaises(SystemExit) as e:
                HL_3.main()
        self.assertEqual(e.exception.code, 1)
        self.assertEqual(buf.getvalue().strip().splitlines(), ["ERROR the indexer did not answer for 60 s (x): the load stops here and resumes with the same command"])




@unittest.skipUnless(os.path.exists(FULL), "the evidence map is not beside the tool (an exported tree)")
class CompactMapIsTheFullMapsBehaviour(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, EVIDENCE)
        import compact_map
        cls.CM = compact_map
        cls.full = json.load(open(FULL))
        cls.shipped = json.load(open(SHIPPED))
        cls.LM = helpers.load(os.path.join(SRC, "loader_map.py"), "loader_map_compact", extra_path=SRC)

    def test_the_shipped_map_is_the_compact_form_of_the_evidence_map(self):
        self.assertEqual(self.shipped, self.CM.compact(self.full))
        self.assertEqual(open(SHIPPED).read(), self.CM.dump(self.CM.compact(self.full)))

    def test_no_evidence_key_is_shipped(self):
        for r in self.shipped["rules"]:
            self.assertFalse(set(r) & self.CM.RULE_DROP, r["id"])
        for f, s in self.shipped["target_schema"].items():
            self.assertLessEqual(set(s), {"type", "ignore_above"}, f)
        self.assertNotIn("/home/", open(SHIPPED).read())

    def test_field_hiding_and_indexer_maps_are_the_same(self):
        self.assertEqual(self.LM.field_hiding_map(self.full), self.LM.field_hiding_map(self.shipped))
        IS = helpers.load(os.path.join(SRC, "indexer_stage.py"), "indexer_stage_compact", extra_path=SRC)
        a = IS.load_maps(types.SimpleNamespace(field_map="", history_map=FULL))
        b = IS.load_maps(types.SimpleNamespace(field_map="", history_map=SHIPPED))
        self.assertEqual(a, b)

    def corpus(self):
        if os.path.exists(CORPUS):
            with gzip.open(CORPUS, "rt") as f:
                for line in f:
                    if line.strip():
                        d = json.loads(line)
                        yield d.get("_source", d)
        else:
            yield from SAMPLE

    def test_converted_documents_are_byte_identical(self):
        reg = {"001": {"name": "win-1", "groups": ["g1"]}, "002": {"name": "lin-1", "groups": ["g2"]}}
        a = self.LM.LoaderMapper("wazuh", True, reg, spec=self.full)
        b = self.LM.LoaderMapper("wazuh", True, reg, spec=self.shipped)
        self.assertEqual(a.targets(), b.targets())
        n = 0
        for alert in self.corpus():
            x = json.dumps(a.convert(json.loads(json.dumps(alert)), "i", "1"), sort_keys=True, ensure_ascii=False)
            y = json.dumps(b.convert(json.loads(json.dumps(alert)), "i", "1"), sort_keys=True, ensure_ascii=False)
            self.assertEqual(x, y, alert.get("id"))
            n += 1
        self.assertGreater(n, 0)
        print("compact map: %d alert(s) converted identically (%s)" % (n, CORPUS if os.path.exists(CORPUS) else "built-in sample"))


class LateAlertsAreAlwaysSaid(_Lab):
    def test_an_index_still_written_is_said_even_when_none_was_counted_after_the_copy(self):
        f, out = self.export(FAKE_LIVE="late")      # The long output (the short screen leaves these words to the report)
        self.assertIn("alerts written after 2025-11-27 09:40 UTC are not in the file", out)
        f, out = self.export(FAKE_LIVE="1")
        self.assertIn("alerts written after 2025-11-27 09:40 UTC (about 2) are not in the file", out)
        f, out = self.export()                            # a quiet 4.x: nothing said
        self.assertNotIn("written after", out)


class UnchangedIsNotLoadedAgain(_CL):
    def test_a_worker_change_leaves_the_master_and_the_rules_alone(self):
        f, _ = self.export()
        self.import_ok(f)
        w4 = self.lab.roots[("4", "worker-4")]
        c = os.path.join(w4, "var", "ossec", "etc", "ossec.conf")
        t = open(c).read()
        self.assertIn("<agents_disconnection_time>", t)
        open(c, "w").write(re.sub(r"<agents_disconnection_time>[^<]*<", "<agents_disconnection_time>25m<", t, count=1))
        with open(os.path.join(self.lab.v4root, "var", "ossec", "logs", "alerts", "alerts.json"), "a") as a:
            a.write(json.dumps({"rule": {"id": "100100"}, "id": "e15-30"}) + "\n")      # new alerts only: the rules are the same
        calls = os.path.join(self.lab.v5root, "fake", "calls.log")
        before = open(calls).read().count("systemctl restart wazuh-manager")
        f2, _ = self.export()
        out = self.import_ok(f2)
        self.assertEqual(open(calls).read().count("systemctl restart wazuh-manager"), before)     # the master: no restart
        self.assertIn("unchanged, not applied again", out)
        w5 = self.lab.roots[("5", "worker-5")]
        self.assertIn("25m", open(os.path.join(w5, "etc", "wazuh-manager", "wazuh-manager.conf")).read())
        rmig = open(os.path.join(self.lab.home(self.lab.v5root), "import", "logs", "rmig-commands.log")).read()
        self.assertEqual(rmig.count("rmig apply --workdir"), 2, rmig)     # first import only (a dry run and the apply)


class NoBrokenPipeInTheRetention(unittest.TestCase):
    """Found by the suite under load: `retention_of … | head -n1` under pipefail ended the alerts load with exit 141
    when head closed the pipe before the second line was written (a race)."""

    def test_the_retention_is_read_without_closing_the_pipe_early(self):
        text = open(os.path.join(fakehost.SRC, "migrate.sh")).read()
        self.assertNotRegex(text, r"retention_of [^|\n]*\| head -n1")
        import subprocess
        lib = text.split("\nretention_of() {", 1)[1].split("\nhistory_retention()", 1)[0]
        for _ in range(200):     # the race, as often as it takes to show
            p = subprocess.run(["bash", "-c", "set -Eeuo pipefail\nretention_of() {" + lib + "\nretention_of x 400d | sed -n 1p"],
                               stdout=subprocess.PIPE, universal_newlines=True)
            self.assertEqual((p.returncode, p.stdout), (0, "400d\n"))


class RetentionAppliesToEveryOldIndex(unittest.TestCase):
    """Each old-alerts index kept the policy version of its first load; --alerts-retention 400d said
    "kept 400 days" while August to November stayed on 90 days, and a later plain run put the policy back to 90 days."""

    def test_every_old_alerts_index_moves_to_the_retention_of_this_run(self):
        now = int(time.time() * 1000)
        ism = FakeISM(HL_4.POLICY, 7, {"wazuh-legacy-4x-alerts-2026.07": {"seq": 7, "cd": now - 120 * DAY},    # this run's
                                     "wazuh-legacy-4x-alerts-2026.08": {"seq": 2, "cd": now - 90 * DAY},     # this file, earlier run
                                     "wazuh-legacy-4x-alerts-2026.09": {"seq": 2, "cd": now - 60 * DAY}})    # another file's
        a = types.SimpleNamespace(retention="400d", policy_seq=7, forcemerge=False)
        b = types.SimpleNamespace(months={"2026.08": {"cd": now - 90 * DAY}})
        d = tempfile.mkdtemp(prefix="e16-")
        self.addCleanup(shutil.rmtree, d, True)
        j = HL_4.Journal(os.path.join(d, "journal.json"))
        j.month("2026.08").update({"status": "loaded", "expires_ms": now + DAY, "targets": {"wazuh-legacy-4x-alerts-2026.08": {"x": 1}}})
        _, out = quiet(HL_4.retention_everywhere, ism, a, b, j, ["2026.08"], HL_4.retention_ms("400d"))
        self.assertEqual({n: e["seq"] for n, e in ism.idx.items()}, dict.fromkeys(ism.idx, 7))
        self.assertEqual(j.month("2026.08")["expires_ms"], now - 90 * DAY + 400 * DAY)
        want = time.strftime("%Y-%m-%d", time.gmtime((now - 120 * DAY + 400 * DAY) / 1000))
        self.assertIn("OLDEST %s 2026.07" % want, out)

    def test_every_archives_index_moves_too(self):
        now = int(time.time() * 1000)
        ism = FakeISM("wazuh-legacy-4x-archives-retention", 9, {"wazuh-legacy-4x-archives-2026.10": {"seq": 3, "cd": now - 40 * DAY},
                                                                "wazuh-legacy-4x-archives-2026.11": {"seq": None, "cd": now - 5 * DAY}})

        class C:
            def request(self, method, path, body=None, ok=(200,), **k):
                if path.startswith("/_plugins/_ism/policies/"):
                    return (200, {"_seq_no": 9, "_primary_term": 1}) if method == "PUT" else (404, {})
                return ism(method, path, body)
        a = types.SimpleNamespace(retention="400d", retention_policy="wazuh-legacy-4x-archives-retention")
        _, out = quiet(LU.retention, C(), a, ["wazuh-legacy-4x-archives-2026.11"])
        self.assertEqual({n: e["seq"] for n, e in ism.idx.items()}, dict.fromkeys(ism.idx, 9))
        self.assertIn("OLDEST", out)


class RetentionChosenIsKept(_Lab):
    def test_a_later_run_without_the_option_keeps_the_retention_the_person_chose(self):
        f, _ = self.export()
        rc, out = self.import_(f, "--alerts-retention", "400d")
        self.assertIn("kept 400 days from the newest day of each month, as you set it; the oldest month, 2026-10, is deleted on 2027-", out)
        self.lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append("e16-new"))
        f2, _ = self.export()
        rc, out = self.import_(f2)       # The long output (the short screen leaves the part's words to the report)
        self.assertEqual(self.v5()["alerts_retention"], "400d")
        self.assertIn("kept 400 days from the newest day of each month, as you set it", out)
        self.assertNotIn("kept 90 days", out)


class RetentionAttachIsSafeToRepeat(unittest.TestCase):
    """A first import stopped (exit 4) on "attaching the retention policy ... This index already has a
    policy", raw JSON on screen; the rerun after Ctrl-C stopped the same way. The run attached each
    month, then read ISM again before ISM showed it, and attached again."""
    HL = HistoryLoadAdd.HL
    run_hl = HistoryLoadAdd.run_hl
    total = HistoryLoadAdd.total

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="e17-hl-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.mem = MemIndexer()
        self.b = history_bundle(os.path.join(self.t, "b1"), {"wazuh-alerts-4.x-2026.10.01": ["a1", "a2"],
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
        self.mem.ism_run()          # ISM applies a move at its next check (the fake now does too)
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


class ArchivesRetentionIsSafeToRepeat(unittest.TestCase):
    """The same for the archives (load_unchanged.py): a refused add was ignored, so a month the tool attached at an older
    version kept it; a month under someone else's rule had it removed."""
    LU = ArchivesLoad.LU
    setUp = ArchivesLoad.setUp
    run_lu = ArchivesLoad.run_lu
    IDX = "wazuh-legacy-4x-archives-2026.11"

    def first(self):
        self.t2 = tempfile.mkdtemp(prefix="e17-lu-")
        self.addCleanup(shutil.rmtree, self.t2, True)
        b = history_bundle(os.path.join(self.t2, "b1"), {"wazuh-archives-4.x-2026.11.01": ["x1"]}, "arch-1")
        rc, err = self.run_lu(b, os.path.join(self.t2, "s1"), "--add")
        self.assertEqual(rc, 0, err)
        return b

    def test_a_month_not_shown_yet_moves_to_the_new_retention(self):
        b = self.first()
        self.mem.hidden[self.IDX] = 3
        rc, err = self.run_lu(b, os.path.join(self.t2, "s2"), "--add", "--retention", "400d")
        self.assertEqual(rc, 0, err)
        self.mem.ism_run()          # ISM applies a move at its next check (the fake now does too)
        self.assertEqual(self.mem.att_seq[self.IDX], self.mem.pol_seq["wazuh-legacy-4x-archives-retention"])

    def test_a_month_under_someone_elses_rule_is_left(self):
        b = self.first()
        self.mem.attached[self.IDX], self.mem.hidden[self.IDX] = "acme-hold", 0
        rc, err = self.run_lu(b, os.path.join(self.t2, "s2"), "--add")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.mem.attached[self.IDX], "acme-hold")


class CtrlCStopsTheLoadAtOnce(unittest.TestCase):
    """The Ctrl-C line came 76 s after the key and the loader went on loading (the pool ran every file it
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


class TheRetentionLogReadsPlainly(_Retention):
    """"moved from the retention policy version (not started yet) to 123" read oddly."""

    def test_a_month_not_started_yet_is_said_plainly(self):
        b1, b2 = self.bundles()
        self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")
        self.a_minute_later()
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "400d")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("(not started yet)", out)
        self.assertRegex(out, r"(?m)^  \S+: moved to the retention policy version \S+ \(400d\); the indexer had not started it yet "
                              r"and applies it at its next check$")


class AnUnchangedRetentionWritesNothing(_Kept):
    """Import 2, a few minutes after import 1 with the same 90 days, wrote the policy again (a new
    version) and moved every month ISM had not started yet; the screen said "4 months loaded earlier get it within a few
    minutes". An earlier run passed only because its third import came 10 minutes later (ISM had started the months)."""

    def test_an_unchanged_import_minutes_later_writes_no_policy_and_moves_nothing(self):
        b1, b2 = self.bundles()
        self.assertEqual(self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")[0], 0)
        self.a_minute_later()                                       # ISM has not started the months yet
        v = self.policy_version()
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "90d")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.policy_version(), v, out)             # not written again
        self.assertNotRegex(out, r"(?m)^(LATER|UNCHECKED) ")         # nothing for the screen
        self.assertNotIn("moved", out)
        self.assertEqual(self.mem.change, {})
        self.assertIn("unchanged, not written again", out)
        self.mem.ism_run()
        self.assertTrue(self.ages())
        self.assertEqual(self.ages(), dict.fromkeys(self.ages(), "90d"))

    def test_a_real_change_still_reaches_the_months_not_started_and_a_third_import_moves_nothing(self):
        """The earlier fix kept: 400d a minute after 90d moves them; a third import with 400d, before ISM's check, moves nothing"""
        b1, b2 = self.bundles()
        self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")
        self.a_minute_later()
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "400d")
        self.assertEqual(rc, 0, out)
        self.assertEqual(sorted(set(re.findall(r"(?m)^LATER (\S+)$", out))), self.legacy(), out)
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s3"), "400d")
        self.assertEqual(rc, 0, out)
        self.assertNotRegex(out, r"(?m)^LATER ")
        self.mem.ism_run()
        self.assertEqual(self.ages(), dict.fromkeys(self.ages(), "400d"))

    def test_a_month_an_earlier_run_could_not_check_is_moved_by_the_next_import(self):
        """the record is removed when a month could not be checked: the next import with the same retention moves it"""
        b1, b2 = self.bundles()
        self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d")
        self.a_minute_later()
        real = self.mem.handle

        def refuse(method, path, body):
            if path.startswith(("/_plugins/_ism/change_policy/", "/_plugins/_ism/remove/")):
                n = path.split("?")[0].rsplit("/", 1)[1]
                return 200, {"updated_indices": 0, "failures": True, "failed_indices": [{"index_name": n, "reason": "busy"}]}
            return real(method, path, body)
        self.mem.handle = refuse
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "400d")
        self.assertRegex(out, r"(?m)^UNCHECKED ")
        self.assertFalse(os.path.exists(self.rec))
        self.mem.handle = real
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s3"), "400d")
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"(?m)^LATER ")
        self.mem.ism_run()
        self.assertEqual(self.ages(), dict.fromkeys(self.ages(), "400d"))

    def test_without_the_record_the_months_not_started_are_moved_as_before(self):
        """guard: no record (an import by an earlier tool, or a run stopped before its moves): moved, never assumed"""
        b1, b2 = self.bundles()
        self.run_hl("apply", b1, os.path.join(self.t, "s1"), "90d", record=False)
        self.a_minute_later()
        rc, out = self.run_hl("apply", b2, os.path.join(self.t, "s2"), "90d", record=False)
        self.assertEqual(rc, 0, out)
        self.mem.ism_run()
        self.assertEqual(self.ages(), dict.fromkeys(self.ages(), "90d"))

    def test_the_policy_as_ism_returns_it_is_compared_by_its_retention(self):
        """ISM adds its own fields (an action's retry, ids, times): the same retention is still the same"""
        HL = self.HL
        a = mock.Mock(retention="90d")
        pol = HL.policy_body(a)
        self.mem.policies[HL.POLICY] = json.loads(json.dumps(pol["policy"]))
        self.mem.pol_seq[HL.POLICY] = 7
        s, o = self.mem("GET", "/_plugins/_ism/policies/%s" % HL.POLICY)
        self.assertIn("retry", json.dumps(o))
        self.assertTrue(HL.same_policy(o, pol))
        self.assertFalse(HL.same_policy(o, HL.policy_body(mock.Mock(retention="400d"))))


class TheArchivesToo(_Kept):
    """The same for the archives (load_unchanged.py): the policy was written again on every import."""
    setUp = ArchivesLoad.setUp
    IDX = "wazuh-legacy-4x-archives-%s" % __import__("datetime").date.today().strftime("%Y.%m")

    def run_lu(self, bundle, state, retention):
        rec = os.path.join(self.t, "archives-retention-record.json")
        return ArchivesLoad.run_lu(self, bundle, state, "--add", "--retention", retention, "--retention-record", rec)

    def bundle(self, name, ids):
        import datetime
        return history_bundle(os.path.join(self.t, name), {"wazuh-archives-4.x-%s.01" % datetime.date.today().strftime("%Y.%m"): ids}, name)

    def test_an_unchanged_import_minutes_later_writes_no_policy_and_moves_nothing(self):
        self.assertEqual(self.run_lu(self.bundle("a1", ["x1"]), os.path.join(self.t, "s1"), "365d")[0], 0)
        self.a_minute_later()
        v = dict(self.mem.pol_seq)
        rc, err = self.run_lu(self.bundle("a2", ["x1", "x2"]), os.path.join(self.t, "s2"), "365d")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.mem.pol_seq, v, err)
        self.assertEqual(self.mem.change, {}, err)
        self.assertNotIn("moved to the retention", err)
        self.assertIn("unchanged (365d), not written again", err)
        self.mem.ism_run()
        self.assertEqual(self.mem.runs_age(self.IDX), "365d")

    def test_a_real_change_still_moves_it(self):
        """guard"""
        self.run_lu(self.bundle("a1", ["x1"]), os.path.join(self.t, "s1"), "365d")
        self.a_minute_later()
        rc, err = self.run_lu(self.bundle("a2", ["x1", "x2"]), os.path.join(self.t, "s2"), "400d")
        self.assertEqual(rc, 0, err)
        self.mem.ism_run()
        self.assertEqual(self.mem.runs_age(self.IDX), "400d")


class LoaderWorkersDieWithTheirParent(unittest.TestCase):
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
        # no pipe to the child: an orphaned worker holding it is exactly what hung migrate.sh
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


class FingerprintCountsAlertsNotNestedDocs(unittest.TestCase):
    """Phase 4 refused bundle A, "551790 alerts at the freeze; the dump manifest has ... 551770": the earlier fix
    moved dump.py to _count, but the frozen fingerprint (indices()) still read _cat/indices docs.count. No test before."""

    def test_the_alert_indices_are_counted_with_count(self):
        with mock.patch.object(H_8, "idx", nested_idx()):
            r = H_8.indices("pw", "wazuh-*")
        self.assertEqual(r["wazuh-alerts-4.x-2026.11.25"], 2241)               # what dump.py's manifest holds
        self.assertEqual(r["wazuh-alerts-4.x-2026.11.24"], 10)
        self.assertEqual(r["wazuh-states-vulnerabilities-x"], 7)              # other indices keep docs.count

    def test_a_refused_count_is_an_error_not_a_number(self):
        with mock.patch.object(H_8, "idx", nested_idx(refuse_count=True)):
            self.assertIn("_error", H_8.indices("pw", "wazuh-*"))



class MapTagsAndGcp(unittest.TestCase):
    """Wazuh.rule.tags carried " WEF" with its leading blank from the 4.x group list. PR1: the GCP DNS
    conditions r094/r095 matched one lab project only."""

    def mapper(self, tree, name):
        lm = helpers.load(os.path.join(tree, "loader_map.py"), name, extra_path=tree)
        return lm.LoaderMapper(spec=json.load(open(os.path.join(tree, "history-loader-map.json"))))

    ALERT = {"timestamp": "2026-11-25T17:00:00.000+0000", "rule": {"id": "67027", "level": 3, "groups": ["windows", " WEF"], "description": "x"},
             "agent": {"id": "001", "name": "w"}, "manager": {"name": "m"}, "id": "1", "location": "EventChannel"}
    GCP = {"timestamp": "2026-11-25T17:00:00.000+0000", "rule": {"id": "65004", "level": 3, "groups": ["gcp"], "description": "x"},
           "agent": {"id": "000", "name": "m"}, "manager": {"name": "m"}, "id": "2", "location": "gcp",
           "data": {"gcp": {"logName": "projects/acme-prod-42/logs/dns.googleapis.com%2Fdns_queries", "jsonPayload": {"queryName": "example.com."}}}}

    def test_tags_are_trimmed(self):
        out = self.mapper(SRC, "lm_f6").convert(json.loads(json.dumps(self.ALERT)))
        self.assertEqual(out["wazuh"]["rule"]["tags"], ["windows", "WEF"])


    def test_any_gcp_project_gets_the_dns_action(self):
        out = self.mapper(SRC, "lm_f6b").convert(json.loads(json.dumps(self.GCP)))
        self.assertEqual(out["event"]["action"], "dns-query")
        self.assertEqual(out["event"]["category"], ["network"])


    def test_the_manifest_pins_the_new_map(self):
        import hashlib
        m = json.load(open(os.path.join(SRC, "manifest", "builds.json")))["field_map"]
        self.assertEqual(m["sha256"], hashlib.sha256(open(os.path.join(SRC, "history-loader-map.json"), "rb").read()).hexdigest())


class DateFix(unittest.TestCase):
    def test_merged_keeps_every_date_on_python39_and_writes_the_original(self):
        with mock.patch.object(AM, "dt", PY39):
            for d in DATES:
                self.assertEqual(AM.date_norm(d), d, d)
                self.assertTrue(AM.date_ok(d))
            self.assertIsNone(AM.date_norm("not a date"))




class OnCannotBeBypassed(unittest.TestCase):
    def _a(self, **k):
        return types.SimpleNamespace(accept_role_loss=False, remove_bundle=False, state_dir=None, **k)

    def test_on_refuses_when_a_role_would_lose_every_module(self):
        with mock.patch.object(HL_6, "cmd_prove", lambda *x: 0), mock.patch.object(HL_6, "cmd_audit_roles", lambda *x: 1), \
                mock.patch.object(HL_6, "alias_actions", lambda *x: self.fail("aliases touched")):
            with self.assertRaises(SystemExit):
                HL_6.cmd_on(None, self._a(), None)

    def test_on_always_proves_and_the_lab_switch_is_gone(self):
        with mock.patch.object(HL_6, "cmd_prove", lambda *x: 1):
            with self.assertRaises(SystemExit):
                HL_6.cmd_on(None, self._a(unproven=True), None)
        self.assertNotIn('add_argument("--unproven"', open(os.path.join(SRC, "history_load.py")).read())



class FailClosedReads(unittest.TestCase):
    def test_a_refused_count_stops_instead_of_reading_minus_one(self):
        with self.assertRaises(SystemExit):
            HL_6.count(lambda *a: (403, {"error": "no permissions"}), "x")

    def test_a_refused_listing_stops_instead_of_reading_nothing(self):
        with self.assertRaises(SystemExit):
            HL_6.existing_targets(lambda *a: (403, {}))


class RetentionJournal(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        day = 86400000
        now = time.time() * 1000
        self.now = now
        self.b = types.SimpleNamespace(months={"2025.01": {"srcs": ["wazuh-alerts-4.x-2025.01.31"], "docs": 5, "cd": now - 400 * day},
                                               "2026.11": {"srcs": ["wazuh-alerts-4.x-2026.11.20"], "docs": 7, "cd": now - 4 * day}})
        self.a = types.SimpleNamespace(retention="365d", load_expired=False)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.d, ignore_errors=True)

    def _api(self, present):
        return lambda m, p, *x, **k: (200, [{"index": i, "docs.count": "1", "status": "open"} for i in present])

    def test_a_month_past_the_retention_is_not_loaded(self):
        j = HL_6.Journal(os.path.join(self.d, "journal.json"))
        (load, expired, loaded), _ = quiet_2(HL_6.classify_months, self._api([]), self.a, self.b, j, self.now)
        self.assertEqual((load, expired), (["2026.11"], ["2025.01"]))

    def test_a_loaded_month_the_retention_deleted_is_never_recreated(self):
        j = HL_6.Journal(os.path.join(self.d, "journal.json"))
        j.month("2025.01").update({"status": "loaded", "expires_ms": self.now - 1, "targets": {"wazuh-legacy-4x-alerts-2025.01": {"x": 5}}})
        (load, expired, loaded), out = quiet_2(HL_6.classify_months, self._api([]), self.a, self.b, j, self.now)
        self.assertNotIn("2025.01", load)
        self.assertIn("2025.01", loaded)
        self.assertIn("wazuh-legacy-4x-alerts-2025.01", j.month("2025.01")["deleted_by_retention"])

    def test_a_loaded_month_missing_before_its_date_stops_the_run(self):
        j = HL_6.Journal(os.path.join(self.d, "journal.json"))
        j.month("2026.11").update({"status": "loaded", "expires_ms": self.now + 10 ** 9, "targets": {"wazuh-legacy-4x-alerts-2026.11": {"x": 7}}})
        with self.assertRaises(SystemExit):
            quiet_2(HL_6.classify_months, self._api([]), self.a, self.b, j, self.now)


class HistoryUserFieldsFollowTheRulesetTool(unittest.TestCase):
    """The old alerts' user fields go where the ruleset tool puts the same decoder fields in new events: data.dstuser
    is user.name, unless the event also has data.srcuser, which is then user.name and data.dstuser user.target.name.
    The history put data.dstuser in user.target.name always, so a search on user.name missed the old alerts of a
    decoder with one user field. CONSTRUCTED ALERTS of a custom decoder."""

    BASE = {"timestamp": "2026-11-25T17:00:00.000+0000", "rule": {"id": "100200", "level": 5, "groups": ["customapp"], "description": "x"},
            "decoder": {"name": "customapp"}, "agent": {"id": "001", "name": "lin-1"}, "manager": {"name": "m"}, "id": "1",
            "location": "/var/log/customapp.log"}

    def user(self, **data):
        lm = helpers.load(os.path.join(SRC, "loader_map.py"), "lm_users_%d" % abs(hash(SRC)), extra_path=SRC)
        a = dict(json.loads(json.dumps(self.BASE)), data=data)
        u = lm.LoaderMapper("wazuh", True, {}, spec=json.load(open(os.path.join(SRC, "history-loader-map.json")))).convert(a, "i", "d").get("user") or {}
        return u.get("name"), (u.get("target") or {}).get("name")

    def test_dstuser_alone_is_the_user(self):
        self.assertEqual(self.user(dstuser="bob"), ("bob", None))

    def test_with_srcuser_dstuser_is_the_target(self):
        self.assertEqual(self.user(srcuser="alice", dstuser="bob"), ("alice", "bob"))       # unchanged

    def test_srcuser_alone_and_user_alone_are_the_user(self):
        self.assertEqual(self.user(srcuser="alice"), ("alice", None))                       # unchanged
        self.assertEqual(self.user(user="carol"), ("carol", None))                          # unchanged

    def test_roles_hide_and_never_translate_dstuser(self):
        hide = LM.field_hiding_map(json.load(open(os.path.join(SRC, "history-loader-map.json"))))
        self.assertEqual(sorted(hide["data.dstuser"]), ["user.name", "user.target.name"])    # both places it can go
        IS = helpers.load(os.path.join(SRC, "indexer_stage.py"), "indexer_stage_users", extra_path=SRC)
        filt, hide = IS.load_maps(types.SimpleNamespace(field_map="", history_map=os.path.join(SRC, "history-loader-map.json")))
        self.assertNotIn("data.dstuser", filt)          # two places: a role filter on it keeps the old alerts and is reported
        self.assertEqual(filt.get("data.srcuser"), "user.name")                             # unchanged
        self.assertEqual(sorted(hide["data.dstuser"]), ["user.name", "user.target.name"])


class FieldHidingMap(unittest.TestCase):
    def test_generated_from_the_rules_the_loader_evaluates(self):
        g = LM.field_hiding_map()
        self.assertIn("user.target.name", g["data.dstuser"])       # The field the hand-made map missed
        self.assertIn("message", g["full_log"])
        self.assertIn("wazuh.agent.id", g["agent.id"])

    def test_indexer_stage_hides_the_union(self):
        IS = helpers.load(os.path.join(SRC, "indexer_stage.py"), "indexer_stage", extra_path=SRC)
        a = types.SimpleNamespace(field_map="", history_map=os.path.join(SRC, "history-loader-map.json"))
        filt, hide = IS.load_maps(a)
        self.assertIn("user.target.name", hide["data.dstuser"])
        self.assertEqual(filt.get("agent.id"), "wazuh.agent.id")
        spec = json.load(open(os.path.join(SRC, "history-loader-map.json")))
        for f, tg in spec["map"].items():                            # never fewer fields than the map builder's index
            self.assertTrue(set(tg) <= set(hide.get(f, [])), f)



class WindowsBackslashesInTheHistory(unittest.TestCase):
    """CONSTRUCTED ALERT: no 4.x Windows alert with a path value is kept in the evidence of the lab runs
    (their Windows pairs are Security logon and account events, and the other runs had no Windows agent). The doubling itself is
    confirmed by the 4.14.10 stock rules, which match four backslashes in PCRE2 for one separator on win.* fields
    (ruleset/rules/0860-sysmon_id_13.xml of a lab run's bundle), and by rmig's collapse_doubled_backslash."""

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


class TheGuardDefaultIsKept(unittest.TestCase):
    def test_the_default_stays_at_85_percent_read_every_5_s_and_no_breaker_mode(self):
        txt = open(os.path.join(SRC, "history_load.py")).read()
        self.assertRegex(txt, r'"--breaker-max", type=float, default=0\.85')
        self.assertIn("limit=0.85, every_s=5.0", txt)
        self.assertNotIn("--breaker-mode", txt)
        # the guard itself is as it was (history_load.py changed since only by taking the old loader's helpers in)
        # (the design codes were taken out of the messages; the code is compared without them)
        code = lambda t: [re.sub(r" ?\(decision 10\)|OF1 \(decision 10\): |OF1: ", "", l.split("  #")[0].rstrip()) for l in t.splitlines() if "breaker" in l.lower() and not l.strip().startswith("#")]



class TheRetentionIsInDays(_Lab):
    """--alerts-retention 1m was one minute and 0d was taken: the policy applies to every month already loaded, so the
    old alerts and archives were deleted within minutes. A whole number of days, at least 1, before anything."""

    def test_the_loaders_take_days_only(self):
        for bad in ("1m", "0d", "12h", "90m", "d", "-1d"):
            with self.assertRaises(SystemExit, msg=bad):
                HISTORY_LOAD.retention_ms(bad)
        self.assertEqual(HISTORY_LOAD.retention_ms("400d"), 400 * 86400000)

    def test_the_import_refuses_it_before_anything(self):
        f, _ = self.export()
        for opt, val in (("--alerts-retention", "1m"), ("--archives-retention", "0d"), ("--alerts-retention", "12h")):
            open(os.path.join(self.lab.v5root, "fake", "calls.log"), "w").close()
            rc, out = self.lab.import_(f, "--passphrase-file", self.pf, opt, val)
            self.assertEqual(rc, 2, out)
            self.assertIn("%s takes a number of days, at least 1, for example 400d" % opt, out)
            self.assertIn("Nothing was changed", out)
            self.assertEqual(open(os.path.join(self.lab.v5root, "fake", "calls.log")).read(), "", out)
        self.import_(f, "--alerts-retention", "400d")         # guard: days are taken


class ArchivesLoadKeepsMonthsAndTypes(unittest.TestCase):
    """Monthly 4.x archive indices (YYYY.MM) lost three characters each and became one index per year, created on the
    start of the month; and two days of one month whose mappings gave a field another type stopped the archives on every
    run ("mapping conflict"). A monthly index keeps its month, created on its last day; a field of two types becomes a
    keyword, as the alerts loader does."""
    LU = LOAD_UNCHANGED
    setUp = ArchivesLoad.setUp
    run_lu = ArchivesLoad.run_lu

    def record(self):
        puts, orig = [], self.mem.handle

        def handle(m, p, b):
            if m == "PUT" and "/" not in p.strip("/"):
                puts.append((p.strip("/"), b))
            return orig(m, p, b)
        self.mem.handle = handle
        return puts

    def test_monthly_indices_keep_their_month(self):
        b = history_bundle(os.path.join(self.t, "b"), {"wazuh-archives-4.x-2025.01": ["x1"], "wazuh-archives-4.x-2025.02": ["x2"]}, "arch-m")
        puts = self.record()
        rc, err = self.run_lu(b, os.path.join(self.t, "s"), "--add")
        self.assertEqual(rc, 0, err)
        self.assertEqual(sorted(self.mem.idx), ["wazuh-legacy-4x-archives-2025.01", "wazuh-legacy-4x-archives-2025.02"])
        cd = {n: int(body["settings"]["index"]["creation_date"]) for n, body in puts}
        self.assertEqual(time.strftime("%Y-%m-%d", time.gmtime(cd["wazuh-legacy-4x-archives-2025.01"] / 1000)), "2025-01-31")
        self.assertEqual(time.strftime("%Y-%m-%d", time.gmtime(cd["wazuh-legacy-4x-archives-2025.02"] / 1000)), "2025-02-28")

    def test_daily_indices_still_go_to_their_month(self):
        """guard"""
        b = history_bundle(os.path.join(self.t, "b"), {"wazuh-archives-4.x-2026.11.01": ["x1"], "wazuh-archives-4.x-2026.11.02": ["x2"]}, "arch-d")
        rc, err = self.run_lu(b, os.path.join(self.t, "s"), "--add")
        self.assertEqual(rc, 0, err)
        self.assertEqual(sorted(self.mem.idx), ["wazuh-legacy-4x-archives-2026.11"])

    def test_a_field_of_two_types_in_one_month_becomes_a_keyword(self):
        b = history_bundle(os.path.join(self.t, "b"), {"wazuh-archives-4.x-2026.11.01": ["x1"], "wazuh-archives-4.x-2026.11.02": ["x2"]}, "arch-t")
        for n, typ in (("wazuh-archives-4.x-2026.11.01", "long"), ("wazuh-archives-4.x-2026.11.02", "keyword")):
            p = os.path.join(b, "indices", n + ".json")
            e = json.load(open(p))
            e["mappings"]["properties"]["data"] = {"properties": {"port": {"type": typ}}}
            json.dump(e, open(p, "w"))
        puts = self.record()
        rc, err = self.run_lu(b, os.path.join(self.t, "s"), "--add")
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(self.mem.idx["wazuh-legacy-4x-archives-2026.11"]["docs"]), 2)
        body = dict(puts)["wazuh-legacy-4x-archives-2026.11"]
        self.assertEqual(body["mappings"]["properties"]["data"]["properties"]["port"]["type"], "keyword")


class ArchivesValueOneDayObjectAnother(unittest.TestCase):
    """RC3 (all-in-one and distributed reports): two 4.x archive days of one month, data.event a keyword one day and an
    object another. The month's mapping got a type and sub-fields at once, which Wazuh 5.0.1 refuses
    (mapper_parsing_exception), and the archives stopped. The field is mapped as an object that is not indexed: both
    documents load, the value stays in each one (shown in Discover), and the import says the field is not searchable."""
    LU = LOAD_UNCHANGED
    setUp = ArchivesLoad.setUp

    def bundle(self, shapes):
        b = history_bundle(os.path.join(self.t, "b"), {n: ["x%d" % i] for i, n in enumerate(shapes)}, "arch-vo")
        for n, shape in shapes.items():
            p = os.path.join(b, "indices", n + ".json")
            e = json.load(open(p))
            e["mappings"]["properties"]["data"] = {"properties": {"event": shape, "port": {"type": "long"}}}
            json.dump(e, open(p, "w"))
        return b

    def load(self, b):
        puts, orig = [], self.mem.handle

        def handle(m, p, body):
            if m == "PUT" and "/" not in p.strip("/"):
                puts.append((p.strip("/"), body))
                ev = (((body or {}).get("mappings") or {}).get("properties") or {}).get("data", {}).get("properties", {}).get("event", {})
                if "type" in ev and ev.get("type") != "object" and "properties" in ev:
                    # what OpenSearch answers for a field with a type and sub-fields at once
                    return 400, {"error": {"type": "mapper_parsing_exception",
                                           "reason": "Mapping definition for [event] has unsupported parameters:  [properties]"}}
            return orig(m, p, body)
        self.mem.handle = handle
        argv = ["load_unchanged.py", "--bundle", b, "--url", "https://x:9200", "--user", "admin", "--password-env", "LOADER_PW",
                "--state-dir", os.path.join(self.t, "s"), "--rollup", "month", "--rename", "wazuh-archives-4.x-=wazuh-legacy-4x-archives-",
                "--retention", "30d", "--retention-policy", "wazuh-legacy-4x-archives-retention", "--add"]
        err, out = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.dict(os.environ, {"LOADER_PW": "x"}), mock.patch.object(self.LU, "Client", self.Client), \
                mock.patch.object(self.LU, "ISM_POLL_S", 0.01, create=True), contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            try:
                self.LU.main()
                rc = 0
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else 1
        return rc, out.getvalue(), err.getvalue(), dict(puts)

    def test_keyword_one_day_object_another(self):
        for first, second in (({"type": "keyword"}, {"properties": {"type": {"type": "keyword"}, "action": {"type": "keyword"}}}),
                              ({"properties": {"type": {"type": "keyword"}}}, {"type": "keyword"}),
                              ({"type": "object", "properties": {"type": {"type": "keyword"}}}, {"type": "long"})):
            self.setUp()
            b = self.bundle({"wazuh-archives-4.x-2026.11.01": first, "wazuh-archives-4.x-2026.11.02": second})
            rc, out, err, puts = self.load(b)
            self.assertEqual(rc, 0, err)
            body = puts["wazuh-legacy-4x-archives-2026.11"]
            self.assertEqual(body["mappings"]["properties"]["data"]["properties"]["event"], {"type": "object", "enabled": False})
            self.assertEqual(body["mappings"]["properties"]["data"]["properties"]["port"], {"type": "long"})   # the rest as it was
            self.assertEqual(len(self.mem.idx["wazuh-legacy-4x-archives-2026.11"]["docs"]), 2)
            self.assertIn("UNSEARCHABLE wazuh-legacy-4x-archives-2026.11 data.event\n", out)
            self.assertIn("data.event: a value one day, an object another -> kept in the documents, not searchable", err)

    def test_three_days_say_it_once(self):
        b = self.bundle({"wazuh-archives-4.x-2026.11.01": {"type": "keyword"},
                         "wazuh-archives-4.x-2026.11.02": {"properties": {"type": {"type": "keyword"}}},
                         "wazuh-archives-4.x-2026.11.03": {"type": "long"}})
        rc, out, err, puts = self.load(b)
        self.assertEqual(rc, 0, err)
        self.assertEqual(out.count("UNSEARCHABLE "), 1, out)
        self.assertEqual(puts["wazuh-legacy-4x-archives-2026.11"]["mappings"]["properties"]["data"]["properties"]["event"],
                         {"type": "object", "enabled": False})

    def test_the_import_says_it_in_plain_words(self):
        sh = helpers.Shell(os.path.join(SRC, "migrate.sh"), stop_marker="###### main\n")
        self.addCleanup(sh.close)
        lib = open(sh.lib).read()
        open(sh.lib, "w").write("set -- __step\n" + lib)
        f = os.path.join(sh.tmp, "u")
        open(f, "w").write("UNSEARCHABLE wazuh-legacy-4x-archives-2026.11 data.event\n")
        rc, out = sh.run('unsearchable_words %s; echo; unsearchable_words %s.none; echo "[end]"' % (f, f))
        self.assertIn("; the field kept in the events and shown in Discover, but not searchable: data.event was a value on "
                      "some days and an object on others, which one index cannot map both ways\n[end]", out)
        self.assertNotIn("UNSEARCHABLE", out)


class ABrokenCharacterNeverStopsTheAlerts(_LoaderBundle):
    """One alert with a broken Unicode character (a lone surrogate, which dump.py keeps as \\uXXXX) stopped the old
    alerts load on every run: UnicodeEncodeError, "surrogates not allowed"."""

    def setUp(self):
        super().setUp()
        with gzip.open(os.path.join(self.t, "data", "f1.ndjson.gz"), "wb") as f:
            for i in range(5):
                doc = dict(self.DOC, id=str(i), full_log="broken \ud800 here" if i == 2 else "hello")
                f.write(json.dumps({"_id": "d%d" % i}).encode() + b"\n" + json.dumps(doc, ensure_ascii=True).encode() + b"\n")

    def test_the_alert_is_loaded_with_the_others(self):
        stats, fake, clock, out = self.load(HL, [0.10], [], breaker_max=0.85, breaker_wait_max=1800)
        self.assertNotIsInstance(stats, Exception, out)
        self.assertEqual(len(fake.created), 5)


if __name__ == "__main__":
    unittest.main()


class TheArchivesPolicyIsSaidForTheArchives(unittest.TestCase):
    """Experience: the export's log said the archives' ISM policy "covers the alert indices" in the archives part."""

    def test_the_archives_part_names_the_archive_indices(self):
        h = helpers.load(os.path.join(helpers.SRC, "mig_helper.py"), "mig_helper_b28_ism", extra_path=helpers.SRC)
        pol = {"policies": [{"_id": "ux-archives-retention", "policy": {"policy_id": "ux-archives-retention", "ism_template": [
            {"index_patterns": ["wazuh-archives-4.x-*"]}], "states": [{"name": "hot", "actions": [], "transitions": [
                {"state_name": "delete", "conditions": {"min_index_age": "30d"}}]}, {"name": "delete", "actions": [{"delete": {}}]}]}}]}

        def idx(method, path, pw, body=None, **k):
            return (200, pol) if "/policies" in path else (200, {})
        d = tempfile.mkdtemp(prefix="b28-ism-")
        self.addCleanup(shutil.rmtree, d, True)
        out = io.StringIO()
        with mock.patch.object(h, "idx", idx), mock.patch.dict(os.environ, {"V4_INDEXER_ADMIN_PASSWORD": "x"}), \
                contextlib.redirect_stdout(out):
            rc = h.retention_4x(os.path.join(d, "retention-4x.json"), "archives")
        self.assertEqual(rc, 0, out.getvalue())
        self.assertIn("4.x ISM policy ux-archives-retention covers the archive indices", out.getvalue())
        self.assertNotIn("alert indices", out.getvalue())


class NothingDeletedOn4xIsKeptWhole(_Lab):
    """A Wazuh 4.x with no retention policy (the all-in-one default) kept every month. The import loaded 365 days only:
    older months were left out, and the rest was deleted after a year. Now every month is loaded and kept, as on 4.x;
    a retention given on the command line still wins, and a 4.x policy is still carried."""

    def no_policy(self):
        self.lab.set_world(lambda w: w["v4"]["retention"].update({"alerts": None, "archives": None}))

    @staticmethod
    def given(args, opt="--retention"):
        return args[args.index(opt) + 1]

    def test_every_month_is_loaded_and_kept(self):
        self.no_policy()
        f, _ = self.export()
        rc, out = self.import_(f)
        self.assertEqual(self.given(self.v5()["history_args"]), "none")
        self.assertEqual(self.given(self.v5()["archives_args"]), "none")
        self.assertIn("Old alerts: 5 alert(s), every month kept, as on Wazuh 4.x, which deleted none (to delete them after a time, "
                      "run the same command again with --alerts-retention, for example --alerts-retention 365d)", out)
        self.assertIn("Archives: 4 archived event(s), every month kept, as on Wazuh 4.x, which deleted none", out)
        self.assertNotIn("365 days", out)
        self.assertNotIn("is deleted on", out)
        self.assertEqual(sum(len(t["docs"]) for t in self.v5()["history"].values()), 5)

    def test_a_retention_given_still_wins(self):
        self.no_policy()
        f, _ = self.export()
        rc, out = self.import_(f, "--alerts-retention", "400d", "--archives-retention", "500d")
        self.assertEqual(self.given(self.v5()["history_args"]), "400d")
        self.assertEqual(self.given(self.v5()["archives_args"]), "500d")
        self.assertIn("Old alerts: 5 alert(s), kept 400 days from the newest day of each month, as you set it", out)
        self.assertIn("Archives: 4 archived event(s), kept 500 days, as you set it", out)

    def test_a_4x_policy_is_still_carried(self):
        """guard"""
        f, _ = self.export()
        rc, out = self.import_(f)
        self.assertEqual(self.given(self.v5()["history_args"]), "90d")
        self.assertEqual(self.given(self.v5()["archives_args"]), "30d")
        self.assertIn("Old alerts: 5 alert(s), kept 90 days from the newest day of each month, as on Wazuh 4.x", out)

    def test_the_help_says_so(self):
        # J1: --help lists the options only; what they do in detail is in the command line reference
        h = re.sub(r"\s+", " ", open(os.path.join(DOCS, "ref", "migration", "command-line-options.md")).read())
        self.assertIn("when Wazuh 4.x deleted none, every month is loaded and kept", h)
        self.assertNotIn("365", h)


class NoRetentionLoadsAndKeepsEveryMonth(_Retention):
    """The real loaders with --retention none: a month two years old is loaded with the others, nothing loaded is
    deleted (the policy has no delete), and the shard and disk checks count every month."""

    def old_and_new(self, prefix="wazuh-alerts-4.x-", name="b1"):
        now = datetime.date.today()
        old = (now - datetime.timedelta(days=800)).strftime("%Y.%m.%d")
        new = (now - datetime.timedelta(days=20)).strftime("%Y.%m.%d")
        return history_bundle(os.path.join(self.t, name), {prefix + old: ["o1", "o2"], prefix + new: ["n1"]}, "bundle-" + name)

    def test_the_alerts_of_every_month_are_loaded_and_never_deleted(self):
        b = self.old_and_new()
        rc, out = self.run_hl("apply", b, os.path.join(self.t, "s1"), "none")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("NOT LOADED", out)
        self.assertNotIn("OLDEST", out)
        self.assertIn("the 2 month(s) to load add at most 8 (2 per index", out)   # 2 months, 2 indices each, a replica each: every month counted
        self.assertEqual(sum(len(i["docs"]) for n, i in self.mem.idx.items() if n.startswith(self.HL.MAIN_PREFIX)), 3)
        pol = self.mem.policies[self.HL.POLICY]
        self.assertEqual([st["transitions"] for st in pol["states"]], [[]])
        self.assertNotIn({"delete": {}}, [x for st in pol["states"] for x in st["actions"]])
        self.mem.ism_run()
        self.assertEqual(set(self.ages().values()), {None})
        rc, out = self.run_hl("prove", b, os.path.join(self.t, "s1"), "none")
        self.assertEqual(rc, 0, out)

    def test_after_an_earlier_365_days_the_left_out_month_is_loaded_and_every_month_moves(self):
        b = self.old_and_new()
        rc, out = self.run_hl("apply", b, os.path.join(self.t, "s1"), "365d")
        self.assertEqual(rc, 0, out)
        self.assertIn("NOT LOADED (retention 365d)", out)                # guard: what an import of an earlier tool did
        self.mem.ism_run()
        rc, out = self.run_hl("apply", b, os.path.join(self.t, "s1"), "none")
        self.assertEqual(rc, 0, out)
        self.assertEqual(sum(len(i["docs"]) for n, i in self.mem.idx.items() if n.startswith(self.HL.MAIN_PREFIX)), 3)
        self.mem.ism_run()
        self.assertEqual(set(self.ages().values()), {None})

    def test_the_archives_are_kept_with_no_delete(self):
        b = self.old_and_new("wazuh-archives-4.x-", "a1")
        rc, err = self.run_lu(b, os.path.join(self.t, "s1"), "none")
        self.assertEqual(rc, 0, err)
        self.assertEqual(sum(len(i["docs"]) for i in self.mem.idx.values()), 3)
        pol = self.mem.policies["wazuh-legacy-4x-archives-retention"]
        self.assertEqual([st["transitions"] for st in pol["states"]], [[]])
        self.assertIn("deletes no target (Wazuh 4.x deleted none)", err)

    def run_lu(self, bundle, state, retention):
        mem = self.mem

        class Client:
            def __init__(self, **k):
                pass

            def request(self, method, path, body=None, ok=(200,), retries=10, raw_body=None, ctype="application/json"):
                s, o = mem(method, path, raw_body if raw_body is not None else body)
                if s not in ok:
                    raise RuntimeError("%s %s -> HTTP %s: %s" % (method, path, s, o))
                return s, o
        argv = ["load_unchanged.py", "--bundle", bundle, "--url", "https://x:9200", "--user", "admin", "--password-env", "LOADER_PW",
                "--state-dir", state, "--rollup", "month", "--rename", "wazuh-archives-4.x-=wazuh-legacy-4x-archives-",
                "--retention", retention, "--retention-policy", "wazuh-legacy-4x-archives-retention", "--add"]
        err = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.dict(os.environ, {"LOADER_PW": "x"}), mock.patch.object(self.LU, "Client", Client), \
                mock.patch.object(self.LU, "ISM_POLL_S", 0.01, create=True), contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            try:
                self.LU.main()
                rc = 0
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else 1
        return rc, err.getvalue()


# what OpenSearch 3.6.0 answers (local Docker, arms evidence opensearch-3.6.0-shards.txt; the flat answers kept to their
# max_shards keys): the request the checks sent, and the request they send now, with the default, a persistent and a
# transient limit
SHARDS_OLD_REQUEST = {}
SHARDS_DEFAULT = {"persistent": {}, "transient": {}, "defaults": {"cluster.max_shards_per_node": "1000",
                                                                    "snapshot.max_shards_allowed_in_status_api": "200000"}}
SHARDS_PERSISTENT = {"persistent": {"cluster.max_shards_per_node": "4"}, "transient": {},
                     "defaults": {"snapshot.max_shards_allowed_in_status_api": "200000"}}
SHARDS_TRANSIENT = {"persistent": {"cluster.max_shards_per_node": "4"}, "transient": {"cluster.max_shards_per_node": "6"},
                    "defaults": {"snapshot.max_shards_allowed_in_status_api": "200000"}}
SHARDS_NESTED = {"defaults": {"cluster": {"max_shards_per_node": "1000"}}}
SHARDS_REFUSED = ('{"error":{"root_cause":[{"type":"validation_exception","reason":"Validation Failed: 1: this action would add '
                  '[2] total LOCAL_ONLY shards, but this cluster currently has [3]/[3] maximum LOCAL_ONLY shards open;"}],'
                  '"type":"validation_exception","reason":"Validation Failed: 1: this action would add [2] total LOCAL_ONLY '
                  'shards, but this cluster currently has [3]/[3] maximum LOCAL_ONLY shards open;"},"status":400}')


class _ShardsIndexer(MemIndexer):
    """The memory indexer, with the cluster's settings, health and free disk answered as OpenSearch 3.6.0 does: a
    flat_settings request with a filter_path gets {}, one without gets the whole flat answer."""
    def __init__(self, flat, active=10, nodes=1, free=10 ** 12):
        super().__init__()
        self.flat, self.active, self.nodes, self.free, self.settings_paths = flat, active, nodes, free, []

    def handle(self, method, path, body):
        p, _, qs = path.partition("?")
        if p == "/_cluster/settings":
            self.settings_paths.append(path)
            return 200, (SHARDS_OLD_REQUEST if "filter_path" in qs and "flat_settings=true" in qs else self.flat)
        if p == "/_cluster/health":
            return 200, {"status": "green", "number_of_data_nodes": self.nodes, "active_shards": self.active,
                         "unassigned_shards": 0, "initializing_shards": 0}
        if p == "/_nodes/stats/fs":
            return 200, {"nodes": {"n1": {"fs": {"total": {"available_in_bytes": self.free}}}}}
        return super().handle(method, path, body)


class _ShardChecks(_Retention):
    """A file of N months on an indexer whose limit and disk the test sets; plan as the import runs it."""

    def months(self, n, raw=0):
        now = datetime.date.today()
        days = {"wazuh-alerts-4.x-" + (now - datetime.timedelta(days=d)).strftime("%Y.%m.%d"): ["a%d" % d]
                for d in (10, 100, 200, 300)[:n]}
        b = history_bundle(os.path.join(self.t, "b%d-%d" % (n, raw)), days, "bundle-shards-%d" % n)
        if raw:
            p = os.path.join(b, "manifest.json")
            m = json.load(open(p))
            for e in m["indices"].values():
                for f in e["files"]:
                    f["raw_bytes"] = raw
            json.dump(m, open(p, "w"))
        return b

    def plan(self, bundle, retention="none", *extra):
        HL = self.HL
        argv = ["history_load.py", "plan", "--bundle", bundle, "--state-dir", os.path.join(self.t, "s"), "--cluster-name",
                "wazuh", "--agent-ids", "not-carried", "--retention", retention, "--red-wait", "0"] + list(extra)
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(HL, "Api", lambda a: self.mem), \
                mock.patch.object(HL, "url_is_local", lambda u: False), contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            try:
                HL.main()
                rc = 0
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else 1
        return rc, buf.getvalue()



class TheShardLimitIsTheIndexersOwn(_ShardChecks):
    """The security review (scale): the import's shard check asked for the limit with flat_settings and a nested
    filter_path, which matches nothing, so it always took 1,000 per node, and it counted no replicas. It reads the limit
    the indexer uses now (transient, persistent, default), and counts every copy of the new shards."""

    def test_each_recorded_answer_is_read(self):
        sl = helpers.load(os.path.join(SRC, "shard_limit.py"), "shard_limit_b41", extra_path=SRC)
        self.assertEqual([sl.per_node(x) for x in (SHARDS_DEFAULT, SHARDS_PERSISTENT, SHARDS_TRANSIENT, SHARDS_NESTED, SHARDS_OLD_REQUEST)],
                         [1000, 4, 6, 1000, 1000])
        self.assertEqual(sl.limit(SHARDS_PERSISTENT, {"number_of_data_nodes": 3}), (12, 4, 3))
        self.assertEqual(sl.SETTINGS_PATH, "/_cluster/settings?include_defaults=true&flat_settings=true")

    def test_the_old_alerts_check_reads_a_persistent_limit(self):
        self.mem = _ShardsIndexer(dict(SHARDS_PERSISTENT, persistent={"cluster.max_shards_per_node": "12"}))
        rc, out = self.plan(self.months(1))
        self.assertEqual(rc, 2, out)
        self.assertIn("REFUSE 10 + 4 shards exceed the limit 12", out)
        self.assertIn("LIMIT-SHARDS 10 4 12 12 1", out)
        self.assertEqual(self.mem.settings_paths, ["/_cluster/settings?include_defaults=true&flat_settings=true"])

    def test_a_transient_limit_wins(self):
        self.mem = _ShardsIndexer(dict(SHARDS_TRANSIENT, transient={"cluster.max_shards_per_node": "14"},
                                       persistent={"cluster.max_shards_per_node": "12"}))
        rc, out = self.plan(self.months(1))
        self.assertEqual(rc, 0, out)
        self.assertIn("shards: 10 now, the 1 month(s) to load add at most 4 (2 per index, replicas counted), limit 14", out)

    def test_replicas_are_counted(self):
        """two indices a month (alerts and cloud alerts), one primary each, and the replica the indexer counts at creation
        (as OpenSearch 3.6.0 does for auto_expand_replicas 0-1 on one node): 4 shards a month, not 2"""
        self.mem = _ShardsIndexer(dict(SHARDS_PERSISTENT, persistent={"cluster.max_shards_per_node": "13"}))
        rc, out = self.plan(self.months(1))
        self.assertEqual(rc, 2, out)
        self.assertIn("LIMIT-SHARDS 10 4 13 13 1", out)

    def test_the_archives_check_reads_the_limit_and_counts_their_replicas(self):
        b = history_bundle(os.path.join(self.t, "arch"), {"wazuh-archives-4.x-2026.11.01": ["x1"]}, "arch-shards")
        p = os.path.join(b, "indices", "wazuh-archives-4.x-2026.11.01.json")
        e = json.load(open(p))
        e["settings"]["index"]["number_of_replicas"] = "1"          # set back after the load: counted
        json.dump(e, open(p, "w"))
        ArchivesLoad.setUp(self)                                    # its Client answers from self.mem
        self.mem = mem = _ShardsIndexer(dict(SHARDS_PERSISTENT, persistent={"cluster.max_shards_per_node": "11"}))

        class Client:
            def __init__(self, **k):
                pass

            def request(self, method, path, body=None, ok=(200,), retries=10, raw_body=None, ctype="application/json"):
                s, o = mem(method, path, raw_body if raw_body is not None else body)
                if s not in ok:
                    raise RuntimeError("%s %s -> HTTP %s: %s" % (method, path, s, o))
                return s, o
        self.Client = Client
        rc, err = ArchivesLoad.run_lu(self, b, os.path.join(self.t, "sa"))
        self.assertNotEqual(rc, 0, err)
        self.assertIn("shards: 10 now + 2 new (replicas counted), limit 11 (11 per node, 1 data node(s))", err)
        self.assertEqual(mem.idx, {})                               # nothing created
        self.assertEqual(mem.settings_paths, ["/_cluster/settings?include_defaults=true&flat_settings=true"])


class AShorterRetentionGetsPastTheChecks(_ShardChecks):
    """The security review (scale): the disk and shard checks counted every month of the file, also those
    --alerts-retention leaves out, so the documented way past a refusal did not get past it. They count only the months
    this run loads, and the refusal names --alerts-retention."""

    def test_unit_the_months_kept_fit_and_the_whole_file_does_not(self):
        b = self.months(3)
        self.mem = _ShardsIndexer(dict(SHARDS_PERSISTENT, persistent={"cluster.max_shards_per_node": "18"}))
        rc, out = self.plan(b, "none")                       # 3 months x 4 = 12: 10 + 12 > 18
        self.assertEqual(rc, 2, out)
        self.assertIn("LIMIT-SHARDS 10 12 18 18 1", out)
        self.mem = _ShardsIndexer(dict(SHARDS_PERSISTENT, persistent={"cluster.max_shards_per_node": "18"}))
        rc, out = self.plan(b, "30d")                        # the last month only: 10 + 4
        self.assertEqual(rc, 0, out)
        self.assertIn("shards: 10 now, the 1 month(s) to load add at most 4", out)

    def test_the_disk_check_counts_the_months_kept(self):
        b = self.months(3, raw=1 << 20)                       # 1 MB uncompressed a month; 5 MB free
        self.mem = _ShardsIndexer(SHARDS_DEFAULT, free=5 << 20)
        rc, out = self.plan(b, "none")
        self.assertEqual(rc, 2, out)
        self.assertIn("LIMIT-DISK 5 9", out)
        self.mem = _ShardsIndexer(SHARDS_DEFAULT, free=5 << 20)
        rc, out = self.plan(b, "30d")
        self.assertEqual(rc, 0, out)

    def test_the_early_check_reads_no_file(self):
        """plan --checks-only, the import's check before the other parts: the shard and disk checks only"""
        b = self.months(1)
        os.unlink(os.path.join(b, json.load(open(os.path.join(b, "manifest.json")))["indices"].popitem()[1]["files"][0]["file"]))
        self.mem = _ShardsIndexer(SHARDS_DEFAULT)
        rc, out = self.plan(b, "none", "--checks-only")
        self.assertEqual(rc, 0, out)
        self.assertIn("checks: ok, nothing written", out)

    def test_the_refusal_names_the_retention(self):
        b = self.months(3)
        self.mem = _ShardsIndexer(dict(SHARDS_PERSISTENT, persistent={"cluster.max_shards_per_node": "18"}))
        rc, out = self.plan(b, "none", "--checks-only")
        self.assertEqual(rc, 2, out)
        f = os.path.join(self.t, "plan.out")
        open(f, "w").write(out)
        sl = helpers.load(os.path.join(SRC, "shard_limit.py"), "shard_limit_b41b", extra_path=SRC)
        (say, do), = sl.words(f, "--alerts-retention")
        self.assertEqual(say, "The old alerts do not fit: the Wazuh 5.0.1 indexer can hold 18 shards (cluster.max_shards_per_node, "
                              "18 per data node, 1 data node). It holds 10, and the old alerts add 12.")
        self.assertIn("Raise cluster.max_shards_per_node on the Wazuh 5.0.1 indexer (PUT _cluster/settings), or load "
                      "fewer months with a shorter --alerts-retention (the months it leaves out are not loaded, and not counted)", do)


class TheIndexersRefusalIsSaidInPlainWords(unittest.TestCase):
    """The security review (scale): an old alerts load the indexer refused showed no cause (the screen cut the indexer's
    answer) and said to run the same command again, which meets the same refusal. The cause is one plain line, with what
    to change; the log keeps the whole answer."""

    def words(self, text, option="--alerts-retention", **k):
        t = tempfile.mkdtemp(prefix="b41-words-")
        self.addCleanup(shutil.rmtree, t, True)
        open(os.path.join(t, "out"), "w").write(text)
        sl = helpers.load(os.path.join(SRC, "shard_limit.py"), "shard_limit_b41c", extra_path=SRC)
        return sl.words(os.path.join(t, "out"), option, **k)

    def test_the_maximum_shards_open_answer(self):
        (say, do), = self.words("history: loaded 3 of 9 file(s)\nERROR create wazuh-legacy-4x-alerts-2026.11: HTTP 400 %s\n" % SHARDS_REFUSED)
        self.assertEqual(say, "The old alerts stopped: the Wazuh 5.0.1 indexer refused to add 2 shards, which would take it over "
                              "its limit of 3 open shards (cluster.max_shards_per_node times its data nodes). It holds 3.")
        self.assertTrue(do.startswith("Raise cluster.max_shards_per_node on the Wazuh 5.0.1 indexer (PUT _cluster/settings), "
                                      "or load fewer months with a shorter --alerts-retention"), do)
        self.assertTrue(do.endswith("then run the same command again: what is loaded is not loaded again."), do)

    def test_an_older_indexers_words(self):
        (say, _), = self.words('ERROR create x: HTTP 400 {"error":{"reason":"Validation Failed: 1: this action would add [2] '
                               'total shards, but this cluster currently has [999]/[1000] maximum shards open;"}}')
        self.assertIn("refused to add 2 shards, which would take it over its limit of 1000 open shards", say)

    def test_another_refusal_gives_the_indexers_reason(self):
        (say, do), = self.words('ERROR create wazuh-legacy-4x-alerts-2026.11: HTTP 400 {"error": {"root_cause": [{"type": '
                                '"illegal_argument_exception", "reason": "unknown setting [index.foo]"}], "type": '
                                '"illegal_argument_exception", "reason": "unknown setting [index.foo]"}, "status": 400}')
        self.assertEqual(say, 'The old alerts stopped: the Wazuh 5.0.1 indexer refused "create wazuh-legacy-4x-alerts-2026.11" '
                              '(HTTP 400): unknown setting [index.foo].')
        self.assertNotIn("--alerts-retention", do)

    def test_nothing_for_a_stop_the_step_says_itself(self):
        """guard: a busy indexer (5xx) and an answer without HTTP keep the step's usual words"""
        self.assertEqual(self.words("ERROR bulk: HTTP 503 (a test's failure)\n"), [])
        self.assertEqual(self.words('ERROR attaching the retention policy to x: {"failures": true}\n'), [])
        self.assertEqual(self.words('ERROR create x: HTTP 400 {"error": {"reason": "y"}}\n', generic=False), [])

    def test_the_archives_name_no_retention(self):
        (say, do), = self.words("LIMIT-SHARDS 990 20 1000 1000 1\n", "", part="archives")
        self.assertIn("The archives do not fit", say)
        self.assertNotIn("retention", do)
