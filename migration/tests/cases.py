"""What the test files share: the src modules they load, the fakes (indexers, ISM, nodes, the commands of the 4.x and
5.x hosts), helpers and constants. Each part is what one group of cases used, kept as it was, so the cases share the same
objects as before; a name two parts defined differently has a number."""
from http.server import BaseHTTPRequestHandler
from http.server import ThreadingHTTPServer
from unittest import mock
import contextlib
import copy
import datetime
import datetime as real_dt
import fakecluster
import fakehost
import fnmatch
import gzip
import hashlib
import helpers
import io
import json
import os
import pty
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import threading
import time
import tokenize
import types
import unittest
import unittest.mock
import urllib.error
import urllib.parse


SRC = helpers.SRC


H = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_1", extra_path=SRC)


PASS = fakehost.PASS


def answer_all(lab):
    dec = os.path.join(lab.home(lab.v5root), "import", "decisions.json")
    d = json.load(open(dec))
    for e in (d.get("settings") or {}).values():
        if isinstance(e, dict) and e.get("action") is None:
            e["action"] = "omit"
    for ent in (d.get("groups-pre-upgrade") or {}).values():
        for e in (ent or {}).values():
            if isinstance(e, dict) and e.get("action") is None:
                e["action"] = "omit"
    if isinstance(d.get("ruleset"), dict):
        d["ruleset"]["review"] = "accepted"
    json.dump(d, open(dec, "w"))


class _Lab(unittest.TestCase):
    def setUp(self):
        if not os.path.isfile(fakehost.IDENTITY):
            self.skipTest("needs the identity tool wazuh-migrate-identity.py: set MIG_TEST_IDENTITY_TOOL")
        self.lab = fakehost.Lab()
        self.addCleanup(self.lab.close)
        self.pf = self.lab.passfile()

    def export(self, *args, **env):
        rc, out = self.lab.export("--passphrase-file", self.pf, *args, **env)
        self.assertEqual(rc, 0, out)
        return self.lab.export_file(out), out

    def import_(self, f, *args, ok=True, **env):
        outs = []
        for _ in range(4):
            rc, out = self.lab.import_(f, "--passphrase-file", self.pf, *args, **env)
            outs.append(out)
            if rc != 3:
                break
            answer_all(self.lab)
        if ok:
            self.assertEqual(rc, 0, out)
        return rc, "\n".join(outs)

    def v5(self):
        return self.lab.world_()["v5"]


FU = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "fleet_upgrade_1", extra_path=SRC)


_ROOT = os.path.dirname(os.path.abspath(SRC))


# The workspace keeps the README in export/; the exported tree has it beside src/.
README = os.environ.get("MIG_TEST_README") or next(
    (p for p in (os.path.join(_ROOT, "export", "README.md"), os.path.join(_ROOT, "README.md")) if os.path.isfile(p)),
    os.path.join(_ROOT, "export", "README.md"))


# The user guide lives in docs/ (an mdBook): the workspace keeps it in export/docs/, the repository in docs/ beside
# migration/. MIG_TEST_DOCS names another docs folder.
DOCS = os.environ.get("MIG_TEST_DOCS") or next(
    (p for p in (os.path.join(_ROOT, "export", "docs"), os.path.join(_ROOT, "..", "docs"))
     if os.path.isdir(os.path.join(p, "guide", "migration"))), os.path.join(_ROOT, "export", "docs"))


class Words(str):
    """A page's text with each run of spaces and line breaks as one space: `x in words` and `words.index(x)` compare the
    words of x the same way, so a check reads the words and not where the lines wrap."""

    def __contains__(self, x):
        return str.__contains__(self, re.sub(r"\s+", " ", x))

    def index(self, x, *a):
        return str.index(self, re.sub(r"\s+", " ", x), *a)


def guide(page=None):
    """The migration guide (docs/guide/migration): one page (its file name without .md), or every page."""
    d = os.path.join(DOCS, "guide", "migration")
    names = [page + ".md"] if page else sorted(n for n in os.listdir(d) if n.endswith(".md"))
    text = " ".join(open(os.path.join(d, n)).read() for n in names)
    return Words(re.sub(r"\s+", " ", text))


DEFAULT = {"NX_PROMPT": ""}                       # the default run, as a person (or a script without flags) runs it


SHORT = {"NX_PROMPT": "", "NX_QUIET": "1"}        # ... with the short screen a terminal gets


KEEP_LINE = "The events your agents produce while it is stopped are lost: install Wazuh 5.0.4 and import soon. "     # At the export's end only


REDO_LINE = ("Email alerts, the integration (custom-acme-webhook), syslog output and active response were not migrated: set "
            "them up again in Wazuh 5.0.4 if you need them.")


def screen_lines(out):
    return [l for l in out.splitlines() if l.strip()]


class _ScreensLab(_Lab):
    def home5(self, *p):
        return os.path.join(self.lab.home(self.lab.v5root), "import", *p)

    def calls4(self):
        return open(os.path.join(self.lab.v4root, "fake", "calls.log")).read()

    def stopped4(self):
        p = os.path.join(self.lab.v4root, "fake", "stopped")
        return sorted(open(p).read().split()) if os.path.exists(p) else []


EF = helpers.load(os.path.join(SRC, "export_file.py"), "export_file_1", extra_path=SRC)


def tree_digest(root):
    """sha256 of every file under root (names and contents): what "nothing on 4.x changed" is checked with."""
    h = hashlib.sha256()
    for r, ds, fs in sorted(os.walk(root)):
        ds.sort()
        for f in sorted(fs):
            p = os.path.join(r, f)
            h.update(p.encode())
            h.update(open(p, "rb").read())
    return h.hexdigest()


def answer_all_2(lab, review=True, settings="omit"):
    """What a person writes in the decisions file without a terminal: every settings question answered, the review accepted."""
    dec = os.path.join(lab.home(lab.v5root), "import", "decisions.json")
    d = json.load(open(dec))
    for sec in ("settings",):
        for e in (d.get(sec) or {}).values():
            if isinstance(e, dict) and e.get("action") is None:
                e["action"] = settings
    for g in ("groups-pre-upgrade",):
        for ent in (d.get(g) or {}).values():
            for e in (ent or {}).values():
                if isinstance(e, dict) and e.get("action") is None:
                    e["action"] = "omit"
    if review and isinstance(d.get("ruleset"), dict):
        d["ruleset"]["review"] = "accepted"
    json.dump(d, open(dec, "w"))
    return d


class _Lab_2(unittest.TestCase):
    def setUp(self):
        if not os.path.isfile(fakehost.IDENTITY):
            self.skipTest("needs the identity tool wazuh-migrate-identity.py: set MIG_TEST_IDENTITY_TOOL")
        self.lab = fakehost.Lab()
        self.addCleanup(self.lab.close)
        self.pf = self.lab.passfile()

    def export(self, *args, **env):
        rc, out = self.lab.export("--passphrase-file", self.pf, *args, **env)
        self.assertEqual(rc, 0, out)
        return self.lab.export_file(out), out

    def import_ok(self, f, *args, **env):
        """An import without a terminal: the first run stops on the questions (exit 3), they are answered in the file,
        the second run finishes."""
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, *args, **env)
        if rc == 3:
            answer_all_2(self.lab)
            rc, out = self.lab.import_(f, "--passphrase-file", self.pf, *args, **env)
        self.assertEqual(rc, 0, out)
        return out

    def v5(self):
        return self.lab.world_()["v5"]


class MemIndexer:
    """The indexer as history_load.py and load_unchanged.py see it, in memory: indices with documents by id (create answers
    409 for an id that is there), mappings' _meta, templates, aliases, ISM policies; counts and terms aggregations on
    legacy.index; the queries the proof sends."""

    def __init__(self):
        self.idx, self.template, self.aliases, self.policies, self.attached, self.lock = {}, {}, set(), {}, {}, threading.Lock()
        # As the real ISM: a policy attached a moment ago shows in explain only after a delay (here: the next
        # SHOW_AFTER reads of that index), and an add on an index that has a policy is refused
        self.hidden, self.SHOW_AFTER = {}, 2
        self.pol_seq, self.att_seq = {}, {}      # each policy's seq_no (raised by every PUT); the version each index follows
        # As the real ISM: an index a policy was attached to is not started until ISM's next check (about
        # every 5 minutes; here: ism_run()); until then explain shows its policy but no version, and at that check it
        # starts on the policy as it was when attached. change_policy is not applied at once either: ISM applies it at
        # its next check, with the policy as it is then (also on an index not started yet)
        self.started, self.change, self.att_pol = {}, {}, {}

    def ism_run(self):
        """ISM's periodic check of every managed index: an index not started yet starts, on the policy it was attached
        with, or on the policy as it is now when a change_policy waits; a change_policy waiting on a started index is
        applied with the policy as it is now."""
        with self.lock:
            for n in list(self.attached):
                if n in self.change:
                    pid = self.change.pop(n)
                    self.attached[n], self.att_seq[n] = pid, self.pol_seq.get(pid)
                    self.att_pol[n] = copy.deepcopy(self.policies.get(pid))
                self.started[n] = True
                self.hidden.pop(n, None)

    def runs_age(self, n):
        """The delete age of the policy index n runs (or starts on), as ISM holds it."""
        for st in (self.att_pol.get(n) or {}).get("states") or []:
            for t in st.get("transitions") or []:
                v = (t.get("conditions") or {}).get("min_index_age")
                if v:
                    return v
        return None

    @staticmethod
    def _get(d, dotted):
        for k in dotted.split("."):
            if not isinstance(d, dict) or k not in d:
                return None
            d = d[k]
        return d

    def _match(self, doc, q):
        if not q or "match_all" in q:
            return True
        if "terms" in q:
            (f, vals), = q["terms"].items()
            return self._get(doc, f) in vals
        if "term" in q:
            (f, v), = q["term"].items()
            x = self._get(doc, f)
            return v in x if isinstance(x, list) else x == v
        if "exists" in q:
            return self._get(doc, q["exists"]["field"]) is not None
        if "bool" in q:
            return all(self._match(doc, x) for x in q["bool"].get("filter", []))
        raise AssertionError("query not known to the fake: %s" % q)

    def names(self, pat):
        import fnmatch
        out = []
        for p in pat.split(","):
            out += [n for n in self.idx if fnmatch.fnmatchcase(n, p)]
        return sorted(set(out))

    def __call__(self, method, path, body=None, timeout=600):
        with self.lock:
            return self.handle(method, path, body)

    def handle(self, method, path, body):
        import urllib.parse
        p, _, qs = path.partition("?")
        if isinstance(body, bytes) and not p.endswith("/_bulk"):
            body = json.loads(body)
        if p == "/_cluster/health":
            return 200, {"status": "green", "number_of_data_nodes": 1, "active_shards": 10, "unassigned_shards": 0, "initializing_shards": 0}
        if p == "/_cluster/settings":
            return 200, {"defaults": {"cluster.max_shards_per_node": "1000"}}
        if p == "/_nodes/stats/fs":
            return 200, {"nodes": {"n1": {"fs": {"total": {"available_in_bytes": 10 ** 12}}}}}
        if p.startswith("/_nodes/stats/breaker"):
            return 200, {"nodes": {"n1": {"name": "n1", "breakers": {"parent": {"limit_size_in_bytes": 1000, "estimated_size_in_bytes": 10}}}}}
        if p.startswith("/_cat/indices/"):
            return 200, [{"index": n, "docs.count": str(len(self.idx[n]["docs"])), "status": "open"} for n in self.names(urllib.parse.unquote(p[14:]))]
        if p.startswith("/_data_stream/"):
            return 404, {}
        if p.startswith("/_alias/"):
            return 200, {}
        if method == "HEAD":
            n = urllib.parse.unquote(p[1:])
            return (200 if n in self.idx or n in self.aliases else 404), {}
        if p.startswith("/_index_template/"):
            if method == "GET":      # the findings template the shard check reads: absent here (its default replicas)
                return 404, {}
            self.template = body
            return 200, {"acknowledged": True}
        if p.startswith("/_ingest/pipeline/"):
            return 200, {"acknowledged": True}
        if p.startswith("/_plugins/_ism/policies/"):
            name = p.split("/")[4]
            if method == "GET":     # As the real ISM, with the fields it adds (an action's retry, its own ids and times)
                if name not in self.policies:
                    return 404, {}
                pol = copy.deepcopy(self.policies[name])
                pol.update({"policy_id": name, "schema_version": 21, "last_updated_time": 1764300000000, "error_notification": None,
                            "ism_template": None})
                for st in pol.get("states") or []:
                    for act in st.get("actions") or []:
                        act.setdefault("retry", {"count": 3, "backoff": "exponential", "delay": "1m"})
                return 200, {"_id": name, "_version": self.pol_seq.get(name, 1), "_seq_no": self.pol_seq.get(name, 1), "_primary_term": 1, "policy": pol}
            self.policies[name] = body["policy"]
            self.pol_seq[name] = self.pol_seq.get(name, 0) + 1
            return 200, {"_id": name, "_seq_no": self.pol_seq[name], "_primary_term": 1}
        if p.startswith("/_plugins/_ism/explain/"):
            r = {}
            for n in self.names(urllib.parse.unquote(p[23:])):
                if self.hidden.get(n, 0) > 0:
                    self.hidden[n] -= 1
                    r[n] = {"index.plugins.index_state_management.policy_id": None}
                elif n not in self.attached:
                    r[n] = {"index.plugins.index_state_management.policy_id": None}
                else:
                    pid = self.attached[n]
                    r[n] = {"index.plugins.index_state_management.policy_id": pid, "policy_id": pid, "enabled": True}
                    if self.started.get(n):       # the version it runs, its state, and with show_policy the policy itself
                        r[n].update({"policy_seq_no": self.att_seq.get(n), "state": {"name": "keep"}})
                        if "show_policy=true" in qs:
                            r[n]["policy"] = copy.deepcopy(self.att_pol.get(n))
            return 200, r
        if p.startswith("/_plugins/_ism/add/"):
            ok, failed = 0, []
            for n in self.names(urllib.parse.unquote(p[19:])):
                if n in self.attached:
                    failed.append({"index_name": n, "index_uuid": "u-" + n, "reason": "This index already has a policy, use the update policy API to update index policies"})
                    continue
                self.attached[n] = body["policy_id"]
                self.att_seq[n] = self.pol_seq.get(body["policy_id"])
                self.att_pol[n] = copy.deepcopy(self.policies.get(body["policy_id"]))
                self.started[n] = False
                self.change.pop(n, None)
                self.hidden[n] = self.SHOW_AFTER
                ok += 1
            return 200, {"updated_indices": ok, "failures": bool(failed), "failed_indices": failed}
        if p.startswith("/_plugins/_ism/change_policy/"):
            ok, failed = 0, []
            for n in self.names(urllib.parse.unquote(p[29:])):
                if n not in self.attached:
                    failed.append({"index_name": n, "reason": "This index is not being managed"})
                    continue
                self.change[n] = body["policy_id"]
                ok += 1
            return 200, {"updated_indices": ok, "failures": bool(failed), "failed_indices": failed}
        if p.startswith("/_plugins/_ism/remove/"):
            for n in self.names(urllib.parse.unquote(p[22:])):
                for d in (self.attached, self.hidden, self.att_seq, self.att_pol, self.started, self.change):
                    d.pop(n, None)
            return 200, {}
        if p == "/_aliases":
            for a in body["actions"]:
                (verb, x), = a.items()
                (self.aliases.add if verb == "add" else self.aliases.discard)(x["alias"])
            return 200, {"acknowledged": True}
        if p == "/":
            return 200, {"version": {"distribution": "opensearch", "number": "2.19.0"}}
        parts = p.strip("/").split("/")
        name = urllib.parse.unquote(parts[0])
        op = parts[1] if len(parts) > 1 else ""
        if op == "_bulk":
            lines = body.split(b"\n")
            items, errors = [], False
            for a, d in zip(lines[0::2], lines[1::2]):
                act = json.loads(a)["create"]
                t = act.get("_index", name)
                ix = self.idx.setdefault(t, {"docs": {}, "meta": dict(self._get(self.template, "template.mappings._meta") or {}), "settings": {}})
                if act["_id"] in ix["docs"]:
                    items.append({"create": {"status": 409, "_id": act["_id"], "_index": t}})
                    errors = True
                else:
                    ix["docs"][act["_id"]] = json.loads(d)
                    items.append({"create": {"status": 201, "_id": act["_id"], "_index": t}})
            return 200, {"errors": errors, "items": items}
        if op == "_refresh":
            return 200, {}
        if op == "_count":
            q = (body or {}).get("query")
            return 200, {"count": sum(1 for n in self.names(name) for d in self.idx[n]["docs"].values() if self._match(d, q))}
        if op == "_search":
            q = (body or {}).get("query")
            agg = {}
            for n in self.names(name):
                for d in self.idx[n]["docs"].values():
                    if self._match(d, q):
                        k = self._get(d, "legacy.index")
                        agg[k] = agg.get(k, 0) + 1
            return 200, {"aggregations": {"i": {"buckets": [{"key": k, "doc_count": v} for k, v in sorted(agg.items())]}}}
        if op == "_mapping":
            return 200, {n: {"mappings": {"_meta": self.idx[n]["meta"]}} for n in self.names(name)}
        if op == "_settings" and method == "GET":
            return 200, {n: {"settings": {"index.blocks.write": "true" if self.idx[n]["settings"].get("index.blocks.write") else "false"}} for n in self.names(name)}
        if op == "_settings":
            for n in self.names(name):
                self.idx[n]["settings"].update(body.get("index", body) if isinstance(body, dict) else {})
            return 200, {}
        if method == "PUT" and not op:
            if name in self.idx:
                return 400, {"error": "resource_already_exists_exception"}
            meta = (body or {}).get("mappings", {}).get("_meta") or dict(self._get(self.template, "template.mappings._meta") or {})
            self.idx[name] = {"docs": {}, "meta": meta, "settings": {}}
            return 200, {"acknowledged": True}
        if op == "_forcemerge":
            return 200, {}
        if method == "DELETE" and not op:
            for n in self.names(name):
                del self.idx[n]
            return 200, {"acknowledged": True}
        raise AssertionError("request not known to the fake: %s %s" % (method, path))


def history_bundle(t, docs, bundle_id):
    """A dump.py bundle: {4.x daily index: [ids]} with real alert documents."""
    doc = {"timestamp": "2026-11-02T03:04:05.000+0000", "rule": {"id": "5501", "level": 3, "description": "x", "groups": ["pam"]},
           "agent": {"id": "001", "name": "a"}, "manager": {"name": "m"}, "full_log": "hello", "location": "/var/log/auth.log"}
    man = {"bundle_id": bundle_id, "indices": {}}
    for n, ids in docs.items():
        os.makedirs(os.path.join(t, "data", n), exist_ok=True)
        os.makedirs(os.path.join(t, "indices"), exist_ok=True)
        f = "data/%s/r001-0.ndjson.gz" % n
        with gzip.open(os.path.join(t, f), "wb") as g:
            for i in ids:
                g.write(json.dumps({"_id": i}, separators=(",", ":")).encode() + b"\n" + json.dumps(dict(doc, id=i)).encode() + b"\n")
        raw = open(os.path.join(t, f), "rb").read()
        man["indices"][n] = {"docs_expected": len(ids), "complete": True,
                             "files": [{"index": n, "file": f, "docs": len(ids), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}]}
        json.dump({"settings": {"index": {"number_of_shards": "1", "number_of_replicas": "0"}}, "mappings": {"properties": {"rule": {"properties": {"id": {"type": "keyword"}}}}},
                   "shards": 1}, open(os.path.join(t, "indices", n + ".json"), "w"))
    json.dump(man, open(os.path.join(t, "manifest.json"), "w"))
    return t


HISTORY_LOAD = helpers.load(os.path.join(SRC, "history_load.py"), "history_load_1", extra_path=SRC)


LOAD_UNCHANGED = helpers.load(os.path.join(SRC, "load_unchanged.py"), "load_unchanged_1", extra_path=SRC)


def quiet(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        r = fn(*a, **k)
    return r, buf.getvalue()


class _Retention(unittest.TestCase):
    HL = HISTORY_LOAD
    LU = LOAD_UNCHANGED

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="e18-ret-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.mem = MemIndexer()

    def run_hl(self, cmd, bundle, state, retention):
        HL = self.HL
        argv = ["history_load.py", cmd, "--bundle", bundle, "--state-dir", state, "--cluster-name", "wazuh", "--agent-ids",
                "not-carried", "--retention", retention, "--workers", "1", "--breaker-max", "0", "--add"]
        tmpl = {"index_patterns": [HL.MAIN_PREFIX + "*"], "template": {"mappings": {"_meta": dict(HL.MARK)}}}
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(HL, "Api", lambda a: self.mem), \
                mock.patch.object(HL, "build_template", lambda api, b, p, ids, reg=None: (dict(tmpl, template={"mappings": {"_meta": dict(HL.MARK, wazuh_migration_bundle=b.man["bundle_id"])}}), 1, {})), \
                mock.patch.object(HL, "url_is_local", lambda u: False), mock.patch.object(HL, "ISM_POLL_S", 0.01, create=True), \
                contextlib.redirect_stdout(buf):
            try:
                HL.main()
                rc = 0
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else 1
        return rc, buf.getvalue()

    def bundles(self):
        now = datetime.date.today()
        d1 = (now - datetime.timedelta(days=60)).strftime("%Y.%m.%d")
        d2 = (now - datetime.timedelta(days=20)).strftime("%Y.%m.%d")
        b1 = history_bundle(os.path.join(self.t, "b1"), {"wazuh-alerts-4.x-" + d1: ["a1"], "wazuh-alerts-4.x-" + d2: ["b1"]}, "bundle-1")
        b2 = history_bundle(os.path.join(self.t, "b2"), {"wazuh-alerts-4.x-" + d1: ["a1"], "wazuh-alerts-4.x-" + d2: ["b1", "b2"]}, "bundle-2")
        return b1, b2

    def a_minute_later(self):
        """As on the lab: a minute after an import, explain shows the policy of every month (not its version: ISM has
        not started them; its check comes about every 5 minutes)."""
        self.mem.hidden.clear()

    def legacy(self):
        return sorted(n for n in self.mem.idx if n.startswith((self.HL.MAIN_PREFIX, self.HL.CLOUD_PREFIX)))

    def ages(self):
        return {n: self.mem.runs_age(n) for n in self.legacy() if n in self.mem.attached}


SS = helpers.load(os.path.join(SRC, "settings_stage.py"), "settings_stage_1", extra_path=SRC)


IS = helpers.load(os.path.join(SRC, "identity_stage.py"), "identity_stage_1", extra_path=SRC)


PCI = ('<agent_config>\n  <labels>\n    <label key="compliance.scope">pci</label>\n  </labels>\n  <syscheck>\n    <frequency>3600'
       '</frequency>\n  </syscheck>\n</agent_config>\n<agent_config os="Linux">\n  <syscheck>\n    <directories check_all="yes" '
       'realtime="yes">/opt/acme/conf</directories>\n  </syscheck>\n</agent_config>\n')


LAB_REPORT = """# Ruleset migration report

Source: `etc` (etc layout). Tool: rmig 0.1.0.

## Review before activate (mandatory)

Most detection of the usual sources is already in the 5.0 stock content: the tool migrates only the custom rules that 5.0 does not cover. The review is mandatory: `activate` stops (`RM-P-REVIEW-PENDING`) until decisions.json has `"review": "accepted"` (accepted).

| Custom rules | Count | Recommendation |
|---|---:|---|
| Covered by 5.0 stock | 0 | Not migrated: an enabled stock rule of the same source has the same MITRE technique. The match is by technique, not by condition: compare each pair in decisions.json (`covered`), and set `action` to `migrate` for a rule you still need. |
| Migrate | 5 | Built in out/ (a silencer as part of the rule it silences). Apply, verify, then activate. |
| Needs your decision | 1 | Answer the entries of decisions.json, then run plan again. |
| Manual recipe | 1 | Follow the recipe of each one ({D}/out/recipes). |
| Not applicable | 1 | Nothing to migrate (tuning, silencers, content 4.x never loads). |

## Summary

| `AUTO` | 15 | 78.9 % |
"""


CON = helpers.load(os.path.join(SRC, "console.py"), "console_1", extra_path=SRC)


class _Screen:
    def __init__(self):
        self.lines, self.last = [], datetime.datetime.now().timestamp()

    def say(self, text, kind="line", to_log=True):
        self.lines.append(text)
        self.last = datetime.datetime.now().timestamp()


CONSOLE = os.path.join(SRC, "console.py")


def feed_console(lines, tty, env=None, pause=0.02):
    """console.py --short fed the lines, its stdout a pseudo-terminal (tty) or a pipe: (screen bytes, log text)."""
    d = tempfile.mkdtemp(prefix="b11-console-")
    try:
        log = os.path.join(d, "run.log")
        e = dict(os.environ, **(env or {}))
        if tty:
            m, s = pty.openpty()
            p = subprocess.Popen([sys.executable, CONSOLE, log, "--short"], stdin=subprocess.PIPE, stdout=s, env=e)
            os.close(s)
        else:
            p = subprocess.Popen([sys.executable, CONSOLE, log, "--short"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=e)
        for l in lines:
            p.stdin.write((l + "\n").encode())
            p.stdin.flush()
            time.sleep(pause)
        p.stdin.close()
        out = b""
        if tty:
            while True:
                try:
                    c = os.read(m, 4096)
                except OSError:
                    break
                if not c:
                    break
                out += c
            os.close(m)
            p.wait(timeout=30)
        else:
            out = p.stdout.read()
            p.wait(timeout=30)
        return out.decode(errors="replace").replace("\r\n", "\n"), open(log).read()
    finally:
        shutil.rmtree(d, True)


COPY = ["[2026-11-30T01:40:00Z] run 1: 40 files to write, 0 already finished"] + \
       ["[2026-11-30T01:40:00Z] dump: wrote wazuh-alerts-4.x-2026.11.%02d.ndjson docs=1 bytes=1" % i for i in range(40)] + \
       ["[2026-11-30T01:40:01Z] PART Old alerts: done (101,967)"]


DF_STUB = """#!/bin/bash
last="${@: -1}"
case "$last" in
  *full*) echo "Filesystem 1-blocks Used Available Capacity Mounted on"
          if [[ " $* " == *" -PB1 "* ]]; then echo "/dev/fake 67108864 66060288 1048576 99% /fullfs"
          else echo "/dev/fake 65536 64512 1024 99% /fullfs"; fi;;
  *) exec /usr/bin/env -u WM_NONE df "$@";;
esac
"""


EF_2 = helpers.load(os.path.join(SRC, "export_file.py"), "export_file_2", extra_path=SRC)


NF = helpers.load(os.path.join(SRC, "next_flow.py"), "next_flow_1", extra_path=SRC)




def tree_digest_2(root, skip=("fake",)):
    # Os.walk itself, not sorted(os.walk(...)): sorting read the whole walk first, so the skip never applied (the
    # fake stubs' own files, which the export's stop of Wazuh 4.x now writes, were counted)
    h = hashlib.sha256()
    for r, ds, fs in os.walk(root):
        ds[:] = sorted(d for d in ds if os.path.relpath(os.path.join(r, d), root) not in skip)
        for f in sorted(fs):
            p = os.path.join(r, f)
            h.update(p.encode())
            h.update(open(p, "rb").read())
    return h.hexdigest()


def answer_all_3(lab, settings="omit"):
    """Every open question of the import's decisions file answered as a person without a terminal would: settings
    (the master's and each node's) omitted, the review accepted, the SSH access given."""
    dec = os.path.join(lab.home(lab.v5root), "import", "decisions.json")
    d = json.load(open(dec)) if os.path.exists(dec) else {}

    def fill(x):
        for e in (x.get("settings") or {}).values():
            if isinstance(e, dict) and e.get("action") is None:
                e["action"] = settings
        for ent in (x.get("groups-pre-upgrade") or {}).values():
            for e in (ent or {}).values():
                if isinstance(e, dict) and e.get("action") is None:
                    e["action"] = "omit"
    fill(d)
    for nd in (d.get("nodes") or {}).values():
        fill(nd)
    if isinstance(d.get("ruleset"), dict):
        d["ruleset"]["review"] = "accepted"
    for e in d.get("ssh-access") or []:
        if e.get("id") == "ssh" and not e.get("key"):
            e.update({"user": "root", "key": lab.key, "port": 22})
    for e in d.get("dashboard-address") or []:      # the Wazuh 5.0.4 dashboard the tool did not find: left for later
        if e.get("id") == "dashboard5" and not e.get("address"):
            e["address"] = "later"
    json.dump(d, open(dec, "w"))
    return d


class _C(unittest.TestCase):
    LAB = {}

    def setUp(self):
        if not os.path.isfile(fakehost.IDENTITY):
            self.skipTest("needs the identity tool wazuh-migrate-identity.py: set MIG_TEST_IDENTITY_TOOL")
        self.lab = fakecluster.ClusterLab(**self.LAB)
        self.addCleanup(self.lab.close)
        self.pf = self.lab.passfile()

    def export(self, *args, **env):
        """The cluster export without a terminal: the first run stops on the SSH question, it is answered, the second
        run writes the file."""
        rc, out = self.lab.export("--passphrase-file", self.pf, *args, **env)
        if rc == 3 and "ssh-access" in out:
            self.lab.ssh_answer(self.lab.v4root)
            rc, out = self.lab.export("--passphrase-file", self.pf, *args, **env)
        self.assertEqual(rc, 0, out)
        return self.lab.export_file(out), out

    def import_ok(self, f, *args, **env):
        """Runs until the import ends, answering what it asks; the output of every run, as the person saw them."""
        outs = []
        for _ in range(6):
            rc, out = self.lab.import_(f, "--passphrase-file", self.pf, *args, **env)
            outs.append(out)
            if rc != 3:
                break
            answer_all_3(self.lab)
        self.assertEqual(rc, 0, out)
        return "\n".join(outs)

    def opened(self, f):
        into = os.path.join(self.lab.tmp, "check-%d" % len(os.listdir(self.lab.tmp)))
        with contextlib.redirect_stdout(io.StringIO()):
            EF_2.open_file(f, into, None, self.pf)
        return into

    def v5(self):
        return self.lab.world_()["v5"]


MH = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_2", extra_path=SRC)


FU_2 = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "fleet_upgrade_2", extra_path=SRC)


REPORT = helpers.load(os.path.join(SRC, "report.py"), "report_1", extra_path=SRC)


WPK = ('wazuh_wpk_deb_amd64: "https://packages-dev.example/x/wpk/linux/deb/amd64/a.wpk"\n'
       'wazuh_wpk_windows: "https://packages-dev.example/x/wpk/windows/b.wpk"\n')
# the wpk lines of a published release's artifact_urls.yaml (artifact_urls_5.0.0.yaml)
PUBLISHED_WPK = ('wazuh_wpk_agent_amd64_deb: "https://packages.wazuh.com/production/5.x/wpk/linux/deb/amd64/wazuh_agent_v5.0.4_linux_amd64.deb.wpk"\n'
                 'wazuh_wpk_agent_x64_windows: "https://packages.wazuh.com/production/5.x/wpk/windows/wazuh_agent_v5.0.4_windows.wpk"\n')


SYNC_LINE = "%s wazuh-manager-analysisd: INFO: [CM::Sync] Successfully synchronized space 'custom'\n"


def sequence(lab):
    """Every manager restart (on any node, through the systemctl stub) and the agents' registration, in the order they
    happen, in one file the nodes share: WM_WORLD.seq."""
    stub = os.path.join(lab.bin, "systemctl")
    body = open(stub).read()
    if "WM_WORLD.seq" not in body:
        body = body.replace('echo "systemctl $*" >> "$WM_ROOT/fake/calls.log"',
                            'echo "systemctl $*" >> "$WM_ROOT/fake/calls.log"\n'
                            'case "$1 $*" in "restart "*wazuh-manager*) echo "restart $(basename "$WM_ROOT")" >> "$WM_WORLD.seq";; esac  # WM_WORLD.seq', 1)
        open(stub, "w").write(body)
    ident = os.path.join(lab.fakes, "identity_stage.py")
    t = open(ident).read()
    if "WM_WORLD\"] + \".seq\"" not in t:
        first = next(l for l in t.splitlines() if l.startswith("cmd = sys.argv[1]; b = sys.argv[2]"))
        t = t.replace(first, first + "\nif cmd == \"run\": open(os.environ[\"WM_WORLD\"] + \".seq\", \"a\").write(\"agents registered\\n\")", 1)
        open(ident, "w").write(t)
    return lab.world + ".seq"


def after_agents(seq):
    lines = open(seq).read().splitlines() if os.path.exists(seq) else []
    if "agents registered" not in lines:
        return lines, None
    return lines, lines[lines.index("agents registered") + 1:]


def journal_order(home):
    out = []
    for l in open(os.path.join(home, "journal.ndjson")):
        e = json.loads(l)
        if e.get("event") == "begin" and e["step"] not in out:
            out.append(e["step"])
    return out


NF_2 = helpers.load(os.path.join(SRC, "next_flow.py"), "next_flow_2", extra_path=SRC)


def seen_before(raw):
    out = []
    for l in raw.replace("\r\n", "\n").split("\n"):
        v = re.sub(r"\x1b\[K", "", l.split("\r")[-1])
        if v.strip():
            out.append(v)
    return out




PATHS = ["/var/lib/wazuh-indexer", "/usr/share/wazuh-indexer", "/etc/wazuh-indexer", "/var/lib/filebeat", "/usr/share/filebeat",
         "/etc/filebeat", "/var/wazuh-manager", "/etc/wazuh-manager", "/etc/wazuh-dashboard", "/var/ossec", "/home/ec2-user", "/root/mig-work"]


def write(p, content, mode=None):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb" if isinstance(content, bytes) else "w") as f:
        f.write(content)
    if mode:
        os.chmod(p, mode)
    return p


def tgz(path, members, gz=True):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with tarfile.open(path, "w:gz" if gz else "w") as t:
        for name, data in members.items():
            i = tarfile.TarInfo(name)
            i.size = len(data)
            t.addfile(i, io.BytesIO(data))


class NodeSteps:
    def __init__(self, tree, src=None):
        self.t = tempfile.mkdtemp(prefix="node-")
        self.root, self.bin, self.node = (os.path.join(self.t, x) for x in ("root", "bin", "node"))
        self.bundle = os.path.join(self.t, "bundle")
        for d in (self.root, self.bin, self.node):
            os.makedirs(d)
        nd = os.path.join(tree, "cluster", "node")
        for f in os.listdir(nd):
            if f.endswith(".sh"):
                txt = open(os.path.join(nd, f)).read()
                for p in PATHS:
                    txt = txt.replace(p, self.root + p)
                for a, b in ((" -C / ", " -C %s/ " % self.root), (" -C /\n", " -C %s/\n" % self.root), (" -C /;", " -C %s/;" % self.root)):
                    txt = txt.replace(a, b)
                write(os.path.join(self.node, f), txt, 0o755)
        self.calls = os.path.join(self.t, "calls.log")
        open(self.calls, "w").close()
        self.env = dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"], BUNDLE_DIR=self.bundle, F3=os.path.join(self.t, "f3"), MIG_BUNDLE_ROOTS=self.t,
                        SRC=src or tree, V4_TAR=os.path.join(self.root, "home/ec2-user/v4/wazuh-install-files.tar"),
                        V5_TAR=os.path.join(self.root, "home/ec2-user/v5/wazuh-install-files.tar"), PYTHONDONTWRITEBYTECODE="1",
                        # The node steps' paths come from the work directory (MIG_HOME) and the scratch (WORK_DIR);
                        # pointed where the earlier lab paths were re-pointed, so the earlier cases read the same files
                        MIG_HOME=os.path.join(self.root, "home/ec2-user"), WORK_DIR=os.path.join(self.root, "root/mig-work"),
                        IDENTITY_TOOL=os.path.join(self.t, "f3", "tools", "wazuh-migrate-identity.py"), MIG_TEST_ROOT=self.root, PKGFAM="rpm")   # the earlier cases stub rpm
        for c in ("systemctl", "sleep", "chown", "restorecon", "sync"):
            self.stub(c)

    def stub(self, name, body="exit 0"):
        write(os.path.join(self.bin, name), '#!/usr/bin/env bash\necho "%s $*" >> %s\n%s\n' % (name, self.calls, body), 0o755)

    def p(self, rel):
        return os.path.join(self.root, rel.lstrip("/"))

    def run(self, step, *args, env=None):
        e = dict(self.env)
        e.update(env or {})
        r = subprocess.run(["bash", os.path.join(self.node, step)] + list(args), env=e, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        return r.returncode, r.stdout.decode(errors="replace")

    def called(self):
        return open(self.calls).read()

    def close(self):
        shutil.rmtree(self.t, ignore_errors=True)


class _Case(unittest.TestCase):
    def node(self, tree=SRC, src=None):
        n = NodeSteps(tree, src)
        self.addCleanup(n.close)
        return n




MIGRATE = os.path.join(SRC, 'migrate.sh')


IS_2 = helpers.load(os.path.join(SRC, "identity_stage.py"), "identity_stage_2")




def quiet_2(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        r = fn(*a, **k)
    return r, buf.getvalue()


def write_2(p, content):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb" if isinstance(content, bytes) else "w") as f:
        f.write(content)
    return p


SS_2 = helpers.load(os.path.join(SRC, "settings_stage.py"), "settings_stage_2")




FX = helpers.fixture_dir("settings")


STOCK = helpers.ref_dir("stock-4.14.10-ubuntu24")


BASE = helpers.ref_dir("base-5.0.0-aio")


DAY_WAIT = "local_internal_options.conf:/line[21]/monitord.day_wait"


H_2 = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_3")




def ism(pid, patterns, states, default="hot"):
    return {"_id": pid, "policy": {"policy_id": pid, "default_state": default, "states": states,
                                   "ism_template": [{"index_patterns": patterns}] if patterns else None}}


HOT_DELETE = lambda age: [{"name": "hot", "actions": [], "transitions": [{"state_name": "delete", "conditions": {"min_index_age": age}}]},
                          {"name": "delete", "actions": [{"delete": {}}], "transitions": []}]


HL = helpers.load(os.path.join(SRC, "history_load.py"), "history_load_2", extra_path=SRC)




class FakeIndexer:
    """The indexer as the loader sees it: _nodes/stats/breaker answers from a script of parent-breaker use, _bulk refuses
    as scripted (a whole-request circuit_breaking_exception, then one document refused inside a batch), else creates."""

    def __init__(self, breaker_use, bulk_script, clock):
        self.use, self.script, self.clock = list(breaker_use), list(bulk_script), clock
        self.log, self.created = [], set()

    def __call__(self, method, path, body=None, timeout=600):
        if path.startswith("/_nodes/stats/breaker"):
            u = self.use.pop(0) if len(self.use) > 1 else self.use[0]
            self.log.append(("breaker", self.clock.t, u))
            return 200, {"nodes": {"n1": {"name": "node-1", "breakers": {"parent": {"limit_size_in_bytes": 1000, "estimated_size_in_bytes": int(u * 1000)}}}}}
        if "/_bulk" in path:
            lines = body.split(b"\n")
            acts = [json.loads(l) for l in lines[0::2] if l.strip()]
            step = self.script.pop(0) if self.script else "ok"
            self.log.append(("bulk", self.clock.t, step, len(acts)))
            if step == "cbe":
                return 429, {"error": {"type": "circuit_breaking_exception", "reason": "[parent] Data too large"}, "status": 429}
            items = []
            for i, x in enumerate(acts):
                if step == "item429" and i == 0:
                    items.append({"create": {"status": 429, "_id": x["create"]["_id"], "error": {"type": "circuit_breaking_exception"}}})
                else:
                    self.created.add(x["create"]["_id"])
                    items.append({"create": {"status": 201, "_id": x["create"]["_id"], "_index": x["create"]["_index"]}})
            return 200, {"errors": step != "ok", "items": items}
        return 404, {}


class _Clock:
    def __init__(self):
        self.t, self.sleeps = 0.0, []

    def sleep(self, s):
        self.sleeps.append(s)
        self.t += s

    def now(self):
        return self.t


class _LoaderBundle(unittest.TestCase):
    """A one-file history bundle (5 alerts of one day) and a load through a fake indexer."""
    DOC = {"timestamp": "2026-01-02T03:04:05.000+0000", "rule": {"id": "5501", "level": 3, "description": "x", "groups": ["pam"]},
           "agent": {"id": "001", "name": "a"}, "manager": {"name": "m"}, "full_log": "hello", "location": "/var/log/auth.log"}

    def setUp(self):
        import gzip
        self.t = tempfile.mkdtemp(prefix="of1-loader-")
        os.makedirs(os.path.join(self.t, "data"))
        with gzip.open(os.path.join(self.t, "data", "f1.ndjson.gz"), "wb") as f:
            for i in range(5):
                f.write(json.dumps({"_id": "d%d" % i}).encode() + b"\n" + json.dumps(dict(self.DOC, id=str(i))).encode() + b"\n")
        self.f = {"index": "wazuh-alerts-4.x-2026.01.02", "file": "data/f1.ndjson.gz", "docs": 5}
        write_2(os.path.join(self.t, "manifest.json"), json.dumps({"indices": {self.f["index"]: {"docs_expected": 5, "complete": True, "files": [self.f]}}}))

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def load(self, mod, use, script, **kw):
        clock = _Clock()
        fake = FakeIndexer(use, script, clock)
        a = mock.Mock(cluster_name="wazuh", agent_ids="carried", agent_registry=None, bulk_docs=2, bulk_bytes=1 << 20, **kw)
        b = mod.Bundle(self.t)
        rej = {"lock": __import__("threading").Lock(), "f": io.StringIO()}
        p = [mock.patch.object(getattr(mod, "hm", mod), "Api", lambda a_: fake), mock.patch.object(mod.time, "sleep", clock.sleep),
             mock.patch.object(mod, "load_registry", lambda a_: {})]
        if hasattr(mod, "SLEEP"):
            p += [mock.patch.object(mod, "SLEEP", clock.sleep), mock.patch.object(mod, "CLOCK", clock.now)]
        with contextlib.ExitStack() as st:
            for x in p:
                st.enter_context(x)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                try:
                    stats = mod.load_file(a, b, self.f, mod._NoState(), rej)
                except RuntimeError as e:
                    stats = e
        return stats, fake, clock, buf.getvalue()


class ScrollingIndexer(FakeIndexer):
    """A restored 4.x daily copy on the 5.0 indexer, served by scroll pages of two."""

    def __init__(self, docs, clock):
        FakeIndexer.__init__(self, [0.1], [], clock)
        self.docs, self.pos, self.bodies, self.cleared = docs, 0, [], False

    def page(self):
        h = self.docs[self.pos:self.pos + 2]
        self.pos += 2
        return 200, {"_scroll_id": "s1", "hits": {"hits": [{"_id": i, "_source": d} for i, d in h]}}

    def __call__(self, method, path, body=None, timeout=600):
        if "/_search?scroll=" in path:
            return self.page()
        if path == "/_search/scroll":
            return (200, {}) if method == "DELETE" and not setattr(self, "cleared", True) else self.page()
        if "/_bulk" in path:
            self.bodies.append(body)
        return super().__call__(method, path, body, timeout)


def types_ns(**k):
    import types
    return types.SimpleNamespace(**k)




MIGRATE_2 = os.path.join(SRC, 'migrate.sh')


H_3 = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_4")




BS = helpers.load(os.path.join(SRC, "bundle_secrets.py"), "bundle_secrets_1")




KEY = "0123456789abcdef0123456789abcdef01234567"


CLUSTER_KEY = "2123456789abcdef0123456789abcdef"


class _Node(unittest.TestCase):
    def node(self, tree=SRC):
        n = NodeSteps(tree)
        self.addCleanup(n.close)
        return n

    def cluster_bundle(self, n):
        """A cluster manager bundle whose rollback archive carries an agent key and the 4.x cluster key."""
        tgz(os.path.join(n.bundle, "v4", "rollback", "var-ossec.tar.gz"),
            {"var/ossec/etc/client.keys": ("002 ag1 any %s\n" % KEY).encode(),
             "var/ossec/etc/ossec.conf": ("<ossec_config><cluster><key>%s</key></cluster></ossec_config>" % CLUSTER_KEY).encode()})


def _ts(s):
    return time.mktime(time.strptime(s, "%Y/%m/%d %H:%M:%S"))


CU = "wazuh-manager-modulesd:content-updater: INFO: IndexerDownloader: "


VS = "wazuh-manager-modulesd:vulnerability-scanner: INFO: "


START = CU + "Consumer 'cti:catalog:consumer:vulnerabilities' in index '.wazuh-cti-consumers' is ready. Starting feed download."


# As two lab runs logged them: the first load, then a restart after it
FIRST_LOAD = ["2026/11/24 18:16:55 " + VS + "The local feed database is incomplete at startup: required global maps are missing. Clearing updater state to force a clean rebuild.",
              "2026/11/24 18:16:55 " + VS + "CVE feed not yet available — per-agent scans deferred until initial load completes.",
              "2026/11/24 18:23:55 " + START,
              "2026/11/24 18:27:00 " + CU + "Slice 0 (1/2) in progress — 204800 documents so far, cursor '1324739', 424s elapsed",
              "2026/11/24 18:31:28 " + CU + "Initial load download phase complete — 424972 documents, cursor: '1346239'",
              "2026/11/24 18:31:29 " + VS + "Feed update process completed (changed=true).",
              "2026/11/24 18:31:29 " + VS + "CVE feed fully loaded — per-agent scans unblocked."]


RESTART = ["2026/11/24 19:19:07 " + VS + "Started (pid: 289262).",
           "2026/11/24 19:19:07 " + START,
           "2026/11/24 19:19:07 " + CU + "Starting incremental update from offset 1346239",
           "2026/11/24 19:19:07 " + CU + "Incremental update download phase complete — 0 documents, new cursor: '1346239'",
           "2026/11/24 19:19:07 " + VS + "Feed update process completed (changed=false)."]


# Three restarts interrupted the first load, the fourth completed it
INTERRUPTED = ["2026/11/24 17:31:34 " + START,
               "2026/11/24 17:31:38 " + CU + "Initial load interrupted by stop request — cursor not persisted, 8400 documents processed this cycle will be re-fetched",
               "2026/11/24 17:31:38 " + CU + "Initial load download phase interrupted — 8400 documents, cursor: ''",
               "2026/11/24 17:31:44 " + VS + "The local feed database is incomplete at startup: required global maps are missing. Clearing updater state to force a clean rebuild.",
               "2026/11/24 17:31:44 " + START]


HL_2 = helpers.load(os.path.join(SRC, "history_load.py"), "history_load_3", extra_path=SRC)




def restarting_indexer(down_breaker, down_bulk):
    """The fake indexer, refusing the connection to the first down_breaker breaker reads and down_bulk bulks."""
    base = FakeIndexer

    class Restarting(base):
        def __call__(self, method, path, body=None, timeout=600):
            kind = "breaker" if path.startswith("/_nodes/stats") else "bulk" if "/_bulk" in path else None
            left = {"breaker": down_breaker, "bulk": down_bulk}
            n = sum(1 for e in self.log if e[0] == "refused-" + str(kind))
            if kind and n < left[kind]:
                self.log.append(("refused-" + kind, self.clock.t))
                raise ConnectionRefusedError(111, "Connection refused")
            return base.__call__(self, method, path, body, timeout)
    return Restarting


class FakeISM:
    """The 4.x indexer's ISM API as mig_helper.idx sees it: policies by id, the policy attached to each alert index."""

    def __init__(self, policies, attached, indices):
        self.pol, self.att, self.indices, self.calls = dict(policies), dict(attached), set(indices), []

    def __call__(self, method, path, password, body=None, **k):
        self.calls.append((method, path.split("?")[0]))
        p = path.split("?")[0]
        if p == "/_plugins/_ism/policies":
            if not self.pol:
                return 404, {"error": "no such index [.opendistro-ism-config]"}
            return 200, {"policies": [{"_id": i, "_seq_no": 3, "_primary_term": 1,
                                       "policy": dict(b, policy_id=i, last_updated_time=1, schema_version=21)} for i, b in self.pol.items()]}
        if p.startswith("/_plugins/_ism/policies/"):
            pid = urllib_unquote(p.rsplit("/", 1)[1])
            if method == "GET":
                return (200, {"_id": pid}) if pid in self.pol else (404, {})
            assert set(body) == {"policy"} and "policy_id" not in body["policy"] and "last_updated_time" not in body["policy"], body
            self.pol[pid] = body["policy"]
            return 201, {"_id": pid}
        if p.startswith("/_plugins/_ism/explain/"):
            r = {i: {"index.plugins.index_state_management.policy_id": self.att.get(i)} for i in sorted(self.indices)}
            r["total_managed_indices"] = len(self.att)
            return 200, r
        if p.startswith("/_plugins/_ism/add/"):
            got = p.rsplit("/", 1)[1].split(",")
            for i in got:
                self.att[i] = body["policy_id"]
            return 200, {"updated_indices": len(got), "failures": False, "failed_indices": []}
        return 404, {}


def urllib_unquote(x):
    import urllib.parse
    return urllib.parse.unquote(x)


DAYS = ["wazuh-alerts-4.x-2026.07.%02d" % d for d in range(1, 4)] + ["wazuh-alerts-4.x-2026.08.25", "wazuh-alerts-4.x-2026.10.30"]


DELETE_90 = {"default_state": "hot", "states": HOT_DELETE("90d"), "ism_template": [{"index_patterns": ["wazuh-alerts-*"], "last_updated_time": 5}]}


HOLD_60 = {"default_state": "hot", "states": HOT_DELETE("60d")}


FU_3 = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "fleet_upgrade_3")




IS_3 = helpers.load(os.path.join(SRC, "identity_stage.py"), "identity_stage_3")




EQUAL = {k: [] for k in ("groups_missing", "conf_differs", "policies_missing", "agents_missing", "membership_differs",
                         "renamed", "keys_differ", "agents_extra")}


SS_3 = helpers.load(os.path.join(SRC, "settings_stage.py"), "settings_stage_3")






H_4 = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_5")




LU = helpers.load(os.path.join(SRC, "load_unchanged.py"), "load_unchanged_2")


DUMP = helpers.load(os.path.join(SRC, "dump.py"), "dump_1")


DAY = 86400000


PASSWORDS = b"  indexer_username: 'admin'\n  indexer_password: 'adminpw'\n"


def ms(y, m, d, hh=0, mm=0):
    import calendar
    return calendar.timegm((y, m, d, hh, mm, 0)) * 1000


class Served:
    """A handler function (method, path, body) -> (code, object or None) served over plain HTTP on 127.0.0.1."""

    def __init__(self, fn):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _do(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                code, obj = outer.fn(self.command, self.path, raw)
                data = b"" if obj is None or self.command == "HEAD" else json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if data:
                    self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = _do

        self.fn = fn
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def ism_over_http(fake):
    """FakeISM as the 4.x indexer's REST API, for the node script and the real mig_helper.py."""
    def fn(method, path, raw):
        body = json.loads(raw) if raw else None
        p = urllib.parse.unquote(path.split("?")[0])
        if p.endswith("/_settings/index.creation_date"):
            return 200, {i: {"settings": {"index": {"creation_date": str(c)}}} for i, c in getattr(fake, "created", {}).items()}
        return fake(method, path, "x", body)
    return fn


class FakeOpenSearch:
    """Just enough of an OpenSearch REST API for dump.py (source) and load_unchanged.py (target)."""

    def __init__(self, indices=None, refuse_creation_date=False):
        self.idx = {}           # name -> {"settings": {...}, "docs": [(id, source)]}
        self.created = {}       # name -> the body of the PUT that created it
        self.refuse = refuse_creation_date
        self.lock = threading.Lock()
        for n, (cd, docs) in (indices or {}).items():
            st = {"number_of_shards": "1", "number_of_replicas": "0", "uuid": "u-" + n, "provided_name": n,
                  "version": {"created": "136387927"}}
            if cd is not None:
                st["creation_date"] = str(cd)
            self.idx[n] = {"settings": st, "docs": [("d%d" % k, {"n": k, "index": n}) for k in range(docs)]}

    def match(self, pats):
        return sorted(n for n in self.idx if any(fnmatch.fnmatchcase(n, p) for p in pats.split(",")))

    def __call__(self, method, path, raw):
        u = urllib.parse.urlparse(path)
        parts = [urllib.parse.unquote(x) for x in u.path.strip("/").split("/")] if u.path.strip("/") else []
        with self.lock:
            return self.route(method, parts, raw)

    def route(self, method, parts, raw):
        if not parts:
            return 200, {"version": {"number": "7.10.2", "distribution": "opensearch"}, "cluster_name": "c", "cluster_uuid": "cu"}
        if parts[0] == "_cat":
            return 200, [{"index": n, "pri": "1", "docs.count": str(len(self.idx[n]["docs"])), "store.size": "1"} for n in self.match(parts[2])]
        if parts[0] == "_template":
            return 404, {}
        if parts[0] == "_cluster":
            if parts[1] == "health":
                return 200, {"number_of_data_nodes": 1, "active_shards": 0, "unassigned_shards": 0, "initializing_shards": 0}
            return 200, {"defaults": {"cluster.max_shards_per_node": "1000"}}
        if parts[0] == "_search":
            if method == "DELETE":
                return 200, {}
            return 200, {"_scroll_id": "s", "hits": {"hits": []}}
        name = parts[0]
        if len(parts) == 1:
            if method == "HEAD":
                return (200 if name in self.idx else 404), None
            if method == "GET":
                x = self.idx[name]
                return 200, {name: {"settings": {"index": x["settings"]}, "mappings": {"properties": {}}, "aliases": {}}}
            if method == "PUT":
                body = json.loads(raw)
                st = body["settings"]["index"]
                if self.refuse and "creation_date" in st:
                    return 400, {"error": {"type": "illegal_argument_exception",
                                           "reason": "private index setting [index.creation_date] can not be set explicitly"}}
                self.created[name] = body
                self.idx[name] = {"settings": dict(st), "docs": []}
                return 200, {"acknowledged": True}
        op = parts[1]
        if op == "_refresh" or op == "_settings":
            return 200, {}
        if op == "_stats":
            return 200, {"indices": {n: {"shards": {"0": [{"routing": {"primary": True},
                                                            "seq_no": {"local_checkpoint": len(self.idx[n]["docs"]) - 1,
                                                                       "max_seq_no": len(self.idx[n]["docs"]) - 1}}]}} for n in self.match(name)}}
        if op == "_search":
            return 200, {"_scroll_id": "s", "hits": {"hits": [{"_id": i, "_source": s} for i, s in self.idx[name]["docs"]]}}
        if op == "_bulk":
            lines = raw.decode().splitlines()
            for a, s in zip(lines[0::2], lines[1::2]):
                self.idx[name]["docs"].append((json.loads(a)["create"]["_id"], json.loads(s)))
            return 200, {"errors": False}
        if op == "_count":
            return 200, {"count": len(self.idx[name]["docs"])}
        return 404, {"error": "no route %s %s" % (method, "/".join(parts))}




IS_4 = helpers.load(os.path.join(SRC, "identity_stage.py"), "identity_stage_4", extra_path=SRC)




class NestedDocs(FakeOpenSearch):
    """A 4.x index whose template maps fields as nested (ms-graph evidence): _cat/indices docs.count counts every nested
    sub-document too, _count counts the alerts."""

    def route(self, method, parts, raw):
        if parts and parts[0] == "_cat":
            return 200, [{"index": n, "pri": "1", "docs.count": str(3 * len(self.idx[n]["docs"])), "store.size": "1"} for n in self.match(parts[2])]
        return super().route(method, parts, raw)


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
  *cluster_control*) printf '%b' "${CLUSTER_CONTROL:-NAME TYPE VERSION ADDRESS\nwazuh-1 master 4.14.11 10.0.0.11\nwazuh-2 worker 4.14.11 10.0.0.12\n}";;   # the back-master gate
  *run-step.sh*) echo "step ok";;
esac
exit 0
"""


def src_fp(tree):
    # One fingerprint form: the tool's own form since the fold, "src/<path>" in C-locale order; a tree before the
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
        # The inventory check reads the ruleset tool for what this tool passes it (a stand-in naming the three)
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
        # Assess checks the 5.0 config.yml against the inventory (a placeholder no longer passes)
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


class _C_2(unittest.TestCase):
    def cluster(self, tree=SRC, **over):
        c = Cluster(tree, **over)
        self.addCleanup(c.close)
        return c

    def index(self, steps, node, text):
        for i, (n, s) in enumerate(steps):
            if n == node and s.startswith(text):
                return i
        self.fail("no step %r on %s in %s" % (text, node, steps))


LAB_ONLY = {"watch-manager.sh", "watch-agent.sh", "import-kill.sh", "import-sigkill.sh", "import-master.sh", "import-finish.sh",
            "crash-during-rpm-post.sh", "fail-service.sh", "agent-guard.sh"}


H_5 = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_6")




HL_3 = helpers.load(os.path.join(SRC, "history_load.py"), "history_load_4", extra_path=SRC)




EVIDENCE = os.path.join(os.path.dirname(SRC), "map-evidence")


FULL = os.path.join(EVIDENCE, "history-loader-map.full.json")


SHIPPED = os.path.join(SRC, "history-loader-map.json")


# the alert corpus of the field-map work, when it is on this machine (100,006 alerts); else the built-in sample below
CORPUS = os.environ.get("MAP_CORPUS", os.path.join(os.path.dirname(os.path.dirname(SRC)), "fixture", "truth", "docs.ndjson.gz"))


SAMPLE = [
    {"timestamp": "2026-11-20T10:00:00.000+0000", "rule": {"id": "61603", "level": 3, "groups": ["windows", "windows_security"]},
     "decoder": {"name": "windows_eventchannel"}, "agent": {"id": "001", "name": "win-1"}, "full_log": "x",
     "data": {"win": {"system": {"eventID": "4688", "channel": "Security"}, "eventdata": {"image": "C:\\\\Windows\\\\cmd.exe"}}}},
    {"timestamp": "2026-11-20T10:00:01.000+0000", "rule": {"id": "5715", "level": 3, "groups": ["sshd", "authentication_success"]},
     "decoder": {"name": "sshd"}, "agent": {"id": "002", "name": "lin-1"}, "data": {"srcip": "10.0.0.9", "dstuser": "root"},
     "full_log": "Accepted publickey for root from 10.0.0.9"},
    {"timestamp": "2026-11-20T10:00:02.000+0000", "rule": {"id": "550", "level": 7, "groups": ["ossec", "syscheck"]},
     "syscheck": {"event": "modified", "path": "/etc/passwd"}, "agent": {"id": "000", "name": "manager"}},
]


def rmig_server(lab):
    return json.load(open(os.path.join(lab.rmig, "server.json")))


def newer_4x(lab, tag):
    """What happens on 4.x between two exports: a new alert, and a rule's text changed (the same rule id)."""
    o = os.path.join(lab.v4root, "var", "ossec")
    with open(os.path.join(o, "logs", "alerts", "alerts.json"), "a") as f:
        f.write(json.dumps({"rule": {"id": "100100"}, "id": tag}) + "\n")
    p = os.path.join(o, "etc", "rules", "local_rules.xml")
    t = open(p).read()
    open(p, "w").write(t.replace("<description>x</description>", "<description>x %s</description>" % tag))
    lab.set_world(lambda w: w["v4"]["indices"]["wazuh-alerts-4.x-2026.11.26"].append(tag))


FU_4 = fakehost.helpers.load(os.path.join(fakehost.SRC, "fleet-upgrade.py"), "fleet_upgrade_4")


HL_4 = helpers.load(os.path.join(SRC, "history_load.py"), "history_load_5", extra_path=SRC)


LU_2 = helpers.load(os.path.join(SRC, "load_unchanged.py"), "load_unchanged_3", extra_path=SRC)


class FakeISM_2:
    """The indexer's ISM API as the lab showed it: each managed index keeps the policy version (seq_no) it was attached
    with; change_policy moves it to the current one."""

    def __init__(self, policy, seq, indices):
        self.policy, self.seq, self.idx, self.calls = policy, seq, dict(indices), []    # name -> {"seq", "cd"}

    def __call__(self, method, path, body=None, **k):
        self.calls.append((method, path, body))
        p = path.split("?")[0]
        if p.startswith("/_cat/indices/"):
            pats = [x.rstrip("*") for x in p[len("/_cat/indices/"):].split(",")]
            return 200, [{"index": n, "docs.count": "1", "status": "open"} for n in sorted(self.idx) if any(n.startswith(x) for x in pats)]
        if p.startswith("/_plugins/_ism/explain/"):
            n = p.rsplit("/", 1)[1]
            e = self.idx.get(n)
            if not e:
                return 200, {n: {"index.plugins.index_state_management.policy_id": None}}
            return 200, {n: {"index.plugins.index_state_management.policy_id": self.policy if e.get("seq") is not None else None,
                             "policy_seq_no": e.get("seq"), "state": {"name": "keep"}}}
        if p.startswith("/_plugins/_ism/change_policy/"):
            n = p.rsplit("/", 1)[1]
            self.idx[n]["seq"] = self.seq
            return 200, {"updated_indices": 1, "failures": False, "failed_indices": []}
        if p.startswith("/_plugins/_ism/add/"):
            n = p.rsplit("/", 1)[1]
            if self.idx[n].get("seq") is not None:     # As the real ISM, an index that has a policy is refused
                return 200, {"updated_indices": 0, "failures": True, "failed_indices": [
                    {"index_name": n, "reason": "This index already has a policy, use the update policy API to update index policies"}]}
            self.idx[n]["seq"] = self.seq
            return 200, {"updated_indices": 1, "failures": False}
        if p.endswith("/_settings/index.creation_date"):
            return 200, {n: {"settings": {"index": {"creation_date": str(e["cd"])}}} for n, e in self.idx.items()}
        if method == "PUT" and p.endswith("/_settings"):
            return 200, {"acknowledged": True}
        return 404, {}


IS_5 = helpers.load(os.path.join(SRC, "identity_stage.py"), "identity_stage_5", extra_path=SRC)


def rbac_touch(lab):
    """What a running 4.x does to its security database between two exports: a revoked token written (the users,
    roles and policies unchanged), so the file's copy differs byte for byte."""
    db = os.path.join(lab.v4root, "var", "ossec", "api", "configuration", "security", "rbac.db")
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE IF NOT EXISTS user_token_blacklist(user_id INTEGER, nbf_invalid_until INTEGER)")
    c.execute("INSERT INTO user_token_blacklist VALUES (100, ?)", (int(time.time()),))
    c.commit()
    c.close()


FU_5 = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "fleet_upgrade_5", extra_path=SRC)


NF_3 = helpers.load(os.path.join(SRC, "next_flow.py"), "next_flow_3", extra_path=SRC)


BS_2 = helpers.load(os.path.join(SRC, "bundle_secrets.py"), "bundle_secrets_2", extra_path=SRC)


CON_2 = helpers.load(os.path.join(SRC, "console.py"), "console_2", extra_path=SRC)


STOP_SCRIPT = r"""
import os, sys, time, json, threading
sys.path.insert(0, sys.argv[1]); sys.path.insert(0, sys.argv[2])
MARK = sys.argv[4]
import helpers, cases as C
from unittest import mock
HL = helpers.load(os.path.join(sys.argv[2], "history_load.py"), "stop_hl", extra_path=sys.argv[2])
mem = C.MemIndexer()
real = mem.handle
def slow(method, path, body):
    if path.split("?")[0].endswith("/_bulk"):
        time.sleep(0.4)
        with open(MARK, "a") as f:
            f.write("bulk\n")
    return real(method, path, body)
mem.handle = slow
docs = {"wazuh-alerts-4.x-2026.10.%02d" % d: ["a%d" % d] for d in range(1, 26)}
b = C.history_bundle(os.path.join(sys.argv[3], "b"), docs, "bundle-1")
argv = ["history_load.py", "apply", "--bundle", b, "--state-dir", os.path.join(sys.argv[3], "s"), "--cluster-name", "wazuh",
        "--agent-ids", "not-carried", "--retention", "3650d", "--workers", "1", "--breaker-max", "0", "--add"]
tmpl = {"index_patterns": [HL.MAIN_PREFIX + "*"], "template": {"mappings": {"_meta": dict(HL.MARK)}}}
with mock.patch.object(sys, "argv", argv), mock.patch.object(HL, "Api", lambda a: mem), \
        mock.patch.object(HL, "build_template", lambda api, b, p, ids, reg=None: (dict(tmpl, template={"mappings": {"_meta": dict(HL.MARK, wazuh_migration_bundle=b.man["bundle_id"])}}), 1, {})), \
        mock.patch.object(HL, "url_is_local", lambda u: False):
    HL.main()
"""


FU_6 = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "fleet_upgrade_6", extra_path=SRC)


IS_6 = helpers.load(os.path.join(SRC, "identity_stage.py"), "identity_stage_6", extra_path=SRC)


RAW = "<agent_config>\n  <syscheck>\n    <prefilter_cmd>/usr/sbin/prelink -y</prefilter_cmd>\n    <directories>/etc/acme-audit</directories>\n  </syscheck>\n</agent_config>\n"


CLEAN = "<agent_config>\n  <syscheck>\n    <directories>/etc/acme-audit</directories>\n  </syscheck>\n</agent_config>\n"


BS_3 = helpers.load(os.path.join(SRC, "bundle_secrets.py"), "bundle_secrets_3", extra_path=SRC)


class _Screen_2:
    def __init__(self):
        self.lines, self.last = [], time.time()

    def say(self, text, kind="line", to_log=True):
        self.lines.append(text)
        self.last = time.time()


CON_3 = helpers.load(os.path.join(SRC, "console.py"), "console_3", extra_path=SRC)


FU_7 = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "fleet_upgrade_7", extra_path=SRC)


MH_2 = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_7", extra_path=SRC)


NIGHTLY = ("wazuh_agent_x86_64_rpm: \"https://packages-dev.example/nightly/5.0.4/yum/wazuh-agent-5.0.4-latest.x86_64.rpm\"\n"
           "wazuh_agent_debug_x86_64_rpm: \"https://packages-dev.example/nightly/5.0.4/debug-symbols/yum/wazuh-agent-debuginfo-5.0.4-latest.x86_64.rpm\"\n"
           "wazuh_agent_windows: \"https://packages-dev.example/nightly/5.0.4/windows/wazuh-agent-5.0.4-latest.msi\"\n"
           "wazuh_manager_amd64_deb: \"https://packages-dev.example/nightly/5.0.4/apt/pool/main/w/wazuh-manager/wazuh-manager_5.0.4-latest_amd64.deb\"\n"
           "wazuh_installation_assistant: \"https://packages-dev.example/nightly/5.0.4/installation-assistant/wazuh-install-5.0.4-latest.sh\"\n")


class _Upgrade(_Lab):
    def setUp(self):
        super().setUp()
        f, _ = self.export()
        self.import_(f)

    def connect(self, *ids):
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", list(ids)))

    def upgrade(self, *args, **env):
        env.setdefault("FAKE_NEVER", "003")
        return self.lab.import_("--upgrade-agents", "--quiet", *args, **env)

    def upgrade_long(self, *args, **env):
        """The long output, which keeps each agent's line (the short screen leaves them to the report)."""
        env.setdefault("FAKE_NEVER", "003")
        return self.lab.import_("--upgrade-agents", *args, **env)


FU_8 = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "fleet_upgrade_8", extra_path=SRC)


MH_3 = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_8", extra_path=SRC)


# Tonight's nightly list as a lab run used it: the 40 lines of
# artifact_urls.yaml without its 7 wazuh_wpk_* lines, 33 left, two of them under vm/ (the OVA). The evidence keeps the
# keys and addresses of most lines and the OVA address; the others follow the same pattern. The host is a stand-in.
H_6 = "https://packages-dev.example/nightly/5.0.4"


NOWPK = "".join('%s: "%s/%s"\n' % (k, H_6, v) for k, v in (
    ("wazuh_agent_aarch64_rpm", "yum/wazuh-agent-5.0.4-latest.aarch64.rpm"),
    ("wazuh_agent_x86_64_rpm", "yum/wazuh-agent-5.0.4-latest.x86_64.rpm"),
    ("wazuh_agent_amd64_deb", "apt/pool/main/w/wazuh-agent/wazuh-agent_5.0.4-latest_amd64.deb"),
    ("wazuh_agent_arm64_deb", "apt/pool/main/w/wazuh-agent/wazuh-agent_5.0.4-latest_arm64.deb"),
    ("wazuh_agent_debug_aarch64_rpm", "debug-symbols/yum/wazuh-agent-debuginfo-5.0.4-latest.aarch64.rpm"),
    ("wazuh_agent_debug_x86_64_rpm", "debug-symbols/yum/wazuh-agent-debuginfo-5.0.4-latest.x86_64.rpm"),
    ("wazuh_agent_debug_amd64_deb", "debug-symbols/apt/wazuh-agent-dbg_5.0.4-latest_amd64.deb"),
    ("wazuh_agent_macos_arm64", "macos/wazuh-agent-5.0.4-latest.arm64.pkg"),
    ("wazuh_agent_macos_intel64", "macos/wazuh-agent-5.0.4-latest.intel64.pkg"),
    ("wazuh_agent_windows", "windows/wazuh-agent-5.0.4-latest.msi"),
    ("wazuh_manager_aarch64_rpm", "yum/wazuh-manager-5.0.4-latest.aarch64.rpm"),
    ("wazuh_manager_x86_64_rpm", "yum/wazuh-manager-5.0.4-latest.x86_64.rpm"),
    ("wazuh_manager_amd64_deb", "apt/pool/main/w/wazuh-manager/wazuh-manager_5.0.4-latest_amd64.deb"),
    ("wazuh_manager_arm64_deb", "apt/pool/main/w/wazuh-manager/wazuh-manager_5.0.4-latest_arm64.deb"),
    ("wazuh_manager_debug_aarch64_rpm", "debug-symbols/yum/wazuh-manager-debuginfo-5.0.4-latest.aarch64.rpm"),
    ("wazuh_manager_debug_x86_64_rpm", "debug-symbols/yum/wazuh-manager-debuginfo-5.0.4-latest.x86_64.rpm"),
    ("wazuh_manager_debug_amd64_deb", "debug-symbols/apt/wazuh-manager-dbg_5.0.4-latest_amd64.deb"),
    ("wazuh_indexer_aarch64_rpm", "yum/wazuh-indexer-5.0.4-latest.aarch64.rpm"),
    ("wazuh_indexer_x86_64_rpm", "yum/wazuh-indexer-5.0.4-latest.x86_64.rpm"),
    ("wazuh_indexer_amd64_deb", "apt/pool/main/w/wazuh-indexer/wazuh-indexer_5.0.4-latest_amd64.deb"),
    ("wazuh_indexer_arm64_deb", "apt/pool/main/w/wazuh-indexer/wazuh-indexer_5.0.4-latest_arm64.deb"),
    ("wazuh_dashboard_aarch64_rpm", "yum/wazuh-dashboard-5.0.4-latest.aarch64.rpm"),
    ("wazuh_dashboard_x86_64_rpm", "yum/wazuh-dashboard-5.0.4-latest.x86_64.rpm"),
    ("wazuh_dashboard_amd64_deb", "apt/pool/main/w/wazuh-dashboard/wazuh-dashboard_5.0.4-latest_amd64.deb"),
    ("wazuh_dashboard_arm64_deb", "apt/pool/main/w/wazuh-dashboard/wazuh-dashboard_5.0.4-latest_arm64.deb"),
    ("wazuh_installation_assistant", "installation-assistant/wazuh-install-5.0.4-latest.sh"),
    ("wazuh_certs_tool", "installation-assistant/wazuh-certs-tool-5.0.4-latest.sh"),
    ("wazuh_passwords_tool", "installation-assistant/wazuh-passwords-tool-5.0.4-latest.sh"),
    ("wazuh_config_yml", "installation-assistant/config-5.0.4-latest.yml"),
    ("wazuh_artifact_urls", "artifact-urls/artifact_urls_5.0.4-latest.yaml"),
    ("wazuh_agent_i386_deb", "apt/pool/main/w/wazuh-agent/wazuh-agent_5.0.4-latest_i386.deb"),
    ("wazuh_ova", "vm/wazuh-5.0.4-latest.ova"),
    ("wazuh_ova_sha512", "vm/wazuh-5.0.4-latest.ova.sha512"),
))


def quiet_3(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        r = fn(*a, **k)
    return r, buf.getvalue()


class _Kept(_Retention):
    """The loader as migrate.sh runs it: with the record of the policy version every index was handled at,
    kept across imports (each import has its own state folder)."""

    def setUp(self):
        super().setUp()
        self.rec = os.path.join(self.t, "alerts-retention-record.json")

    def run_hl(self, cmd, bundle, state, retention, record=True):
        HL = self.HL
        argv = ["history_load.py", cmd, "--bundle", bundle, "--state-dir", state, "--cluster-name", "wazuh", "--agent-ids",
                "not-carried", "--retention", retention, "--workers", "1", "--breaker-max", "0", "--add"]
        if record:
            argv += ["--retention-record", self.rec]
        tmpl = {"index_patterns": [HL.MAIN_PREFIX + "*"], "template": {"mappings": {"_meta": dict(HL.MARK)}}}
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(HL, "Api", lambda a: self.mem), \
                mock.patch.object(HL, "build_template", lambda api, b, p, ids, reg=None: (dict(tmpl, template={"mappings": {"_meta": dict(HL.MARK, wazuh_migration_bundle=b.man["bundle_id"])}}), 1, {})), \
                mock.patch.object(HL, "url_is_local", lambda u: False), mock.patch.object(HL, "ISM_POLL_S", 0.01, create=True), \
                contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            try:
                HL.main()
                rc = 0
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else 1
        return rc, buf.getvalue()

    def policy_version(self):
        return self.mem.pol_seq.get(self.HL.POLICY)


FU_9 = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "fleet_upgrade_9", extra_path=SRC)


MH_4 = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_9", extra_path=SRC)






MIGRATE_3 = os.path.join(SRC, 'migrate.sh')


H_7 = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_10")






IS_7 = helpers.load(os.path.join(SRC, "identity_stage.py"), "identity_stage_7")




SS_4 = helpers.load(os.path.join(SRC, "settings_stage.py"), "settings_stage_4")


FU_10 = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "fleet_upgrade_10")




BS_4 = helpers.load(os.path.join(SRC, "bundle_secrets.py"), "bundle_secrets_4")


CONF4 = "<agent_config>\n  <syscheck>\n    <prefilter_cmd>/usr/sbin/prelink -y</prefilter_cmd>\n  </syscheck>\n</agent_config>\n"


CLEANED = "<agent_config>\n  <syscheck>\n  </syscheck>\n</agent_config>\n"


def pep701_fstrings(path):
    """f-strings only Python 3.12 parses (PEP 701): a quote inside a replacement field that closes the enclosing literal
    on 3.8 to 3.11. ast.parse(feature_version=) on 3.12 accepts them, which is how indexer_stage.py line 144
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




def bash(code, env=None, timeout=60):
    r = subprocess.run(["bash", "-c", code], env=dict(os.environ, **(env or {})), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    return r.returncode, r.stdout.decode(errors="replace")


class _Node_2(unittest.TestCase):
    def node(self, tree=SRC, src=None):
        n = NodeSteps(tree, src)
        self.addCleanup(n.close)
        return n


FAKE_SSH_HOSTS = FAKE_SSH.replace('if [ -n "${FAIL_PAT:-}" ] && [[ "$cmd" == *$FAIL_PAT* ]]; then',
                                  'if [ -n "${FAIL_PAT:-}" ] && [[ "$cmd" == *$FAIL_PAT* ]] && { [ -z "${FAIL_HOSTS:-}" ] || [[ " $FAIL_HOSTS " == *" $host "* ]]; }; then')


assert FAKE_SSH_HOSTS != FAKE_SSH


class _C_3(unittest.TestCase):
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


ASSISTANT5 = r"""#!/usr/bin/env bash
# a stand-in for the 5.0 assistant: the package "installed" is a file under $FAKE; refuses as the real one does
echo "assistant $*" >> "$FAKE/assistant.calls"
case "$1" in
  -wm) if [ -e "$FAKE/installed-wazuh-manager" ]; then echo "ERROR: Wazuh manager components are already installed. Use option -o"; exit 1; fi
       echo "5.0.4-1" > "$FAKE/installed-wazuh-manager"
       [ -z "${FAIL_AFTER_PKG:-}" ] || { echo "ERROR: wazuh-manager could not be started"; exit 1; }
       echo "INFO: Installation finished";;
  -g)  if [ -e wazuh-install-files.tar ]; then echo "ERROR: File $PWD/wazuh-install-files.tar already exists"; exit 1; fi
       echo "generated $(date +%s%N)" > wazuh-install-files.tar; mkdir -p wazuh-ca; echo "fake ca key" > wazuh-ca/root-ca.key
       [ -z "${FAIL_G:-}" ] || { echo "ERROR: -g failed half way"; exit 1; }
       echo "INFO: Configuration files created";;
esac
exit 0
"""


CONV = os.path.join(SRC, "converter")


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
    shutil.copytree(BASE, dst)
    p = os.path.join(dst, "wazuh-manager.conf")
    t = open(p).read()
    t = t.replace("<node_name>node01</node_name>", "<node_name>%s</node_name>" % node_name).replace("<node_type>master</node_type>", "<node_type>%s</node_type>" % node_type)
    t = t.replace("<bind_addr>127.0.0.1</bind_addr>", "<bind_addr>0.0.0.0</bind_addr>").replace("<node>127.0.0.1</node>", "<node>10.0.0.11</node>")
    open(p, "w").write(t)
    return dst


ARGV_PRINTER = "import json, sys\nprint('ARGV ' + json.dumps(sys.argv[1:]))\n"


def fake_src(tree, t, **replace):
    """A copy of a tree's src/ with some files replaced (a stand-in program), for a node step that calls them."""
    d = os.path.join(t, "fsrc")
    shutil.copytree(tree, d, ignore=shutil.ignore_patterns("__pycache__"))
    for name, text in replace.items():
        write(os.path.join(d, name.replace("__", "/")), text)
    return d


ASSISTANT4 = r"""#!/usr/bin/env bash
# a stand-in for the 4.x assistant: refuses an installed component unless -o, as the real one does
readonly wazuh_version="4.14.10"   # the version line the tool checks (it installs 4.14.10-1 below)
echo "assistant4 $*" >> "$FAKE/assistant.calls"
case "$1" in --wazuh-server) pk="wazuh-manager filebeat";; --wazuh-indexer) pk=wazuh-indexer;; --wazuh-dashboard) pk=wazuh-dashboard;; *) exit 0;; esac
over=0; for a in "$@"; do [ "$a" = -o ] && over=1; done
for p in $pk; do if [ -e "$FAKE/installed-$p" ] && [ "$over" = 0 ]; then echo "ERROR: Wazuh components ($p) are already installed. Use option -o|--overwrite"; exit 1; fi; done
for p in $pk; do case "$p" in filebeat) echo 7.10.2-1 > "$FAKE/installed-$p";; *) echo 4.14.10-1 > "$FAKE/installed-$p";; esac; done
echo "INFO: Installation finished"
"""


H_8 = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_11")




def nested_idx(refuse_count=False):
    """_cat/indices counts nested sub-documents (2,261 for 2,241 alerts, a lab's ms-graph alerts), _count the alerts."""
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


MASK_LINES = ["kept (checked: none of the carried secret values, no private key and no credential hash in them): history/manifest.json, journal.ndjson",
              "    Password: S3cr3t.x", "X=1 WAZUH_API_PASSWORD=abc Y=2 token: zz", '{"password": "a b", "user": "u"}',
              "  indexer_password: 'q w'", "use the Filebeat Keystore username and password."]


H_9 = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_12")


HL_5 = helpers.load(os.path.join(SRC, "history_load.py"), "history_load_6", extra_path=SRC)


FU_11 = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "fleet_upgrade_11")


sys.path.insert(0, SRC)


try:
    CONSOLE_2 = helpers.load(os.path.join(SRC, "console.py"), "console_4")
finally:
    sys.path.remove(SRC)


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




H_10 = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_13")




def quiet_4(fn, *a):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fn(*a)
    return rc, buf.getvalue()


def assistant(path, version):
    """A stand-in 4.x installation assistant: the lines the tool reads (as the real 4.14.x file writes them)."""
    write(path, '#!/bin/bash\nreadonly wazuh_major="4.14"\nreadonly wazuh_version="%s"\nreadonly filebeat_version="7.10.2-*"\n'
                'echo "assistant %s $*"\n' % (version, version), 0o755)
    return path


class _Node_3(unittest.TestCase):
    def node(self, tree=SRC, src=None):
        n = NodeSteps(tree, src)
        self.addCleanup(n.close)
        return n


class _C_4(unittest.TestCase):
    def cluster(self, tree=SRC, **over):
        c = Cluster(tree, **over)
        self.addCleanup(c.close)
        return c

    @staticmethod
    def first(calls, host, text, after=-1):
        for k, x in enumerate(calls):
            if k > after and x.startswith(host + " ") and text in x:
                return k
        return None


RMIG = helpers.env_dir("MIG_TEST_RMIG_DIR")                  # the real rmig (see helpers.needs)




STOCK_2 = helpers.env_dir("MIG_TEST_STOCK_RULESET")           # the 4.14.10 stock ruleset (see helpers.needs)




NEEDS_RULESET = helpers.needs(rmig=RMIG, stock=STOCK_2)         # the real rmig on the stock ruleset


RM2_RULE = """<group name="acme-audit,audit,">
  <rule id="100500" level="10">
    <if_sid>80700</if_sid>
    <field name="audit.key">acme-archive</field>
    <description>ACME: archive created via tar.</description>
    <mitre>
      <id>T1560</id>
    </mitre>
  </rule>
</group>
"""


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


FAKE_SSH_PUSH = FAKE_SSH.replace('[ -t 0 ] || cat > /dev/null', 'if [[ "$*" == *decisions.json.part* ]]; then cat > "$PUSHED.$host"; else [ -t 0 ] || cat > /dev/null; fi')


assert FAKE_SSH_PUSH != FAKE_SSH


BAD_V5 = """nodes:
  indexer:
    - name: node-1
      ip: "10.0.0.256"
    - name: node-2
      ip: "10.0.0.2"
  manager:
    - name: wazuh-1
      ip: "10.0.0.11"
      node_type: master
    - name: wazuh-2
      ip: "10.0.0.12"
      node_type: worker
  dashboard:
    - name: dashboard
      ip: "10.0.0.21"
"""


FAKE_SSH_LEGACY = FAKE_SSH.replace('  *"cat "*decisions.json*)', '  *"cat "*legacy.open*) echo "$LEGACY_OPEN";;\n  *"cat "*decisions.json*)')


assert FAKE_SSH_LEGACY != FAKE_SSH


ASSISTANT5_2 = r"""#!/usr/bin/env bash
echo "assistant5 $*" >> "$FAKE/assistant.calls"
over=0; for a in "$@"; do [ "$a" = -o ] && over=1; done
if [ -e "$FAKE/installed-wazuh-manager" ] && [ "$over" = 0 ]; then echo "ERROR: Wazuh manager components are already installed. Use option -o|--overwrite"; exit 1; fi
echo 5.0.4-latest > "$FAKE/installed-wazuh-manager"; echo "INFO: Wazuh manager installation finished"
"""


NF_4 = helpers.load(os.path.join(SRC, "next_flow.py"), "next_flow_4")


STUB = r'''
nx_child() { echo "$*" >> "$BUNDLE_DIR/children.log"; mkdir -p "$STATE"
  local m; for m in $(eval echo "\${MARK_$(echo "$1${2:+_$3}" | tr -c 'A-Za-z0-9\n' '_')}"); do stamp "$m"; done
  local q; q=$(eval echo "\${ASK_$(echo "$1${2:+_$3}" | tr -c 'A-Za-z0-9\n' '_')}")
  [ -z "$q" ] || python3 -c 'import json,sys; p=sys.argv[1]; d=json.load(open(p)) if __import__("os").path.exists(p) else {}; d.update(json.loads(sys.argv[2])); json.dump(d, open(p,"w"))' "$MIGRATION_DECISIONS" "$q"
  return $(eval echo "\${RC_$(echo "$1${2:+_$3}" | tr -c 'A-Za-z0-9\n' '_'):-0}"); }
'''


ALL_RUN = "phase.assess phase.precopy freeze.stop_manager phase.freeze phase.verify_bundle phase.replace phase.import phase.open phase.verify phase.history"


SETTINGS_Q = {"settings": {"ossec.conf:/x[1]": {"action": None, "question": {"option": "remote.queue_size", "asks": "a value 5.0 refuses",
                                                                              "answers": {"keep": "k", "omit": "o"}}}}}


CONFIG_4X = """nodes:
  # Wazuh indexer nodes
  indexer:
    - name: node-1
      ip: "10.0.0.11"
    - name: node-2
      ip: 10.0.0.12
  server:
    - name: wazuh-1
      ip: "10.0.0.21"
      node_type: master
    - name: wazuh-2
      ip:
        - "10.0.0.22"
        - "10.0.0.122"
      node_type: worker
  dashboard:
    - name: dashboard
      ip: "10.0.0.31"
"""


PASSWORDS_2 = """# Admin user for the web user interface and Wazuh indexer.
  indexer_username: 'admin'
  indexer_password: 'Aa1-not-a-real-one'

# Password for wazuh API user
  api_username: 'wazuh'
  api_password: 'Bb2-not-a-real-one'
"""


SS_5 = helpers.load(os.path.join(SRC, "settings_stage.py"), "settings_stage_5")


NF_5 = helpers.load(os.path.join(SRC, "next_flow.py"), "next_flow_5")


SYSLOG = "ossec.conf:/ossec_config[3]/syslog_output[1]"


H_11 = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_14")


SSHD_RULES = """<group name="syslog,sshd,">
  <rule id="5700" level="0" noalert="1">
    <decoded_as>sshd</decoded_as>
    <description>SSHD messages grouped.</description>
  </rule>
  <rule id="5716" level="5">
    <if_sid>5700</if_sid>
    <match>^Failed</match>
    <group>authentication_failed,pci_dss_10.2.4,gdpr_IV_35.7.d,</group>
  </rule>
</group>
<group name="audit,">
  <rule id="80700" level="0">
    <decoded_as>auditd</decoded_as>
  </rule>
</group>
"""


INDEX5 = {"integrations": {"system-auth": {"decoders": ["decoder/system-auth/0"]}, "auditd": {"decoders": ["decoder/auditd/0", "decoder/auditd-syscall/0"]},
                           "normalized-authentication": {"decoders": []}, "anthropic": {"decoders": ["decoder/anthropic-audit/0"]},
                           "apache-http": {"decoders": ["decoder/apache-access/0"]}, "cisco-ftd": {"decoders": ["decoder/cisco-ftd-authentication/0"]}}}


class _OneCommand(unittest.TestCase):
    def setUp(self):
        self.sh = helpers.Shell(os.path.join(SRC, "migrate.sh"))
        self.addCleanup(self.sh.close)
        self.dec = os.path.join(self.sh.bundle, "decisions.json")
        self.files = os.path.join(self.sh.tmp, "inputs")
        os.makedirs(os.path.join(self.files, "rm", "rmig"))
        for f in ("files.tar", "id.py"):
            open(os.path.join(self.files, f), "w").close()

    def env(self, extra=None):
        e = {"V4_INSTALL_FILES_TAR": os.path.join(self.files, "files.tar"), "IDENTITY_TOOL": os.path.join(self.files, "id.py"),
             "RMIG_DIR": os.path.join(self.files, "rm"), "CLUSTER_HOME": os.path.join(self.sh.tmp, "cluster-home"),
             "WM_SELF": "./wazuh-migrate.sh"}
        e.update(extra or {})
        return e

    def next(self, extra=None, pre=""):
        return self.sh.run(pre + STUB + "cmd_next", env=self.env(extra))

    def children(self):
        p = os.path.join(self.sh.bundle, "children.log")
        return open(p).read().splitlines() if os.path.exists(p) else []

    def answer(self, f):
        d = json.load(open(self.dec))
        f(d)
        json.dump(d, open(self.dec, "w"))


CODES = re.compile(r"(\([A-Z][a-z]+, 20\d\d-\d\d-\d\d\)|\(decision \d|\bdecision \d+[a-z]?\)|\(rule \d|\brule \d+[;)]|C4 converter|\bC4:|\bOF1\b|\bK5:|\(R1:)")


def shipped_strings(tree):
    """(file, line, text) of every quoted string a person can see: bash lines that are not comments, and Python lines
    that print, log, refuse or describe an option (docstrings and comments are not messages)."""
    out = []
    for root, _, files in os.walk(tree):
        if "__pycache__" in root or os.path.join("converter", "tests") in root or os.path.join("converter", "evidence") in root:
            continue
        for fn in files:
            p = os.path.join(root, fn)
            if not (fn.endswith(".sh") or fn.endswith(".py")):
                continue
            for n, l in enumerate(open(p, errors="replace"), 1):
                s = l.strip()
                if s.startswith("#") or s.startswith('"""') or (fn.endswith(".py") and not re.search(r"\b(print|log|SystemExit|die|help=|bad|warn|ok)\s*\(|help=", l)):
                    continue
                code = re.sub(r"\s#\s.*$", "", l)
                for q in re.findall(r'"((?:[^"\\]|\\.)*)"', code) + re.findall(r"'((?:[^'\\]|\\.)*)'", code):
                    if CODES.search(q):
                        out.append((os.path.relpath(p, tree), n, q[:120]))
    return out


NF_6 = helpers.load(os.path.join(SRC, "next_flow.py"), "next_flow_6")


H_12 = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_15")


BS_5 = helpers.load(os.path.join(SRC, "bundle_secrets.py"), "bundle_secrets_5")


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
        return helpers.load(os.path.join(SRC, "ask_terminal.py"), "ask_terminal_1")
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


NF_7 = helpers.load(os.path.join(SRC, "next_flow.py"), "next_flow_7")


def build(tree, out, umask, *extra):
    p = subprocess.run(["bash", "-c", 'umask %s; exec bash "$@"' % umask, "build", os.path.join(tree, "build-wazuh-migrate.sh"),
                        "--out", out] + list(extra), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert p.returncode == 0, p.stdout.decode()
    return hashlib.sha256(open(out, "rb").read()).hexdigest()


def payload(path):
    """The payload of a built file, as the launcher reads it (the base64 after the marker line)."""
    import base64
    text = open(path).read()
    return base64.b64decode(text.split("__WAZUH_MIGRATE_PAYLOAD__\n", 1)[1])


def userns_root():
    """True when `unshare -r` gives a root-equivalent shell here (uid 0 in a user namespace: tar then behaves as root's)."""
    try:
        return subprocess.run(["unshare", "-r", "id", "-u"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=10).stdout.strip() == b"0"
    except (OSError, subprocess.SubprocessError):
        return False


SS_6 = helpers.load(os.path.join(SRC, "settings_stage.py"), "settings_stage_6")


NF_8 = helpers.load(os.path.join(SRC, "next_flow.py"), "next_flow_8")


DUP = "ossec.conf:/ossec_config/remote/queue_size"


INTERNAL = re.compile(r"RMIG_DECISIONS|RMIG_DIR|RM-[A-Z]-[A-Z]|run plan again|\(rmig's|rmig's decisions\.json|\"action\": null|"
                      r"reconcile a working copy|with the owners|\.md but")


FAKE_RMIG = r'''import json, os, sys
a = sys.argv[1:]
w = a[a.index("--workdir") + 1]
os.makedirs(w, exist_ok=True)
json.dump({"version": 1, "stock": {"rule:5716": {"integration": None, "selection": None, "used_by": ["rule:100300"]}},
           "fields": {"x.y": {"action": None, "required": False}}}, open(os.path.join(w, "decisions.json"), "w"))
open(os.path.join(w, "report.md"), "w").write("""# Ruleset migration report

## Review before activate (mandatory)

Most detection is in stock. The review is mandatory: `activate` stops (`RM-P-REVIEW-PENDING`) until decisions.json has `"review": "accepted"`.

| Custom rules | Count | Recommendation |
|---|---:|---|
| Migrate | 1 | Built in out/ (a silencer as part of the rule it silences). Apply, verify, then activate. |
| Needs your decision | 1 | Answer the entries of decisions.json, then run plan again. |
| Manual recipe | 0 | Follow the recipe of each one (out/recipes/). |

## Summary
""")
print("migrate: questions open")
sys.exit(1)
'''


def helpers_write(p, text):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(text)


CLUSTER_RUN = "phase.assess phase.precopy phase.freeze phase.verify_bundle phase.indexers phase.master phase.import phase.open phase.workers phase.verify phase.history"


BS_6 = helpers.load(os.path.join(SRC, "bundle_secrets.py"), "bundle_secrets_6")


FU_12 = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "fleet_upgrade_12")


H8 = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_16")


H_13 = helpers.load(os.path.join(helpers.SRC, "mig_helper.py"), "mig_helper_17")




class _FakeApi:
    def __init__(self, agents, groups):
        self.agents, self.groups, self.calls = agents, groups, []

    def get(self, path):
        return [{"name": g} for g in self.groups] if path.startswith("/groups") else self.agents

    def call(self, method, path, body=None, headers=None):
        self.calls.append((method, path))
        return 200, {}


HL_6 = helpers.load(os.path.join(SRC, "history_load.py"), "history_load_7", extra_path=SRC)


AM = helpers.load(os.path.join(SRC, "apply_map.py"), "apply_map_1", extra_path=SRC)


LM = helpers.load(os.path.join(SRC, "loader_map.py"), "loader_map_1", extra_path=SRC)










class _Py39Datetime(real_dt.datetime):
    """datetime as Python 3.9 parses ISO strings: offsets only as +HH:MM, fractions of exactly 3 or 6 digits."""

    @classmethod
    def fromisoformat(cls, s):
        if re.search(r"[+-]\d{4}$", s) or re.search(r"\.(\d+)", s) and len(re.search(r"\.(\d+)", s).group(1)) not in (3, 6):
            raise ValueError("Invalid isoformat string: %r" % s)
        return real_dt.datetime.fromisoformat(s)


PY39 = types.SimpleNamespace(datetime=_Py39Datetime, timezone=real_dt.timezone, timedelta=real_dt.timedelta)


DATES = ["2026-11-24T10:00:00.123+0000",          # every 4.x `timestamp`
         "2026-11-24T10:00:00.1234567Z",          # cloud logs: 7 digits
         "2026-11-24T10:00:00.123456789+00:00"]   # 9 digits


IS_8 = helpers.load(os.path.join(SRC, "identity_stage.py"), "identity_stage_8")




FU_13 = helpers.load(os.path.join(SRC, "fleet-upgrade.py"), "fleet_upgrade_13")




BY_ID = {"001": {"id": 1, "name": "ag1", "key": "K1"}, "002": {"id": 2, "name": "ag2", "key": "K2"}}


SAMPLE_2 = """<ossec_config>
  <client>
    <server>
      <address>10.0.0.10</address>
      <port>1514</port>
      <protocol>tcp</protocol>
    </server>
    <config-profile>ubuntu, ubuntu24</config-profile>
    <notify_time>20</notify_time>
    <time-reconnect>60</time-reconnect>
    <auto_restart>yes</auto_restart>
    <crypto_method>aes</crypto_method>
    <enrollment>
      <enabled>yes</enabled>
      <authorization_pass_path>etc/authd.pass</authorization_pass_path>
    </enrollment>
  </client>
  <client_buffer>
    <disabled>no</disabled>
    <queue_size>5000</queue_size>
    <events_per_second>500</events_per_second>
  </client_buffer>
  <syscheck>
    <disabled>no</disabled>
    <frequency>43200</frequency>
  </syscheck>
</ossec_config>
"""










NEEDS_RMIG = helpers.needs(rmig=RMIG)


NEEDS_STOCK = helpers.needs(stock=STOCK_2)


NEW = "7976ef5422cdf677b702bf774645b0f6f4be9218"


H_14 = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_18")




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
        os.symlink(STOCK_2, os.path.join(sh.bundle, "ruleset-src", "ruleset"))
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


SS_7 = helpers.load(os.path.join(SRC, "settings_stage.py"), "settings_stage_7")


H_15 = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_19")




class _Tmp(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="settings-")
        self.v4 = os.path.join(self.t, "v4")
        shutil.copytree(os.path.join(FX, "e1x-aio"), self.v4)
        os.unlink(os.path.join(self.v4, "decisions.json"))
        self.groups = os.path.join(self.t, "groups4")
        shutil.copytree(os.path.join(FX, "groups"), self.groups)
        self.dec = os.path.join(self.t, "decisions.json")
        self.answers = json.load(open(os.path.join(FX, "e1x-aio", "decisions.json")))

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def plan(self, base=BASE):
        return quiet_2(SS_7.main, ["plan", "--v4", self.v4, "--stock", STOCK, "--base", base, "--decisions", self.dec,
                               "--work", os.path.join(self.t, "work"), "--groups", self.groups])


class _FakeDashboard:
    """Saved objects as OpenSearch Dashboards keeps them: _find, _import (no overwrite: conflicts), GET, PUT (attributes
    merged, nested objects too), plus the history alias and the field list the dashboard step asks for."""

    def __init__(self):
        self.objs, self.calls = {}, []

    def http(self, method, url, user=None, password=None, token=None, body=None, headers=None, timeout=120):
        u = urllib.parse.urlparse(url)
        self.calls.append((method, u.path + ("?" + u.query if u.query else "")))
        if u.path.startswith("/_cat/aliases"):
            return 200, json.dumps([{"alias": "wazuh-findings-v5-legacy-4x", "index": "wazuh-legacy-4x-alerts-2026.11"}]).encode()
        if u.path == "/api/saved_objects/_find":
            return 200, json.dumps({"saved_objects": [dict(o, id=i[1], type=i[0]) for i, o in self.objs.items()]}).encode()
        if u.path == "/api/saved_objects/_import":
            payload = body.decode().split("\r\n\r\n", 1)[1].rsplit("\r\n--", 1)[0]
            over = "overwrite=true" in u.query
            errors = []
            for line in payload.splitlines():
                if line.strip():
                    o = json.loads(line)
                    k = (o["type"], o["id"])
                    if k in self.objs and not over:
                        errors.append({"id": o["id"], "error": {"type": "conflict"}})
                    else:
                        self.objs[k] = {"attributes": o["attributes"]}
            return 200, json.dumps({"success": not errors, "errors": errors}).encode()
        if u.path.startswith("/api/index_patterns/_fields_for_wildcard"):
            return 200, json.dumps({"fields": [{"name": "a"}]}).encode()
        m = re.match(r"^/api/saved_objects/([^/]+)/(.+)$", u.path)
        if m:
            k = (m.group(1), urllib.parse.unquote(m.group(2)))
            if k not in self.objs:
                return 404, b"{}"
            if method == "GET":
                return 200, json.dumps(self.objs[k]).encode()
            if method == "PUT":
                def merge(a, b):
                    for x, y in b.items():
                        if isinstance(y, dict) and isinstance(a.get(x), dict):
                            merge(a[x], y)
                        else:
                            a[x] = y
                merge(self.objs[k]["attributes"], json.loads(body)["attributes"] if isinstance(body, (bytes, str)) else body["attributes"])
                return 200, b"{}"
        return 404, b"{}"


NDJSON = [
    {"type": "index-pattern", "id": "wazuh-alerts-*", "attributes": {"title": "wazuh-alerts-*", "timeFieldName": "timestamp", "fields": "[]"}},
    {"type": "search", "id": "s1", "attributes": {"title": "high", "columns": ["rule.level"], "sort": [["timestamp", "desc"]],
                                                   "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "rule.level >= 10", "language": "kuery"}})}}},
]
