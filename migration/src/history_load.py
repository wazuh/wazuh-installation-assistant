#!/usr/bin/env python3
"""H5 copy of RD2's M3 loader (M3 header follows). H5 additions, each marked "H5:":
  * a retention journal (<state dir>/journal.json): per month its expiry (newest day + retention), whether it was
    skipped as already expired, loaded (with the count of every target index per source index) or deleted later by
    the retention. apply never creates or reloads a month the journal knows is expired; prove and on expect exactly
    what the retention should have left;
  * --retention takes d, h or m (minutes, lab), and --load-expired loads months already past it (the old behaviour);
  * remove-bundle (also on --remove-bundle): after a passing proof, delete the alert files and every other file that
    can hold alert content, keep what a rerun and the proof need, and say what is left;
  * --procs N: the Python shaping in N processes instead of threads (the GIL caps threads at one core);
  * rollback archives the load state and the journal, so a new apply starts clean.
B1 (export and import, 2026-11-27): --add, for the import of a newer export of the same 4.x. History indices made by an
earlier import (the same field map, any bundle) are taken as they are; a 4.x daily index whose documents are all there
already is not sent again; the rest goes with "create" and its own id (src:id), so a document already loaded answers 409
and is never duplicated; the counts and the proof look at this file's own 4.x indices.

M2 copy of H1's loader, using history-loader-map.json.

Bulk create, source mapping merge, proof, aliases, retention and rollback stay
with H1. Shaping runs in Python via loader_map.LoaderMapper before bulk create.
The ingest pipeline is empty; routing and registry groups are computed locally.
Use clean M2 targets/state: existing H1 documents are never overwritten.
Python 3.9+, standard library only; see README.md for offline validation limits.
"""
import argparse
import base64
from pathlib import Path
import calendar
import concurrent.futures
import fnmatch
import gzip
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from loader_map import LoaderMapper, MAP_SHA256
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oneline import vis, print1 as print  # noqa: E402  one visible line per message (oneline.py)
import shard_limit  # noqa: E402  the indexer's shard limit, read and counted as the archives loader does

MAIN_PREFIX = "wazuh-legacy-4x-alerts-"
CLOUD_PREFIX = "wazuh-legacy-4x-cloud-"
ALIAS_MAIN = "wazuh-findings-v5-legacy-4x"
ALIAS_CLOUD = "wazuh-findings-v5-cloud-services-legacy-4x"
ALL = MAIN_PREFIX + "*," + CLOUD_PREFIX + "*"
TEMPLATE = PIPELINE = "wazuh-legacy-4x-history"
POLICY = "wazuh-legacy-4x-retention"
MARK = {"managed_by": "wazuh-migration-h1", "version": "0.3-m2", "field_map_sha256": MAP_SHA256}
DAY = re.compile(r"^(.*?)(\d{4})\.(\d{2})\.(\d{2})$")
MONTH = re.compile(r"^(.*?)(\d{4})\.(\d{2})$")         # a monthly index (Filebeat's wazuh-alerts-4.x-%{+yyyy.MM})
STAMP = re.compile(r"^(\d{4})-(\d{2})-(\d{2})")
FINDINGS = ["wazuh-findings-v5*", "wazuh-findings-v5-cloud-services*"]


def out(m=""):
    print(m, flush=True)


def must(res, what):
    s, o = res
    if s not in (200, 201):
        raise SystemExit("ERROR %s: HTTP %s %s" % (what, s, json.dumps(o)[:800]))
    return o


# ------------------------------------------------------------------------------------------ indexer access and shapes
FINDINGS_TEMPLATE = "wazuh-findings-v5-system-activity-template"
LENIENT = {"ip", "long", "date", "geo_point", "integer", "short", "double", "float"}   # types that get ignore_malformed


class Api:
    """The indexer's REST API over HTTPS (basic auth or a client certificate); retries a 429 (circuit breaker)."""
    def __init__(self, a):
        u = urllib.parse.urlsplit(a.url)
        self.host, self.port, self.addr = u.hostname, u.port or 9200, u.hostname
        for r in a.resolve or []:
            h, p, ad = r.split(":", 2)
            if h == self.host and int(p) == self.port: self.addr = ad
        self.ctx = ssl.create_default_context(cafile=a.cacert)
        self.ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)  # Python 3.13+: keep the 4.x root CA (no Key Usage); chain still checked
        if a.cert: self.ctx.load_cert_chain(a.cert, a.key)
        pw = a.password or os.environ.get("INDEXER_PASSWORD", "")
        self.auth = None if a.cert else "Basic " + base64.b64encode(f"{a.user}:{pw}".encode()).decode()

    def __call__(self, method, path, body=None, timeout=600):
        data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        h = {"Content-Type": "application/json"}
        if self.auth: h["Authorization"] = self.auth
        for attempt in range(8):
            sock = socket.create_connection((self.addr, self.port), timeout=timeout)
            conn = http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=timeout)
            conn.sock = self.ctx.wrap_socket(sock, server_hostname=self.host)
            try:
                conn.request(method, path, body=data, headers=h)
                r = conn.getresponse(); b = r.read()
            finally:
                conn.close()
            if r.status == 429:            # circuit breaker on a 1 GB heap: wait and retry
                time.sleep(3 + 3 * attempt); continue
            try: return r.status, json.loads(b or b"{}")
            except ValueError: return r.status, b.decode(errors="replace")
        return 429, {"error": "still 429 after retries"}


def wcs_types(api):
    """Every leaf field of the installed findings template with its mapping, and the template's index settings."""
    t = must(api("GET", f"/_index_template/{FINDINGS_TEMPLATE}"), "read the findings template")
    it = t["index_templates"][0]["index_template"]["template"]
    m = it["mappings"]; types = {}
    for d in m.get("dynamic_templates", []):
        (_, b), = d.items()
        if "path_match" in b: types[b["path_match"]] = dict(b["mapping"])
    def leaves(p, pre=""):
        for k, v in p.items():
            if "properties" in v: yield from leaves(v["properties"], pre + k + ".")
            elif "type" in v and v["type"] != "object": yield pre + k, v
    for k, v in leaves(m.get("properties", {})): types.setdefault(k, dict(v))
    return types, it["settings"]["index"]


def put_path(props, dotted, leaf):
    parts = dotted.split(".")
    for p in parts[:-1]: props = props.setdefault(p, {"properties": {}})["properties"]
    props[parts[-1]] = leaf


def policy_body(a):
    # No ism_template: the indices carry the data date as creation date, and ISM only auto-attaches newer indices.
    if keeps_all(a.retention):
        # Wazuh 4.x deleted none: every month is kept, with no age that deletes it (the policy stays, so that a later
        # --alerts-retention moves every month as before)
        return {"policy": {"description": "migrated 4.x alerts are kept: Wazuh 4.x deleted none, so no age deletes them.",
                           "default_state": "keep", "states": [{"name": "keep", "actions": [], "transitions": []}]}}
    return {"policy": {"description": f"migrated 4.x alerts are deleted {a.retention} after the newest day they hold "
                                      "(index.creation_date is the data date).",
                       "default_state": "keep",
                       "states": [{"name": "keep", "actions": [],
                                   "transitions": [{"state_name": "delete", "conditions": {"min_index_age": a.retention}}]},
                                  {"name": "delete", "actions": [{"delete": {}}], "transitions": []}]}}


def detect_cluster(api):
    """The cluster name the live 5.0 documents carry (wazuh.cluster.name), or None."""
    s, o = api("POST", "/wazuh-findings-v5*,wazuh-events-v5*/_search",
               {"size": 0, "query": {"bool": {"must_not": [{"term": {"tags": "v4-legacy"}}]}},
                "aggs": {"c": {"terms": {"field": "wazuh.cluster.name", "size": 5}}}})
    b = o.get("aggregations", {}).get("c", {}).get("buckets", []) if s == 200 else []
    return b[0]["key"] if b else None


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def write_json(path, obj):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.rename(tmp, path)


# ------------------------------------------------------------------------------------------- bundle
def _day(y, mo, d):
    """(y, mo, d) as ints when it is a real date, else None."""
    try:
        y, mo, d = int(y), int(mo), int(d)
        calendar.timegm((y, mo, d, 0, 0, 0))
        return (y, mo, d) if 1 <= mo <= 12 and 1 <= d <= calendar.monthrange(y, mo)[1] else None
    except (ValueError, TypeError):
        return None


class Bundle:
    """Every alert index of the file has a month: a daily index (wazuh-alerts-4.x-YYYY.MM.DD) the month of its name, a
    monthly one (YYYY.MM, a Filebeat rotation by month) that month with its last day as the newest, and an index whose
    name has no date (weekly, rollover) the month of its newest alert's @timestamp. All its documents go to that month's
    index, so every alert the file carries is loaded and counted. What is still left out is in `skipped` with its reason
    (`why`), and said."""

    def __init__(self, path):
        self.path = os.path.abspath(path)
        self.man = json.load(open(os.path.join(self.path, "manifest.json")))
        self.months = {}          # "YYYY.MM" -> {"srcs": [index...], "docs": n, "cd": epoch ms of the newest day}
        self.skipped = []
        self.why = {}             # skipped index -> the reason, in plain words
        self.src_month = {}       # index -> "YYYY.MM"
        for n, ent in sorted(self.man["indices"].items()):
            m, mm = DAY.match(n), MONTH.match(n)
            day = _day(*m.groups()[1:]) if m else None
            if "alerts" not in n:
                self.skipped.append(n)
                self.why[n] = "not an alert index"
                continue
            if day is None and mm and _day(mm.group(2), mm.group(3), 1):
                y, mo = int(mm.group(2)), int(mm.group(3))
                day = (y, mo, calendar.monthrange(y, mo)[1])
            if day is None:
                day = self.newest_day(n, ent)
            if day is None:
                if not ent.get("docs_expected"):
                    continue                     # an empty index whose name has no date: nothing to load
                self.skipped.append(n)
                self.why[n] = "its name has no date and no alert in it has a readable @timestamp"
                continue
            y, mo, d = day
            k = "%04d.%02d" % (y, mo)
            self.src_month[n] = k
            e = self.months.setdefault(k, {"srcs": [], "docs": 0, "cd": 0})
            e["srcs"].append(n)
            e["docs"] += ent["docs_expected"]
            e["cd"] = max(e["cd"], calendar.timegm((y, mo, d, 23, 59, 59)) * 1000)

    def newest_day(self, n, ent):
        """The newest @timestamp day of an index's alerts in the file, read once and kept beside the manifest."""
        cache = os.path.join(self.path, "undated-index-days.json")
        try:
            known = json.load(open(cache))
        except (OSError, ValueError):
            known = {}
        key = "%s %s" % (n, ",".join(f.get("sha256", "") for f in ent.get("files", [])))
        if key not in known:
            best = None
            for f in ent.get("files", []):
                try:
                    for _, src in _docs_of_file(self, f):
                        s = STAMP.match(str(src.get("@timestamp") or src.get("timestamp") or ""))
                        if s and _day(*s.groups()) and (best is None or s.group(0) > best):
                            best = s.group(0)
                except (OSError, ValueError, RuntimeError):
                    best = None
                    break
            known[key] = best
            try:
                write_json(cache, known)
            except OSError:
                pass
        s = STAMP.match(known[key] or "")
        return _day(*s.groups()) if s else None

    def month_of(self, index):
        if index in self.src_month:
            return self.src_month[index]
        m = DAY.match(index)
        return "%s.%s" % (m.group(2), m.group(3))

    def ent(self, index):
        return json.load(open(os.path.join(self.path, "indices", index + ".json")))

    def verify(self, allow_incomplete=False, only=None):
        bad, n = [], 0
        for name, ent in self.man["indices"].items():
            if only is not None and name not in only:      # files of months that will not be loaded are not read
                continue
            if not ent["complete"] and not allow_incomplete:
                bad.append("%s: copied while Wazuh 4.x was still writing it (the export settles this; this file was not settled)" % name)
            for f in ent["files"]:
                p = os.path.join(self.path, f["file"])
                n += 1
                if not os.path.exists(p):
                    bad.append("missing: " + f["file"])
                elif os.path.getsize(p) != f["bytes"] or sha256_file(p) != f["sha256"]:
                    bad.append("corrupt or truncated: " + f["file"])
        return n, bad

    def total(self):
        return sum(x["docs"] for x in self.months.values())


# ------------------------------------------------------------------------------- retention journal
KEEP_ALL = "none"          # --retention none: Wazuh 4.x deleted none; every month is loaded and kept


def keeps_all(r):
    return r == KEEP_ALL


def expiry(cd, ret):
    """The time a month goes (its newest day + the retention), or None when no age deletes it."""
    return None if ret is None else cd + ret


def retention_ms(r):
    # a whole number of days, at least 1: "1m" read as one minute, and "0d", deleted every month already loaded within
    # minutes (the policy applies to them too). "none": no age deletes a month (None)
    if keeps_all(r):
        return None
    m = re.fullmatch(r"([1-9][0-9]*)d", r or "")
    if not m:
        raise SystemExit("ERROR --retention must be a whole number of days, at least 1 (400d), or none: %r" % r)
    return int(m.group(1)) * 86400000


def iso(ms):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ms / 1000.0))


def state_dir(a, b):
    return a.state_dir or os.path.join(b.path, "load-state")


class Journal:
    """What the tool knows about every month, so that a rerun after the retention acted neither reloads nor
    re-creates what the retention deleted, and the proof expects exactly what should be there.
    month status: expired-before-load | loading | loaded   (+ "deleted_by_retention": {index: first seen absent})"""

    def __init__(self, path):
        self.path = path
        self.d = json.load(open(path)) if os.path.exists(path) else {"months": {}}

    def save(self):
        os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
        write_json(self.path, self.d)

    def month(self, k):
        return self.d["months"].setdefault(k, {})


def target_present(api):
    return {t["index"]: int(t["docs.count"] or 0) for t in existing_targets(api)}


def per_source_counts(api, index):
    """{source index: documents} in one target index (terms on legacy.index)."""
    s, o = api("POST", "/%s/_search" % index, {"size": 0, "aggs": {"i": {"terms": {"field": "legacy.index", "size": 20000}}}})
    if s != 200:
        raise SystemExit("ERROR counting %s per source index: HTTP %s %s" % (index, s, json.dumps(o)[:300]))
    return {x["key"]: x["doc_count"] for x in o["aggregations"]["i"]["buckets"]}


def classify_months(api, a, b, j, now_ms, quiet=False):
    """Decide, per month, what this run does with it. Returns (load, expired, loaded) lists of month keys.
    Also records retention deletions of loaded months, and refuses a loaded month that vanished before its date."""
    ret = retention_ms(a.retention)
    present = target_present(api)
    load, expired, loaded, fails = [], [], [], []
    for k, x in sorted(b.months.items()):
        e = j.month(k)
        exp = expiry(x["cd"], ret)
        if e.get("status") == "loaded":
            loaded.append(k)
            for t in sorted(e.get("targets", {})):
                if t in present or t in e.get("deleted_by_retention", {}):
                    continue        # there, or deleted by an earlier retention (never re-created, whatever this one is)
                if e.get("expires_ms") is not None and now_ms >= e["expires_ms"]:
                    e.setdefault("deleted_by_retention", {})[t] = iso(now_ms)
                    if not quiet:
                        out("  %s: %s deleted by the retention (expired %s): expected, not re-created" % (k, t, iso(e["expires_ms"])))
                else:
                    fails.append("%s: %s is missing but %s: something other than the retention deleted it" % (
                        k, t, "its retention date is %s" % iso(e["expires_ms"]) if e.get("expires_ms") is not None else "no retention deletes it"))
        elif e.get("status") == "expired-before-load" and not a.load_expired and exp is not None and now_ms >= exp:
            expired.append(k)
        elif exp is not None and now_ms >= exp and not a.load_expired:
            expired.append(k)
            e.update({"status": "expired-before-load", "expires_ms": exp, "docs": x["docs"], "decided": iso(now_ms)})
        else:
            load.append(k)
            if e.get("status") == "expired-before-load":   # --load-expired, or a longer retention on this rerun
                e.clear()
    j.save()
    if fails:
        for f in fails:
            out("  REFUSE " + f)
        raise SystemExit("ERROR a loaded month is missing before its retention date; find out why, then roll back and load again")
    return load, expired, loaded


# ------------------------------------------------------------------------------------------ template
KINDS = ({"text", "match_only_text", "keyword", "wildcard", "constant_keyword"},
         {"long", "integer", "short", "byte", "double", "float", "half_float", "scaled_float", "unsigned_long"})


# the longest keyword value an index takes and keeps searchable: a term is at most 32766 bytes, and 8191 characters are at
# most 32764 bytes in UTF-8, so a longer value is kept in the alert but not indexed, never refused
KEYWORD_MAX = 8191


def type_kind(t):
    """The kind of an indexer field type: text-like and number types are each one kind; any other type its own."""
    return next((i for i, k in enumerate(KINDS) if t in k), t)


def build_template(api, b, priority, agent_ids, registry=None):
    """WCS field types from the installed findings template; the 4.x mapping (from the bundle) under legacy.alert."""
    types, fset = wcs_types(api)
    copy = {}  # compatibility argument; LoaderMapper owns all shaping
    copy["message"] = "full_log"        # S3's free-text fix (native findings carry the log line in message)
    if not agent_ids:
        copy.pop("wazuh.agent.id", None)
    wanted = LoaderMapper().targets()
    if not agent_ids:
        wanted.discard("wazuh.agent.id")
    if not registry:
        wanted.discard("wazuh.agent.groups")
    if registry:
        wanted.add("wazuh.agent.groups")   # group stamp
    missing = sorted(w for w in wanted if w not in types)
    expected = LoaderMapper().spec['target_schema']
    drift = sorted(w for w in wanted if w in expected and w in types and types[w].get('type') != expected[w]['type'])
    # A field the Wazuh 5.0.0 indexer stores in another type of the same kind (text or keyword, one number type or
    # another) still takes every value: the old alerts are loaded with the indexer's own type, and the difference is said.
    # A field it lacks, or stores as another kind (a date as text, a number as an address), would refuse documents or
    # make them unsearchable: then nothing is loaded and the stop says why in plain words.
    hard = missing + [w for w in drift if type_kind(types[w].get('type')) != type_kind(expected[w]['type'])]
    if hard:
        raise SystemExit("STOP: the Wazuh 5.0.0 indexer is a different build from the one this tool was checked with: it %s, so "
                         "the old alerts cannot be loaded as they should. Nothing of the old alerts was loaded." % "; ".join(
                             ["has no field %s" % w for w in missing] +
                             ["stores %s as %s, not %s" % (w, types[w].get('type'), expected[w]['type']) for w in drift if w not in missing
                              and type_kind(types[w].get('type')) != type_kind(expected[w]['type'])]))
    for w in drift:
        out("note: the Wazuh 5.0.0 indexer stores %s as %s (this tool was checked with %s, the same kind of field): the old "
            "alerts are loaded with the indexer's own type" % (w, types[w].get('type'), expected[w]['type']))
    props = {}
    for w in sorted(wanted):
        leaf = dict(types[w])
        if leaf.get("type") in LENIENT:
            leaf["ignore_malformed"] = True
        if w in drift and leaf.get("type") == "keyword" and int(leaf.get("ignore_above") or 0) < KEYWORD_MAX:
            # a long value of a text field kept in the alert and searchable, not refused: these legacy indices are the
            # tool's own, so a lower limit of the indexer's template (the rc2 build: 4096) is raised for them
            if leaf.get("ignore_above"):
                out("note: %s keeps values up to %d characters searchable in the old alerts (the Wazuh 5.0.0 indexer's own "
                    "limit, %s, would leave longer log lines in the alert but not searchable)" % (w, KEYWORD_MAX, leaf["ignore_above"]))
            leaf["ignore_above"] = KEYWORD_MAX
        put_path(props, w, leaf)
    old, extra, df4 = {}, {}, []
    conflicts = []
    for month in b.months.values():
        for idx in month["srcs"]:
            ent = b.ent(idx)
            m = ent["mappings"]
            merge_checked(old, m.get("properties", {}), "legacy.alert", conflicts)
            for k in ("dynamic_templates", "date_detection", "numeric_detection"):
                if k in m and k not in extra:
                    extra[k] = m[k]
            for f in ent["settings"]["index"].get("query", {}).get("default_field", []):
                if f not in df4:
                    df4.append(f)
    for c in sorted(set(conflicts)):
        out("  mapping: 4.x daily indices disagree on %s" % c)
    props["legacy"] = {"properties": {"index": {"type": "keyword"}, "id": {"type": "keyword"}, "alert": {"properties": old}}}
    df = list(fset.get("query", {}).get("default_field", [])) + ["legacy.alert." + f for f in df4]
    settings = {"index.number_of_shards": 1, "index.auto_expand_replicas": fset.get("auto_expand_replicas", "0-1"),
                "index.codec": fset.get("codec", "default"),
                "index.max_docvalue_fields_search": int(fset.get("max_docvalue_fields_search", 200)),
                "index.mapping.total_fields.limit": 10000, "index.query.default_field": df[:1000]}
    mappings = dict(extra)
    mappings.update({"dynamic": "true", "properties": props, "_meta": dict(MARK, wazuh_migration_bundle=b.man["bundle_id"])})
    body = {"index_patterns": [MAIN_PREFIX + "*", CLOUD_PREFIX + "*"], "priority": priority, "_meta": dict(MARK),
            "template": {"settings": settings, "mappings": mappings}}
    return body, len(wanted), copy


def merge_checked(dst, src, path, conflicts):
    """Merge the mappings of the daily 4.x indices that end in one monthly index. 4.x maps data.* dynamically per day,
    so the same field can be a number one day and a keyword another. Where they disagree the field becomes a keyword
    (it accepts both; _source is untouched), or an unindexed object when one day has an object and another a value."""
    for k, v in src.items():
        if k not in dst:
            dst[k] = json.loads(json.dumps(v))
        elif "properties" in dst[k] and "properties" in v:
            merge_checked(dst[k]["properties"], v["properties"], path + "." + k, conflicts)
        elif ("properties" in dst[k]) != ("properties" in v) or dst[k].get("enabled") is False:
            if dst[k].get("enabled") is not False:
                conflicts.append("%s.%s: object one day, %s another -> kept in _source, not indexed" % (path, k, (v if "properties" in dst[k] else dst[k]).get("type")))
            dst[k] = {"type": "object", "enabled": False}
        elif dst[k].get("type") != v.get("type"):
            if dst[k].get("type") != "keyword" or "widened_by_migration" not in dst[k].get("meta", {}):
                conflicts.append("%s.%s: %s one day, %s another -> keyword" % (path, k, dst[k].get("type"), v.get("type")))
            dst[k] = {"type": "keyword", "meta": {"widened_by_migration": "true"}}


def pipeline_body(cluster, copy, registry=None):
    """Never reapply H1's FIRST tables to the Python-shaped document."""
    return {"description": "M2: schema-checked Python conversion using history-loader-map.json", "processors": []}


# -------------------------------------------------------------------------------------------- checks
def count(api, idx, q=None):
    s, o = api("POST", "/%s/_count?ignore_unavailable=true&allow_no_indices=true" % idx, {"query": q or {"match_all": {}}})
    if s == 403:   # a refused count read as -1 documents; say which permission is missing
        raise SystemExit("ERROR count %s: HTTP 403 %s" % (idx, json.dumps(o)[:600]))
    return o.get("count", -1) if s == 200 else -1


def existing_targets(api):
    s, o = api("GET", "/_cat/indices/%s?format=json&h=index,docs.count,status&expand_wildcards=all&s=index" % ALL)
    if s != 200 or not isinstance(o, list):   # strict; [] on a refusal hid existing indices from every check
        raise SystemExit("ERROR list the history indices: HTTP %s %s" % (s, json.dumps(o)[:600]))
    return o


def precheck(api, b, a, load=None):
    """Refuse before writing anything. Returns the cluster name to stamp. LOAD: the months this run loads (classify_months;
    every month of the file when not given): only they count in the shard and disk checks, so a shorter --retention gets
    past them. A refusal of the shard limit or the disk also prints one LIMIT-SHARDS or LIMIT-DISK line, for the import's
    plain words."""
    months = sorted(b.months) if load is None else list(load)
    fails = []
    h = must(api("GET", "/_cluster/health"), "cluster health")
    wait = int(getattr(a, "red_wait", 300) or 0)
    if h["status"] == "red" and wait > 0:
        # right after a start the cluster is red until its shards are assigned: a rerun refused once on it, and a
        # minute later it was green. Wait for yellow or green before refusing.
        out("the indexer's cluster is red (its shards are still starting): waiting up to %d s for yellow or green" % wait)
        s, o = api("GET", "/_cluster/health?wait_for_status=yellow&timeout=%ds" % wait, timeout=wait + 30)
        if s in (200, 408) and isinstance(o, dict) and o.get("status"):
            h = o
        out("the indexer's cluster is %s" % h["status"])
    if h["status"] == "red":
        fails.append("cluster status is red" + (" after waiting %d s" % wait if wait > 0 else ""))
    # a gate that cannot read its input refuses; with a restricted user H1/M3 silently used defaults here
    cs = must(api("GET", shard_limit.SETTINGS_PATH), "read the shard limit")
    limit, per_node, nodes = shard_limit.limit(cs, h)
    have = shard_limit.open_shards(h)
    targets = existing_targets(api)
    there = {t["index"] for t in targets}
    # each month to load is two indices (the alerts and the cloud alerts), one primary shard each, with the replicas the
    # history template gives them (the findings template's auto_expand_replicas); a month an interrupted run created is
    # already counted in the shards there now
    s_, t_ = api("GET", "/_index_template/%s" % FINDINGS_TEMPLATE)
    try:
        fset = t_["index_templates"][0]["index_template"]["template"]["settings"]["index"] if s_ == 200 else {}
    except (KeyError, IndexError, TypeError):
        fset = {}
    per_index = shard_limit.copies({"auto_expand_replicas": (fset or {}).get("auto_expand_replicas", "0-1")}, nodes)
    new = per_index * sum(1 for k in months for d in (MAIN_PREFIX + k, CLOUD_PREFIX + k) if d not in there)
    out("shards: %d now, the %d month(s) to load add at most %d (%d per index, replicas counted), limit %d (%d per node, %d data node(s))" % (
        have, len(months), new, per_index, limit, per_node, nodes))
    if have + new > limit:
        fails.append("%d + %d shards exceed the limit %d" % (have, new, limit))
        out("LIMIT-SHARDS %d %d %d %d %d" % (have, new, limit, per_node, nodes))
    fs = must(api("GET", "/_nodes/stats/fs?filter_path=nodes.*.fs.total"), "read the free disk of the data nodes")   # strict
    free = min((n["fs"]["total"].get("available_in_bytes", 0) for n in (fs or {}).get("nodes", {}).values()), default=0)
    bm = b.months if isinstance(b.months, dict) else {}
    srcs = {x for k in months for x in (bm.get(k) or {}).get("srcs", [])}
    raw = sum(f.get("raw_bytes", 0) for n, e in b.man["indices"].items() if n in srcs for f in e["files"])
    out("disk: %.1f MB free on the data path, the alerts of the months to load are %.1f MB uncompressed" % (free / 1048576.0, raw / 1048576.0))
    if free and free < 3 * raw:
        fails.append("less than three times the uncompressed size of the alerts is free on the indexer data path")
        out("LIMIT-DISK %d %d" % (free // 1048576, -(-3 * raw // 1048576)))
    for t in targets:
        cur = must(api("GET", "/%s/_mapping?filter_path=*.mappings._meta" % t["index"]), "read the mapping of %s" % t["index"])   # strict
        meta = (cur or {}).get(t["index"], {}).get("mappings", {}).get("_meta", {})
        if getattr(a, "add", False) and meta.get("managed_by") == MARK["managed_by"]:
            pass        # B1: made by an earlier import of this tool: this file adds to it
        elif meta.get("wazuh_migration_bundle") != b.man["bundle_id"]:
            fails.append("index %s exists and was not created from this bundle" % t["index"])
        if (cur or {}).get(t["index"], {}).get("mappings", {}).get("_meta", {}).get("field_map_sha256") != MAP_SHA256:
            fails.append("index %s uses another field map; reload into clean M2 targets" % t["index"])
    for alias in (ALIAS_MAIN, ALIAS_CLOUD):
        s, o = api("GET", "/_data_stream/%s" % alias)
        if s == 200 and o.get("data_streams"):
            fails.append("a data stream is already named %s" % alias)
        if api("HEAD", "/%s" % alias)[0] == 200:
            s, o = api("GET", "/_alias/%s" % alias)
            if s != 200:
                fails.append("an index is already named %s" % alias)
    cluster = a.cluster_name or detect_cluster(api)
    if not cluster:
        fails.append("cannot tell the 5.0 cluster name (no native document yet): pass --cluster-name")
    for n in b.skipped:      # said with its count and why, and counted apart (never as loaded)
        out("NOT LOADED %s: %d alert(s): %s" % (n, b.man["indices"][n].get("docs_expected", 0), b.why.get(n, "not an alert index")))
    if fails:
        for f in fails:
            out("  REFUSE " + f)
        raise SystemExit(2)
    return cluster


# ---------------------------------------------------------------------------------------------- load
class State:
    def __init__(self, path):
        self.path, self.lock = path, threading.Lock()
        self.d = json.loads(open_state.read_text()) if (open_state := Path(path)).exists() else {"files": {}}
        if self.d.get("files") and self.d.get("field_map_sha256") != MAP_SHA256:
            raise RuntimeError("Load state uses another field map; use clean M2 targets and state")
        self.d["field_map_sha256"] = MAP_SHA256

    def done(self, name, stats):
        with self.lock:
            self.d["files"][name] = stats
            write_json(self.path, self.d)


# the loader runs beside live traffic after the opening, and F10 saw the indexer's parent breaker
# at 98 to 99.6 % of its limit during the load: a trip refuses live events too. So the loader reads the parent breaker
# before it sends, waits while any node is above --breaker-max, and treats a breaker refusal (429, 503,
# circuit_breaking_exception, es_rejected_execution_exception) as a reason to back off and send again, never as a failure,
# until --breaker-wait-max seconds have passed without one batch getting through.
SLEEP = time.sleep           # tests replace these two
CLOCK = time.monotonic
BACKOFF_TYPES = ("circuit_breaking_exception", "es_rejected_execution_exception")
# an indexer restart during the load refused the connection; the guard's breaker read let the
# ConnectionRefusedError through and the load ended with a traceback. A connection refused, reset or timed out, or a
# broken HTTP answer, means "the indexer is not ready": the load waits and tries again, with the same stop time as a
# breaker that stays high (--breaker-wait-max), then stops resumable.
NOT_READY = (OSError, http.client.HTTPException)


def _refusal_type(r):
    """The error type of a whole-request refusal body, if it is one of the breaker's."""
    if isinstance(r, dict):
        e = r.get("error")
        t = (e.get("type") or (e.get("root_cause") or [{}])[0].get("type")) if isinstance(e, dict) else str(e or "")
        return t if any(x in str(t) for x in BACKOFF_TYPES) else None
    return None


class Breaker:
    def __init__(self, api, limit=0.85, every_s=5.0, wait_max_s=1800.0):
        self.api, self.limit, self.every_s, self.wait_max_s = api, limit, every_s, wait_max_s
        self.last, self.unreadable_said = None, False
        self.paused_s = 0.0

    def ratio(self):
        """(highest parent-breaker use over the nodes as a fraction of its limit, node), or (None, why) unreadable."""
        s, r = self.api("GET", "/_nodes/stats/breaker?filter_path=nodes.*.name,nodes.*.breakers.parent", timeout=30)
        if s != 200 or not isinstance(r, dict):
            return None, "HTTP %s" % s
        best = (None, None)
        for nid, n in (r.get("nodes") or {}).items():
            p = (n.get("breakers") or {}).get("parent") or {}
            lim, est = p.get("limit_size_in_bytes"), p.get("estimated_size_in_bytes")
            if lim:
                x = float(est or 0) / float(lim)
                if best[0] is None or x > best[0]:
                    best = (x, n.get("name") or nid)
        return best if best[0] is not None else (None, "no parent breaker in the answer")

    def wait(self, stats=None):
        """Before a batch: wait while the parent breaker is above the limit (read at most every every_s seconds)."""
        if self.limit <= 0:
            return
        now = CLOCK()
        if self.last is not None and now - self.last < self.every_s:
            return
        self.last = now
        t0, delay = now, 2.0
        while True:
            try:
                x, node = self.ratio()
            except NOT_READY as e:
                not_ready(e, t0, delay, self.wait_max_s, stats)
                delay = min(delay * 2, 60)
                self.last = CLOCK()
                continue
            DOWN.answered(CLOCK())
            if x is None:
                if not self.unreadable_said:      # a user without cluster monitor rights: the load goes on, the retry below still holds
                    out("  breaker: cannot read _nodes/stats/breaker (%s): the load goes on, backing off only on refusals" % node)
                    self.unreadable_said = True
                return
            if x < self.limit:
                return
            if CLOCK() - t0 > self.wait_max_s:
                raise RuntimeError("the indexer's parent breaker stayed at %.1f %% of its limit on %s for %d s: the load stops "
                                   "here and resumes with the same command" % (100 * x, node, self.wait_max_s))
            out("  breaker: parent at %.1f %% of its limit on %s (above %.0f %%): pausing the load %.0f s so live events keep "
                "their headroom" % (100 * x, node, 100 * self.limit, delay))
            if stats is not None:
                stats["paused_s"] = stats.get("paused_s", 0) + delay
            SLEEP(delay)
            delay = min(delay * 2, 60)
            self.last = CLOCK()


class Down:
    """E4-deb N-F2a and N-F2b: one record, for the whole load, of since when the indexer has not answered. Every thread
    and every process of the load reads the same start, so the stop at --breaker-wait-max comes once that long has
    passed since the indexer stopped answering (before, each process and each file queued behind it timed its own wait:
    184 s for a 60 s setting, about 1.5 h at the default), and the summary reports the wall-clock time the indexer did
    not answer, not the sum of the processes' waits (132 s reported for an 18 s restart). Shared memory when the load
    runs in processes (created before the fork), plain values otherwise."""

    def __init__(self, shared=False):
        if shared:
            import multiprocessing
            self._start, self._total = multiprocessing.Value("d", -1.0), multiprocessing.Value("d", 0.0)
            self._lock = self._start.get_lock()
        else:
            self._start, self._total = _Box(-1.0), _Box(0.0)
            self._lock = threading.Lock()

    def since(self, now):
        """The start of the current outage (recorded now if none is running)."""
        with self._lock:
            if self._start.value < 0:
                self._start.value = now
            return self._start.value

    def answered(self, now):
        """A request was answered: an outage in progress ends and its wall-clock length is added once."""
        with self._lock:
            if self._start.value >= 0:
                self._total.value += max(0.0, now - self._start.value)
                self._start.value = -1.0

    def total(self):
        return self._total.value


class _Box:
    def __init__(self, v):
        self.value = v


DOWN = Down()


# A stopped indexer (TD01b U4a: systemctl stop during the load) refused every connection and the load waited the whole
# --breaker-wait-max (30 min) before it stopped. When the indexer is this host's and its service is stopped (not
# starting), the load stops after --stopped-after seconds of refused connections, in plain words. A restarting service
# (activating, or active and not listening yet) is still waited for. INDEXER_UNIT is set by main() when the URL is
# an address of this host; tests replace it.
STOPPED_AFTER_S = 60.0
INDEXER_UNIT = None


def local_unit_state(unit="wazuh-indexer"):
    """'stopped' when the unit is installed on this host and inactive or failed; None otherwise (starting, running,
    not installed, or no systemd)."""
    import subprocess
    try:
        p = subprocess.run(["systemctl", "show", "-p", "LoadState", "-p", "ActiveState", unit], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, universal_newlines=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None
    kv = dict(l.split("=", 1) for l in p.stdout.splitlines() if "=" in l)
    return "stopped" if kv.get("LoadState") == "loaded" and kv.get("ActiveState") in ("inactive", "failed") else None


def url_is_local(url):
    """True when the URL's host is an address of this host (a socket binds to it)."""
    host = urllib.parse.urlsplit(url).hostname
    if not host:
        return False
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return False
    for fam, _, _, _, sa in infos:
        try:
            with socket.socket(fam, socket.SOCK_STREAM) as s:
                s.bind((sa[0], 0))
                return True
        except OSError:
            continue
    return False


STOPPED_WORDS = ("the indexer on this host is stopped (the wazuh-indexer service is not running): the history load stops "
                 "here; nothing is lost. Run the same command: it starts the indexer and goes on where the load stopped")


def not_ready(e, t0, delay, wait_max_s, stats):
    """E3-deb N6: the indexer did not answer (restarting): pause, or stop resumable once wait_max_s has passed since the
    indexer stopped answering for the whole load (DOWN; t0 kept for the callers' own first failure). A stopped service
    of this host stops it after STOPPED_AFTER_S."""
    start = DOWN.since(CLOCK())
    if isinstance(e, ConnectionRefusedError) and INDEXER_UNIT and CLOCK() - start >= STOPPED_AFTER_S and INDEXER_UNIT() == "stopped":
        raise RuntimeError(STOPPED_WORDS)
    if CLOCK() - start > wait_max_s:
        raise RuntimeError("the indexer did not answer for %d s (%s: %s): the load stops here and resumes with the same "
                           "command" % (wait_max_s, type(e).__name__, e))
    out("  indexer not ready (%s: %s): it may be restarting; pausing the load %.0f s" % (type(e).__name__, e, delay))
    if stats is not None:
        stats["not_ready_s"] = stats.get("not_ready_s", 0) + delay
    SLEEP(delay)


def bulk(api, index, pairs, stats, rejected, breaker=None):
    path = "/%s/_bulk?pipeline=%s&filter_path=errors,items.*.status,items.*._index,items.*._id,items.*.error.type,items.*.error.reason" % (
        index, urllib.parse.quote(PIPELINE))
    delay = 1.0
    t_ok = CLOCK()
    wait_max = breaker.wait_max_s if breaker else 1800.0
    while pairs:
        if breaker:
            breaker.wait(stats)
        body = b"".join(x + y for x, y in pairs)
        try:
            s, r = api("POST", path, body, timeout=600)
        except NOT_READY as e:      # E3-deb N6: sent again once it answers; documents carry their ids (409 = already there)
            not_ready(e, t_ok, delay, wait_max, stats)
            delay = min(delay * 2, 60)
            continue
        DOWN.answered(CLOCK())
        if s in (429, 503) or (s != 200 and _refusal_type(r)):
            # the whole batch refused by a breaker or a full queue: back off and send it again
            if CLOCK() - t_ok > wait_max:
                raise RuntimeError("bulk to %s: refused for %d s (HTTP %s %s): the load stops here and resumes with the same command" % (
                    index, wait_max, s, json.dumps(r)[:300]))
            stats["refused_batches"] = stats.get("refused_batches", 0) + 1
            out("  breaker: bulk to %s refused (HTTP %s %s): backing off %.0f s" % (index, s, _refusal_type(r) or "", delay))
            SLEEP(delay)
            delay = min(delay * 2, 60)
            continue
        if s != 200:
            raise RuntimeError("bulk to %s: HTTP %s %s" % (index, s, json.dumps(r)[:600]))
        retry = []
        for pair, item in zip(pairs, r.get("items", [])):
            it = item.get("create") or item.get("index") or {}
            st = it.get("status", 500)
            if st in (200, 201):
                stats["created"] += 1
                if str(it.get("_index", "")).startswith(CLOUD_PREFIX):
                    stats["cloud"] += 1
            elif st == 409:
                stats["existing"] += 1
            elif st in (429, 503) or (it.get("error") or {}).get("type") in BACKOFF_TYPES:
                retry.append(pair)
            else:
                stats["rejected"] += 1
                err = it.get("error", {})
                with rejected["lock"]:
                    rejected["f"].write(json.dumps({"index": index, "id": it.get("_id"), "status": st, "type": err.get("type"),
                                                    "reason": str(err.get("reason"))[:400]}) + "\n")
                    rejected["f"].flush()
        if len(retry) < len(pairs):
            t_ok = CLOCK()
        elif CLOCK() - t_ok > wait_max:
            raise RuntimeError("bulk to %s: every document refused for %d s: the load stops here and resumes with the same command" % (index, wait_max))
        pairs = retry
        if retry:
            stats["retried"] += len(retry)
            SLEEP(delay)
            delay = min(delay * 2, 20)


def _docs_of_file(b, f):
    """(meta, source) pairs of one dump file: a metadata line ({"_id", "_routing"?}) then the document."""
    with gzip.open(os.path.join(b.path, f["file"]), "rb") as fh:
        while True:
            m = fh.readline()
            if not m:
                break
            s = fh.readline()
            if not s:
                raise RuntimeError("%s: odd number of lines (truncated)" % f["file"])
            yield json.loads(m), json.loads(s)


def _docs_of_index(api, index, page):
    """OF1 (decision 9): (meta, source) pairs of an index on the target indexer itself: the snapshot transport's
    restored 4.x daily copy, read with a scroll in _doc order, so it goes through the same Python shaping as a dump."""
    s, r = api("POST", "/%s/_search?scroll=10m" % urllib.parse.quote(index), {"size": page, "sort": ["_doc"]}, timeout=600)
    if s != 200:
        raise RuntimeError("read %s: HTTP %s %s" % (index, s, json.dumps(r)[:400]))
    sid = r.get("_scroll_id")
    try:
        while True:
            hits = (r.get("hits") or {}).get("hits") or []
            if not hits:
                break
            for h in hits:
                meta = {"_id": h["_id"]}
                if h.get("_routing") is not None:
                    meta["_routing"] = h["_routing"]
                yield meta, h["_source"]
            s, r = api("POST", "/_search/scroll", {"scroll": "10m", "scroll_id": sid}, timeout=600)
            if s != 200:
                raise RuntimeError("read %s (scroll): HTTP %s %s" % (index, s, json.dumps(r)[:400]))
            sid = r.get("_scroll_id") or sid
    finally:
        if sid:
            api("DELETE", "/_search/scroll", {"scroll_id": [sid]}, timeout=60)


def shape_and_send(a, b, src, docs, api, rejected):
    """Shape every (meta, source) of one 4.x source index in Python (the corrected field map) and bulk-create it into
    its month's targets. Shared by the dump-and-load transport (load_file) and the snapshot transport (load_index)."""
    brk = Breaker(api, getattr(a, "breaker_max", 0.85), wait_max_s=getattr(a, "breaker_wait_max", 1800))   # OF1 (decision 10)
    target = MAIN_PREFIX + b.month_of(src)
    stats = {"docs": 0, "created": 0, "existing": 0, "retried": 0, "rejected": 0, "cloud": 0}
    converter = LoaderMapper(a.cluster_name, a.agent_ids == "carried", load_registry(a))
    pairs, nbytes = [], 0
    for meta, source in docs:
        doc = converter.convert(source, src, meta["_id"])
        cloud = doc.get("wazuh", {}).get("integration", {}).get("category") == "cloud-services"
        act = {"_id": src + ":" + meta["_id"],
               "_index": (CLOUD_PREFIX if cloud else MAIN_PREFIX) + b.month_of(src)}
        if "_routing" in meta:
            act["routing"] = meta["_routing"]
        x = b'{"create":' + json.dumps(act).encode() + b"}\n"
        try:
            y = json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
        except UnicodeEncodeError:
            # a lone surrogate (a broken character dump.py kept as it was): written as \uXXXX, as dump.py writes it,
            # so one odd alert never stops the load
            y = json.dumps(doc, ensure_ascii=True, separators=(",", ":")).encode() + b"\n"
        pairs.append((x, y))
        nbytes += len(x) + len(y)
        stats["docs"] += 1
        if len(pairs) >= a.bulk_docs or nbytes >= a.bulk_bytes:
            bulk(api, target, pairs, stats, rejected, brk)
            pairs, nbytes = [], 0
    if pairs:
        bulk(api, target, pairs, stats, rejected, brk)
    return stats


def load_file(a, b, f, state, rejected):
    api = Api(a)
    stats = shape_and_send(a, b, f["index"], _docs_of_file(b, f), api, rejected)
    if stats["docs"] != f["docs"]:
        raise RuntimeError("%s: %d documents read, manifest says %d" % (f["file"], stats["docs"], f["docs"]))
    if not stats["rejected"]:
        state.done(f["file"], stats)
    return stats


def load_index(a, b, src, rejected):
    """OF1 (decision 9): one restored 4.x daily index through the Python shaping; the count must equal the manifest's."""
    api = Api(a)
    stats = shape_and_send(a, b, src, _docs_of_index(api, src, a.bulk_docs), api, rejected)
    want = b.man["indices"][src]["docs_expected"]
    if stats["docs"] != want:
        raise RuntimeError("%s: %d documents read from the restored copy, the 4.x source had %d" % (src, stats["docs"], want))
    return src, stats


class _NoState:
    def done(self, name, stats):
        pass


def load_file_proc(a, b, f):
    """H5: load_file in a worker process (fork). The parent records the state and the rejected documents."""
    import io
    buf = io.StringIO()
    stats = load_file(a, b, f, _NoState(), {"lock": threading.Lock(), "f": buf})
    return stats, f["file"], buf.getvalue()


def load_index_proc(a, b, src):
    """PERF1: load_index in a worker process (fork), for the snapshot transport's --procs; the parent writes the rejected
    documents. The shaping is the same function in both modes, so the documents are the same."""
    import io
    buf = io.StringIO()
    src_, stats = load_index(a, b, src, {"lock": threading.Lock(), "f": buf})
    return src_, stats, buf.getvalue()


def report_sources(b, a):
    """H1: what the user must know before loading: indices created before OpenSearch 2.0 (copied: the dump reads them
    through search and the load re-creates them on 5.0) and months the retention deletes as soon as ISM runs."""
    by = {}
    for n, e in sorted(b.man["indices"].items()):
        if n in b.skipped:
            continue
        v = int(e.get("version_created", 0))
        major = v // 1000000 if v < 100000000 else (v ^ 0x08000000) // 1000000   # OpenSearch ids carry bit 27
        by.setdefault(major, []).append(n)
    for major, names in sorted(by.items()):
        out("source indices created by OpenSearch %s.x: %d%s" % (major, len(names), (" (" + ", ".join(names[:5]) + ")") if major < 2 else ""))
    if any(m < 2 for m in by):
        out("  NOTE indices created before OpenSearch 2.0 are copied by value: 5.0 cannot open or restore them, the dump reads them through search")
    # the months past the retention are decided by classify_months and reported by cmd_plan.


def cmd_plan(api, a, b, write_journal=False):
    """H5: the plan decides per month (journal) and verifies only the files it will load."""
    j = Journal(os.path.join(state_dir(a, b), "journal.json"))
    if j.d.get("bundle_data_removed"):
        out("bundle %s: its alert files were removed on %s after a passing proof; nothing can be loaded from it" % (
            b.man["bundle_id"], j.d["bundle_data_removed"]["at"]))
        return None, j, [], [], []
    now = time.time() * 1000
    if not write_journal:      # plan alone writes nothing, not even the journal
        j.save = lambda: None
    load, expired, loaded = classify_months(api, a, b, j, now)
    if getattr(a, "checks_only", False):
        # the import's early check, before the agents and settings are loaded: the shard and disk checks of the months
        # this run would load, without reading the files (the load verifies them, as always)
        precheck(api, b, a, load)
        out("checks: ok, nothing written")
        return None, j, load, expired, loaded
    srcs = {s for k in load for s in b.months[k]["srcs"]}
    n, bad = b.verify(a.allow_incomplete, only=srcs)
    out("bundle %s: %d files verified, %d problem(s); %d 4.x indices, %d documents in the bundle, %d month(s)" % (
        b.man["bundle_id"], n, len(bad), sum(len(x["srcs"]) for x in b.months.values()), b.total(), len(b.months)))
    for x in bad[:20]:
        out("  " + x)
    if bad:
        raise SystemExit(2)
    cluster = precheck(api, b, a, load)
    out("wazuh.cluster.name for the history: %s" % cluster)
    report_sources(b, a)
    ret = retention_ms(a.retention)
    if expired:
        # E14 (gap 6): one line migrate.sh reads and says on screen in its own words (its option --alerts-retention)
        out("NOT LOADED (retention %s): %d alert(s) of %s, older than the retention" % (
            a.retention, sum(b.months[k]["docs"] for k in expired), ", ".join(expired)))
    soon = [k for k in load if ret is not None and b.months[k]["cd"] + ret < now + 86400000]
    if soon:
        out("retention %s: %s expire(s) within a day: loaded, then deleted by the retention at its first runs after that" % (
            a.retention, ", ".join("%s on %s" % (k, iso(b.months[k]["cd"] + ret)) for k in soon)))
    if load and ret is None:
        out("retention none: every month is loaded and kept, no age deletes it (Wazuh 4.x deleted none)")
    elif load:
        out("retention %s: the oldest month to load goes on %s" % (a.retention, iso(min(b.months[k]["cd"] for k in load) + ret)))
    if loaded:
        out("already loaded by an earlier run (never reloaded): %s" % ", ".join(loaded))
    out("to load: %s (%d documents)" % (", ".join(load) or "nothing", sum(b.months[k]["docs"] for k in load)))
    out("plan: ok, nothing written" if not write_journal else "plan: ok")
    return cluster, j, load, expired, loaded


def load_registry(a):
    """H1: {agent id: {"name": ..., "groups": [...]}} from --agent-registry; only used when the ids were carried."""
    if not a.agent_registry:
        return None
    if a.agent_ids != "carried":
        out("group stamp skipped: the agent registry was not imported, so 4.x ids and groups mean nothing on 5.0")
        return None
    return json.load(open(a.agent_registry))["agents"]


def cmd_apply(api, a, b):
    T0 = time.time()
    ATTACHED_NOW.clear(); FOREIGN.clear(); DONE_NOW.clear(); LATER.clear(); UNCHECKED.clear()
    sdir = state_dir(a, b)
    os.makedirs(sdir, mode=0o700, exist_ok=True)
    cluster, j, load, expired, loaded = cmd_plan(api, a, b, write_journal=True)
    if cluster is None:     # the bundle's alerts were removed after the proof: only the proof can run
        return cmd_prove(api, a, b)
    a.cluster_name = cluster
    state = State(os.path.join(sdir, "state.json"))
    ret = retention_ms(a.retention)
    registry = load_registry(a)
    body, n, copy = build_template(api, b, a.priority, a.agent_ids == "carried", registry)
    must(api("PUT", "/_index_template/%s" % TEMPLATE, body), "PUT template")
    out("template %s: priority %d, %d 5.0 fields + legacy.* (4.x mapping from the bundle); wazuh.agent.id %s" % (
        TEMPLATE, a.priority, n, "filled (the agent registry was imported)" if a.agent_ids == "carried" else "NOT filled (registry not imported)"))
    must(api("PUT", "/_ingest/pipeline/%s" % PIPELINE, pipeline_body(cluster, copy, registry)), "PUT pipeline")
    if registry:
        out("group stamp: %d registry agent(s) with groups, matched on id and name: %s" % (
            sum(1 for e in registry.values() if e["groups"]), {k: e for k, e in sorted(registry.items()) if e["groups"]}))
    s, o = api("GET", "/_plugins/_ism/policies/%s" % POLICY)
    if s not in (200, 404):   # strict (a refused read became a 409 on the PUT)
        raise SystemExit("ERROR read the retention policy: HTTP %s %s" % (s, json.dumps(o)[:600]))
    q = "?if_seq_no=%s&if_primary_term=%s" % (o["_seq_no"], o["_primary_term"]) if s == 200 else ""
    pol = policy_body(a)
    if not keeps_all(a.retention):
        pol["policy"]["description"] = "migrated 4.x alerts are deleted %s after the newest day they hold." % a.retention
    before = policy_age(o) if s == 200 else None
    # E20-aio-same: the same retention is not written again (a new version made every month ISM had not started yet
    # look changed, and the screen said they get it within a few minutes)
    a.policy_kept = s == 200 and same_policy(o, pol)
    if a.policy_kept:
        a.policy_seq, a.policy_term = o.get("_seq_no"), o.get("_primary_term")
    else:
        put = must(api("PUT", "/_plugins/_ism/policies/%s%s" % (POLICY, q), pol), "PUT policy")
        a.policy_seq = put.get("_seq_no") if isinstance(put, dict) else None
        a.policy_term = put.get("_primary_term") if isinstance(put, dict) else None
    a.settled = a.policy_kept and settled(a)
    out("pipeline %s, retention policy %s (%s from the data date, no ism_template)%s" % (
        PIPELINE, POLICY, a.retention, "; unchanged, not written again" if a.policy_kept else
        "; it was %s: every old-alerts index moves to %s" % (before, a.retention) if before and before != a.retention else ""))
    present = target_present(api)
    for month in expired:     # partial targets of a month that expired before its load completed: never kept
        for dst in (MAIN_PREFIX + month, CLOUD_PREFIX + month):
            if dst in present:
                api("POST", "/_plugins/_ism/remove/%s" % dst)
                s, _ = api("DELETE", "/%s" % dst)
                out("  %s: deleted the partial %s (%s documents): the month is past the retention, its load never completed (HTTP %s)" % (
                    month, dst, present[dst], s))
    for month in load:        # only months to load are created or reopened; loaded and expired ones are never touched
        x = b.months[month]
        j.month(month).update({"status": "loading", "expires_ms": expiry(x["cd"], ret), "retention": a.retention, "docs": x["docs"]})
        for dst in (MAIN_PREFIX + month, CLOUD_PREFIX + month):
            if dst not in present:
                must(api("PUT", "/%s" % dst, {"settings": {"index.creation_date": x["cd"], "index.refresh_interval": "-1",
                                                           "index.plugins.index_state_management.auto_manage": False}}), "create %s" % dst)
            else:   # left by an interrupted run: open it for the rerun
                must(api("PUT", "/%s/_settings" % dst, {"index.blocks.write": False, "index.refresh_interval": "-1"}), "reopen %s" % dst)   # strict
    j.save()
    todo, skip = [], 0
    srcs = {s for k in load for s in b.months[k]["srcs"]}
    complete = set()
    if getattr(a, "add", False) and present:
        # B1: a 4.x daily index whose documents an earlier import already loaded (all of them) is not sent again
        s_, o_ = api("POST", "/%s/_search?ignore_unavailable=true&allow_no_indices=true" % ALL,
                     {"size": 0, "aggs": {"i": {"terms": {"field": "legacy.index", "size": 20000}}}})
        if s_ != 200:   # strict
            raise SystemExit("ERROR counting the history per 4.x index: HTTP %s %s" % (s_, json.dumps(o_)[:300]))
        have_ = {x["key"]: x["doc_count"] for x in o_.get("aggregations", {}).get("i", {}).get("buckets", [])}
        complete = {n_ for n_ in srcs if have_.get(n_, -1) == b.man["indices"][n_]["docs_expected"]}
        out("add: %d of %d 4.x daily index(es) of this file are already loaded whole by an earlier import: not sent again" % (
            len(complete), len(srcs)))
    for n_, ent in sorted(b.man["indices"].items()):
        if n_ in b.skipped or n_ not in srcs:
            continue
        if n_ in complete:
            skip += len(ent["files"])
            continue
        for f in ent["files"]:
            if f["file"] in state.d["files"]:
                skip += 1
            else:
                todo.append(f)
    todo.sort(key=lambda f: -f["docs"])
    out("%d file(s) to load, %d already recorded as loaded; months not loaded: %d expired, %d loaded earlier" % (
        len(todo), skip, len(expired), len(loaded)))
    tot = {"docs": 0, "created": 0, "existing": 0, "retried": 0, "rejected": 0, "cloud": 0, "paused_s": 0, "refused_batches": 0, "not_ready_s": 0}
    if a.breaker_max > 0:
        out("breaker guard: the load pauses while any node's parent breaker is above %.0f %% of its limit" % (100 * a.breaker_max))
    rejected = {"lock": threading.Lock(), "f": open(os.path.join(sdir, "rejected.ndjson"), "a")}
    t1 = time.time()
    nd = 0
    global DOWN
    DOWN = Down(shared=bool(a.procs))   # E4-deb N-F2a: one outage record for every process and thread of this load
    if a.procs:   # shaping in processes
        import multiprocessing
        ex = concurrent.futures.ProcessPoolExecutor(a.procs, mp_context=multiprocessing.get_context("fork"), initializer=_die_with_parent)
        futs = [ex.submit(load_file_proc, a, b, f) for f in todo]
    else:
        ex = concurrent.futures.ThreadPoolExecutor(a.workers)
        futs = [ex.submit(load_file, a, b, f, state, rejected) for f in todo]
    global EXEC
    EXEC = ex
    with ex:
        try:
            for fu in concurrent.futures.as_completed(futs):
                s_ = fu.result()
                if a.procs:
                    s_, f_, rej_ = s_
                    if rej_:
                        rejected["f"].write(rej_)
                        rejected["f"].flush()
                    if not s_["rejected"]:
                        state.done(f_, s_)
                for k in tot:
                    tot[k] += s_.get(k, 0)
                nd += 1
                # one line per file loaded: the quiet console turns them into "Loading your old alerts: N %"
                out("history: loaded %d of %d file(s)" % (nd, len(todo)))
        except Exception:
            for fu in futs:
                fu.cancel()
            try:   # E4-deb N-F2a: the files already queued to the processes are not started (Python 3.9+)
                ex.shutdown(wait=True, cancel_futures=True)
            except TypeError:
                pass
            raise
    el = time.time() - t1
    out("loaded %d docs (%d created, %d already there, %d retried after 429, %d rejected; %d went to the cloud family) in %.1fs = %.0f docs/s" % (
        tot["docs"], tot["created"], tot["existing"], tot["retried"], tot["rejected"], tot["cloud"], el, tot["docs"] / el if el else 0))
    if tot["paused_s"] or tot["refused_batches"]:
        out("breaker guard: paused %.0f s in all for the parent breaker; %d batch(es) refused and sent again" % (tot["paused_s"], tot["refused_batches"]))
    if tot["not_ready_s"] or DOWN.total():
        # E4-deb N-F2b: wall-clock time without an answer (the processes' own waits overlap and were summed before)
        out("the indexer did not answer for %.0f s (wall clock) during the load (a restart): the load waited and went on" % DOWN.total())
    if tot["rejected"]:
        raise SystemExit("ERROR: %d document(s) were rejected by the indexer; see %s. The history stays off." % (
            tot["rejected"], os.path.join(sdir, "rejected.ndjson")))
    must(api("POST", "/%s/_refresh?allow_no_indices=true&ignore_unavailable=true" % ALL), "refresh the history indices")   # strict
    for month in load:
        x = b.months[month]
        main, cloud = MAIN_PREFIX + month, CLOUD_PREFIX + month
        mine_ = {"terms": {"legacy.index": x["srcs"]}} if getattr(a, "add", False) else None
        have = count(api, "%s,%s" % (main, cloud), mine_)
        out("  %s: %d of %d" % (month, have, x["docs"]))
        if have != x["docs"]:
            raise SystemExit("ERROR %s: %d of the %d old alerts of this month are in Wazuh 5.0.0. Run the same command again: what "
                             "is loaded is not loaded twice." % (month, have, x["docs"]))
        targets = {}
        present = target_present(api)   # strict listing; a refused HEAD used to skip the index silently
        for dst in (main, cloud):
            if dst not in present:
                continue
            if count(api, dst) == 0:
                must(api("DELETE", "/%s" % dst), "delete the empty %s" % dst)
                continue
            targets[dst] = per_source_counts(api, dst)
            if getattr(a, "add", False):   # B1: an earlier import's other 4.x indices in the same month are not this file's
                targets[dst] = {k_: v_ for k_, v_ in targets[dst].items() if k_ in x["srcs"]}
                if not targets[dst]:
                    del targets[dst]
                    finish_target(api, a, dst)
                    continue
        if sum(n for per in targets.values() for n in per.values()) != x["docs"]:
            raise SystemExit("ERROR %s: the per-index counts of %s do not add up to %d" % (month, sorted(targets), x["docs"]))
        # recorded BEFORE the policy goes on, so a kill between the two cannot leave a month the retention may
        # delete while the journal still says "loading" (a rerun would then re-create it)
        j.month(month).update({"status": "loaded", "loaded": iso(time.time() * 1000), "targets": targets})
        j.save()
        for dst in targets:
            finish_target(api, a, dst)
    retention_everywhere(api, a, b, j, loaded, ret)
    record_settled(a)
    out("apply finished in %.1fs (%.0f docs/s end to end); not loaded: %s" % (
        time.time() - T0, sum(b.months[k]["docs"] for k in load) / max(time.time() - T0, 0.001),
        ", ".join("%s (expired before the load)" % k for k in expired) or "nothing"))
    return 0


def retention_everywhere(api, a, b, j, loaded, ret):
    """The end of apply: the loaded months of earlier runs keep their retention on (a kill may have come between journal
    and policy), and every old-alerts index follows the retention of this run."""
    present = target_present(api)
    done_ = set()
    for month in loaded:
        j.month(month)["expires_ms"] = expiry(b.months[month]["cd"], ret)      # E16: the retention of this run, for every month
        j.month(month)["retention"] = a.retention
        for dst in j.month(month).get("targets", {}):
            if dst in present:
                finish_target(api, a, dst, merge=False)
                done_.add(dst)
    j.save()
    # E16-aio-same: every old-alerts index on this indexer follows the retention this run sets, also those an earlier
    # file loaded (each index otherwise keeps the policy version it got at its first load: a later --alerts-retention
    # changed the screen's words, not what the older months do)
    for dst in sorted(set(present) - done_):
        policy_on(api, a, dst)
    oldest(api, a)


def finish_target(api, a, dst, merge=True):
    """Write block, retention policy (H1's end of apply, as one function)."""
    if merge:
        must(api("PUT", "/%s/_settings" % dst, {"index.refresh_interval": "5s"}), "refresh interval of %s" % dst)   # strict
        if a.forcemerge:
            must(api("POST", "/%s/_forcemerge?max_num_segments=1" % dst, timeout=3600), "force merge %s" % dst)
    must(api("PUT", "/%s/_settings" % dst, {"index.blocks.write": True}), "write block %s" % dst)
    s, ex_ = api("GET", "/_plugins/_ism/explain/%s" % dst)
    if s != 200:   # strict
        raise SystemExit("ERROR explain the retention of %s: HTTP %s %s" % (dst, s, json.dumps(ex_)[:600]))
    on_policy(api, a, dst, ex_)


def policy_age(o):
    """The delete age (min_index_age) of a policy as GET _plugins/_ism/policies/<id> returns it; None when unknown."""
    try:
        for st in o["policy"]["states"]:
            for t in st.get("transitions") or []:
                v = (t.get("conditions") or {}).get("min_index_age")
                if v:
                    return v
    except (KeyError, TypeError):
        pass
    return None


def policy_on(api, a, dst):
    s, ex_ = api("GET", "/_plugins/_ism/explain/%s" % dst)
    if s != 200:   # strict
        raise SystemExit("ERROR explain the retention of %s: HTTP %s %s" % (dst, s, json.dumps(ex_)[:600]))
    on_policy(api, a, dst, ex_)


# E17: ISM shows a policy attached a moment ago only after a delay, and refuses to attach one to an index that has one.
# Attaching is therefore made safe to repeat: an index this run attached is not attached again, and a refusal "already has
# a policy" means the index has one: whose it is, is read again until ISM shows it.
ISM_POLL_S = 1.0          # between two reads while ISM catches up
ISM_SHOW_TRIES = 20       # reads before going on without seeing it
ATTACHED_NOW = set()      # indices this run attached (their explain may still show none)


def ism_pid(e):
    return (e or {}).get("index.plugins.index_state_management.policy_id") or (e or {}).get("policy_id")


def _failed(s, r):
    """The ISM answer's failure reasons, or None when the call worked."""
    if s not in (200, 201) or not isinstance(r, dict):
        return ["HTTP %s" % s]
    if not r.get("failures"):
        return None
    return [str(x.get("reason") or x) for x in r.get("failed_indices") or [{}]]


def _detail(what, s, r):
    """The indexer's own answer, for the log only (the screen shows ERROR lines; no raw JSON there)."""
    out("  indexer answer (%s): HTTP %s %s" % (what, s, json.dumps(r)[:600]))


def _shown_policy(api, dst):
    """The policy ISM shows for dst, read again while it catches up; None when it never shows one."""
    for i in range(ISM_SHOW_TRIES):
        s, ex_ = api("GET", "/_plugins/_ism/explain/%s" % dst)
        e = (ex_ or {}).get(dst) if s == 200 and isinstance(ex_, dict) else None
        if ism_pid(e):
            return e
        if i + 1 < ISM_SHOW_TRIES:
            time.sleep(ISM_POLL_S)
    return None


FOREIGN = {}              # index -> the other policy it follows (said once at the end)


def foreign(a, dst, pid):
    FOREIGN[dst] = pid
    out("FOREIGN %s %s" % (dst, pid))     # migrate.sh says it in one plain line
    out("  %s follows a retention rule set on Wazuh 5.0.0 by someone else (%s): left as it is" % (dst, pid))
    return "foreign"


def held_age(api, dst):
    """E18: the delete age of the policy ISM runs on dst (explain show_policy), None when it does not show one. A policy
    written again with the same retention gets a new version number: the age says whether moving the index changes
    anything."""
    s, ex_ = api("GET", "/_plugins/_ism/explain/%s?show_policy=true" % dst)
    e = (ex_ or {}).get(dst) if s == 200 and isinstance(ex_, dict) else None
    pol = (e or {}).get("policy")
    return policy_age({"policy": pol}) if isinstance(pol, dict) else None


DONE_NOW = {}             # index -> what this run did with its retention (each index is handled once per run)
LATER = set()             # indices ISM moves to this run's retention at its next check (within a few minutes)
UNCHECKED = set()         # indices whose retention could not be checked by this run


def same_policy(o, pol):
    """E20-aio-same: the policy on the indexer deletes at the age this run sets, with the same states (ISM adds its own
    fields when it returns a policy, so the bodies are not compared whole)."""
    have, want = (o or {}).get("policy") or {}, pol["policy"]
    return (policy_age(o) == policy_age(pol) and have.get("default_state") == want["default_state"]
            and [x.get("name") for x in have.get("states") or []] == [x["name"] for x in want["states"]])


def settled(a):
    """E20-aio-same: an earlier run handled every old-alerts index at the version the indexer holds now (the record it
    wrote then names that version), so an index ISM has not started yet starts on this same retention: nothing to move.
    No record, another version (a run stopped before its moves, someone edited the policy) or a month an earlier run
    could not check: every month not started yet is moved, as before."""
    p = getattr(a, "retention_record", None)
    try:
        r = json.load(open(p)) if p else None
    except (OSError, ValueError):
        return False
    return isinstance(r, dict) and r.get("retention") == a.retention and r.get("seq") == a.policy_seq \
        and r.get("term") == a.policy_term and a.policy_seq is not None


def record_settled(a):
    """The record settled() reads: written once every index was handled at this version; removed when one could not be."""
    p = getattr(a, "retention_record", None)
    if not p:
        return
    if UNCHECKED or a.policy_seq is None:
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass
        return
    write_json(p, {"retention": a.retention, "seq": a.policy_seq, "term": a.policy_term})


def change_to_ours(api, a, dst, have=None):
    """The index on this run's retention with change_policy. ISM applies it at its next check of the index (about every 5
    minutes), also on an index it has not started yet: it then starts on the policy as it is at that moment. When ISM
    refuses it on an index it has not started, the tool's policy is taken off and attached again at this run's version."""
    s, r = api("POST", "/_plugins/_ism/change_policy/%s" % dst, {"policy_id": POLICY, "state": "keep"})
    if _failed(s, r) is None:
        LATER.add(dst)
        out("LATER %s" % dst)       # migrate.sh says how many months get it within a few minutes
        if have is None:        # E19-aio-same A6: "moved from ... version (not started yet) to 123" read oddly
            out("  %s: moved to the retention policy version %s (%s); the indexer had not started it yet and applies it at "
                "its next check" % (dst, getattr(a, "policy_seq", None), a.retention))
        else:
            out("  %s: moved from the retention policy version %s to %s (%s); the indexer applies it at its next check" % (
                dst, have, getattr(a, "policy_seq", None), a.retention))
        return "changed"
    _detail("move %s to the retention set now" % dst, s, r)
    if have is None:
        s2, r2 = api("POST", "/_plugins/_ism/remove/%s" % dst)
        if _failed(s2, r2) is None:
            for i in range(ISM_SHOW_TRIES):
                s3, r3 = api("POST", "/_plugins/_ism/add/%s" % dst, {"policy_id": POLICY})
                why = _failed(s3, r3)
                if why is None:
                    ATTACHED_NOW.add(dst)
                    out("  %s: its retention attached again at version %s (%s)" % (dst, getattr(a, "policy_seq", None), a.retention))
                    return "attached"
                if not any("already has a policy" in w for w in why) or i + 1 == ISM_SHOW_TRIES:
                    _detail("attach the retention policy to %s again" % dst, s3, r3)
                    break
                time.sleep(ISM_POLL_S)
    UNCHECKED.add(dst)
    out("UNCHECKED %s" % dst)
    out("  %s: its retention could not be checked now; the next import checks it again" % dst)
    return "unchecked"


def on_policy(api, a, dst, ex_):
    """The index on the retention policy, at the version this run wrote (E16-aio-same: ISM keeps the version an index
    was attached with until it is moved with change_policy; an index the policy deletes now is left to it). E17: safe to
    repeat; an index under someone else's policy is named and left as it is. E18-aio-same: an index of the tool's policy
    that ISM has not started yet (no version shown) starts on the version it was attached with, not on this run's: it is
    moved too. Each index is handled once per run (a move shows in ISM only after its next check)."""
    if dst not in DONE_NOW:
        DONE_NOW[dst] = _on_policy(api, a, dst, ex_)
    return DONE_NOW[dst]


def _on_policy(api, a, dst, ex_):
    e = ex_.get(dst) or {}
    cur = ism_pid(e)
    if cur is None and dst in ATTACHED_NOW:
        return "attached"          # attached by this run a moment ago: ISM does not show it yet
    if cur and cur != POLICY:
        return foreign(a, dst, cur)
    if cur is None:
        s, r = api("POST", "/_plugins/_ism/add/%s" % dst, {"policy_id": POLICY})
        why = _failed(s, r)
        if why is None:
            ATTACHED_NOW.add(dst)
            return "attached"
        if not any("already has a policy" in w for w in why):
            _detail("attach the retention policy to %s" % dst, s, r)
            raise SystemExit("ERROR the retention could not be set on %s (%s). Run the same command again: what is loaded "
                             "is not loaded twice." % (dst, "the indexer refused it" if s in (200, 201) else "HTTP %s" % s))
        # it has a policy that ISM did not show yet (attached a moment ago, by this tool or by someone)
        e = _shown_policy(api, dst) or {}
        cur = ism_pid(e)
        if cur and cur != POLICY:
            return foreign(a, dst, cur)
        if cur is None:
            return change_to_ours(api, a, dst)        # ours, at a version not known: make sure it is this run's
    have = e.get("policy_seq_no")
    if have is None:
        # attached by an earlier run and not started yet: ISM starts it on the version it was attached with
        if dst in ATTACHED_NOW:
            return "attached"
        if getattr(a, "settled", False):    # E20-aio-same: that version is this run's (the same retention, not rewritten)
            out("  %s: not started by the indexer yet; it starts on this same retention (%s)" % (dst, a.retention))
            return "current"
        return change_to_ours(api, a, dst)
    seq = getattr(a, "policy_seq", None)
    if (e.get("state") or {}).get("name") == "delete" or (seq is not None and int(have) == int(seq)):
        return "current"
    age = held_age(api, dst)
    if age == (None if keeps_all(a.retention) else a.retention) or (age is None and seq is None):
        return "current"           # the same retention at another version (or nothing to compare with)
    return change_to_ours(api, a, dst, have)


def oldest(api, a):
    """E16: one line migrate.sh says on screen: the old-alerts month the retention deletes first, and when."""
    s, o = api("GET", "/%s/_settings/index.creation_date?expand_wildcards=all" % ALL)
    if s != 200 or not isinstance(o, dict) or not o:
        return
    cds = {}
    for k, v in o.items():
        try:
            cds[k] = int(((v.get("settings") or {}).get("index") or {}).get("creation_date"))
        except (TypeError, ValueError, AttributeError):
            continue
    if not cds or keeps_all(a.retention):     # no age deletes a month: none goes first
        return
    k = min(cds, key=lambda x: (cds[x], x))
    month = k.rsplit("-", 1)[-1]
    out("OLDEST %s %s" % (time.strftime("%Y-%m-%d", time.gmtime((cds[k] + retention_ms(a.retention)) / 1000.0)), month))


def cmd_prove(api, a, b):
    fails = 0

    def check(ok, good, bad):
        nonlocal fails
        out(("  ok   " + good) if ok else ("  FAIL " + bad))
        fails += 0 if ok else 1
    must(api("POST", "/%s/_refresh?allow_no_indices=true&ignore_unavailable=true" % ALL), "refresh the history indices")   # strict
    # what should be there now, from the journal: months expired before the load are not expected; a target index
    # of a loaded month past its retention date may be gone (the retention deleted it), never partial.
    j = Journal(os.path.join(state_dir(a, b), "journal.json"))
    for attempt in (1, 2):    # the retention may delete an index while the proof runs: then count again once
        before = target_present(api)
        _, expired, loaded_ = classify_months(api, a, b, j, time.time() * 1000, quiet=(attempt == 2))
        want, gone_docs, gone = {}, 0, []
        for k, x in sorted(b.months.items()):
            e = j.month(k)
            if k in expired:
                continue
            if e.get("status") != "loaded":         # not loaded by this tool's journal: the whole month is expected
                for s_ in x["srcs"]:
                    if b.man["indices"][s_]["docs_expected"]:
                        want[s_] = b.man["indices"][s_]["docs_expected"]
                continue
            if sum(n_ for per in e.get("targets", {}).values() for n_ in per.values()) != x["docs"]:
                check(False, "", "journal: month %s is recorded as loaded but its targets do not add up to %d" % (k, x["docs"]))
            for t, per in e.get("targets", {}).items():
                if t in e.get("deleted_by_retention", {}):
                    gone.append(t)
                    gone_docs += sum(per.values())
                    continue
                for s_, n_ in per.items():
                    want[s_] = want.get(s_, 0) + n_
        mine = {"terms": {"legacy.index": sorted(want)}}
        tot = count(api, ALL, mine) if want else 0
        s, o = api("POST", "/%s/_search?ignore_unavailable=true&allow_no_indices=true" % ALL,
                   {"size": 0, "query": mine, "aggs": {"i": {"terms": {"field": "legacy.index", "size": 20000}}}})
        got = {x["key"]: x["doc_count"] for x in o.get("aggregations", {}).get("i", {}).get("buckets", [])} if s == 200 else {}
        if target_present(api).keys() == before.keys():
            break
        out("  (a history index was deleted while counting: counting again)")
    exp_total = sum(want.values())
    for n in b.skipped:        # never counted as loaded: said here as at the load
        out("  info not loaded: %s (%d documents): %s" % (n, b.man["indices"][n].get("docs_expected", 0), b.why.get(n, "not an alert index")))
    if expired:
        out("  info not expected: %s, expired before the load (%d documents, retention %s)" % (
            ", ".join(expired), sum(b.months[k]["docs"] for k in expired), a.retention))
    if gone:
        out("  info deleted by the retention since the load, as planned: %s (%d documents)" % (", ".join(sorted(gone)), gone_docs))
    check(tot == exp_total, "documents: %d = expected %d (bundle %d)" % (tot, exp_total, b.total()),
          "%d of the %d old alerts expected are in Wazuh 5.0.0 (the file holds %d)" % (tot, exp_total, b.total()))
    diff = sorted(k for k in set(got) | set(want) if got.get(k) != want.get(k))
    check(not diff, "per 4.x index: all %d expected source indices have their exact count" % len(want),
          "per 4.x index: %d differ, e.g. %s" % (len(diff), [(k, want.get(k), got.get(k)) for k in diff[:4]]))
    a._expected = (exp_total, sorted(want))
    for q, name in (({"term": {"tags": "v4-legacy"}}, "tags:v4-legacy"), ({"exists": {"field": "legacy.id"}}, "legacy.id"),
                    ({"exists": {"field": "wazuh.cluster.name"}}, "wazuh.cluster.name"),
                    ({"exists": {"field": "wazuh.integration.name"}}, "wazuh.integration.name"),
                    ({"exists": {"field": "@timestamp"}}, "@timestamp")):
        n = count(api, ALL, {"bool": {"filter": [q, mine]}})
        check(n == tot, "%s on all %d" % (name, n), "%s on %d of %d" % (name, n, tot))
    # the two additions, reported (not every alert has a full_log or a registry agent)
    out("  info message (from full_log) on %d; wazuh.agent.groups on %d" % (
        count(api, ALL, {"bool": {"filter": [{"exists": {"field": "message"}}, mine]}}),
        count(api, ALL, {"bool": {"filter": [{"exists": {"field": "wazuh.agent.groups"}}, mine]}})))
    st = must(api("GET", "/%s/_settings/index.blocks.*?flat_settings=true&allow_no_indices=true" % ALL), "settings")
    check(all(v["settings"].get("index.blocks.write") == "true" for v in st.values()), "index.blocks.write on all %d indices" % len(st),
          "an index is not write-blocked")
    pol = {}
    for _ in range(int(90 / ISM_POLL_S) if target_present(api) else 0):   # _ism/add is asynchronous; no index, nothing to explain
        s, ex_ = api("GET", "/_plugins/_ism/explain/%s" % ALL)
        if s != 200:   # strict; an empty (refused) answer passed the check
            raise SystemExit("ERROR explain the retention of the history: HTTP %s %s" % (s, json.dumps(ex_)[:600]))
        pol = {k: ism_pid(v) for k, v in ex_.items() if isinstance(v, dict)}
        if all(pol.values()):     # no index left (all expired) is fine too
            break
        time.sleep(ISM_POLL_S)
    # E17: an index someone put under another retention rule on Wazuh 5.0.0 is left as it is (apply said so)
    other = sorted(k for k, p in pol.items() if p and p != POLICY)
    if other:
        out("  info under a retention rule someone set on Wazuh 5.0.0, left as it is: %s" % ", ".join(other))
    check(all(pol.values()), "retention: all %d indices on %s%s" % (len(pol), POLICY, " or their own rule" if other else ""),
          "ISM policies: %s" % pol)
    rej = os.path.join(state_dir(a, b), "rejected.ndjson")
    nrej = sum(1 for _ in open(rej)) if os.path.exists(rej) else 0
    check(nrej == 0, "no document was rejected at load", "%d rejected document(s) recorded in %s" % (nrej, rej))
    out("PROOF: " + ("OK" if not fails else "%d check(s) failed" % fails))
    if not fails and os.path.isdir(state_dir(a, b)):
        j.d["proven"] = iso(time.time() * 1000)
        j.save()
    return 1 if fails else 0


def role_matches(patterns, name):
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


def cmd_audit_roles(api, a, b):
    """Rule 9 of the design: before the switch, list the roles that would lose or gain."""
    roles = must(api("GET", "/_plugins/_security/api/roles"), "read roles")
    streams = ["wazuh-findings-v5-" + c for c in ("access-management", "applications", "cloud-services", "network-activity",
                                                   "other", "security", "system-activity", "unclassified")]
    res = {"lose_modules": [], "gain_history": [], "fls_leak": [], "dls": []}
    for name, r in sorted(roles.items()):
        for ip in r.get("index_permissions", []):
            pats = ip.get("index_patterns", [])
            reads = any(x in ("read", "search", "*", "indices_all", "crud", "indices:data/read/*", "indices:data/read/search*")
                        or x.startswith("indices:data/read") for x in ip.get("allowed_actions", []))
            if not reads:
                continue
            hit = [s for s in streams if role_matches(pats, s)]
            if not hit:
                continue
            covers = role_matches(pats, ALIAS_MAIN) and role_matches(pats, ALIAS_CLOUD)
            (res["gain_history"] if covers else res["lose_modules"]).append(name)
            if ip.get("fls"):
                res["fls_leak"].append({"role": name, "fls": ip["fls"]})
            if ip.get("dls"):
                res["dls"].append({"role": name, "dls": ip["dls"]})
    for k in ("lose_modules", "gain_history"):
        res[k] = sorted(set(res[k]))
    out("roles that read findings by a pattern that also covers the history aliases (they will read the 4.x alerts): %s" % res["gain_history"])
    out("roles that name finding streams exactly (403 on every module once the aliases are on): %s" % res["lose_modules"])
    out("roles with field-level security on findings (legacy.alert.* repeats the values under 4.x names): %s" % res["fls_leak"])
    out("roles with document-level security on findings (applies to the history as written): %s" % res["dls"])
    if a.json_out:
        write_json(a.json_out, res)
    if res["lose_modules"] and not a.accept_role_loss:
        out("REFUSE: fix or accept the exact-name roles (--accept-role-loss) before switching the history on")
        return 3
    return 0


def alias_actions(api, verb):
    acts = []
    idx = [t["index"] for t in existing_targets(api)]
    if any(i.startswith(MAIN_PREFIX) for i in idx):
        acts.append({verb: {"index": MAIN_PREFIX + "*", "alias": ALIAS_MAIN}})
    if any(i.startswith(CLOUD_PREFIX) for i in idx):
        acts.append({verb: {"index": CLOUD_PREFIX + "*", "alias": ALIAS_CLOUD}})
    return acts


def cmd_on(api, a, b):
    # Merged (rule 9): the proof always runs inside `on`; the lab switch --unproven of H1/M3/H5/S5 is removed, so the
    # proof cannot be bypassed (S5 found `on` bypassable by the caller's order; the flag was a second bypass).
    if cmd_prove(api, a, b) != 0:
        raise SystemExit("the history is not proven: not switching it on")
    # rule 9's second half inside the command, not only in the caller's order (`on` alone switched the history on
    # over an exact-name role that then lost every module): refuse while such a role exists, unless accepted.
    if cmd_audit_roles(api, a, b) != 0:
        raise SystemExit("a role would lose every module: not switching the history on (fix it, or --accept-role-loss)")
    acts = alias_actions(api, "add")
    if acts:
        must(api("POST", "/_aliases", {"actions": acts}), "add aliases")
    # what the proof expected (months expired before the load, or deleted by the retention since, are not expected)
    want, srcs = getattr(a, "_expected", (b.total(), sorted(n for n in b.man["indices"] if n not in b.skipped)))
    # count through the two alias names, not through wazuh-findings-v5*: the wildcard needs read on every native
    # finding stream, which the transport user does not otherwise need. The stock pattern covers the aliases by name:
    assert all(fnmatch.fnmatchcase(x, FINDINGS[0]) for x in (ALIAS_MAIN, ALIAS_CLOUD))
    names = ",".join(x["add"]["alias"] for x in acts)
    seen = count(api, names, {"terms": {"legacy.index": srcs}}) if srcs and names else 0
    out("aliases on (%d action(s), one request); through %s (inside %s): %d of %d expected history documents of this bundle" % (
        len(acts), names, FINDINGS[0], seen, want))
    rc = 0 if seen == want else 1
    if rc == 0:
        j = Journal(os.path.join(state_dir(a, b), "journal.json"))
        j.d["on"] = iso(time.time() * 1000)
        j.save()
        if a.remove_bundle:
            return cmd_remove_bundle(api, a, b, proven=True)
    return rc


def cmd_off(api, a, b):
    acts = [x for x in alias_actions(api, "remove")]
    s, o = api("POST", "/_aliases", {"actions": acts})
    seen = count(api, ALIAS_MAIN + "," + ALIAS_CLOUD, {"term": {"tags": "v4-legacy"}})   # the alias names, see cmd_on
    out("aliases off: HTTP %s; through the two alias names: %d history documents" % (s, seen))
    return 0


def cmd_remove_bundle(api, a, b, proven=False):
    """H5: delete what holds alert content (the dump files, the rejected-document log, temporary files) once the proof
    passes; keep the manifest, the 4.x mappings, the load state and the journal, so a rerun and the proof still work."""
    sdir = state_dir(a, b)
    j = Journal(os.path.join(sdir, "journal.json"))
    if j.d.get("bundle_data_removed"):
        out("bundle data already removed on %s" % j.d["bundle_data_removed"]["at"])
        return 0
    if not proven and cmd_prove(api, a, b) != 0:
        raise SystemExit("REFUSE: the history is not proven; the bundle is its only copy and is kept")
    j = Journal(os.path.join(sdir, "journal.json"))
    before = sum(os.path.getsize(os.path.join(r, f)) for r, _, fs in os.walk(b.path) for f in fs)
    removed, nbytes = [], 0
    data = os.path.join(b.path, "data")
    for r, ds, fs in os.walk(data, topdown=False):
        for f in fs:
            p = os.path.join(r, f)
            nbytes += os.path.getsize(p)
            os.remove(p)
            removed.append(p)
        for d in ds:
            os.rmdir(os.path.join(r, d))
    if os.path.isdir(data):
        os.rmdir(data)
    for r, _, fs in os.walk(b.path):
        for f in fs:
            p = os.path.join(r, f)
            if f.startswith("rejected.ndjson") or f.endswith(".tmp") or f.endswith(".part"):
                nbytes += os.path.getsize(p)
                os.remove(p)
                removed.append(p)
    j.d["bundle_data_removed"] = {"at": iso(time.time() * 1000), "files": len(removed), "bytes": nbytes}
    j.save()
    left = []
    for r, _, fs in os.walk(b.path):
        for f in fs:
            p = os.path.join(r, f)
            left.append((os.path.relpath(p, b.path), os.path.getsize(p)))
    after = sum(n for _, n in left)
    out("bundle data removed: %d file(s), %.1f MB (bundle %.1f MB -> %.1f MB)" % (len(removed), nbytes / 1048576.0, before / 1048576.0, after / 1048576.0))
    kinds = {}
    for p, n in left:
        k = p.split(os.sep)[0]
        kinds.setdefault(k, [0, 0])
        kinds[k][0] += 1
        kinds[k][1] += n
    out("left in the bundle (no alert content; needed by a rerun and the proof): %s" % ", ".join(
        "%s %d file(s) %.1f KB" % (k, c, n / 1024.0) for k, (c, n) in sorted(kinds.items())))
    if os.path.abspath(sdir) != os.path.join(b.path, "load-state"):
        out("load state and journal outside the bundle: %s" % sdir)
    return 0


def cmd_status(api, a, b):
    j = Journal(os.path.join(state_dir(a, b), "journal.json"))
    for k, e in sorted(j.d.get("months", {}).items()):
        out("  month %s: %s%s%s" % (k, e.get("status"), (", expires %s" % iso(e["expires_ms"])) if e.get("expires_ms") else "",
                                     (", deleted by the retention: %s" % e["deleted_by_retention"]) if e.get("deleted_by_retention") else ""))
    for x in ("proven", "on", "bundle_data_removed"):
        if j.d.get(x):
            out("  %s: %s" % (x, j.d[x]))
    for t in existing_targets(api):
        out("  %-40s %8s docs  %s" % (t["index"], t["docs.count"], t["status"]))
    s, o = api("GET", "/_cat/aliases/%s,%s?format=json&h=alias,index" % (ALIAS_MAIN, ALIAS_CLOUD))
    out("aliases: %s" % (sorted("%s->%s" % (x["alias"], x["index"]) for x in o) if s == 200 and isinstance(o, list) else "none"))
    out("through the two alias names: %d history documents" % count(api, ALIAS_MAIN + "," + ALIAS_CLOUD, {"term": {"tags": "v4-legacy"}}))
    return 0


def cmd_rollback(api, a, b):
    if not a.yes:
        out("dry run (add --yes): would remove the two aliases, delete %s, template, pipeline and policy" % ALL)
        return 0
    cmd_off(api, a, b)
    for t in existing_targets(api):
        api("POST", "/_plugins/_ism/remove/%s" % t["index"])
        s, r = api("DELETE", "/%s" % t["index"])
        out("  DELETE %s: %s" % (t["index"], s))
    for what, path in (("template", "/_index_template/%s" % TEMPLATE), ("pipeline", "/_ingest/pipeline/%s" % PIPELINE),
                       ("policy", "/_plugins/_ism/policies/%s" % POLICY)):
        s, r = api("DELETE", path)
        out("  %s: %s" % (what, s))
    sdir = state_dir(a, b)    # a new apply must start clean; H1's rollback kept state.json, so apply skipped every file
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    for f in ("state.json", "journal.json", "rejected.ndjson"):
        p = os.path.join(sdir, f)
        if os.path.exists(p):
            os.rename(p, p + ".rolled-back-" + stamp)
            out("  %s archived as %s.rolled-back-%s" % (f, f, stamp))
    return 0


EXEC = None    # the load's pool, stopped at once on Ctrl-C


def stop_now(signum, frame):
    """E17-aio-same S2: Ctrl-C stops the load at once. Before, the pool went on with every file it had queued (76 s on the
    lab, the next run found 80 % loaded). What is loaded stays: each file is recorded when it is in, and documents carry
    their ids, so the same command goes on without loading anything twice."""
    import signal
    try:
        out("STOPPED (Ctrl-C): the load stops now; what is loaded stays")
    except Exception:
        pass
    for p in list((getattr(EXEC, "_processes", None) or {}).values()):
        try:
            p.kill()
        except Exception:
            pass
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    os.kill(os.getpid(), signal.SIGINT)     # dies of SIGINT, so the shell that runs it stops as well
    os._exit(130)


def _die_with_parent():
    """E2-deb fix 3: a shaping worker must not outlive the loader. A SIGKILL of the loader (the OOM killer, a crash) left its --procs workers as orphans of PID 1 holding the step's output pipe, and
    migrate.sh waited on them forever. Linux prctl(PR_SET_PDEATHSIG, SIGKILL); a
    worker whose parent is already gone exits at once."""
    import ctypes
    import signal
    parent = os.getppid()
    try:
        ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGKILL)   # PR_SET_PDEATHSIG = 1
    except Exception:
        pass
    if os.getppid() != parent:      # the parent died before the call above took effect
        os._exit(1)
    signal.signal(signal.SIGINT, signal.SIG_IGN)   # E17: Ctrl-C is the loader's to handle; it kills the workers


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["plan", "apply", "prove", "audit-roles", "on", "off", "status", "rollback", "remove-bundle"])
    ap.add_argument("--bundle", required=True, help="history bundle written by dump.py")
    ap.add_argument("--url", default="https://127.0.0.1:9200")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", help="default: env INDEXER_PASSWORD")
    ap.add_argument("--cacert")
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--resolve", action="append")
    ap.add_argument("--cluster-name", help="wazuh.cluster.name of the 5.0 deployment (default: read from native documents)")
    ap.add_argument("--agent-ids", choices=["carried", "not-carried"], default="carried",
                    help="whether the 4.x agent registry was imported into 5.0; if not, wazuh.agent.id is not filled")
    ap.add_argument("--agent-registry", help="H1: JSON {agents: {id: {name, groups}}} of the 4.x registry, for the group stamp")
    ap.add_argument("--retention", default=KEEP_ALL, help="how long each month is kept (30d), or none: no age deletes it (the default)")
    ap.add_argument("--retention-record", help="E20: where apply records the policy version every index was handled at "
                    "(kept across imports, so an unchanged retention moves nothing)")
    ap.add_argument("--priority", type=int, default=500)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--bulk-docs", type=int, default=2000)
    ap.add_argument("--bulk-bytes", type=int, default=8 << 20)
    ap.add_argument("--state-dir")
    ap.add_argument("--allow-incomplete", action="store_true")
    ap.add_argument("--no-forcemerge", dest="forcemerge", action="store_false")
    ap.add_argument("--accept-role-loss", action="store_true")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--yes", action="store_true")
    ap.add_argument("--load-expired", action="store_true", help="H5: also load months already past the retention")
    ap.add_argument("--remove-bundle", action="store_true", help="H5: with on, delete the bundle's alert files once on")
    ap.add_argument("--breaker-max", type=float, default=0.85,
                    help="pause while any node's parent breaker is above this fraction of its limit (0: never read it)")
    ap.add_argument("--breaker-wait-max", type=float, default=1800,
                    help="seconds of continuous breaker pressure or refusals before the load stops (it resumes with the same command)")
    ap.add_argument("--procs", type=int, default=0, help="H5: shape and send in N processes instead of --workers threads")
    ap.add_argument("--stopped-after", type=float, default=60,
                    help="seconds of refused connections after which a stopped indexer service of this host stops the load")
    ap.add_argument("--red-wait", type=int, default=300, help="seconds to wait for yellow or green before refusing a red cluster")
    ap.add_argument("--checks-only", action="store_true", help="plan: only the shard and disk checks of the months to load "
                    "(the files are not read; nothing is written)")
    ap.add_argument("--add", action="store_true", help="B1: add to the history an earlier import of this tool made (a newer "
                    "export of the same 4.x): never duplicates, sends only the 4.x indices not loaded whole")
    a = ap.parse_args()
    if a.cmd == "apply":
        import signal
        signal.signal(signal.SIGINT, stop_now)
    global STOPPED_AFTER_S, INDEXER_UNIT
    STOPPED_AFTER_S = a.stopped_after
    INDEXER_UNIT = local_unit_state if url_is_local(a.url) else None
    b = Bundle(a.bundle)
    api = Api(a)
    fn = {"plan": cmd_plan, "apply": cmd_apply, "prove": cmd_prove, "audit-roles": cmd_audit_roles, "on": cmd_on, "off": cmd_off,
          "status": cmd_status, "rollback": cmd_rollback, "remove-bundle": cmd_remove_bundle}[a.cmd]
    try:
        r = fn(api, a, b)
    except RuntimeError as e:   # E4-deb N-F2a: a resumable stop is one line, not two Python tracebacks
        out("ERROR %s" % e)
        sys.exit(1)
    sys.exit(r if isinstance(r, int) else 0)


if __name__ == "__main__":
    main()
