#!/usr/bin/env python3
"""Helper for migrate.sh (export and import). Built on arm F1/f1a's mig_helper.py. Python standard library only.

4.x side (export)
  export-saved-objects <out>    saved objects of the 4.x dashboard as ndjson
  source-version <node> <component> <version> ...   every 4.14.x is a source; exit 1 otherwise
  retention-4x <out.json> [alerts|archives]   ISM policies covering the alert (or archive) indices and their delete age;
                                 every policy's body and each index's policy into ism-4x.json beside it
Wazuh 5.0.4 side (import)
  import-saved-objects <ndjson> custom dashboards as a view of the migrated history
  group-versions, feed-status, feed-wait, sync-seen, task-manager-repo, wpk-repo, wpk-guess, repo-norm   the agent upgrade
  agents-state [OUT]            where the agents are now: connected on Wazuh 5.0.4 or 4.x, disconnected, never connected
  decisions-section, ruleset-review, ruleset-answers-differ, ruleset-open, ruleset-merge, ruleset-hints, rmig-check,
  rmig-outcome                  the ruleset tool's questions and outcomes
  ruleset-set-aside             the rules Wazuh 5.0.4 refused at the apply
  ruleset-limits, ruleset-refused-rule   one rule Wazuh 5.0.4 refuses is left out alone, before or at the apply
  ruleset-held                  the rules switched on that no detector runs (they give no findings)
  mask-commands                 the 4.x <command> values masked in the ruleset tool's verification files
  ruleset-samples               the 4.x alerts the verification picks, read one line at a time, in one small file
Clusters (B2)
  cluster-nodes 4|5 <out>       the managers of the cluster this master runs, from its Server API
  dash-probe <url>              exit 0 when a dashboard answers there
  dash4-probe <url>             the same for the Wazuh 4.x dashboard, checked by the export before Wazuh 4.x is stopped
Both
  bundle-settle <dump dir>      a dump of a running 4.x made consistent: the files' own documents counted, the cut said
  hash-check                    every hash the run uses works here (a FIPS host refuses some): before anything is stopped
  merged-sums <shared dir>      the md5 of each group's merged.mg, as JSON (what a 4.x agent compares)

Credentials come from the environment, never from the command line:
  V4_API_PASSWORD, V4_INDEXER_ADMIN_PASSWORD (4.x);  the Wazuh 5.0.4 ones are read from the export/credentials.env files.
"""
import base64, glob, gzip, shutil, hashlib, json, os, re, socket, sqlite3, ssl, subprocess, sys, time, urllib.error, urllib.parse, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oneline import vis, print1 as print  # noqa: E402  one visible line per message (oneline.py)
import bundle_secrets  # noqa: E402  standard library only, so no cycle: the one definition of a command line block

CTX = ssl.create_default_context()
CTX.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)  # Python 3.13+: keep the 4.x root CA (no Key Usage); chain still checked
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE  # this host only (see ctx_for): the 4.x certificates are self-signed
# a call to another host (a cluster's dashboard or indexer node) carries an admin password: its certificate is checked
# against the deployment's CA, the first of these present (the 5.0 one first; the 4.x one while 4.x runs)
REMOTE_CAS = ("/etc/wazuh-manager/certs/indexer-ca.pem", "/etc/wazuh-indexer/certs/root-ca.pem",
              "/etc/filebeat/certs/root-ca.pem", "/etc/wazuh-dashboard/certs/root-ca.pem")
_CTX_CACHE = {}
_CA_OF = {}          # host: the CA file its certificate is checked with (ctx_for), for the run log


def is_local(host):
    """True for this host, decided from the text itself and never from a name lookup: no host, "localhost", a loopback
    IP literal (127.0.0.0/8, ::1), or an IP literal of this host (a socket binds to it). Any other name is another
    host (its certificate is checked)."""
    import ipaddress
    if not host or host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host[1:-1] if host.startswith("[") and host.endswith("]") else host)
    except ValueError:
        return False
    if ip.is_loopback:
        return True
    try:
        with socket.socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind((str(ip), 0))
        return True
    except OSError:
        return False


def ctx_for(url):
    """The TLS context of a call: this host's unverified one, or for another host one that checks the certificate
    against the deployment's CA (MIG_REMOTE_CA, MIG_IDX_CAFILE, IDX5_CA, then REMOTE_CAS). No CA: refused."""
    host = urllib.parse.urlsplit(url).hostname or ""
    if host in _CTX_CACHE:
        return _CTX_CACHE[host]
    if is_local(host):
        c = CTX
    else:
        cas = [os.environ.get(k) for k in ("MIG_REMOTE_CA", "MIG_IDX_CAFILE", "IDX5_CA")] + list(REMOTE_CAS)
        ca = next((x for x in cas if x and os.path.isfile(x)), None)
        if not ca:
            raise SystemExit("no CA certificate on this host to check %s with (looked for %s): an admin password is not "
                             "sent to another host unchecked" % (host, ", ".join(REMOTE_CAS)))
        c = ssl.create_default_context(cafile=ca)
        c.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)  # Python 3.13+: keep the 4.x root CA (no Key Usage); chain still checked
        c.check_hostname = False     # the chain is checked; the deployment's certificates name addresses, not always this one
        _CA_OF[host] = ca
    _CTX_CACHE[host] = c
    return c


def http(method, url, user=None, password=None, token=None, body=None, headers=None, timeout=120, ctx=None):
    h = {"Content-Type": "application/json"}
    if headers:
        h.update(headers)
    if token:
        h["Authorization"] = "Bearer " + token
    elif user is not None:
        h["Authorization"] = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, context=ctx or ctx_for(url), timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (urllib.error.URLError, OSError) as e:
        return 0, str(e).encode()


def jget(method, url, **kw):
    code, raw = http(method, url, **kw)
    try:
        return code, json.loads(raw.decode() or "null")
    except ValueError:
        return code, {"_raw": raw.decode(errors="replace")[:500]}


def envfile(path, key):
    try:
        for line in open(path):
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip().strip("'\"")
    except OSError:
        pass
    return None


def sha(b):
    return hashlib.sha256(b if isinstance(b, bytes) else b.encode()).hexdigest()


# Hashes that work on a host in FIPS mode (the 4.14 OVA, RHEL or Amazon Linux in FIPS mode): there OpenSSL refuses
# blake2b with a digest size and md5 for security use, and the run stopped after Wazuh 4.x was stopped. Every hash the
# run uses goes through these, and hash-check tries them before anything is stopped or changed.
def id_digest(text):
    """A short fixed-size digest of a document id, to count distinct ids in little memory."""
    return hashlib.sha256(text.encode()).digest()[:12]


def md5_hex(data):
    """The md5 a 4.x agent compares its group files with (a checksum, not security): allowed under FIPS when marked so."""
    try:
        return hashlib.md5(data, usedforsecurity=False).hexdigest()
    except TypeError:                     # a Python without the keyword (before 3.9) has no FIPS restriction on it either
        return hashlib.md5(data).hexdigest()


def hash_check():
    """Every hash the run uses, tried once: exit 0, or one plain line naming the one this machine refuses (FIPS mode)."""
    tries = (("sha256", lambda: hashlib.sha256(b"x").digest()), ("sha1", lambda: hashlib.sha1(b"x").digest()),
             ("the document id digest", lambda: id_digest("x")), ("md5 (group file checksums)", lambda: md5_hex(b"x")))
    for name, fn in tries:
        try:
            fn()
        except (ValueError, TypeError, AttributeError) as e:
            fips = ""
            try:
                fips = " (FIPS mode is on)" if open("/proc/sys/crypto/fips_enabled").read().strip() == "1" else ""
            except OSError:
                pass
            print("REFUSED: this machine's Python cannot compute the %s hash the tool needs%s: %s. Nothing was changed." % (name, fips, e))
            return 1
    print("hashes: every hash the run uses works on this machine")
    return 0


def merged_sums(shared):
    """{group: md5 of its merged.mg} as JSON, for the groups of a 4.x shared folder that have one."""
    print(json.dumps({g: md5_hex(open(os.path.join(shared, g, "merged.mg"), "rb").read())
                      for g in sorted(os.listdir(shared)) if os.path.isfile(os.path.join(shared, g, "merged.mg"))},
                     sort_keys=True))
    return 0


def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class Api:
    """Wazuh Server API on loopback."""

    def __init__(self, password, user="wazuh", base="https://localhost:55000"):
        self.base = base
        code, raw = http("POST", self.base + "/security/user/authenticate?raw=true", user=user, password=password)
        if code != 200:
            raise SystemExit(f"Server API login as {user} failed: HTTP {code} {raw[:200]!r}")
        self.token = raw.decode().strip()

    def get(self, path):
        code, d = jget("GET", self.base + path, token=self.token)
        return d.get("data", {}).get("affected_items", []) if code == 200 else {"_error": code, "_body": d}

    def call(self, method, path, body=None, headers=None):
        return jget(method, self.base + path, token=self.token, body=body, headers=headers)


def api_password5():
    return os.environ.get("V5_API_PASSWORD") or envfile("/etc/wazuh-manager/export/credentials.env", "WAZUH_MANAGER_API_PASSWORD")


def idx_password5():
    if os.environ.get("MIG_IDX5_PASSWORD"):  # S5 lab adapter: the Docker lab has no /etc/wazuh-indexer/export
        return os.environ["MIG_IDX5_PASSWORD"]
    return envfile("/etc/wazuh-indexer/export/credentials.env", "WAZUH_INDEXER_ADMIN_PASSWORD")


def idx_host():
    """R2: the address the indexer listens on: loopback for the assistant's all-in-one, the private address for the
    5.0 Ansible role (network.host set to it alone)."""
    if os.environ.get("MIG_IDX5_HOST"):  # S5 lab adapter: the indexer's name on the Docker network
        return os.environ["MIG_IDX5_HOST"]
    try:
        for line in open("/etc/wazuh-indexer/opensearch.yml"):
            if line.startswith("network.host:"):
                h = line.split(":", 1)[1].strip().strip("'\"")
                return "127.0.0.1" if h in ("", "0.0.0.0", "127.0.0.1", "localhost") or h.startswith(("_", "[")) else h
    except OSError:
        pass
    return "127.0.0.1"


def idx(method, path, password, body=None, user="admin", timeout=120):
    """F4 (cluster retention): MIG_IDX_URL points the call at an indexer on another host (the cluster's master reads and
    restores the 4.x ISM policies through indexer node-1, as history-dump.sh does); with MIG_IDX_CAFILE the certificate
    is verified against that CA, as dump.py does with --cafile. Without them: this host's indexer, loopback, unverified."""
    base = os.environ.get("MIG_IDX_URL", "").rstrip("/") or "https://%s:9200" % idx_host()
    ctx = None
    if os.environ.get("MIG_IDX_CAFILE") and base.startswith("https:"):
        ctx = ssl.create_default_context(cafile=os.environ["MIG_IDX_CAFILE"])
        ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)  # Python 3.13+: keep the 4.x root CA (no Key Usage); chain still checked
    kw = {"ctx": ctx} if ctx else {}
    return jget(method, base + path, user=user, password=password, body=body, timeout=timeout, **kw)


def saved_objects(base, user, pw):
    out = []
    types = "&".join("type=" + t for t in ("dashboard", "visualization", "search", "index-pattern", "query"))
    code, d = jget("GET", f"{base}/api/saved_objects/_find?{types}&per_page=1000", user=user, password=pw, headers={"osd-xsrf": "true"})
    if code != 200:
        return {"_error": code, "_body": d}
    for o in d.get("saved_objects", []):
        out.append({"type": o["type"], "id": o["id"], "title": o.get("attributes", {}).get("title")})
    return sorted(out, key=lambda o: (o["type"], o["id"]))


def indices(pw, pattern):
    code, d = idx("GET", f"/_cat/indices/{pattern}?format=json&h=index,docs.count,store.size,health&expand_wildcards=all", pw)
    if code != 200:
        return {"_error": code}
    out = {i["index"]: int(i["docs.count"] or 0) for i in d}
    # E5 fold (RD3's nested count in its second place): _cat docs.count also counts nested sub-documents (the
    # 4.x template maps data.ms-graph.evidence as nested), while dump.py counts with _count since the RD3 fold, so phase 4
    # refused every source holding Microsoft Graph alerts with evidence ("551790 alerts at the freeze; the dump manifest
    # has ... 551770") and the history compare would have read LOST. The 4.x alert indices, the only ones compared with
    # the dump and the history, are counted with _count (top-level documents); a refused _count is an error (rule 19).
    for name in [n for n in out if re.match(r"wazuh-alerts-4\.x-", n)]:
        c2, n2 = idx("GET", "/%s/_count" % urllib.parse.quote(name, safe=""), pw)
        if c2 != 200 or not isinstance(n2, dict) or "count" not in n2:
            return {"_error": c2}
        out[name] = int(n2["count"])
    return out


def write(outdir, name, obj):
    # the decisions file is read back by every rerun (load() takes an unreadable file as empty, so a
    # file cut in half would lose the user's answers): written whole or not at all
    durable_json(os.path.join(outdir, name), obj)


def load(d, name):
    try:
        return json.load(open(os.path.join(d, name)))
    except (OSError, ValueError):
        return None


def export_saved_objects(out):
    pw = os.environ["V4_INDEXER_ADMIN_PASSWORD"]
    body = {"type": ["dashboard", "visualization", "search", "index-pattern", "query"], "includeReferencesDeep": True}
    code, raw = http("POST", os.environ.get("MIG_DASH4_URL", "https://127.0.0.1:443") + "/api/saved_objects/_export", user="admin", password=pw, body=body, headers={"osd-xsrf": "true"})
    if code != 200:
        raise SystemExit(f"saved objects export failed: HTTP {code} {raw[:300]!r}")
    open(out, "wb").write(raw)
    lines = [json.loads(l) for l in raw.decode().splitlines() if l.strip()]
    objs = [l for l in lines if "type" in l]
    say1(f"export-saved-objects: {len(objs)} object(s): " + ", ".join(sorted(f"{o['type']}:{o['id']}" for o in objs)))
    advanced_settings(os.environ.get("MIG_DASH4_URL", "https://127.0.0.1:443"), pw, os.path.join(os.path.dirname(out), "advanced-settings-4x.json"))


# written by the product itself, never by a person: buildNum and defaultRoute by the dashboard, defaultIndex by the Wazuh
# 4.x app (its alerts pattern)
PRODUCT_SETTINGS = {"buildNum", "defaultRoute", "defaultIndex"}

# written by the Wazuh 4.x app itself when it first loads, with its own defaults (plugins/main/common/constants.ts of
# wazuh-dashboard-plugins 4.14): left out only while they hold that default, so a value a person changed is still named.
# The app's constant names the buckets setting 'timeline:max_buckets'; the config object holds 'timelion:max_buckets'.
APP_DEFAULT_SETTINGS = {
    "metaFields": lambda v: v == ["_source", "_index"],
    "timelion:max_buckets": lambda v: _same_number(v, 200000),
    "timeline:max_buckets": lambda v: _same_number(v, 200000),
    "timepicker:timeDefaults": lambda v: _json_value(v) == {"from": "now-24h", "to": "now"},
}


def _same_number(v, n):
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return v == n
    return isinstance(v, str) and v.strip() == str(n)


def _json_value(v):
    """A setting stored as a JSON string (timepicker:timeDefaults), parsed; whitespace does not count. None if it is not
    JSON."""
    if isinstance(v, dict):
        return v
    try:
        return json.loads(v) if isinstance(v, str) else None
    except ValueError:
        return None


def changed_setting(key, value):
    """True when the config object's KEY is a setting a person changed: not one the product writes, and not one the
    Wazuh 4.x app writes while it still holds the app's default."""
    if key in PRODUCT_SETTINGS:
        return False
    same = APP_DEFAULT_SETTINGS.get(key)
    return not (same and same(value))


def advanced_settings(url, pw, out):
    """The dashboard's Advanced settings (saved-object type config) are not carried: the names of those changed on the
    Wazuh 4.x dashboard (a config object holds only the settings that differ from the default) go into OUT, so the
    export's and the import's reports can name them. Values are not kept. A failed read is said and is not an error."""
    code, raw = http("GET", url + "/api/saved_objects/_find?type=config&per_page=100", user="admin", password=pw)
    try:
        objs = (json.loads(raw.decode()).get("saved_objects") or []) if code == 200 else None
    except (ValueError, AttributeError):
        objs = None
    if objs is None:
        say1(f"export-saved-objects: the Advanced settings could not be read (HTTP {code}): not named in the reports")
        return
    names = sorted({k for o in objs for k, v in (o.get("attributes") or {}).items() if changed_setting(k, v)})
    durable_json(out, {"settings": names})
    say1("export-saved-objects: Advanced settings changed on Wazuh 4.x (not carried): %s" % (", ".join(names) or "none"))


def build_manifest():
    """Rule 4 and "Supported builds": the builds, tool, map and template versions this tool was validated on, and the
    build vocabulary its gates read (manifest/builds.json beside this file)."""
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "manifest", "builds.json")
    try:
        return json.load(open(p))
    except (OSError, ValueError):
        return {}


# the custom 4.x dashboards read the history through its two aliases, with ONE wildcard. The former title named
# both index families ("wazuh-legacy-4x-alerts-*,wazuh-legacy-4x-cloud-*"); when a migration has no cloud alerts (or
# retention later deletes the last cloud month) the cloud element matches nothing, the dashboard's field list request
# answers 404 "No indices match pattern" and every panel fails. A single wildcard resolves while either family
# exists, and through the aliases it follows the history's on/off switch like the stock modules do.
HISTORY_PATTERN = "wazuh-findings-v5*-legacy-4x"


# the 4.x archives are loaded unchanged (4.x field names, time field "timestamp") into monthly indices of their own
ARCHIVES_PATTERN = "wazuh-legacy-4x-archives-*"


def pattern_kind(text):
    """"alerts", "archives" or None: which migrated 4.x data an index pattern reads, from its title (or its id, for one
    the file lacks: the 4.x dashboard's own pattern has the id wazuh-alerts-*)."""
    t = str(text or "")
    if t == HISTORY_PATTERN or re.match(r"wazuh-alerts", t):
        return "alerts"
    if t == ARCHIVES_PATTERN or re.match(r"wazuh-archives", t):
        return "archives"
    return None


def say1(*parts):
    """print, as one visible line (vis)"""
    print(vis(" ".join(str(p) for p in parts)), flush=False)


# the saved-object types the dashboards part sends to Wazuh 5.0.4 (those it reads, retitles or makes); no other
IMPORTED_TYPES = ("dashboard", "visualization", "search", "query", "index-pattern")


def import_saved_objects(ndjson):
    """A 4.x dashboard is built on 4.x field names. It is imported as a view of the migrated history: the 4.x alerts
    pattern points at the history indices and every field is read under legacy.alert.* (the preserved alert); a 4.x
    archives pattern points at the archives, which keep the 4.x fields. An index pattern an object reads and the file
    lacks (the stock wazuh-alerts-* of the 4.x dashboard, for example) is made with the title the old alerts use, or the
    object is pointed at the one Wazuh 5.0.4 has with that title: on a first import nothing has made it yet, since the
    old alerts load after the dashboards. An object that reads a pattern of other data the file lacks is left out and
    named (with the objects that show it), never a failure for the others. Exit 1 only when the dashboard refuses the
    import, or gives no field for the old alerts: one line "problem: ..." says why, and the caller goes on with the
    alerts and archives."""
    pw = idx_password5()
    dash = os.environ.get("MIG_DASH5_URL", "https://127.0.0.1:443")
    # refuse before writing when the title would resolve to nothing (history not switched on yet, or no history)
    code, al = idx("GET", "/_cat/aliases/" + HISTORY_PATTERN + "?format=json&h=alias,index", pw)
    history_on = code == 200 and bool(al)
    if not history_on:   # E14 gap 4: imported anyway; the pattern reads the old alerts once they are switched on
        say1(f"import-saved-objects: the old alerts are not on yet (no alias matches {HISTORY_PATTERN}, HTTP {code}): the "
              "dashboards are imported and show them once they are loaded")
    out = []
    have5 = [o for o in (saved_objects(os.environ.get("MIG_DASH5_URL", "https://127.0.0.1:443"), "admin", pw) or []) if isinstance(o, dict)]
    # what Wazuh 5.0.4 has, by type and id: an object of another type with the same id (a visualization with the id
    # wazuh-alerts-*, for example) never stands for the index pattern
    stock = {(o.get("type"), o.get("id")) for o in have5}
    # Rule 20: the tool records, per object it writes, each attribute it changed with the
    # value before and the value written; a rollback resets only those, and only where nobody changed them since. It never
    # overwrites an object that exists on 5.0 and is not its own, nor one changed on 5.0 since it wrote it, so no admin
    # edit is replaced. The record lives in the import's folder (MIG_SO_LEDGER): beside the file's copy, which every run
    # deletes, a later import took the tool's own objects for someone else's and left a change made on 4.x unloaded.
    ledger_p = os.environ.get("MIG_SO_LEDGER") or os.path.join(os.path.dirname(os.path.abspath(ndjson)), "saved-objects-ledger.json")
    ledger = load(os.path.dirname(ledger_p), os.path.basename(ledger_p)) or {}
    dash5 = os.environ.get("MIG_DASH5_URL", "https://127.0.0.1:443")
    updates = []          # objects an earlier import wrote, changed on 4.x since and untouched on 5.0: written again
    kept5 = []            # (key, title, why) of the dashboards, visualizations and searches not loaded: left as on 5.0
    VIEWS = ("dashboard", "visualization", "search")
    res = {"new": 0, "updated": 0, "unchanged": 0, "skipped": 0}

    def stored(otype, oid):
        """The fingerprint of an object as Wazuh 5.0.4 keeps it now; None when it cannot be read."""
        c, d5 = jget("GET", "%s/api/saved_objects/%s/%s" % (dash5, otype, urllib.parse.quote(str(oid), safe="")),
                     user="admin", password=pw, headers={"osd-xsrf": "true"})
        if c != 200 or not isinstance(d5, dict):
            return None
        return fingerprint5(otype, d5.get("attributes") or {})

    def pre(field):
        return field if field.startswith(("legacy.", "_")) else "legacy.alert." + field

    def fix_query(s):
        # kuery / lucene: prefix every `field:` token
        # also KQL range expressions (`rule.level >= 10`); the field:value form alone left them on 4.x names (0 hits)
        return re.sub(r"(?<![\w.])([A-Za-z_@][\w.@]*)(\s*)(:|>=|<=|>|<)", lambda m: (m.group(1) if m.group(1) in ("http", "https") else pre(m.group(1))) + m.group(2) + m.group(3), s)

    def fix_search_source(js):
        try:
            d = json.loads(js)
        except ValueError:
            return js
        q = d.get("query")
        if isinstance(q, dict) and isinstance(q.get("query"), str) and q["query"]:
            q["query"] = fix_query(q["query"])
        return json.dumps(d)
    n = {"index-pattern": 0, "rewritten": 0, "skipped_stock": 0}
    objs, other = [], {}
    for line in open(ndjson):
        if line.strip():
            o = json.loads(line)
            if not isinstance(o, dict) or "exportedCount" in o:
                continue
            # only the types this part carries go to Wazuh 5.0.4: an object of another type (the Advanced settings,
            # config, for example) that rode along as a reference is not sent, and is named by type and count only
            if o.get("type") in IMPORTED_TYPES:
                objs.append(o)
            else:
                t = o.get("type") if isinstance(o.get("type"), str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", o.get("type")) else "of another kind"
                other[t] = other.get(t, 0) + 1
    # before the references are followed: a reference to an object of another type (not sent) is dropped from the object
    # that names it, never forwarded dangling
    for o in objs:
        refs = o.get("references") if isinstance(o.get("references"), list) else []
        o["references"] = [r for r in refs if isinstance(r, dict) and r.get("type") in IMPORTED_TYPES]
    if other:
        say1("import-saved-objects: not imported: %s (types the migration does not carry)" % ", ".join(
            "%s %d" % (t, c) for t, c in sorted(other.items())))
    # which data each index pattern reads: the file's patterns by title, Wazuh 5.0.4's by title, a missing one by its id
    kinds = {o.get("id"): pattern_kind((o.get("attributes") or {}).get("title")) for o in objs if o.get("type") == "index-pattern"}
    kinds_5 = {o["id"]: pattern_kind(o.get("title")) for o in have5 if o.get("type") == "index-pattern"}
    titled_5 = {o.get("title"): o["id"] for o in have5 if o.get("type") == "index-pattern"}
    in_file = {(o.get("type"), o.get("id")) for o in objs}
    made, remap, left = {}, {}, {}
    for o in objs:
        for r in o.get("references") or []:
            rid = r.get("id")
            if r.get("type") != "index-pattern" or ("index-pattern", rid) in in_file or ("index-pattern", rid) in stock or rid in made \
                    or rid in remap:
                continue
            k = pattern_kind(rid)
            title = {"alerts": HISTORY_PATTERN, "archives": ARCHIVES_PATTERN}.get(k)
            if title and title in titled_5:
                remap[rid] = titled_5[title]
                say1(f"import-saved-objects: index pattern {rid}: not in the file; the objects that read it use the Wazuh 5.0.4 "
                      f"pattern {titled_5[title]} ('{title}')")
            elif title:
                made[rid] = {"type": "index-pattern", "id": rid, "references": [],
                             "attributes": {"title": title, "timeFieldName": "@timestamp" if k == "alerts" else "timestamp"}}
                kinds[rid] = k
                say1(f"import-saved-objects: index pattern {rid}: not in the file, made -> '{title}', time field "
                      f"{made[rid]['attributes']['timeFieldName']}")
    # objects that read a pattern nobody has (other data), and the objects that show them: left out, each named once
    gone = True
    while gone:
        gone = False
        for o in objs:
            key = (o.get("type"), o.get("id"))
            if key in left or key in stock:
                continue
            for r in o.get("references") or []:
                rid, rt = r.get("id"), r.get("type")
                if rt == "index-pattern" and ("index-pattern", rid) not in in_file and ("index-pattern", rid) not in stock and rid not in made \
                        and rid not in remap:
                    left[key] = "it reads the index pattern %s, which neither the file nor Wazuh 5.0.4 has" % rid
                elif (rt, rid) in left:
                    left[key] = "it shows %s %s, left out" % (rt, rid)
                elif rt == "index-pattern" and ("index-pattern", rid) in in_file and kinds.get(rid) is None and ("index-pattern", rid) not in stock:
                    left[key] = "it reads the index pattern %s, of data the migration does not carry" % rid
                if key in left:
                    gone = True
                    title = (o.get("attributes") or {}).get("title")
                    say1(f"import-saved-objects: {key[0]} {key[1]}{' (%s)' % title if title else ''} left out: {left[key]}")
                    break
    for o, new in [(m, True) for m in made.values()] + [(o, False) for o in objs]:
        at = o.get("attributes", {})
        before = {} if new else json.loads(json.dumps(at))     # a pattern the tool made: every attribute is its own
        key = "%s/%s" % (o.get("type"), o.get("id"))
        src = source_digest(o)
        view = o.get("type") in VIEWS
        if (o.get("type"), o.get("id")) in stock:     # exists on 5.0: stock, an earlier import's (in the record) or someone else's
            rec = ledger.get(key) or {}
            title = at.get("title")
            if rec.get("source") and rec["source"] == src:
                # what the earlier import loaded is what the file has: nothing to load
                n["unchanged"] = n.get("unchanged", 0) + 1
                res["unchanged"] += 1 if view else 0
                say1(f"import-saved-objects: {key} exists on 5.0 (written by an earlier run): unchanged on Wazuh 4.x since, not sent again")
                continue
            now5 = stored(o.get("type"), o.get("id")) if rec.get("stored") else None
            if rec.get("stored") and now5 == rec["stored"]:
                # the tool's own, untouched on 5.0, changed on 4.x since: written again (overwrite for these only)
                updates.append(key)
                say1(f"import-saved-objects: {key} exists on 5.0 (written by an earlier run, not changed there since): "
                      "changed on Wazuh 4.x, updated")
            else:
                why = ("changed on Wazuh 5.0.4 since the import that loaded it" if rec.get("stored") and now5 is not None else
                       "written by an earlier run; whether it was changed on Wazuh 5.0.4 since cannot be read" if rec else
                       "made on Wazuh 5.0.4, not by this tool")
                n["skipped_stock"] += 1
                if view:
                    res["skipped"] += 1
                    kept5.append((key, title, why))
                say1(f"import-saved-objects: {key} exists on 5.0 ({why}{', not the tool’s' if not rec else ''}): not overwritten")
                continue
        if (o.get("type"), o.get("id")) in left:
            n.setdefault("left_out", 0)
            n["left_out"] += 1
            continue
        for r in o.get("references") or []:
            if r.get("type") == "index-pattern" and r.get("id") in remap:
                r["id"] = remap[r["id"]]
        if o.get("type") == "index-pattern":
            title = at.get("title", "")
            k = kinds.get(o.get("id"))
            if new:
                n["index-pattern"] += 1
            elif k == "alerts":
                at["title"] = HISTORY_PATTERN
                at["timeFieldName"] = "@timestamp"
                at.pop("fields", None)
                hidden = drop_source_filter(at, "@timestamp")
                n["index-pattern"] += 1
                say1(f"import-saved-objects: index pattern {o['id']}: title '{title}' -> '{HISTORY_PATTERN}', time field @timestamp"
                     + (", @timestamp no longer hidden (its source filter on @timestamp removed)" if hidden else ""))
            elif k == "archives":
                at["title"] = ARCHIVES_PATTERN
                at["timeFieldName"] = "timestamp"
                at.pop("fields", None)
                n["index-pattern"] += 1
                say1(f"import-saved-objects: index pattern {o['id']}: title '{title}' -> '{ARCHIVES_PATTERN}', time field timestamp")
            else:
                n["skipped_stock"] += 1
                if not title.startswith("wazuh"):     # a pattern of the person's own indices, which are not migrated: named
                    say1(f"import-saved-objects: index-pattern {o['id']} ({title}) left out: it reads data the migration does not carry")
                continue    # monitoring, statistics, states: nothing of them is migrated
        elif o.get("type") in ("visualization", "search", "dashboard"):
            reads = {kinds.get(r.get("id"), kinds_5.get(r.get("id"))) for r in o.get("references") or [] if r.get("type") == "index-pattern"}
            if reads != {"archives"}:      # the archives keep the 4.x fields: an object on them alone is not rewritten
                if "visState" in at:
                    at["visState"] = re.sub(r'("field"\s*:\s*")([^"]+)(")', lambda m: m.group(1) + pre(m.group(2)) + m.group(3), at["visState"])
                ksm = at.get("kibanaSavedObjectMeta", {})
                if "searchSourceJSON" in ksm:
                    ksm["searchSourceJSON"] = fix_search_source(ksm["searchSourceJSON"])
                if o["type"] == "search" and "columns" in at:
                    at["columns"] = [pre(c) if c != "_source" else c for c in at["columns"]]
                if o["type"] == "search" and at.get("sort"):  # the sort field too (4.x `timestamp`)
                    at["sort"] = [[pre(x[0])] + list(x[1:]) if isinstance(x, list) and x else x for x in at["sort"]]
            n["rewritten"] += 1
        changed = {}
        for k in TOOL_ATTRS.get(o.get("type"), ()):
            b_, w_ = _attr(before, k), _attr(at, k)
            if b_ != w_:     # an attribute the tool removed is recorded too (written_absent), so it can be put back
                changed[k] = {"before": None if b_ is _ABSENT else b_, "before_absent": b_ is _ABSENT,
                              "written": None if w_ is _ABSENT else w_, "written_absent": w_ is _ABSENT}
        prev = ledger.get(key) or {}
        # an update keeps what the first import recorded as before (a rollback goes back to before the tool)
        ledger[key] = {"type": o.get("type"), "id": o.get("id"), "created": True,
                       "attributes": prev.get("attributes") if key in updates and prev.get("attributes") is not None else changed,
                       "source": src, "stored": prev.get("stored") if key in updates else None}
        if view:
            res["updated" if key in updates else "new"] += 1
        out.append(json.dumps(o))

    def result():
        # the counts the dashboards part says (dashboards, visualizations and saved searches only), and what was kept
        say1("import-saved-objects: result new=%d updated=%d unchanged=%d skipped=%d" % (
            res["new"], res["updated"], res["unchanged"], res["skipped"]))
        for k, t, why in kept5:
            say1("import-saved-objects: kept as on Wazuh 5.0.4: %s%s: %s" % (k, " (%s)" % t if t else "", why))
    if not out:
        say1(f"import-saved-objects: {json.dumps(n)}; nothing to import")
        result()
        return 0
    payload = ("\n".join(out) + "\n").encode()
    boundary = "----mige1" + sha(payload)[:16]
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"v4.ndjson\"\r\n"
            f"Content-Type: application/ndjson\r\n\r\n").encode() + payload + f"\r\n--{boundary}--\r\n".encode()
    write(os.path.dirname(ledger_p), os.path.basename(ledger_p), ledger)   # before the import: a kill after it still leaves the record
    # overwrite only when an object of the tool's is updated: every other object sent does not exist on 5.0
    code, raw = http("POST", dash5 + "/api/saved_objects/_import" + ("?overwrite=true" if updates else ""), user="admin", password=pw, body=body,
                     headers={"osd-xsrf": "true", "Content-Type": "multipart/form-data; boundary=" + boundary})
    say1(f"import-saved-objects: {json.dumps(n)}; HTTP {code} {raw.decode(errors='replace')[:900]}")
    try:
        d = json.loads(raw)
    except ValueError:
        d = None
    if not (code == 200 and isinstance(d, dict) and d.get("success")):
        errs = (d or {}).get("errors") or [] if isinstance(d, dict) else []
        what = ", ".join("%s %s: %s" % (e.get("type"), e.get("id"), (e.get("error") or {}).get("type", "refused"))
                         for e in errs[:5] if isinstance(e, dict))
        say1("import-saved-objects: problem: the Wazuh 5.0.4 dashboard refused %s%s" % (
            "%d object(s) (%s)" % (len(errs), what) if errs else "them (HTTP %s)" % code, "" if len(errs) <= 5 else ", ..."))
        return 1
    # each object as Wazuh 5.0.4 keeps it now: a later import tells an object nobody changed on 5.0 from one changed there
    for line in out:
        o = json.loads(line)
        k = "%s/%s" % (o.get("type"), o.get("id"))
        if k in ledger:
            ledger[k]["stored"] = stored(o.get("type"), o.get("id"))
    write(os.path.dirname(ledger_p), os.path.basename(ledger_p), ledger)
    result()
    if not history_on:
        return 0
    # an import that succeeds is not a dashboard that works (F6 reported success over a pattern that answered 404):
    # ask the dashboard for the field list of the retitled pattern, as the browser will.
    q = urllib.parse.urlencode([("pattern", HISTORY_PATTERN), ("meta_fields", "_source"), ("meta_fields", "_id")])
    fcode, fraw = http("GET", dash + "/api/index_patterns/_fields_for_wildcard?" + q, user="admin", password=pw, headers={"osd-xsrf": "true"})
    try:
        nf = len(json.loads(fraw).get("fields", []))
    except ValueError:
        nf = 0
    say1(f"import-saved-objects: field list of {HISTORY_PATTERN}: HTTP {fcode}, {nf} field(s)")
    if fcode == 200 and nf:
        return 0
    say1(f"import-saved-objects: problem: the Wazuh 5.0.4 dashboard took them, but gives no field for {HISTORY_PATTERN} (HTTP {fcode})")
    return 1


def stock_examples(etc, stock_dir, apply="1"):
    """strip-stock-examples ETC STOCKDIR [0]: the examples every 4.14.x package ships in local_rules.xml (rule 100001)
    and local_decoder.xml (local_decoder_example) are not the site's rules (V1-matrix: asked at import and listed "Not
    migrated"). A file equal to the package's is left out; the example block left as the package wrote it, inside a
    file with the site's own rules, is cut out of it, unless another rule builds on it. Prints what it left out; 0 =
    count only (the export's "your own rules")."""
    out = []
    for sub, name, block_re, used in (("rules", "local_rules.xml", r'<!-- Example -->\s*<group name="local,syslog,sshd,">.*?</group>\s*', "100001"),
                                       ("decoders", "local_decoder.xml", r'<decoder name="local_decoder_example">.*?</decoder>\s*', "local_decoder_example")):
        p, ref = os.path.join(etc, sub, name), os.path.join(stock_dir, name)
        try:
            mine, stock = open(p, "rb").read(), open(ref, "rb").read()
        except OSError:
            continue
        if mine == stock:
            out.append("%s/%s (as the package wrote it)" % (sub, name))
            if apply == "1":
                os.unlink(p)
            continue
        m = re.search(block_re, stock.decode(errors="replace"), re.S)
        text = mine.decode(errors="replace")
        if not m or m.group(0).strip() not in text:
            continue
        rest = text.replace(m.group(0).strip(), "", 1)
        others = "".join(open(os.path.join(r, f), errors="replace").read() for r, _, fs in os.walk(etc) for f in fs
                         if f.endswith(".xml") and os.path.join(r, f) != p)
        if used in rest or used in others:
            continue
        out.append("the package's example in %s/%s" % (sub, name))
        if apply == "1":
            open(p, "w").write(rest)
    for o in out:
        print("stock example left out: %s" % o)
    return 0


def index_pattern(title, time_field, pid):
    """E15: the index pattern a person opens in Discover, made by the tool (the archives needed one made by hand). Left
    as it is when a pattern with that title exists (the 4.x one the dashboards part rewrote, or an earlier run's).
    Exit 0 created or there, 1 the dashboard did not take it (the import goes on; the summary says to add it)."""
    pw = idx_password5()
    dash = os.environ.get("MIG_DASH5_URL", "https://127.0.0.1:443")
    have = saved_objects(dash, "admin", pw)
    if isinstance(have, dict):
        print(f"index-pattern {title}: the dashboard did not answer the saved objects list (HTTP {have.get('_error')})")
        return 1
    if any(o["type"] == "index-pattern" and o.get("title") == title for o in have):
        print(f"index-pattern {title}: already there")
        return 0
    code, raw = http("POST", f"{dash}/api/saved_objects/index-pattern/{pid}", user="admin", password=pw,
                     body={"attributes": {"title": title, "timeFieldName": time_field}}, headers={"osd-xsrf": "true"})
    print(f"index-pattern {title} (time field {time_field}, id {pid}): HTTP {code} {raw.decode(errors='replace')[:300]}")
    return 0 if code in (200, 409) else 1


# the attributes the dashboard step rewrites, per type (rule 20: these and only these are ever reset)
TOOL_ATTRS = {"index-pattern": ("title", "timeFieldName", "sourceFilters"),
              "visualization": ("visState", "kibanaSavedObjectMeta.searchSourceJSON"),
              "search": ("columns", "sort", "kibanaSavedObjectMeta.searchSourceJSON"),
              "dashboard": ("kibanaSavedObjectMeta.searchSourceJSON",)}
_ABSENT = object()


def drop_source_filter(at, field):
    """The Wazuh 4.x app hides @timestamp in its wazuh-alerts-* pattern (sourceFilters [{"value":"@timestamp"}]), which
    did no harm while the time field was timestamp. Once @timestamp is the time field, that filter empties the Time
    column of every saved search on the pattern. Removes only the entries that name that field, keeps the person's own
    filters, and removes the attribute when none is left. True when something was removed."""
    raw = at.get("sourceFilters")
    if raw is None:
        return False
    try:
        flt = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        return False
    if not isinstance(flt, list):
        return False
    keep = [f for f in flt if not (isinstance(f, dict) and f.get("value") == field)]
    if len(keep) == len(flt):
        return False
    if keep:
        at["sourceFilters"] = json.dumps(keep, separators=(",", ":")) if isinstance(raw, str) else keep
    else:
        at.pop("sourceFilters", None)
    return True


def source_digest(o):
    """The digest of a saved object as the 4.x file has it (attributes and references), before the tool rewrites it."""
    return sha(json.dumps({"a": o.get("attributes") or {}, "r": o.get("references") or []}, sort_keys=True))


def fingerprint5(otype, attrs):
    """The digest of a saved object as Wazuh 5.0.4 keeps it. An index pattern: its title and time field only (the
    dashboard writes its field list into it when it is opened, which is no change of the person's)."""
    if otype == "index-pattern":
        attrs = {k: attrs.get(k) for k in ("title", "timeFieldName")}
    return sha(json.dumps(attrs, sort_keys=True))


def _attr(attrs, dotted):
    cur = attrs
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return _ABSENT
        cur = cur[part]
    return cur


# ------------------------------------------------------------------------------- OF1: the 4.x retention (decision 5b)
ALERT_SAMPLES = ("wazuh-alerts-4.x-2025.01.01", "wazuh-alerts-4.x-2026.12.31")
_UNIT_S = {"d": 86400, "h": 3600, "m": 60, "s": 1, "ms": 0.001}


def _age_days(v):
    """An OpenSearch time value (90d, 2160h, 30m...) in whole days, rounded up; None when it is not one."""
    m = re.fullmatch(r"\s*([0-9]+(?:\.[0-9]+)?)\s*(d|h|m|s|ms)\s*", str(v or ""))
    if not m:
        return None
    sec = float(m.group(1)) * _UNIT_S[m.group(2)]
    return int(-(-sec // 86400)) if sec > 0 else 0


def ism_delete_age(policy):
    """Days after which this ISM policy deletes an index: the min_index_age of a transition into a state that deletes
    (counted from the index's creation, as the migrated monthly indices count from their newest day). The longest when
    several transitions lead to a delete; None with a note when the delete does not hang on age."""
    states = policy.get("states") or []
    deleting = {st.get("name") for st in states if any("delete" in (a or {}) for a in st.get("actions") or [])}
    if not deleting:
        return None, "no delete action"
    ages, other = [], []
    for st in states:
        for t in st.get("transitions") or []:
            if t.get("state_name") in deleting:
                c = t.get("conditions") or {}
                d = _age_days(c.get("min_index_age"))
                (ages if d is not None else other).append(d if d is not None else json.dumps(c))
    if policy.get("default_state") in deleting:
        return 0, "the first state deletes"
    if ages:
        return max(ages), "min_index_age"
    return None, "the delete does not depend on the index's age (%s)" % ", ".join(other[:3])


def _covers(patterns):
    import fnmatch
    pats = patterns if isinstance(patterns, list) else [patterns]
    return any(fnmatch.fnmatchcase(sample, p) for p in pats if isinstance(p, str) for sample in ALERT_SAMPLES)


def retention_4x_of(policies, explain):
    """policies: GET /_plugins/_ism/policies; explain: GET /_plugins/_ism/explain/wazuh-alerts-4.x-* (index -> info).
    Returns what the bundle records: each policy that covers the alert indices (by its ism_template or because it is
    attached to one), its delete age, and the retention to carry (the longest delete age; None when none deletes)."""
    attached = {}
    for k, v in (explain or {}).items():
        if isinstance(v, dict):
            pid = v.get("index.plugins.index_state_management.policy_id") or v.get("policy_id") or v.get("index.opendistro.index_state_management.policy_id")
            if pid:
                attached.setdefault(pid, []).append(k)
    found = []
    for item in (policies or {}).get("policies") or []:
        pol = item.get("policy") or {}
        pid = item.get("_id") or pol.get("policy_id")
        tmpl = pol.get("ism_template") or []
        tmpl = tmpl if isinstance(tmpl, list) else [tmpl]
        pats = [p for t in tmpl for p in (t.get("index_patterns") or [])]
        by_t, by_a = _covers(pats), pid in attached
        if not (by_t or by_a):
            continue
        age, how = ism_delete_age(pol)
        found.append({"policy_id": pid, "index_patterns": pats, "covers_by": [x for x, y in (("ism_template", by_t), ("attached", by_a)) if y],
                      "attached_indices": len(attached.get(pid, [])), "delete_after_days": age, "how": how})
    ages = [f["delete_after_days"] for f in found if f["delete_after_days"] is not None]
    return {"policies": found, "retention_days": max(ages) if ages else None,
            "alert_indices": len([k for k in (explain or {}) if k.startswith(("wazuh-alerts-", "wazuh-archives-"))]),
            "alert_indices_with_policy": sum(len(v) for v in attached.values())}


_ISM_RO = ("policy_id", "last_updated_time", "schema_version", "seq_no", "primary_term")


def ism_record_of(policies, explain):
    """E3 fold: what going back needs to give 4.x its ISM policies back: every policy's body as PUT takes it
    (read-only fields dropped) and, per alert index, the policy attached to it. Going back reinstalls the 4.x indexer
    empty and reloads the alerts as new indices, so without this record the site lost its retention, and the next
    bundle read "no policy" and kept every month for ever."""
    pols = []
    for item in (policies or {}).get("policies") or []:
        pol = dict(item.get("policy") or {})
        pid = item.get("_id") or pol.get("policy_id")
        for k in _ISM_RO:
            pol.pop(k, None)
        if isinstance(pol.get("ism_template"), list):
            pol["ism_template"] = [{k: v for k, v in t.items() if k != "last_updated_time"} for t in pol["ism_template"] if isinstance(t, dict)]
        elif isinstance(pol.get("ism_template"), dict):
            pol["ism_template"] = {k: v for k, v in pol["ism_template"].items() if k != "last_updated_time"}
        else:
            pol.pop("ism_template", None)
        if pid:
            pols.append({"policy_id": pid, "policy": pol})
    attached = {}
    for k, v in (explain or {}).items():
        if isinstance(v, dict):
            pid = v.get("index.plugins.index_state_management.policy_id") or v.get("policy_id") or v.get("index.opendistro.index_state_management.policy_id")
            if pid:
                attached[k] = pid
    return {"policies": sorted(pols, key=lambda p: p["policy_id"]), "attached": dict(sorted(attached.items()))}


def excl_tmp(path, suffix=".tmp"):
    """A new temporary file beside path whose name nobody can guess (path.<random><suffix>), created by this call
    alone: O_EXCL, and a symbolic link placed there is never followed (O_NOFOLLOW). Returns (fd open for writing, its
    path). As identity_stage.excl_tmp (this file runs on its own), but the file
    is created 0600 and set so on the open descriptor (fchmod), whatever the umask: only root reads what it holds."""
    for _ in range(100):
        tmp = "%s.%s%s" % (path, os.urandom(8).hex(), suffix)
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        except FileExistsError:
            continue
        os.fchmod(fd, 0o600)
        return fd, tmp
    raise FileExistsError("no free temporary name beside %s" % path)


def durable_json(path, obj):
    """Written so a cut leaves the old file or the new one, never a partial one."""
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    fd, tmp = excl_tmp(path)        # never a fixed name: a link placed there is not followed
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(obj, f, indent=1, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        fd = os.open(d, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def retention_4x(out, kind="alerts"):
    """Decision 5b: read the 4.x retention into the bundle (export). Rule 19: a refused read stops. The policies'
    bodies and the indices' attachments go to ism-4x.json beside it. kind: alerts (wazuh-alerts-4.x-*) or archives
    (wazuh-archives-4.x-*, B1)."""
    global ALERT_SAMPLES
    if kind not in ("alerts", "archives"):
        raise SystemExit("retention-4x: kind is alerts or archives, not %r" % kind)
    ALERT_SAMPLES = ("wazuh-%s-4.x-2025.01.01" % kind, "wazuh-%s-4.x-2026.12.31" % kind)
    pw = os.environ["V4_INDEXER_ADMIN_PASSWORD"]
    c1, pols = idx("GET", "/_plugins/_ism/policies?size=1000", pw)
    if c1 == 404:
        pols = {"policies": []}            # no policy at all: the ISM index does not exist yet
    elif c1 != 200:
        print("retention-4x: reading the ISM policies was refused: HTTP %s %s (needs cluster:admin/opendistro/ism/policy/search)" % (c1, json.dumps(pols)[:300]))
        return 1
    c2, ex = idx("GET", "/_plugins/_ism/explain/wazuh-%s-4.x-*" % kind, pw)
    if c2 != 200:
        print("retention-4x: explaining the %s indices was refused: HTTP %s %s (needs cluster:admin/opendistro/ism/managedindex/explain)" % (kind[:-1] if kind == "alerts" else "archive", c2, json.dumps(ex)[:300]))
        return 1
    r = retention_4x_of(pols, ex)
    r["read_at"] = now_iso()
    rec = ism_record_of(pols, ex)
    rec["read_at"] = r["read_at"]
    durable_json(os.path.join(os.path.dirname(os.path.abspath(out)), "ism-4x.json"), rec)
    durable_json(out, r)
    for p in r["policies"]:
        print("4.x ISM policy %s covers the %s indices (%s): deletes after %s (%s)" % (
            p["policy_id"], kind[:-1] if kind == "alerts" else "archive", "+".join(p["covers_by"]), "%d days" % p["delete_after_days"] if p["delete_after_days"] is not None else "no age", p["how"]))
    print("4.x retention of the %s indices: %s" % (kind[:-1] if kind == "alerts" else "archive", "%d days" % r["retention_days"] if r["retention_days"] is not None else "none (no ISM policy deletes them)"))
    return 0


def _vtuple(v):
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", str(v or "").strip())
    return tuple(int(x) for x in m.groups()) if m else None


def source_policy(manifest=None):
    """(series, minimum) from the build manifest shipped with the tool (manifest/builds.json); no network lookup. Any
    release of the series from the minimum up is a source; the releases it was tested on are only a note there."""
    p = manifest or os.path.join(os.path.dirname(os.path.abspath(__file__)), "manifest", "builds.json")
    with open(p) as f:
        d = json.load(f)
    return d.get("source_series", "4.14"), d.get("source_min_version") or "4.14.0"


def source_versions_check(rows, series, minimum):
    """The supported sources: every release of `series` (4.14.x) from `minimum` (4.14.0) up, 4.14.12 and later included.
    rows: (node, component, version); an empty version is a component not installed on that node (skipped). Returns
    (refusals, accepted lines)."""
    want, low = tuple(int(x) for x in series.split(".")), _vtuple(minimum)
    bad, good = [], []
    for node, comp, ver in rows:
        if not ver:
            continue
        t = _vtuple(ver)
        if t is None:
            bad.append("%s on %s: version %r cannot be read: not a Wazuh %s.x source" % (comp, node, ver, series))
        elif t[:2] != want:
            bad.append("%s %s on %s is not a Wazuh %s.x source: this tool migrates only Wazuh %s.x to Wazuh 5.0.4" % (comp, ver, node, series, series))
        elif t < low:
            bad.append("%s %s on %s is older than %s, the oldest release this tool takes: upgrade every node to Wazuh %s.x "
                       "first, then run the export again" % (comp, ver, node, minimum, series))
        else:
            good.append("%s %s on %s (any Wazuh %s.x from %s)" % (comp, ver, node, series, minimum))
    return bad, good


def source_version(node, *pairs):
    """source-version <node> <component> <version> [...]: the check for one node's installed packages."""
    series, minimum = source_policy()
    rows = [(node, pairs[i], pairs[i + 1] if i + 1 < len(pairs) else "") for i in range(0, len(pairs), 2)]
    bad, good = source_versions_check(rows, series, minimum)
    for g in good:
        print("source version: %s" % g)
    for b_ in bad:
        print("SOURCE VERSION REFUSED: %s" % b_)
    return 1 if bad else 0


NEVER_CONNECTED = "never_connected"


def group_versions_of(agents):
    """{group: {agent id: version}} from API agent records (the post-upgrade group pass); agent 000 left out."""
    out = {}
    for a in agents:
        if not isinstance(a, dict) or a.get("id") == "000":
            continue
        v = a.get("version")
        if not v and a.get("status") == "never_connected":
            v = NEVER_CONNECTED        # named, so the post-upgrade pass can tell it from an unknown version
        for g in a.get("group") or []:
            out.setdefault(g, {})[a["id"]] = v
    return out


def group_versions():
    agents = Api(api_password5()).get("/agents?select=id,version,group,status&limit=100000")
    if isinstance(agents, dict):
        print("group-versions: the API refused the agent list: %s" % agents, file=sys.stderr)   # rule 19
        return 1
    print(json.dumps(group_versions_of(agents)))
    return 0


# ------------------------------------------------------------------ the ruleset tool (rmig), the one the one-file build carries
RMIG_REVIEW_BLOCK = "## Review before activate"
COVERED_CODE, TELEMETRY_CODES = "RM-S-STOCK-COVERED", ("RM-R-TELEMETRY", "RM-R-TELEMETRY-UNTAGGED")


DEFAULT_LOG_ALERT_LEVEL = 3      # what a Wazuh 4.x install writes in ossec.conf, and what the ruleset tool takes when none


def log_alert_level(path):
    """<alerts><log_alert_level> of a Wazuh 4.x ossec.conf as the ruleset tool reads it (in one file the last value
    wins), or None when the file sets none (or cannot be read)."""
    try:
        text = re.sub(r"<!--.*?-->", "", open(path, errors="replace").read(), flags=re.S)
    except (OSError, TypeError):
        return None
    found = None
    for blk in re.findall(r"<alerts\b[^>]*>(.*?)</alerts>", text, re.S):
        for v in re.findall(r"<log_alert_level\b[^>]*>\s*([^<]*?)\s*</log_alert_level>", blk):
            if v.isdigit():
                found = int(v)
    return found


def alert_levels(master_conf, nodes_dir):
    """The level each Wazuh 4.x manager alerted from: the master's (or the all-in-one's) ossec.conf the ruleset part
    carries, and each worker's the settings part carries (nodes/<worker>/v4/config/ossec.conf). "used" is the lowest:
    the converted rules are one set for the whole cluster, and a rule that alerted on any manager keeps its findings."""
    m = log_alert_level(master_conf)
    out = {"master": DEFAULT_LOG_ALERT_LEVEL if m is None else m, "nodes": {}}
    for conf in sorted(glob.glob(os.path.join(nodes_dir or "", "*", "v4", "config", "ossec.conf"))):
        n = log_alert_level(conf)
        out["nodes"][conf.split(os.sep)[-4]] = DEFAULT_LOG_ALERT_LEVEL if n is None else n
    out["used"] = min([out["master"]] + list(out["nodes"].values()))
    return out


def cmd_alert_levels(master_conf, nodes_dir, out=""):
    """alert-levels MASTER_OSSEC_CONF NODES_DIR [OUT]: alert_levels() as JSON in OUT; prints the level the ruleset tool
    must take when it is lower than the master's (the master's ossec.conf already gives the master's), else nothing."""
    d = alert_levels(master_conf, nodes_dir)
    if out:
        write(os.path.dirname(out) or ".", os.path.basename(out), d)
    if d["used"] < d["master"]:
        print(d["used"])
    return 0


def alert_level_set(conf, level):
    """alert-level-set OSSEC_CONF LEVEL: one <alerts> block with that log_alert_level at the end of a copy of ossec.conf
    (the last value wins, as Wazuh 4.x and the ruleset tool read it)."""
    with open(conf, "a") as f:
        f.write("\n<ossec_config>\n  <alerts>\n    <log_alert_level>%d</log_alert_level>\n  </alerts>\n</ossec_config>\n" % int(level))
    return 0


SECRET_TAG = re.compile(r"pass|secret|token|key|auth|cred|hook", re.I)


# the blocks whose <command> is a command line, which can hold a password (bundle_secrets.carried_values searches the
# same); an active response's <command> is the name of a <command> block, which the ruleset tool looks up
COMMAND_LINE_BLOCK = bundle_secrets.COMMAND_LINE_BLOCK


def conf_mask(conf):
    """conf-mask OSSEC_CONF: in a working copy of ossec.conf, the text of every element whose tag names a secret (the
    cluster <key>, an integration's <hook_url> and <api_key>, a password) written as *** (the ruleset tool masks the same
    tags in what it writes), and the command line of every <localfile> and command wodle too (the reports do not write
    them either): the copy holds no secret of the 4.x manager, and the rules, levels and active responses (their
    <command> names a <command> block) it is made for stay."""
    text = open(conf, encoding="utf-8", errors="surrogateescape").read()
    new = re.sub(r"<([A-Za-z_][\w.-]*)((?:\s[^<>]*)?)>([^<]*)</\1\s*>",
                 lambda m: "<%s%s>***</%s>" % (m.group(1), m.group(2), m.group(1)) if SECRET_TAG.search(m.group(1)) and m.group(3).strip() else m.group(0), text)
    new = COMMAND_LINE_BLOCK.sub(lambda b: re.sub(r"<command((?:\s[^<>]*)?)>([^<]*)</command\s*>",
                                                  lambda m: "<command%s>***</command>" % m.group(1) if m.group(2).strip() else m.group(0), b.group(0)), new)
    fd, tmp = excl_tmp(conf)
    with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(new)
    os.replace(tmp, conf)
    return 0


def rmig_pin():
    """What the build manifest says of the ruleset tool (manifest/builds.json, ruleset_tool): where it comes from."""
    return build_manifest().get("ruleset_tool") or {}


def rmig_commit(rmig_dir):
    """The ruleset tool's commit: the one the one-file build recorded beside its copy (SOURCE, "commit <sha>"), else the
    git checkout's HEAD, else ""."""
    try:
        for line in open(os.path.join(rmig_dir, "SOURCE")):
            if line.startswith("commit "):
                return line.split(None, 1)[1].strip()
    except OSError:
        pass
    try:
        return subprocess.run(["git", "-C", rmig_dir, "rev-parse", "HEAD"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              universal_newlines=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def rmig_version(rmig_dir):
    """The ruleset tool's version: the one the one-file build recorded (SOURCE, "version X"), else what its rmig/__init__.py
    says (rmig --version prints the same), else ""."""
    try:
        for line in open(os.path.join(rmig_dir, "SOURCE")):
            if line.startswith("version "):
                return line.split(None, 1)[1].strip()
    except OSError:
        pass
    try:
        m = re.search(r'__version__\s*=\s*"([^"]+)"', open(os.path.join(rmig_dir, "rmig", "__init__.py"), errors="replace").read())
        return m.group(1) if m else ""
    except OSError:
        return ""


def rmig_check(rmig_dir):
    """R1: the ruleset tool at rmig_dir knows what this tool passes it and reads from it: the mandatory review
    (RM-P-REVIEW-PENDING), --findings on migrate, plan and build, and --engine-limit on activate. An older rmig refuses
    --findings (exit 2) and never stops for the review. The commit is named when it is known (rmig_commit)."""
    need = {"rmig/reasons.py": "RM-P-REVIEW-PENDING", "rmig/cli.py": "--findings", "rmig/api/commands.py": "--engine-limit"}
    missing = []
    for rel, token in need.items():
        try:
            txt = open(os.path.join(rmig_dir, rel), errors="replace").read()
        except OSError:
            txt = ""
        if token not in txt:
            missing.append("%s (%s)" % (token, rel))
    head, ver = rmig_commit(rmig_dir), rmig_version(rmig_dir)
    at = (" %s" % ver if ver and ver != "unknown" else "") + ((" at commit %s" % head[:12]) if re.fullmatch(r"[0-9a-f]{40}", head or "") else "")
    if missing:
        print("ruleset tool %s%s is older than this tool needs: it lacks %s" % (rmig_dir, at, ", ".join(missing)))
        return 1
    print("ruleset tool %s%s: mandatory review, --findings and the detector cap known" % (rmig_dir, at))
    return 0


def _report_items(rwork):
    try:
        return json.load(open(os.path.join(rwork, "report.json"))).get("items") or []
    except (OSError, ValueError, AttributeError):
        return []


def ruleset_kinds(rwork):
    """Rule ids rmig left out because stock 5.0 covers them, the rules whose events give no finding (below the 4.x
    log_alert_level, or --findings mitre without a technique: tagged in their decoder, or untagged), and with --findings
    mitre the rules kept as findings because their events cannot be tagged: {"covered": {id: stock rule}, "telemetry":
    [id], "untagged": [id], "finding_untagged": [id]} from report.json and decisions.json."""
    try:
        cov = json.load(open(os.path.join(rwork, "decisions.json"))).get("covered") or {}
    except (OSError, ValueError, AttributeError):
        cov = {}
    out = {"covered": {}, "telemetry": [], "untagged": [], "finding_untagged": []}
    for it in _report_items(rwork):
        if it.get("kind") != "rule":
            continue
        rid = str(it.get("ref", "")).split(":", 1)[-1]
        codes = {c.get("code") for c in it.get("codes") or []}
        if COVERED_CODE in codes:
            out["covered"][rid] = (cov.get(rid) or {}).get("stock_rule") or "a stock 5.0 rule"
        elif "RM-R-TELEMETRY" in codes:
            out["telemetry"].append(rid)
        elif "RM-R-TELEMETRY-UNTAGGED" in codes:
            out["untagged"].append(rid)
        elif "RM-R-FINDING-UNTAGGED" in codes:
            out["finding_untagged"].append(rid)
    return out


def review_state(decisions_file):
    try:
        return (json.load(open(decisions_file)) or {}).get("review")
    except (OSError, ValueError, AttributeError):
        return None


def run_again():
    """How the person runs the tool again: the one-file tool's own name (WM_SELF), passed to every node step too."""
    return os.environ.get("WM_SELF") or "./wazuh-migrate.sh"


def review_customer(text, rwork, recipes=None):
    """rmig's review block speaks of rmig's own commands, files and codes ("then run plan again", "`activate` stops
    (`RM-P-REVIEW-PENDING`)", "decisions.json", "out/recipes/"): the person runs only this tool and answers in its
    decisions file. The same block, with each such instruction said the way this tool takes it."""
    shown = os.environ.get("DECISIONS_SHOWN") or "the decisions file"
    subs = (
        (r"^## Review before activate \(mandatory\)", lambda m: "## Review before activate"),
        (r"The review is mandatory: `activate` stops \(`RM-P-REVIEW-PENDING`\) until decisions\.json has `\"review\": \"accepted\"`( \(accepted\))?",
         lambda m: "The migrated rules are activated only once this review is accepted (\"review\": \"accepted\" in %s, section "
         "\"ruleset\")%s: the default run accepts it, as the tool recommends; a run with --ask asks you first"
         % (shown, ", and it is" if m.group(1) else "")),
        (r"compare each pair in decisions\.json \(`covered`\), and set `action` to `migrate`",
         lambda m: "compare each pair in %s (section \"ruleset\", part \"covered\"), and set \"action\" to \"migrate\"" % shown),
        (r"Apply, verify, then activate\.", lambda m: "The tool loads them, checks them against your 4.x alerts and activates them."),
        (r"Answer the entries of decisions\.json, then run plan again\.",
         lambda m: "Answer the questions listed under QUESTION, then run %s again." % run_again()),
        (r"\(out/recipes/\)", lambda m: "(%s)" % (recipes or os.path.join(rwork, "out", "recipes"))),
        (r"`--findings mitre`: ", lambda m: ""),
        (r"`([^`]*)`", lambda m: m.group(1)),
    )
    for rx, f in subs:
        text = re.sub(rx, f, text, flags=re.M)
    return text


REVIEW_ROWS = {"covered by 5.0 stock": "covered", "migrate": "migrate", "needs your decision": "decision",
               "manual recipe": "recipe", "not applicable": "not_applicable", "events, tagged": "telemetry",
               "events, untagged": "untagged", "findings, no tag possible": "finding_untagged"}


PERSON_REPORT = "report-for-you.md"


PLAIN_ROWS = (   # (count key of review_summary, row name, what it means) in the words of a person with no Wazuh 5.0.4 knowledge
    ("covered", "Covered by Wazuh 5.0.4", "Not migrated: a rule Wazuh 5.0.4 ships for the same source detects the same kind of "
     "attack. To migrate them anyway, choose so at the review question."),
    # E21-aio-same 1: at the review question (before loading) the row said the import "switches them on" and "asks you
    # about these" after the person had answered: the words now hold before and after the answers of that round
    ("migrate", "Migrated", "Converted for Wazuh 5.0.4. The import loads them and checks them against your old alerts, "
     "then switches them on if every check passes, or asks you first."),
    ("decision", "Your answers", "Your answers in the terminal decide what happens to them."),
    ("recipe", "To set up by hand", "Wazuh 5.0.4 cannot express them as rules: the written steps for each one are in %(recipes)s."),
    ("telemetry", "Events, no finding", "Their level is below the level Wazuh 4.x alerted from (log_alert_level), so Wazuh 4.x "
     "stored their events without an alert: Wazuh 5.0.4 stores them without a finding too. Each such event carries the "
     "Wazuh 4.x rule's ID, description and level."),
    ("untagged", "Events, no finding, not marked", "As the row above, but Wazuh 5.0.4 cannot check their conditions where it "
     "reads the events: their events are stored without the Wazuh 4.x rule's ID."),
    ("finding_untagged", "Findings without a technique", "RMIG_FINDINGS=mitre: no MITRE technique, but their events cannot be "
     "marked otherwise, so they stay findings, as the alerts Wazuh 4.x gave."),
    ("not_applicable", "Not needed", "Nothing in them changes what Wazuh 5.0.4 detects (they only group or adjust other "
     "rules, or Wazuh 4.x never loaded them)."),
)


# the note the ruleset tool writes on a rule it built from its stock equivalence table: what the Wazuh 5.0.4 version of the
# stock rule, group or decoder matches differently from the Wazuh 4.x one
STOCK_DIFFERENCE = re.compile(r"^Stock (rule|group|decoder) (\S+): (.+)$", re.S)
# the notes the ruleset tool 1.3.1 writes on a rule with child rules of the Wazuh 4.x stock ruleset: the rule gives a
# finding on events where Wazuh 4.x gave no alert of it
STOCK_CHILD = re.compile(r"^(rule \S+ raises a finding on the events of stock child rules? |stock child rule \S+ counts events)")


def ruleset_notes(rwork):
    """What the person's rules do differently on Wazuh 5.0.4, from the ruleset tool's own files (never changed here):
    "shadowed": {4.x rule: [other rules of theirs whose finding the same old events also gave]} (verification.json,
    the rules checked against the old alerts); "possible": [4.x rules that can give a finding together with a parent or
    a sibling the ruleset tool could not leave out] (report.json, RM-R-SHADOWING, those the check did not see);
    "not_stored": {decoder: [fields]} (report.json, RM-F-NOT-STORED: the decoder extracts the field, rules can check it,
    but its value is not kept in the event; a field answered in the decisions file is left out), with "proposed":
    {field: the Wazuh 5.0.4 field the decisions file proposes for it}; "alert_levels" (alert-levels.json beside the
    build) when the Wazuh 4.x managers of a cluster alerted from different levels; "differs": {4.x rule: [what the
    Wazuh 5.0.4 version of the stock rule it builds on matches differently]} (report.json, the notes the ruleset tool
    writes for a rule it built from its stock equivalence table); "stock_children": {4.x rule: [the ruleset tool's notes on
    its child rules of the Wazuh 4.x stock ruleset]} (report.json)."""
    out = {"shadowed": {}, "possible": [], "not_stored": {}, "proposed": {}, "checked": False, "differs": {}, "stock_children": {},
           "raised": raised_or_narrowed(rwork)}
    try:
        lv = json.load(open(os.path.join(rwork, "alert-levels.json")))
        if isinstance(lv, dict) and len(set([lv.get("master")] + list((lv.get("nodes") or {}).values()))) > 1:
            out["alert_levels"] = lv
    except (OSError, ValueError, AttributeError, TypeError):
        pass
    try:
        ver = json.load(open(os.path.join(rwork, "verification.json"))).get("rules") or []
        out["checked"] = True
    except (OSError, ValueError, AttributeError):
        ver = []
    for e in ver:
        if isinstance(e, dict) and e.get("shadowing") and e.get("result") == "REPRODUCED":
            out["shadowed"][str(e.get("rule_id_4x"))] = [str(x) for x in e["shadowing"]]
    try:
        fields = json.load(open(os.path.join(rwork, "decisions.json"))).get("fields") or {}
        answered = {k.lower() for k, e in fields.items() if isinstance(e, dict) and e.get("action")}
        proposed = {k.lower(): e["proposed"] for k, e in fields.items()
                    if isinstance(e, dict) and not e.get("action") and isinstance(e.get("proposed"), str) and e["proposed"]}
    except (OSError, ValueError, AttributeError):
        answered, proposed = set(), {}
    for it in _report_items(rwork):
        ref = str(it.get("ref", "")).split(":", 1)[-1]
        if it.get("kind") == "rule" and it.get("state") == "AUTO":
            for n in it.get("notes") or []:
                m = STOCK_DIFFERENCE.match(n) if isinstance(n, str) else None
                if m and ref:
                    w = "on the Wazuh 4.x %s %s: %s" % (m.group(1), m.group(2), m.group(3))
                    if w not in out["differs"].setdefault(ref, []):
                        out["differs"][ref].append(w)
                elif isinstance(n, str) and ref and STOCK_CHILD.match(n) and n not in out["stock_children"].setdefault(ref, []):
                    out["stock_children"][ref].append(n)
        for c in it.get("codes") or []:
            # only a rule the build wrote (AUTO) can give a finding: one left out, answered out or set up by hand cannot
            if c.get("code") == "RM-R-SHADOWING" and it.get("kind") == "rule" and it.get("state") == "AUTO" \
                    and ref not in out["shadowed"] and ref not in out["possible"]:
                out["possible"].append(ref)
            elif c.get("code") == "RM-F-NOT-STORED" and it.get("kind") == "decoder":
                f = [d for d in c.get("details") or [] if isinstance(d, str) and d.lower() not in answered]
                if f:
                    out["not_stored"].setdefault(ref, [])
                    out["not_stored"][ref] += [x for x in f if x not in out["not_stored"][ref]]
                    out["proposed"].update({x: proposed[x.lower()] for x in f if x.lower() in proposed})
    return out


def notes_words(notes, flow):
    """The plain report's sections for ruleset_notes(): what changed and what to do. [] when nothing."""
    out = []
    sh, pos = notes.get("shadowed") or {}, notes.get("possible") or []
    if sh or pos:
        out += ["## Rules that can give a finding together", "",
                "On Wazuh 4.x an event gave one alert, from the deepest of your rules that matched it. Your migrated rules do "
                "the same: each one leaves out the events of its child rules and of the rules Wazuh 4.x tried before it. "
                "Where the other rule is a Wazuh 5.0.4 rule, or its conditions cannot be left out, the same event gives a "
                "finding of both rules: more findings than Wazuh 4.x gave alerts, for those events.", ""]
        if sh:
            out += ["Seen in the check against your old alerts: " + "; ".join(
                "the events of rule %s also gave a finding of rule %s" % (r, " and ".join(o)) for r, o in sorted(sh.items())) + ".", ""]
        if pos:
            out += ["%s: rule%s %s." % ("Can happen too (the old alerts did not show it)" if notes.get("checked") else
                                        "Rules this can happen to", "" if len(pos) == 1 else "s", ", ".join(sorted(pos))), ""]
        out += ["What to do: count and search these events by the rule ID (rule.id) of the rule Wazuh 4.x alerted with; if "
                "you do not want the other rule's findings for them, someone who knows Wazuh 5.0.4 rules can add to that rule "
                "the conditions that leave these events out.", ""]
    dif, sc = notes.get("differs") or {}, notes.get("stock_children") or {}
    if dif or sc:
        out += ["## Rules on a Wazuh 4.x rule that Wazuh 5.0.4 matches differently", ""]
    if dif:
        rules = sorted(dif, key=lambda r: (len(r), r))
        out += ["These rules of yours build on a Wazuh 4.x rule that Wazuh 5.0.4 also has, so they were migrated. The Wazuh "
                "5.0.4 rule does not match exactly the same lines, so some of their findings can differ from the alerts "
                "Wazuh 4.x gave:", ""]
        out += ["- Rule %s, %s" % (r, "; ".join(dif[r])) for r in rules[:20]]
        if len(rules) > 20:
            out += ["- And %d more: see the full report named below." % (len(rules) - 20)]
        out += [""]
    if sc:
        rules = sorted(sc, key=lambda r: (len(r), r))
        out += ["These rules of yours have child rules of the Wazuh 4.x stock ruleset (a rule file of yours whose name sorts "
                "before a Wazuh 4.x rule file gives them such children). They were migrated, and they can give findings on "
                "events where Wazuh 4.x gave no alert of them; the ruleset tool says why:", ""]
        out += ["- Rule %s: %s" % (r, "; ".join(sc[r])) for r in rules[:20]]
        if len(rules) > 20:
            out += ["- And %d more: see the full report named below." % (len(rules) - 20)]
        out += [""]
    if dif or sc:
        out += ["What to do: nothing, unless those lines matter to you; then compare the rule's findings with your old alerts.", ""]
    lv = notes.get("alert_levels") or {}
    if lv:
        out += ["## Your managers alerted from different levels", "",
                "On Wazuh 4.x each manager gave alerts from the level in <alerts><log_alert_level> of its ossec.conf: %s. "
                "Your migrated rules are one set for the whole cluster, so they follow the lowest level, %s: a rule that "
                "gave alerts on any manager gives findings. For the events of the managers that had a higher level, the "
                "rules between the two levels now give findings that Wazuh 4.x did not give there." % (levels_words(lv), lv.get("used")), ""]
    ns = notes.get("not_stored") or {}
    if ns:
        pr = notes.get("proposed") or {}
        out += ["## Fields of your decoders that are not kept", "",
                "These fields of your decoders have no Wazuh 5.0.4 field to go to: your rules still check them, but their "
                "values are not kept in the events, and a finding title that used one on Wazuh 4.x leaves it out: " + "; ".join(
                    "decoder %s: %s" % (d, ", ".join(f)) for d, f in sorted(ns.items())) + ".", ""]
        if pr:
            out += ["For some of them the decisions file proposes a Wazuh 5.0.4 field (\"proposed\"): " + "; ".join(
                "%s: %s" % (f, w) for f, w in sorted(pr.items())) + ". A proposal is not used until you accept it.", ""]
        out += ["To keep one, map it to a Wazuh 5.0.4 field in %s, section \"ruleset\", \"fields\": set its \"action\" "
                "to \"map\" and \"wcs\" to the Wazuh 5.0.4 field (the proposed one, to accept it, or another: the field names "
                "are in %s), then run the same import again with --only ruleset. Events stored before keep the field empty." % (
                    flow or "the decisions file", os.path.join(os.path.dirname(flow) if flow else "/root/wazuh-migrate/import",
                                                               "reports", "wazuh-5.0.4-fields.csv")), ""]
    return out


def levels_words(lv):
    """"master 3, worker-1 2": the level each Wazuh 4.x manager alerted from (alert_levels())."""
    return ", ".join(["the master %s" % lv.get("master")] + ["%s %s" % (n, v) for n, v in sorted((lv.get("nodes") or {}).items())])


def cmd_ruleset_notes(rwork, out):
    """ruleset-notes RWORK OUT: ruleset_notes() as JSON in OUT (the import's To do list reads it)."""
    write(os.path.dirname(out) or ".", os.path.basename(out), ruleset_notes(rwork))
    return 0


# the conditions of a Wazuh 4.x rule, in the words of its element (inventory.json "conditions": elem, value, negate)
COND_WORDS = {"user": "user", "srcip": "source address", "dstip": "destination address", "srcport": "source port",
              "dstport": "destination port", "match": "text", "regex": "text", "hostname": "host name",
              "program_name": "program", "url": "URL", "action": "action", "status": "status", "id": "ID",
              "protocol": "protocol", "location": "log location", "system_name": "system name", "extra_data": "extra data",
              "srcgeoip": "source country", "dstgeoip": "destination country", "data": "data", "field": "field"}


def _cond_words(c):
    """One condition of a rule, short: 'user root', 'text "Failed"', 'not source address 10.0.0.1'."""
    if not isinstance(c, dict):
        return ""
    e = str(c.get("elem") or c.get("name") or "condition")
    v = " ".join(str(c.get("value") if c.get("value") is not None else c.get("pattern") or "").split())[:80]
    what = COND_WORDS.get(e, e)
    if e == "field" or c.get("name") and e not in COND_WORDS:
        what = "field %s" % (c.get("name") or e)
    if e in ("match", "regex"):
        v = '"%s"' % v
    return ("not " if c.get("negate") else "") + ("%s %s" % (what, v)).strip()


def raised_or_narrowed(rwork):
    """IDR review (RC 3): the rules of the person built on Wazuh 4.x stock rules (<if_sid>, <if_matched_sid>) or a stock
    group (<if_group>, <if_matched_group>: the stock rules in that group) that raised their level or narrowed their match,
    from what the ruleset tool read (work/inventory.json: the rule's level, its own conditions and fields, the rules or
    groups it builds on; work/stock-index.json: the stock rules' levels and groups). {rule id: plain words}. Only what the
    tool knows is said: with no stock level known, a rule is "narrowed" only (never "raised"); a rule that only describes
    again, or lowers the level (a narrowed rule below every level it builds on too), is not one of them. A group's rules
    can have many levels: raised is above all of them, lowered below all of them. Whether Wazuh 5.0.4 has a rule of its
    own for these events is not known here, so the words never say it gives them a finding. (<if_level> rules are never
    left out: the ruleset tool writes steps for them.)"""
    try:
        inv = json.load(open(os.path.join(rwork, "work", "inventory.json")))
    except (OSError, ValueError):
        return {}
    try:
        srules = [r for r in (json.load(open(os.path.join(rwork, "work", "stock-index.json"))).get("rules") or [])
                  if isinstance(r, dict)]
    except (OSError, ValueError, AttributeError):
        srules = []
    stock = {str(r.get("id")): r for r in srules}

    def level(r):
        return int(r["level"]) if str(r.get("level", "")).isdigit() else None

    out = {}
    for r in inv.get("rules") or [] if isinstance(inv, dict) else []:
        if not isinstance(r, dict):
            continue
        rid, par = str(r.get("id") or ""), (r.get("parents") or {}) if isinstance(r.get("parents"), dict) else {}
        on = [str(p) for k in ("if_sid", "if_matched_sid") for p in (par.get(k) or []) if str(p) in stock]
        groups = []
        for k in ("if_group", "if_matched_group"):
            v = par.get(k) or []
            for g in re.split(r"[\s,|]+", " ".join(v) if isinstance(v, list) else str(v)):
                members = [x for x in srules if g and g in (x.get("groups") or [])]
                if members and g not in [x[0] for x in groups]:
                    groups.append((g, members))
        if not rid or not (on or groups):
            continue
        try:
            lv = int(r.get("level"))
        except (TypeError, ValueError):
            continue
        plv = [level(stock[p]) for p in on]
        glv = [level(x) for _, m in groups for x in m]
        conds = [w for w in (_cond_words(c) for c in (r.get("conditions") or []) + (r.get("fields") or [])) if w]
        if r.get("lists"):
            conds.append("a CDB list")
        known = [x for x in plv + glv if x is not None]
        top = max(known) if known and None not in plv + glv else None
        # the lowest level it builds on: a stock rule's own, or a group's lowest level that gives an alert (above 0)
        lows = [x for x in plv if x is not None] + ([min(x for x in glv if x)] if any(glv) else [])
        low = max(lows) if lows and None not in plv else None
        raised = top is not None and lv > top
        narrowed = bool(conds) and (low is None or lv >= low)
        if not (raised or narrowed):
            continue
        parts = []
        if on:
            parts.append("the 4.x rule%s %s" % ("s" if len(on) > 1 else "", " and ".join(on)))
        for g, m in groups:
            ls = sorted({level(x) for x in m if level(x)}) or sorted({level(x) for x in m if level(x) is not None})   # those that alert
            if len(m) <= 3:
                what = "rule%s %s" % ("s" if len(m) > 1 else "", ", ".join(str(x.get("id")) for x in m))
                what += (", level %d" % ls[0]) if len(ls) == 1 else (", levels %d to %d" % (ls[0], ls[-1]) if ls else "")
            else:
                what = "%d rules, %s" % (len(m), ("level %d" % ls[0]) if len(ls) == 1 else ("levels %d to %d" % (ls[0], ls[-1])) if ls else "levels not known")
            parts.append("the 4.x group %s (%s)" % (g, what))
        base = " and ".join(parts)
        cw = " and ".join(conds[:4]) + (" and %d more condition(s)" % (len(conds) - 4) if len(conds) > 4 else "")
        if raised and not groups:
            w = "rule %s raised %s to level %d (%s %s)%s" % (rid, base, lv, "it has" if len(on) == 1 else "they have",
                                                             "level %d" % top if len(set(plv)) == 1 else "levels up to %d" % top,
                                                             " for %s" % cw if conds else "")
        elif raised:
            w = "rule %s raised %s to level %d%s" % (rid, base, lv, " for %s" % cw if conds else "")
        else:
            w = "rule %s narrowed %s to %s, at level %d" % (rid, base, cw, lv)
        w += (": on Wazuh 5.0.4 that alert is lost, and these events get a finding only from one of Wazuh 5.0.4's own rules, "
              "if one matches them, at that rule's level%s" % (", with no condition on %s" % cw if conds else ""))
        out[rid] = w
    return out


def _named_items(rwork, state):
    """E19-aio-same A5: the person's items in one state of the ruleset tool's report (report.json), as "rule 100203"."""
    out = []
    for it in _report_items(rwork):
        if it.get("state") == state:
            out.append("%s %s" % (it.get("kind") or "item", str(it.get("ref", "")).split(":", 1)[-1] or "?"))
    return out


def internal_items(rwork):
    """The items the ruleset tool (1.3.1 and later) failed on, left as written steps with RM-X-INTERNAL: an error of the
    tool, not a Wazuh 5.0.4 limit; its details are in work/errors.txt of the build. As _named_items ("rule 100501")."""
    return ["%s %s" % (it.get("kind") or "item", str(it.get("ref", "")).split(":", 1)[-1] or "?") for it in _report_items(rwork)
            if any(isinstance(c, dict) and c.get("code") == "RM-X-INTERNAL" for c in it.get("codes") or [])]


def internal_words(items, recipes, errors):
    """The sentence for the items the ruleset tool failed on (internal_items)."""
    one = len(items) == 1
    return ("The ruleset tool failed on %s: that is an error of the tool, not a Wazuh 5.0.4 limit. Set %s up by hand with "
            "the written steps in %s, and report the problem to Wazuh with the file %s." % (
                ", ".join(items[:20]) + (" and %d more" % (len(items) - 20) if len(items) > 20 else ""),
                "it" if one else "them", recipes, errors))


def migrated_rules(rwork, refused=()):
    """The rules the ruleset tool built ("rule 100500"), as its review counts them for the Migrated row: state AUTO and not
    covered, events without a finding, or findings with no tag; less those Wazuh 5.0.4 refused (their own row)."""
    out = []
    for it in _report_items(rwork):
        if it.get("kind") != "rule" or it.get("state") != "AUTO":
            continue
        codes = {c.get("code") for c in it.get("codes") or [] if isinstance(c, dict)}
        if codes & {COVERED_CODE, "RM-R-TELEMETRY", "RM-R-TELEMETRY-UNTAGGED", "RM-R-FINDING-UNTAGGED"}:
            continue
        rid = str(it.get("ref", "")).split(":", 1)[-1]
        if rid and rid not in refused:
            out.append("rule " + rid)
    return out


def _decision_rows(rwork, flow, n):
    """E19-aio-same A5: the "Your answers" row named the rules and still said "the import asks you about these" after the
    answer. The rules a question is about, from report.json; what the person answered, from the answers file (a 4.x rule
    it builds on, left out or not): one row per outcome, each naming its rules. None when report.json names none."""
    named = [x for x in _named_items(rwork, "DECISION") if x.startswith("rule ")]
    if not named:
        return None
    try:
        stock = (json.load(open(flow)).get("ruleset") or {}).get("stock") or {} if flow else {}
    except (OSError, ValueError, AttributeError):
        stock = {}
    left, answered, by_tool = {}, set(), set()
    for key, e in sorted(stock.items()):
        if not isinstance(e, dict):
            continue
        for u in e.get("used_by") or []:
            r = "rule " + str(u).split(":", 1)[-1]
            if e.get("leave_out"):
                left[r] = str(key).replace(":", " ")
                if e.get("decided_by") == "tool-recommended":
                    by_tool.add(r)
            elif e.get("selection") or e.get("integration"):
                answered.add(r)
    rows = []
    # IDR review (RC 3): a left-out rule that raised its 4.x rule's level or narrowed its match loses that on Wazuh 5.0.4:
    # never "recommended", its own row, what changes said per rule
    lost = raised_or_narrowed(rwork)
    gone = [r for r in named if r in left and r.split(" ", 1)[-1] in lost]
    if gone:
        rows.append((LOST_ROW, len(gone), "Each builds on a Wazuh 4.x rule or group that Wazuh 5.0.4 does not have, and asked more of "
                     "it: %s. Set them up again on Wazuh 5.0.4 if you need them." % "; ".join(
                         lost[r.split(" ", 1)[-1]] for r in gone[:20]) + (" And %d more: see %s." % (len(gone) - 20, flow or "the decisions file")
                                                                           if len(gone) > 20 else "")))
    # B11 (E23-cluster-rpm F1): a rule the tool left out (its recommended answer, nobody was asked) is never "as you chose"
    for label, lo in (("Left out by the tool (recommended)", [r for r in named if r in left and r in by_tool and r not in gone]),
                      ("Left out, as you chose", [r for r in named if r in left and r not in by_tool and r not in gone])):
        if lo:
            rows.append((label, len(lo), "Each builds on a Wazuh 4.x rule or group that Wazuh 5.0.4 does not have: %s. "
                         "Set them up again on Wazuh 5.0.4 if you need them." % "; ".join("%s (on the 4.x %s)" % (r, left[r]) for r in lo[:20])))
    an = [r for r in named if r in answered and r not in left]
    if an:
        rows.append(("Your answers", len(an), "Answered in the terminal: %s." % ", ".join(an[:20])))
    op = [r for r in named if r not in left and r not in answered]
    if op:
        rows.append(("Your answers", len(op), "Your answers in the terminal decide these: %s." % ", ".join(op[:20])))
    return rows


# its title says only what is sure: whether Wazuh 5.0.4 has a rule of its own for these events is not known here
LOST_ROW = "Left out: their level or condition is lost"


# E20-aio-same: the Migrated row at the activation question said the import "switches them on" while the person could
# still keep them off: until the answer it says "if you say yes", then the result
MIGRATED_WORDS = {"pending": "Converted for Wazuh 5.0.4, loaded and checked against your old alerts; switched on if you say yes.",
                  "on": "Converted for Wazuh 5.0.4, checked against your old alerts and switched on.",
                  "off": "Converted for Wazuh 5.0.4 and checked against your old alerts; not switched on, as you chose.",
                  # the default run asked nothing: the tool kept them off (some did not give the same alerts)
                  "off-tool": "Converted for Wazuh 5.0.4 and checked against your old alerts; not switched on, as the tool recommends: "
                              "some did not give the same alerts as on Wazuh 4.x."}
RULES_ON_WORDS = "To switch them on, run: sudo %s import --rules-on"


def activation_by_tool(flow):
    """True when the answer to "switch your rules on?" was the tool's (nobody was asked)."""
    try:
        e = [x for x in (json.load(open(flow)).get("ruleset-activate") or []) if isinstance(x, dict) and x.get("id") == "activate"]
    except (OSError, ValueError, TypeError, AttributeError):
        return False
    return bool(e) and e[-1].get("decided_by") in ("tool", "tool-recommended")


def verify_failures_words(rwork):
    """The plain report's section on the rules the check against the old alerts did not reproduce (the ruleset tool's
    verification.json, NOT_REPRODUCED and NOT_SILENCED): each rule, how many of its old alerts gave its finding, and the
    reason the tool gives. The To do line that leaves the rules off points to this report. [] when none."""
    try:
        ver = json.load(open(os.path.join(rwork, "verification.json"))).get("rules") or []
    except (OSError, ValueError, AttributeError):
        return []
    bad = [e for e in ver if isinstance(e, dict) and e.get("result") in ("NOT_REPRODUCED", "NOT_SILENCED")]
    if not bad:
        return []

    def one(x):
        return " ".join(str(x).split())[:300]
    items = []
    for e in bad[:20]:
        why = "; ".join(one(w) for w in (e.get("not_met") or [])[:5] if str(w).strip()) or "the ruleset tool gives no reason"
        n, m = int(e.get("matched") or 0), int(e.get("samples") or 0)
        if e.get("result") == "NOT_SILENCED":
            items.append("- Rule %s (it silences other rules): on Wazuh 5.0.4 the rules it silences still give findings "
                         "for its old alerts. Why: %s." % (one(e.get("rule_id_4x")), why.rstrip(".")))
        elif m:
            items.append("- Rule %s: %d of %d of its old alerts gave its finding on Wazuh 5.0.4. Why not the others: %s."
                         % (one(e.get("rule_id_4x")), n, m, why.rstrip(".")))
        else:
            items.append("- Rule %s: not checked against its old alerts. Why: %s." % (one(e.get("rule_id_4x")), why.rstrip(".")))
    if len(bad) > 20:
        items.append("- And %d more: see the ruleset tool's verification.md, in %s." % (len(bad) - 20, rwork))
    return ["## Rules that did not give the same alerts as on Wazuh 4.x", "",
            "The import checked your migrated rules against your old alerts (the first ones of each rule). These did not "
            "give the same findings on Wazuh 5.0.4:", ""] + items + [""]


def person_report(rwork, flow=None, activation=None):
    """E17-cluster-deb C8, E18 (A2, D2): the report the review and activation questions point to, in plain words. The
    ruleset tool's own report.md speaks of its codes, files and commands; this one is built from its counts only: what
    happened to the person's rules, what each count means, the rules left out and why, and the full report named for
    someone who knows Wazuh 5.0.4. It never asks the person to edit a file (the import asks in the terminal), never lists an
    answered question as waiting, and names each path once. Returns its path (the full report's when it cannot be
    written)."""
    rep = os.path.join(rwork, "report.md")
    counts = {}
    try:
        for l in open(rep, errors="replace").read().splitlines():
            m = re.match(r"^\|\s*([^|]+?)\s*\|\s*(\d+)\s*\|", l)
            if m and m.group(1).lower() in REVIEW_ROWS:
                counts[REVIEW_ROWS[m.group(1).lower()]] = int(m.group(2))
    except OSError:
        return rep
    na = not_applicable_items(rwork)
    try:
        refused = [x for x in json.load(open(os.path.join(rwork, REFUSED_RULES))) if isinstance(x, dict)]
    except (OSError, ValueError, TypeError):
        refused = []
    if refused and counts.get("migrate"):
        counts["migrate"] = max(0, counts["migrate"] - len(refused))
    # switched on, but no detector runs them: their own row, never "switched on"
    _, idle = not_running(os.path.join(rwork, NO_DETECTOR)) if activation == "on" else (None, [])
    idle_ids = [str(x.get("id")) for x in idle]
    if idle and counts.get("migrate"):
        counts["migrate"] = max(0, counts["migrate"] - len(idle))
    if counts.get("not_applicable"):
        counts["not_applicable"] = max(0, counts["not_applicable"] - len(not_applicable_items(rwork, stock_too=True)))
    lines = ["# Your rules on Wazuh 5.0.4", "",
             "What the import does with your own rules, decoders and lists. Wazuh 5.0.4 already detects most attacks on the "
             "usual sources with its own rules: the import migrates only those of yours it does not cover. It loads them once "
             "this review is accepted: the default run accepts it, as the tool recommends; a run with --ask asks you first.", ""]
    flow = flow or os.environ.get("MIGRATION_DECISIONS") or ""
    rows = []
    for k, name, what in PLAIN_ROWS:
        if not counts.get(k):
            continue
        what = what % {"recipes": os.path.join(rwork, "out", "recipes")}
        if k == "migrate" and activation in MIGRATED_WORDS:
            what = MIGRATED_WORDS["off-tool" if activation == "off" and flow and activation_by_tool(flow) else activation]
            if activation == "off":     # the one command, as it runs: no file, no flag of the ruleset tool, no password
                what += " " + RULES_ON_WORDS % os.environ.get("WM_SELF_CMD", "./wazuh-migrate.sh") + "."
        if k == "decision":
            dr = _decision_rows(rwork, flow, counts[k])
            if dr:
                rows += dr
                continue
        if k == "migrate":      # S13-005: the Migrated row names its rules, as the other rows do
            mig = migrated_rules(rwork, {str(x.get("id")) for x in refused} | set(idle_ids))
            if mig:
                what = what.replace("Converted for Wazuh 5.0.4", "Converted for Wazuh 5.0.4 (%s%s)" % (
                    ", ".join(mig[:20]), " and %d more" % (len(mig) - 20) if len(mig) > 20 else ""), 1)
        if k == "recipe":       # E19-aio-same A5: which rules
            internal = internal_items(rwork)    # the ruleset tool failed on them: not a Wazuh 5.0.4 limit
            named = [x for x in _named_items(rwork, "RECIPE") if x not in internal]
            if named:
                what = what.replace("Wazuh 5.0.4 cannot express them as rules:", "Wazuh 5.0.4 cannot express them as rules (%s):" % ", ".join(named[:20]))
            if internal:
                words = internal_words(internal, os.path.join(rwork, "out", "recipes"), os.path.join(rwork, "work", "errors.txt"))
                what = what + " " + words if named else words
        rows.append((name, counts[k], what))
    if any(r[0] == LOST_ROW for r in rows):
        lines[2] = lines[2].replace("the import migrates only those of yours it does not cover.",
                                    "the import migrates only those of yours it does not cover. The rules under \"%s\" "
                                    "raised a level or narrowed a match: that is lost on Wazuh 5.0.4 unless you set them up "
                                    "again." % LOST_ROW)
    if refused:
        rows.append(("Left out, refused by Wazuh 5.0.4", len(refused), "Converted, but Wazuh 5.0.4 refuses them, so they are not "
                     "loaded; the other rules that came with them are. Set them up by hand on Wazuh 5.0.4: "
                     + "; ".join(refused_words(x) for x in refused[:20]) + (" and %d more" % (len(refused) - 20) if len(refused) > 20 else "")
                     + "."))
    if idle:
        rows.append(("Loaded, but no detector runs them", len(idle), "Converted for Wazuh 5.0.4 and loaded, but no detector runs "
                     "them, so they give no findings: %s. Try again with: sudo %s import --rules-on. If it still names them, "
                     "create a detector for them in the Wazuh 5.0.4 dashboard (Security Analytics > Detectors), on the index the "
                     "full report's table \"Detector, Status, Rules, Index\" gives." % (
                         ", ".join("rule " + i for i in idle_ids[:20]) + (" and %d more" % (len(idle_ids) - 20) if len(idle_ids) > 20 else ""),
                         os.environ.get("WM_SELF_CMD", "./wazuh-migrate.sh"))))
    if rows:
        lines += ["| Your rules | How many | What it means |", "|---|---:|---|"] + ["| %s | %d | %s |" % r for r in rows] + [""]
    else:
        lines += ["None of your rules needed migrating.", ""]
    try:
        cov = sorted(ruleset_kinds(rwork)["covered"].items())
    except Exception:
        cov = []
    if cov:
        lines += ["Covered by Wazuh 5.0.4: " + "; ".join("rule %s by %s" % (r, re.sub(r"\s*\([0-9a-f-]{8,}\)", "", str(st)).replace(" (exact)", ""))
                                                    for r, st in cov[:20]) + ".", ""]
    if na:
        lines += ["Not needed on Wazuh 5.0.4: " + "; ".join(na) + ".", ""]
    cl = custom_lists(rwork)
    if cl:      # a migrated list was named only in the ruleset tool's full report
        lines += ["Your lists, migrated with the rules that use them: " + "; ".join(cl) + ".", ""]
    lines += verify_failures_words(rwork)
    lines += notes_words(ruleset_notes(rwork), flow)
    lines += ["For someone who knows Wazuh 5.0.4, the ruleset tool's full report: %s" % rep, ""]
    out = os.path.join(rwork, PERSON_REPORT)
    try:
        with open(out, "w") as h:
            h.write("\n".join(lines))
    except OSError:
        return rep
    return out


def publish_recipes(rwork, reports):
    """E20-aio-same: the written steps for the rules to set up by hand, copied beside the plain report
    (import/reports/recipes): the review question named the build's folder, the report the applied one. The monitors the
    recipes name (monitors/<rule>.json) come with them: the ruleset tool writes them in out/recipes/monitors (1.1.0 and
    later); one built with an older ruleset tool, for testing, has them in out/monitors, copied to the same place. Its
    path, or None when there are none."""
    src = os.path.join(rwork, "out", "recipes")
    if not os.path.isdir(src):
        return None
    dst = os.path.join(reports, "recipes")
    try:
        shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(src, dst)
        mon = os.path.join(rwork, "out", "monitors")
        if os.path.isdir(mon) and not os.path.exists(os.path.join(dst, "monitors")):
            shutil.copytree(mon, os.path.join(dst, "monitors"))
    except OSError:
        return None
    return dst


def publish_recipes_cmd(rwork, reports):
    """publish-recipes RWORK REPORTS: publish_recipes for migrate.sh; prints where they are."""
    p = publish_recipes(rwork, reports)
    if p:
        print("recipes: %s" % p)
    return 0


def full_report_words(text):
    """The ruleset tool's own report as the import keeps it (reports/ruleset-report-full.md): its review is called
    "mandatory" and said to stop `activate` until decisions.json accepts it, while the import's default run accepts it
    as the tool recommends (and --ask asks). Only those words change."""
    text = text.replace("## Review before activate (mandatory)", "## Review before activate")
    return re.sub(r"The review is mandatory: `activate` stops \(`RM-P-REVIEW-PENDING`\) until decisions\.json has "
                  r"`\"review\": \"accepted\"`( \(accepted\))?\.?",
                  lambda m: "The migrated rules are activated only once this review is accepted%s: the import's default run "
                  "accepts it, as the tool recommends; a run with --ask asks you first." % (", and it is" if m.group(1) else ""), text)


def publish_person_report(rwork, reports, flow=None):
    """E18-cluster-rpm R4: the plain report as reports/ruleset-report.md (the ruleset tool's own beside it as
    ruleset-report-full.md, and named so in it), as migrate.sh ruleset_reports keeps them; its path, or None."""
    src = person_report(rwork, flow)
    full = os.path.join(rwork, "report.md")
    if not src.endswith(PERSON_REPORT):
        return None
    try:
        os.makedirs(reports, exist_ok=True)
        with open(full, errors="replace") as h:
            ftext = h.read()
        with open(os.path.join(reports, "ruleset-report-full.md"), "w") as h:
            h.write(full_report_words(ftext))
        text = open(src, errors="replace").read().replace(full, os.path.join(reports, "ruleset-report-full.md"))
        pub = publish_recipes(rwork, reports)
        if pub:
            text = text.replace(os.path.join(rwork, "out", "recipes"), pub)
        out = os.path.join(reports, "ruleset-report.md")
        with open(out, "w") as h:
            h.write(text)
        return out
    except OSError:
        return None


def review_summary(rwork):
    """The counts of the review block's table (rules covered by 5.0, migrated, waiting for a decision, left as a manual
    recipe, not applicable), the covered rules with their stock rule, and where the whole report is: what the prompt
    shows in place of the block."""
    out = {"report": os.path.join(rwork, "report.md"), "recipes": os.path.join(rwork, "out", "recipes")}
    try:
        for l in open(out["report"], errors="replace").read().splitlines():
            m = re.match(r"^\|\s*([^|]+?)\s*\|\s*(\d+)\s*\|", l)
            if m and m.group(1).lower() in REVIEW_ROWS:
                out[REVIEW_ROWS[m.group(1).lower()]] = int(m.group(2))
    except OSError:
        pass
    try:
        m = re.search(r"^log_alert_level (\d+)", open(os.path.join(rwork, "report.md"), errors="replace").read(), re.M)
        if m:
            out["log_alert_level"] = int(m.group(1))
    except OSError:
        pass
    out["report"] = person_report(rwork)      # E17 C8: the question points to the plain one
    out["covered_rules"] = dict(sorted(ruleset_kinds(rwork)["covered"].items()))
    out["recipe_items"] = _named_items(rwork, "RECIPE")      # "rule 100203": the To do list names them
    out["internal_items"] = internal_items(rwork)            # those the ruleset tool failed on (RM-X-INTERNAL)
    if out["internal_items"]:
        out["internal_errors"] = os.path.join(rwork, "work", "errors.txt")
    out["not_applicable_items"] = not_applicable_items(rwork)
    if out.get("not_applicable"):
        out["not_applicable"] = max(0, out["not_applicable"] - len(not_applicable_items(rwork, stock_too=True)))
    return out


RULE_GROUPS = ("covered", "migrate", "telemetry", "untagged", "finding_untagged", "decision", "recipe", "not_applicable")


def not_migrated(rwork, flow="", home=""):
    """RC 3 testing: the import said "no rule of yours needed migrating" while rules were left out or had to be set up by
    hand, and its rules line counted only the rules Wazuh 5.0.4 refused. (left out, by hand, refused, your rules): left
    out are the rules a question was about that were left out (each builds on Wazuh 4.x content Wazuh 5.0.4 does not
    have; all of that row when the report names none); by hand are the manual recipes and the rules Wazuh 5.0.4 refuses
    alone; refused are the rules of a file Wazuh 5.0.4 refused whole (set aside). Your rules: every custom rule in the
    ruleset tool's review."""
    s = review_summary(rwork)
    mine = sum(int(s.get(k) or 0) for k in RULE_GROUPS)
    named = [x for x in _named_items(rwork, "DECISION") if x.startswith("rule ")]
    if named:
        try:
            stock = (json.load(open(flow)).get("ruleset") or {}).get("stock") or {} if flow else {}
        except (OSError, ValueError, AttributeError):
            stock = {}
        # a rule on 4.x stock content that the build left undone is left out, whatever its answer says now (an answer
        # changed to bring it back counts once a load built the rule)
        out_ = {"rule " + str(u).split(":", 1)[-1] for e in stock.values() if isinstance(e, dict) for u in e.get("used_by") or []}
        left = len([r for r in named if r in out_])
    else:
        left = int(s.get("decision") or 0)
    hand, refused = int(s.get("recipe") or 0), 0

    def jl(name):
        try:
            return json.load(open(os.path.join(home, name))) if home else None
        except (OSError, ValueError):
            return None
    d = jl("ruleset-refused-rules.json")
    if isinstance(d, list):
        hand += len([x for x in d if isinstance(x, dict)])
    d = jl("ruleset-set-aside.json")
    if isinstance(d, dict):
        refused = sum(max(len(v.get("rules") or []), 1) for v in d.values() if isinstance(v, dict))
    return left, hand, refused, max(mine, left + hand + refused)


def not_migrated_words(rwork, flow="", home=""):
    """not-migrated-words RWORK FLOW HOME: "N of your M rules not migrated: X left out, Y to set up by hand, Z refused by
    Wazuh 5.0.4 (see To do later)", or nothing when every rule of yours is migrated, covered or not needed."""
    left, hand, refused, mine = not_migrated(rwork, flow, home)
    if left + hand + refused:
        parts = (["%d left out" % left] if left else []) + (["%d to set up by hand" % hand] if hand else []) + \
            (["%d refused by Wazuh 5.0.4" % refused] if refused else [])
        print("%d of your %d rules not migrated: %s (see To do later)" % (left + hand + refused, mine, ", ".join(parts)))
    return 0


NOT_APPLICABLE_WHY = {"RM-R-GROUPING-ONLY": "it only groups other rules, which keep its conditions",
                      "RM-R-DUPLICATE-ID": "another rule has the same id, so 4.x never used it",
                      "RM-R-FILE-SHADOWED": "4.x never loads its file",
                      "RM-R-PARENT-NOT-LOADED": "the rule it builds on is not loaded, so 4.x never used it"}


# the lists the 4.x package itself ships: not the site's (E15: aws-sources was listed as the person's "Not needed" item)
STOCK_LISTS = re.compile(r"(^|/)etc/lists/(audit-keys|security-eventchannel|amazon/aws-(eventnames|sources)|"
                         r"malicious-ioc/(malicious-ip|malicious-domains|malware-hashes))(\.cdb)?$")


def not_applicable_items(rwork, stock_too=False):
    """The custom items the ruleset tool found nothing to migrate in, each with why in plain words: ["rule 100200 (it
    only groups other rules, which keep its conditions)", ...] (report.json, state NOT_APPLICABLE). The package's own
    lists are left out (stock_too: only them, for the count)."""
    out = []
    for it in _report_items(rwork):
        if it.get("state") != "NOT_APPLICABLE":
            continue
        kind = it.get("kind") or "item"
        ref = str(it.get("ref", "")).split(":", 1)[-1] or "?"
        if bool(kind == "list" and STOCK_LISTS.search(ref)) != stock_too:
            continue
        why = next((NOT_APPLICABLE_WHY[c.get("code")] for c in it.get("codes") or [] if c.get("code") in NOT_APPLICABLE_WHY),
                   "nothing in it changes how Wazuh 5.0.4 works")
        out.append("%s %s (%s)" % (kind, ref, why))
    return out[:20]


def custom_lists(rwork):
    """The person's own CDB lists the ruleset tool migrated (report.json, kind list, state AUTO; the package's own lists
    left out): "etc/lists/bad-hosts (approximate: <the ruleset tool's words>)"; an exact one by its name alone."""
    out = []
    for it in _report_items(rwork):
        if it.get("kind") != "list" or it.get("state") != "AUTO":
            continue
        ref = str(it.get("ref", "")).split(":", 1)[-1]
        if not ref or STOCK_LISTS.search(ref):
            continue
        how = it.get("fidelity") or ""
        why = "; ".join(" ".join(str(c.get("text") or "").split()).rstrip(".") for c in it.get("codes") or []
                        if isinstance(c, dict) and c.get("code") != "RM-X-TRANSLATED" and c.get("text"))
        out.append("%s (%s%s)" % (ref, how, ": " + why if why else "") if how and how != "exact" else ref)
    return out[:20]


def ruleset_review_show(rwork, flow=""):
    """R1: the block "Review before activate" of rmig's report.md, as the user must read it, then the rules
    left out because stock 5.0 covers them (each with its stock rule and how to build it anyway), the telemetry
    rules and the path to the whole report."""
    rep = os.path.join(rwork, "report.md")
    try:
        lines = open(rep, errors="replace").read().splitlines()
    except OSError:
        print("ruleset review: no report.md in %s" % rwork)
        return 0
    block, on = [], False
    for l in lines:
        if l.startswith(RMIG_REVIEW_BLOCK):
            on = True
        elif on and l.startswith("## "):
            break
        if on:
            block.append(l)
    reports = os.path.join(os.path.dirname(os.path.abspath(flow)), "reports") if flow else None
    recipes = publish_recipes(rwork, reports) if reports else None
    print("---- the ruleset tool's review (%s) ----" % rep)
    for line in review_lines(review_customer("\n".join(block).strip(), rwork, recipes) or "(the ruleset report has no \"Review before activate\" block: the ruleset tool is older than the one this tool needs)"):
        print(line)
    k = ruleset_kinds(rwork)
    if k["covered"]:
        print("left out because stock 5.0 covers them (not built, not \"rules not active\" at the finish):")
        for rid, stock in sorted(k["covered"].items()):
            print("  rule %s: %s" % (rid, stock))
        print("  to build one anyway: \"action\": \"migrate\" in its entry of the \"covered\" part of the ruleset decisions")
    if k["telemetry"] or k["untagged"]:
        print("events without a finding (below the 4.x log_alert_level, as Wazuh 4.x stored them without an alert%s): %d "
              "rule(s) tagged in their decoder (rule.id, rule.description, rule.level of the 4.x rule), %d untagged: %s" % (
                  "; or with RMIG_FINDINGS=mitre, no MITRE technique" if os.environ.get("RMIG_FINDINGS") == "mitre" else "",
                  len(k["telemetry"]), len(k["untagged"]), ", ".join(sorted(k["telemetry"] + k["untagged"], key=lambda x: (len(x), x))[:20])))
    print("the whole report: %s" % rep)
    print("----")
    if flow:
        d = load(os.path.dirname(flow) or ".", os.path.basename(flow)) or {}
        h = d.get("ruleset-hints") if isinstance(d.get("ruleset-hints"), dict) else {}
        h["review"] = review_summary(rwork)
        # E18-cluster-rpm R4: the review question names the plain report where the import keeps it (import/reports)
        h["review"]["report"] = publish_person_report(rwork, reports, flow) or h["review"].get("report")
        if recipes:     # E20-aio-same: the one recipes folder the report names too
            h["review"]["recipes"] = recipes
        d["ruleset-hints"] = h
        write(os.path.dirname(flow) or ".", os.path.basename(flow), d)
    return 0


def ruleset_review_ask(flow, rwork, own_file=""):
    """R1: rmig's activate stops (RM-P-REVIEW-PENDING, --force does not skip it) until its decisions.json says
    "review": "accepted". The question goes into the flow's decisions file, section "ruleset" (rmig's decisions.json,
    which the next run carries into rmig), or stays in RMIG_DECISIONS when the user keeps a file of their own. Exit 0:
    accepted; 3: open, the run stops before the freeze. The tool never writes "accepted": only the user does."""
    if review_state(os.path.join(rwork, "decisions.json")) == "accepted":
        print("ruleset review: accepted (\"review\": \"accepted\" in %s)" % (own_file or "%s, section \"ruleset\"" % (os.environ.get("DECISIONS_SHOWN") or flow)))
        return 0
    if own_file:
        where = "%s (your own ruleset decisions file)" % own_file
    else:
        d = load(os.path.dirname(flow) or ".", os.path.basename(flow)) or {}
        sec = d.get("ruleset")
        if not isinstance(sec, dict) or not sec:
            try:
                sec = json.load(open(os.path.join(rwork, "decisions.json")))
            except (OSError, ValueError):
                sec = {"version": 1}
        if sec.get("review") != "accepted":
            sec["review"] = None
        d["ruleset"] = sec
        write(os.path.dirname(flow) or ".", os.path.basename(flow), d)
        where = "%s, section \"ruleset\"" % (os.environ.get("DECISIONS_SHOWN") or flow)
    print("RULESET REVIEW OPEN: the migrated rules are not activated until you accept the review. Read the block "
          "\"Review before activate\" above (the whole report: %s), then set \"review\" to \"accepted\" in %s and run %s "
          "again. Nothing is answered for you."
          % (os.path.join(rwork, "report.md"), where, run_again()))
    return 3


# report.md takes the run log's lines that start with these as the tool's own decisions and notes
TOOL_LINE = re.compile(r"^\s*(decided by the tool:|The tool took the recommended answer:|WARN\b)")


def review_lines(text):
    """The lines of the ruleset tool's review block, as printed. The block quotes the 4.x rules' own text (a description
    can hold a line break), so a line that would read as one of the tool's decisions or notes is printed quoted."""
    return [("> " + l) if TOOL_LINE.match(l) else l for l in text.split("\n")]


def ruleset_review(action, *args):
    return {"show": ruleset_review_show, "ask": ruleset_review_ask}[action](*args)


def ruleset_answers_differ(answered, fresh):
    """R1: the flow's ruleset section holds an answer rmig's fresh decisions.json lacks (a null review is no answer)."""
    def norm(p):
        d = json.load(open(p))
        if d.get("review") is None:
            d.pop("review", None)
        return d
    try:
        return 0 if norm(answered) != norm(fresh) else 1
    except (OSError, ValueError, AttributeError):
        return 1


OPEN_WORDS = {"RM-F-UNMAPPED": "the field %s has no 5.0 field yet",
              "RM-R-FINDING-DECISION": "looks like a security finding but has no MITRE technique (%s)",
              "RM-R-FEED-NO-SELECTOR": "needs a check that picks its events (%s)",
              "RM-S-NO-EQUIVALENT": "builds on 4.x stock content 5.0 has no equivalent for (%s)",
              "RM-S-INVALID-ENTRY": "the answer about the 4.x stock content it builds on cannot be used (%s)",
              "RM-S-WIN-CONDITION": "a Windows condition has no 5.0 field (%s)",
              "RM-D-JSON-CATCHALL": "the decoder takes any JSON event and needs a check that picks its events (%s)",
              "RM-D-STOCK-PARENT": "its parent decoder is stock 4.x content (%s)"}


def open_words(code, details):
    """One waiting item's reason in words, without the ruleset tool's code."""
    d = ", ".join(details or []).strip()
    w = OPEN_WORDS.get(code)
    if w:
        return (w % d) if d else re.sub(r" \(%s\)| %s", "", w)
    return d or "it waits for an answer"


def ruleset_open(rwork):
    """ruleset-open <rmig workdir>: the items rmig's last plan left waiting for an answer (state DECISION), one line each
    with the entries that would close them. Exit 1 when there is one."""
    try:
        items = json.load(open(os.path.join(rwork, "report.json"))).get("items") or []
    except (OSError, ValueError, AttributeError):
        return 0
    n = 0
    for it in items:
        if it.get("state") != "DECISION":
            continue
        n += 1
        why = [open_words(c.get("code"), c.get("details")) for c in it.get("codes") or [] if c.get("state") == "DECISION"]
        print("  %s (%s): %s" % (str(it.get("ref") or it.get("uid")).replace("rule:", "rule "), it.get("origin") or it.get("file") or "?", "; ".join(w.strip() for w in why) or "a decision"))
    return 1 if n else 0


def _merge_new(old, new):
    """Entries of `new` that `old` lacks are added (recursively); every value already in `old` is kept as written."""
    if not isinstance(old, dict) or not isinstance(new, dict):
        return old
    out = dict(old)
    for k, v in new.items():
        out[k] = _merge_new(old[k], v) if k in old else v
    return out


def ruleset_merge(where, target, rmig_decisions):
    """ruleset-merge flow|own <file> <rmig decisions.json>: rmig's plan opened new questions from the first answers (a
    field once a covered rule is answered "migrate", a findings entry once a stock reference is answered). They go where
    the user answers: the flow file's "ruleset" section, or the user's own RMIG_DECISIONS file; every answer already
    there is kept as written."""
    new = json.load(open(rmig_decisions))
    d = load(os.path.dirname(target) or ".", os.path.basename(target)) or {}
    if where == "flow":
        d["ruleset"] = _merge_new(d.get("ruleset") or {}, new)
    else:
        d = _merge_new(d, new)
    write(os.path.dirname(target) or ".", os.path.basename(target), d)
    return 0


def _stock4_rules(src):
    """{rule id: {"decoded_as", "if_sid": [...], "groups": [...]}} of the 4.x rule files under <src>/ruleset/rules (and
    <src>/etc/rules): a line reader, since 4.x rule files are not one XML document."""
    rules, top, cur = {}, [], None
    for d in (os.path.join(src, "ruleset", "rules"), os.path.join(src, "etc", "rules")):
        for f in sorted(glob.glob(os.path.join(d, "*.xml"))):
            try:
                text = open(f, errors="replace").read()
            except OSError:
                continue
            text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
            for line in text.splitlines():
                m = re.search(r'<group\s+name="([^"]*)"', line)
                if m and cur is None:
                    top = [g.strip() for g in m.group(1).split(",") if g.strip()]
                m = re.search(r'<rule\s+id="(\d+)"', line)
                if m:
                    cur = rules.setdefault(m.group(1), {"decoded_as": None, "if_sid": [], "groups": list(top), "conds": 0})
                    cur["conds"] += 1 if re.search(r'<rule\s[^>]*\b(frequency|timeframe)=', line) else 0
                if cur is not None:
                    cur["conds"] += len(re.findall(r"<(%s)\b" % "|".join(RULE_CONDITIONS), line))
                    m = re.search(r"<description>([^<]*)</description>", line)   # E17 S8: what the rule does, in its words
                    if m and not cur.get("description"):
                        cur["description"] = re.sub(r"\s+", " ", m.group(1)).strip()
                    for tag, val in re.findall(r"<(decoded_as|if_sid|if_matched_sid|group|if_group)>([^<]*)</\1>", line):
                        vals = [v.strip() for v in re.split(r"[,\s]+", val) if v.strip()]
                        if tag == "decoded_as":
                            cur["decoded_as"] = val.strip()
                        elif tag in ("if_sid", "if_matched_sid"):
                            cur["if_sid"] += vals
                        else:
                            cur["groups"] += vals
                    if "</rule>" in line:
                        cur = None
    return rules


RULE_CONDITIONS = ("match", "regex", "field", "srcip", "dstip", "srcport", "dstport", "user", "program_name", "hostname",
                   "id", "url", "location", "action", "status", "extra_data", "system_name", "protocol", "data", "list",
                   "if_matched_sid", "if_matched_group", "same_[a-z_]+", "different_[a-z_]+", "time", "weekday", "srcgeoip",
                   "dstgeoip", "check_diff", "if_fts")


def stock_grouping(key, rules):
    """True when the 4.x stock rule only groups the events of its decoder: neither it nor any rule it builds on has a
    condition of its own (match, regex, field, ...), and the chain names a decoder. Its 5.0 counterpart is then every
    event of that decoder's integration."""
    kind, _, name = key.partition(":")
    if kind != "rule":
        return False
    seen, todo, dec = set(), [name], False
    while todo and len(seen) < 20:
        r = todo.pop(0)
        if r in seen:
            continue
        if r not in rules or rules[r].get("conds"):
            return False
        seen.add(r)
        dec = dec or bool(rules[r]["decoded_as"])
        todo += rules[r]["if_sid"]
    return dec


def stock_proposal(key, rules, cands, dec):
    """The tool's best answer to a stock question, or None when it cannot tell: a grouping rule whose decoder has one
    5.0 integration of the same name. The selection then picks every event of that integration."""
    if len(cands) != 1 or not stock_grouping(key, rules):
        return None
    c = cands[0]
    if not any(set(_words(c)) & set(_words(x)) for x in dec):
        return None
    return {"integration": c, "selection": {"wazuh.integration.name": c},
            "why": "the 4.x %s only groups the events of the decoder %s, and 5.0 has one integration for them, %s" % (key.replace(":", " "), ", ".join(dec), c)}


def _words(s):
    return [w for w in re.split(r"[^a-z0-9]+", (s or "").lower()) if len(w) >= 3]


def stock_candidates(key, rules, integrations):
    """The 5.0 integrations whose names (or decoders' names) share a word with the 4.x stock rule's decoder and groups,
    walking its parents: candidates to check, never an answer."""
    kind, _, name = key.partition(":")
    seen, todo, dec, groups = set(), [name] if kind == "rule" else [], [], []
    if kind == "group":
        groups.append(name)
    if kind == "decoder":
        dec.append(name)
    while todo and len(seen) < 20:
        r = todo.pop(0)
        if r in seen or r not in rules:
            continue
        seen.add(r)
        if rules[r]["decoded_as"]:
            dec.append(rules[r]["decoded_as"])
        groups += rules[r]["groups"]
        todo += rules[r]["if_sid"]
    groups = [g for g in groups if not re.match(r"(gdpr|pci|nist|hipaa|tsc|gpg13)_", g, re.I)]   # compliance tags say nothing of the source
    stop = {"syslog", "rule", "rules", "alert", "alerts", "event", "events", "failed", "failure", "success", "decoder", "wazuh", "normalized"}
    dw = set(w for x in dec for w in _words(x)) - stop
    gw = set(w for x in groups for w in _words(x)) - stop - dw

    def hits(mine, words):
        return sum(1 for t in mine if any(t == w or (min(len(t), len(w)) >= 4 and (t.startswith(w) or w.startswith(t))) for w in words))
    scored = []
    for iname, info in integrations.items():
        nw = set(_words(iname)) - stop
        dn = set(w for d2 in (info.get("decoders") or []) for w in _words(d2.split("/")[1] if "/" in d2 else d2)) - stop
        s = 4 * hits(dw, nw) + 2 * hits(dw, dn) + 2 * hits(gw, nw) + hits(gw, dn)   # the decoder weighs more than a group
        if s:
            scored.append((-s, iname))
    scored.sort()
    top = -scored[0][0] if scored else 0
    groups = [g for g in groups if g]
    return [n for s, n in scored if -s * 2 >= top][:4], sorted(set(dec)), sorted(set(groups))


def ruleset_hints(flow, src, rmig_dir):
    """ruleset-hints <flow decisions> <ruleset source dir> <rmig dir>: for every open "stock" question of the ruleset
    section, the 5.0 integrations that may match (by name) and where the 5.0 field names are, into the flow file's own
    "ruleset-hints" section (never into the ruleset section: rmig reads that one). The question then names them."""
    d = load(os.path.dirname(flow) or ".", os.path.basename(flow)) or {}
    stock = ((d.get("ruleset") or {}).get("stock") or {}) if isinstance(d.get("ruleset"), dict) else {}
    try:
        integ = json.load(open(os.path.join(rmig_dir, "rmig", "data", "stock5-index.json"))).get("integrations") or {}
    except (OSError, ValueError, AttributeError):
        integ = {}
    rules = _stock4_rules(src) if stock else {}
    fields = os.path.join(rmig_dir, "rmig", "data", "wcs-fields.csv")
    hints = {}
    old = d.get("ruleset-hints") if isinstance(d.get("ruleset-hints"), dict) else {}
    if isinstance(old.get("review"), dict):
        hints["review"] = old["review"]            # the review's summary (ruleset-review show) stays beside the hints
    for key in sorted(stock):
        cands, dec, groups = stock_candidates(key, rules, integ)
        kind_, _, name_ = key.partition(":")
        users = [u.replace("rule:", "") for u in ((stock.get(key) or {}).get("used_by") or []) if isinstance(u, str)]
        hints["stock/" + key] = {"candidates": cands, "decoders_4x": dec, "groups_4x": groups[:12],
                                 "description_4x": (rules.get(name_) or {}).get("description") if kind_ == "rule" else None,
                                 "used_by_descriptions": {u: (rules.get(u) or {}).get("description") for u in users if (rules.get(u) or {}).get("description")},
                                 "fields_file": fields if os.path.isfile(fields) else None,
                                 "proposal": stock_proposal(key, rules, cands, dec)}
    if hints or "ruleset-hints" in d:
        d["ruleset-hints"] = hints
        write(os.path.dirname(flow) or ".", os.path.basename(flow), d)
    return 0


def ruleset_set_aside(work, out):
    """ruleset-set-aside WORKDIR OUT: the integrations Wazuh 5.0.4 refused at the apply (the ruleset tool sets each one
    aside: its content is taken out and the engine's message kept in work/state.json), with the 4.x rules each held
    (work/mapping-applied.csv). Written to OUT as JSON (empty when none) and said one line each. Without this the import
    said the rules were loaded while those were gone."""
    import csv
    try:
        aside = (json.load(open(os.path.join(work, "work", "state.json"))) or {}).get("set_aside") or {}
    except (OSError, ValueError, AttributeError):
        aside = {}
    rules = {}
    try:
        with open(os.path.join(work, "work", "mapping-applied.csv"), newline="") as f:
            for row in csv.DictReader(f):
                if row.get("integration") in aside and row.get("rule_id_4x"):
                    rules.setdefault(row["integration"], []).append(row["rule_id_4x"])
    except OSError:
        pass
    res = {k: {"message": str((v or {}).get("message") or "")[:300] if isinstance(v, dict) else "",
               "rules": sorted(set(rules.get(k, [])), key=lambda x: (len(x), x))} for k, v in sorted(aside.items())}
    with open(out + ".tmp", "w") as f:
        json.dump(res, f, indent=1)
    os.replace(out + ".tmp", out)
    for k, v in res.items():
        print("WARNING: Wazuh 5.0.4 refused your rules of %s%s: they are not loaded. Its message: %s" % (
            k, " (%d rule(s): %s)" % (len(v["rules"]), ", ".join(v["rules"][:10])) if v["rules"] else "", v["message"] or "none"))
    return 0


# What the Security Analytics plugin of Wazuh 5.0.4 refuses in a Sigma rule before it parses its condition
# (SigmaCondition.validateSize): longer than 4096 characters, parentheses nested deeper than 32 levels, or more than 128
# logical operators (and, or, not, in any case, as whole words). One such rule made the ruleset tool set its whole
# integration aside, so every rule that came with it stayed out.
SIGMA_MAX_LENGTH, SIGMA_MAX_NESTING, SIGMA_MAX_OPERATORS = 4096, 32, 128
_SIGMA_OPERATOR = re.compile(r"\b(and|or|not)\b", re.I)
REFUSED_RULES = "ruleset-refused-rules.json"       # in the ruleset tool's work folder: the rules left out alone


def sigma_refusal(condition):
    """The reason, in plain words, Wazuh 5.0.4 refuses a rule with this condition (a string, or a list of them), or ""."""
    for c in condition if isinstance(condition, list) else [condition]:
        c = c if isinstance(c, str) else ""
        if len(c) > SIGMA_MAX_LENGTH:
            return "its condition is %d characters long, and Wazuh 5.0.4 accepts at most %d" % (len(c), SIGMA_MAX_LENGTH)
        depth = deepest = 0
        for ch in c:
            if ch == "(":
                depth += 1
                deepest = max(deepest, depth)
            elif ch == ")" and depth > 0:
                depth -= 1
        if deepest > SIGMA_MAX_NESTING:
            return "its condition nests parentheses %d levels deep, and Wazuh 5.0.4 accepts at most %d" % (deepest, SIGMA_MAX_NESTING)
        n = len(_SIGMA_OPERATOR.findall(c))
        if n > SIGMA_MAX_OPERATORS:
            return ("its condition has %d logical operators (and, or, not), and Wazuh 5.0.4 accepts at most %d"
                    % (n, SIGMA_MAX_OPERATORS))
    return ""


def _rule_files(work):
    for f in sorted(glob.glob(os.path.join(work, "out", "integrations", "*", "rules", "*.json"))):
        try:
            d = json.load(open(f))
        except (OSError, ValueError):
            continue
        if isinstance(d, dict) and isinstance(d.get("resource"), dict):
            yield f, d


def take_out_rule(work, path, doc, why, when, message=""):
    """One rule of the ruleset tool's build left out, alone: its file, its place in the detectors and in the rule table
    (mapping.csv, mapping.json). The rest of its integration is loaded as built: the other rules' conditions read the tags
    the decoders set, never this rule. Recorded in the work folder's REFUSED_RULES. Returns the record."""
    lid = doc.get("local_id")
    integ = os.path.basename(os.path.dirname(os.path.dirname(path)))
    res = doc["resource"]
    rec = {"id": str((doc.get("source") or {}).get("id") or ""), "title": str(((res.get("metadata") or {}).get("title")) or ""),
           "integration": integ, "why": why, "when": when, "message": str(message or "")[:300]}
    os.unlink(path)
    for f in glob.glob(os.path.join(work, "out", "detectors", "*.json")):
        try:
            d = json.load(open(f))
        except (OSError, ValueError):
            continue
        if isinstance(d, dict) and lid in (d.get("rules") or []):
            d["rules"] = [x for x in d["rules"] if x != lid]
            if d["rules"]:
                durable_json(f, d)
            else:
                os.unlink(f)        # a detector with no rule is refused by Wazuh 5.0.4: none is made
    import csv
    m = os.path.join(work, "out", "mapping.csv")
    if os.path.isfile(m):
        with open(m, newline="") as h:
            r = csv.DictReader(h)
            fields, rows = r.fieldnames or [], [x for x in r if x.get("local_id") != lid]
        fd, tmp = excl_tmp(m)       # never a fixed name: a link placed there is not followed
        with os.fdopen(fd, "w", newline="") as h:
            w = csv.DictWriter(h, fieldnames=fields, lineterminator="\n")
            w.writeheader()
            w.writerows(rows)
        os.replace(tmp, m)
    m = os.path.join(work, "out", "mapping.json")
    if os.path.isfile(m):
        try:
            d = json.load(open(m))
            key = "rows" if isinstance(d, dict) and "rows" in d else "rules" if isinstance(d, dict) else None
            if key:
                d[key] = [x for x in d[key] if not (isinstance(x, dict) and x.get("local_id") == lid)]
            elif isinstance(d, list):
                d = [x for x in d if not (isinstance(x, dict) and x.get("local_id") == lid)]
            durable_json(m, d)
        except (OSError, ValueError):
            pass
    p = os.path.join(work, REFUSED_RULES)
    try:
        allr = json.load(open(p))
    except (OSError, ValueError):
        allr = []
    allr = [x for x in allr if isinstance(x, dict) and x.get("id") != rec["id"]] + [rec]
    durable_json(p, allr)
    return rec


def refused_words(rec):
    t = " (%s)" % rec["title"] if rec.get("title") else ""
    return "rule %s%s of %s: %s" % (rec.get("id") or "?", t, rec.get("integration") or "?", rec.get("why") or "refused")


def ruleset_limits(work):
    """ruleset-limits WORKDIR: before the apply, every rule of the build whose condition Wazuh 5.0.4 refuses (sigma_refusal)
    is left out alone (take_out_rule), one line each; the rest of its integration is loaded and checked as usual."""
    n = 0
    for f, d in list(_rule_files(work)):
        why = sigma_refusal((d["resource"].get("detection") or {}).get("condition"))
        if why:
            rec = take_out_rule(work, f, d, why, "before")
            n += 1
            print("WARNING: left out before loading, %s. The other rules of %s are loaded as usual." % (refused_words(rec), rec["integration"]))
    if not n:
        print("ruleset-limits: every rule is within what Wazuh 5.0.4 accepts")
    return 0


_REFUSED_WRITE = re.compile(r"^(?:create|update) rule (.+?): (.*)$", re.S)


def ruleset_refused_rule(work):
    """ruleset-refused-rule WORKDIR: after an apply, an integration the ruleset tool set aside because Wazuh 5.0.4 refused
    one of its rules (its message: "create rule <title>: <why>"): that rule is left out alone and the integration is
    applied again. Exit 10 when a rule was taken out (apply again), 0 when none can be (whole integrations stay aside)."""
    try:
        aside = (json.load(open(os.path.join(work, "work", "state.json"))) or {}).get("set_aside") or {}
    except (OSError, ValueError, AttributeError):
        aside = {}
    took = 0
    for key, v in sorted(aside.items()):
        m = _REFUSED_WRITE.match(str((v or {}).get("message") or "") if isinstance(v, dict) else "")
        if not m:
            continue
        hit = [(f, d) for f, d in _rule_files(work) if os.path.basename(os.path.dirname(os.path.dirname(f))) == key
               and ((d["resource"].get("metadata") or {}).get("title")) == m.group(1)]
        if len(hit) != 1:
            continue
        rec = take_out_rule(work, hit[0][0], hit[0][1], "Wazuh 5.0.4 refused it: %s" % m.group(2).strip().rstrip("."), "apply",
                            m.group(2))
        took += 1
        print("WARNING: left out, %s. The other rules of %s are loaded again." % (refused_words(rec), key))
    return 10 if took else 0


def ruleset_refused_copy(work, out):
    """ruleset-refused-copy WORKDIR OUT: the rules left out alone (REFUSED_RULES), copied where the reports read them
    (an empty list when none)."""
    try:
        r = [x for x in json.load(open(os.path.join(work, REFUSED_RULES))) if isinstance(x, dict)]
    except (OSError, ValueError, TypeError):
        r = []
    durable_json(out, r)
    return 0


NO_DETECTOR = "ruleset-no-detector.json"      # in the ruleset tool's work folder and in import/: the rules no detector runs
# the ruleset tool's reasons (1.3.0, report.json activate.rules_without_detector[].reason), in plain words
NO_DETECTOR_WORDS = {"integration set aside": "its integration was set aside when it was loaded",
                     "integration missing": "its integration is missing from the converted rules",
                     "no detector file": "no detector was planned for it",
                     "not in custom": "it is not in the custom space",
                     "detector name taken": "a detector that is not the tool's has the name of its detector"}


def activate_exit1(work, log):
    """activate-exit1 WORKDIR LOG: what an exit 1 of the ruleset tool's activate means. Since 1.3.0 it exits 1, with no
    stop, when it names rules no detector runs (report.json activate.rules_without_detector): the rules are switched on
    and those give no findings; exit 0 then. Exit 1: any other exit 1 (a stop, or no rule named): a failure. Exit 4: an
    older ruleset tool (no such field): rmig-outcome decides, as before."""
    try:
        lines = open(log, errors="replace").read().splitlines()
    except OSError:
        lines = []
    if any(l.startswith("activate: stopped") for l in lines):
        return 1
    try:
        act = json.load(open(os.path.join(work, "report.json"))).get("activate")
    except (OSError, ValueError, AttributeError):
        act = None
    if not isinstance(act, dict) or "rules_without_detector" not in act:
        return 4
    return 0 if act.get("rules_without_detector") else 1


def ruleset_held(work, out):
    """ruleset-held WORKDIR OUT: after the ruleset tool switched the rules on, the loaded rules that no Security Analytics
    detector runs. A rule gives findings on Wazuh 5.0.4 only through a detector; the ruleset tool skips a detector (none
    of its rules reached the custom space, its integration was set aside) or leaves some rules out of one, and still ends
    "ok" with exit 0, so the import said "switched on" for rules that give nothing. Read from the ruleset tool's own files:
    work/mapping-applied.csv (each 4.x rule and its server id), work/state.json "detectors" (name -> {id, rules: server ids,
    index}) and report.json "activate" "detectors" (this run's status of each one). A rule with a server id that no detector
    of this run holds is listed with its integration, detector, index and the ruleset tool's status. Written as {"loaded":
    N, "not_running": [...]} to WORKDIR and to OUT; one WARNING line when some are listed."""
    import csv
    def jl(p):
        try:
            return json.load(open(p))
        except (OSError, ValueError):
            return None
    try:
        with open(os.path.join(work, "work", "mapping-applied.csv"), newline="") as f:
            rows = [r for r in csv.DictReader(f) if (r.get("server_id") or "").strip()]
    except OSError:
        rows = None
    state = jl(os.path.join(work, "work", "state.json"))
    state = state if isinstance(state, dict) else {}
    rep = jl(os.path.join(work, "report.json"))
    act = rep.get("activate") if isinstance(rep, dict) else None
    runs = [d for d in act.get("detectors") or [] if isinstance(d, dict)] if isinstance(act, dict) else []
    skipped = {d.get("name") for d in runs if str(d.get("status") or "").startswith("skipped")}
    held = set()
    for name, d in (state.get("detectors") or {}).items():
        if isinstance(d, dict) and name not in skipped:
            held |= {str(x) for x in d.get("rules") or []}
    plan = {}     # local id -> (detector name, index), from the build's detector files
    for p in sorted(glob.glob(os.path.join(work, "out", "detectors", "*.json"))):
        d = jl(p)
        if isinstance(d, dict):
            for lid in d.get("rules") or []:
                plan[str(lid)] = (d.get("name") or "", d.get("index") or "")
    res = {"loaded": len(rows or []), "not_running": []}
    if isinstance(act, dict) and isinstance(act.get("rules_without_detector"), list):
        # the ruleset tool 1.3.0 and later names each rule no detector runs (and exits 1): read from it, never guessed.
        # A rule set aside whose detector of an earlier activate still runs its earlier version gives findings: kept
        # apart (on_earlier_version). The detector check below stays for an older ruleset tool.
        earlier = {str(x) for x in act.get("rules_on_earlier_version") or []}
        index = {}
        for lid, (name, idx) in plan.items():
            index.setdefault(name, idx)
        for d in runs:
            index.setdefault(d.get("name") or "", d.get("index") or "")
        res["on_earlier_version"] = sorted(earlier)
        for e in act["rules_without_detector"]:
            if not isinstance(e, dict) or str(e.get("rule")) in earlier:
                continue
            res["not_running"].append({"id": str(e.get("rule") or "?"), "integration": e.get("integration") or "",
                                       "detector": e.get("detector") or "", "index": index.get(e.get("detector") or "", ""),
                                       "status": NO_DETECTOR_WORDS.get(e.get("reason"), e.get("reason") or "no detector"),
                                       "table": "Rules with no detector"})
        rows = None if rows is None else []
    for r in rows or []:
        if r["server_id"].strip() in held:
            continue
        name, index = plan.get(r.get("local_id") or "", ("", ""))
        run = next((d for d in runs if d.get("name") == name), None) if name else None
        if run is None:
            run = next((d for d in runs if d.get("integration") == r.get("integration")), None)
        st = str((run or {}).get("status") or "")
        if not st or not st.startswith("skipped"):
            st = "not in the custom space, left out of its detector" if run else "no detector"
        res["not_running"].append({"id": r.get("rule_id_4x") or "?", "integration": r.get("integration") or "",
                                   "detector": name or (run or {}).get("name") or "", "index": index or (run or {}).get("index") or "",
                                   "status": st})
    if rows is None and not res["not_running"]:
        res["loaded"] = None      # no record of the rules applied: nothing can be said
    durable_json(os.path.join(work, NO_DETECTOR), res)
    durable_json(out, res)
    nr = res["not_running"]
    if nr:
        ids = [x["id"] for x in nr]
        print("WARNING: no detector runs %d of your %d rules loaded on Wazuh 5.0.4 (%s %s): %s no findings (see To do later)"
              % (len(nr), res["loaded"], "rule" if len(nr) == 1 else "rules",
                 ", ".join(ids[:10]) + (" and %d more" % (len(ids) - 10) if len(ids) > 10 else ""),
                 "it gives" if len(nr) == 1 else "they give"))
    return 0


def not_running(path):
    """The rules no detector runs, from a ruleset-held file: (rules loaded or None, [entries])."""
    try:
        d = json.load(open(path))
    except (OSError, ValueError):
        return None, []
    if not isinstance(d, dict):
        return None, []
    return d.get("loaded"), [x for x in d.get("not_running") or [] if isinstance(x, dict)]


def rule_ids_words(ids, limit=10):
    """ "rule 100104" or "rules 100100, 100101" (and N more)."""
    return "%s %s%s" % ("rule" if len(ids) == 1 else "rules", ", ".join(ids[:limit]),
                        " and %d more" % (len(ids) - limit) if len(ids) > limit else "")


def held_words(path, short=""):
    """held-words FILE [short]: what the ruleset line says of the rules switched on, from a ruleset-held file. Nothing when
    every rule loaded runs. Else, for the summary: "loaded, but not running: no detector runs them (rules ...; see To do
    later)" when none runs, "active, except 1 of the 3 loaded: not running, no detector runs it (rule ...; see To do
    later)" when some do; short: what follows "activated" or "switched on" ("; but no detector runs them, ..." or ", except
    1 of the 3 loaded: ...")."""
    loaded, nr = not_running(path)
    if not nr:
        return 0
    ids = [str(x.get("id")) for x in nr]
    it = "it" if len(nr) == 1 else "them"
    if short == "rules-on":     # import --rules-on's own lines
        if loaded is not None and len(nr) >= loaded:
            print("Your rules are loaded, but no detector runs %s (%s): %s no findings until one does." % (
                it, rule_ids_words(ids), "it gives" if len(nr) == 1 else "they give"))
        else:
            print("Your rules are switched on, except %d that no detector runs (%s): %s no findings until one does. "
                  "Wazuh 5.0.4 uses the others within about 2 minutes." % (len(nr), rule_ids_words(ids), "it gives" if len(nr) == 1 else "they give"))
        return 0
    if loaded is not None and len(nr) >= loaded:
        if short:
            print("; but no detector runs %s, so %s no findings (%s; see To do later)" % (
                it, "it gives" if len(nr) == 1 else "they give", rule_ids_words(ids)))
        else:
            print("loaded, but not running: no detector runs %s (%s; see To do later)" % (it, rule_ids_words(ids)))
    else:
        print("%s, except %d of the %s loaded: not running, no detector runs %s (%s; see To do later)" % (
            "" if short else "active", len(nr), loaded if loaded is not None else "rules", it, rule_ids_words(ids)))
    return 0


VERIFY_LIMIT = 20     # alerts per rule the ruleset tool's verification takes (rmig verify: DEFAULT_LIMIT, no --limit given)


def _plan_rule_ids(workdir):
    """The 4.x rule ids of the ruleset tool's plan (work/plan.json, items of kind "rule", ref "rule:<id>"): the rules its
    verification looks for. None when there is no readable plan (then every rule id is kept)."""
    try:
        items = json.load(open(os.path.join(workdir, "work", "plan.json"))).get("items")
    except (OSError, ValueError, AttributeError):
        return None
    if not isinstance(items, list):
        return None
    return {str(it.get("ref", "")).partition(":")[2] for it in items if isinstance(it, dict) and it.get("kind") == "rule"}


def _alert_lines(path, problems):
    """The alerts of one 4.x alerts file (.json or .json.gz), one at a time: (alert, its text). As the ruleset tool reads
    them (rmig verify/alerts.py read_alerts): a file that starts with "[" is a JSON list when it parses as one; otherwise
    one JSON object per line, lines split as str.splitlines splits them, a line that is not JSON counted in problems.
    Only a JSON list is read whole; a file of lines is read one line at a time, so memory does not grow with the file."""
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
        head = ""
        while True:
            c = fh.read(1)
            if not c or not c.isspace():
                head = c
                break
    if head == "[":
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        try:
            data = json.loads(text.lstrip())
        except ValueError:
            data = None
        if isinstance(data, list):
            for a in data:
                if isinstance(a, dict):
                    yield a, json.dumps(a)
            return
        del text
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            for line in raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    a = json.loads(line)
                except ValueError:
                    problems[0] += 1
                    continue
                if isinstance(a, dict):
                    yield a, line


def ruleset_samples(out, workdir, *files):
    """ruleset-samples OUT WORKDIR FILE...: the 4.x alerts the ruleset tool's verification would pick, in one small file.
    rmig verify reads every alert of every file into memory and then keeps, per rule, the first 20 by (timestamp, id);
    with a week of busy alerts that ran an 8 GB all-in-one out of memory. This reads the files one line at a time and
    keeps, per rule id of the plan, the same alerts in the same order, each alert once (an export of an earlier build
    carries today's alerts twice: alerts.json and its dated twin). An alert the verification cannot replay (no full_log,
    a syscheck alert) is kept once per rule and reason, so the verification still says why a rule had no sample."""
    import bisect
    wanted = _plan_rule_ids(workdir)
    kept, skipped, seq, problems, read = {}, {}, 0, [0], 0
    for p in files:
        try:
            for a, line in _alert_lines(p, problems):
                read += 1
                rule = a.get("rule")
                rid = str(((rule if isinstance(rule, dict) else {}).get("id")) or "")
                if wanted is not None and rid not in wanted:
                    continue
                if a.get("syscheck") is not None:
                    why = "syscheck"
                elif not isinstance(a.get("full_log"), str) or not a.get("full_log"):
                    why = "full_log"
                else:
                    why = None
                if why:
                    skipped.setdefault((rid, why), line)
                    continue
                key = (str(a.get("timestamp") or ""), str(a.get("id") or ""))
                k = kept.setdefault(rid, [])
                if len(k) >= VERIFY_LIMIT and key >= k[-1][0]:
                    continue               # after the 20 kept (a tie keeps the one read first, as a stable sort does)
                if any(x[2] == line for x in k):
                    continue               # the same alert again
                seq += 1
                bisect.insort(k, (key, seq, line))
                del k[VERIFY_LIMIT:]
        except OSError as e:
            print("ruleset-samples: cannot read %s: %s" % (p, e), file=sys.stderr)
            return 1
    lines = [line for (rid, why), line in sorted(skipped.items())]
    for rid in sorted(kept):
        lines.extend(x[2] for x in kept[rid])
    fd, tmp = excl_tmp(out)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("".join(l + "\n" for l in lines))
    os.replace(tmp, out)
    print("ruleset-samples: %d alert(s) read in %d file(s); %d kept for %d rule(s)%s%s" % (
        read, len(files), sum(len(v) for v in kept.values()), len(kept),
        "" if wanted is None else " of the %d in the plan" % len(wanted),
        "; %d line(s) not JSON" % problems[0] if problems[0] else ""))
    return 0


def mask_commands(bundle, *files):
    """mask-commands BUNDLE FILE...: every 4.x <command> value the file carried (a <localfile> or command wodle command
    line, which can hold a password; bundle_secrets.carried_values) replaced in these files, as written and as JSON writes
    it. The ruleset tool's verification copies each 4.x sample alert's location, and the location of a command's output is
    the command line itself. Missing files and folders are passed over."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import bundle_secrets
    vals = [v for k, v in bundle_secrets.carried_values(bundle).items() if k.startswith("4.x <command>")]
    import html
    forms = []
    for v in vals + [html.unescape(x) for x in vals]:      # ossec.conf holds "&amp;" where the alert holds "&"
        for f in (v, json.dumps(v)[1:-1], json.dumps(v, ensure_ascii=False)[1:-1]):
            if f and f not in forms:
                forms.append(f)
    forms.sort(key=len, reverse=True)
    n = 0
    for p in files:
        try:
            t = open(p, encoding="utf-8", errors="surrogateescape").read()
        except OSError:
            continue
        u = t
        for f in forms:
            u = u.replace(f, "*** (a Wazuh 4.x <command>, masked)")
        if u != t:
            fd, tmp = excl_tmp(p)
            os.fchmod(fd, os.stat(p).st_mode & 0o777)
            with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as h:
                h.write(u)
            os.replace(tmp, p)
            n += 1
    print("mask-commands: %d file(s) held a 4.x <command> value: masked" % n)
    return 0


def rmig_outcome(cmd, log, rc=""):
    """R1 (items 4, 6): what an rmig exit 1 or 2 means, from its own last lines. rmig's exit codes: 0 done, 1 done with
    items waiting (apply: an integration set aside; activate: a detector left out), 2 stopped with nothing written. Two
    stops still exit 1 (activate after a verification with failures, apply when the engine refuses the root decoder's
    integration): "<cmd>: stopped" tells them apart. Prints rmig's stop line and items; RM-P-ENGINE-LIMIT and
    RM-P-REVIEW-PENDING get what the user does next. Exit 0: done (with items waiting); 3: stopped on something the user
    answers or raises; 1: stopped otherwise."""
    try:
        lines = open(log, errors="replace").read().splitlines()
    except OSError:
        lines = []
    stop = [i for i, l in enumerate(lines) if l.startswith("%s: stopped" % cmd)]
    if not stop:
        last = [l for l in lines if l.startswith("%s:" % cmd)]
        if str(rc) == "2":
            # exit 2 is rmig's "stopped, nothing written": never "done with items waiting" (E7-aio, the indexer stopped)
            tail = [l for l in lines if l.strip()][-3:]
            print("rmig %s stopped (exit %s), nothing changed: %s" % (cmd, rc or "?", " | ".join(tail) or "no output"))
            return 1
        print("rmig %s: done with items waiting: %s" % (cmd, last[-1] if last else "(no result line)"))
        return 0
    i = stop[0]
    print(lines[i])
    for l in lines[i + 1:]:
        if not l.startswith("  - "):
            break
        print(l)
    text = lines[i]
    if "RM-P-ENGINE-LIMIT" in text:
        print("DETECTOR CAP: rmig changed nothing. Raise the setting it names on the 5.0 indexer (PUT _cluster/settings, "
              "for example {\"persistent\": {\"plugins.security_analytics.max_detectors\": N}}) or remove detectors you do "
              "not use, then run the same import again with the limit after sudo: sudo RMIG_ENGINE_LIMITS=\"max_detectors=N\" "
              "%s import %s (the tool passes it to rmig as --engine-limit max_detectors=N)" % (run_again(), os.environ.get("IN_FILE") or "FILE"))
        return 3
    if "RM-P-REVIEW-PENDING" in text:
        print("the ruleset review is not accepted: set \"review\": \"accepted\" in the \"ruleset\" section of the decisions "
              "file (or in RMIG_DECISIONS) after reading \"Review before activate\" in report.md, and run again")
        return 3
    return 1


def decisions_section(action, path, section, other):
    """The flow's decisions file (MIGRATION_DECISIONS) and a tool's own decisions file: `get` writes the section to
    `other` (exit 1 when it is empty), `put` copies `other` into the section with every answer it already holds kept."""
    d = load(os.path.dirname(path) or ".", os.path.basename(path)) or {}
    if action == "get":
        sec = d.get(section)
        if not sec:
            return 1
        with open(other, "w") as f:
            json.dump(sec, f, indent=1)
        return 0
    new = json.load(open(other))
    old = d.get(section)
    d[section] = old if old else new
    write(os.path.dirname(path) or ".", os.path.basename(path), d)
    print("decisions: the %s questions are in %s, section \"%s\"" % (section, os.environ.get("DECISIONS_SHOWN") or path, section))
    return 0

# ------------------------------------------------------------------------------------------------ rule 14: the feed
_FEED_RX = re.compile(r"^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) .*content-updater.*(Starting feed download|Slice \d+ \(\d+/\d+\) in progress)")


# this build logs the end of the initial load (E2-deb evidence 20-bundle-b/11-rule14-feed-lines.txt):
# "... vulnerability-scanner: INFO: CVE feed fully loaded — per-agent scans unblocked." (the content updater's
# "Initial load download phase complete" comes the same second)
_FEED_DONE_RX = re.compile(r"^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) .*vulnerability-scanner.*CVE feed fully loaded")
# after a complete load, a manager restart logs "Starting feed download" again,
# then an incremental update from the stored cursor and the scanner's "Feed update process completed (changed=false)",
# never "CVE feed fully loaded" again. That line also ends the
# initial load (changed=true, the same second as "CVE feed fully loaded"). It counts as the completion
# only when this load is one of those two: an incremental update ("Starting incremental update from offset", which the
# updater starts only from a complete local database) or an initial load whose download phase completed. A database
# found incomplete or missing at startup, or an interrupted download, starts a full load again: then only its own
# completion counts, so a first load still running is never taken as loaded.
_FEED_UPDATE_DONE_RX = re.compile(r"^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) .*vulnerability-scanner.*Feed update process completed")
_FEED_INCR_RX = re.compile(r"content-updater.*(Starting incremental update from offset|Initial load download phase complete)")
_FEED_RESET_RX = re.compile(r"(vulnerability-scanner.*(local feed database is incomplete at startup|No existing local vulnerability feed)"
                            r"|content-updater.*(Initial load download phase interrupted|Initial load interrupted))")


def feed_load_state(lines, now_s, quiet_s=180):
    """Rule 14: the vulnerability feed's load, read from the manager log. 'loading' while the content
    updater wrote a 'Starting feed download' or 'Slice … in progress' line in the last quiet_s seconds (a manager restart
    then discards the load and no upgraded agent's packages, OS or vulnerabilities synchronise until a load completes);
    'quiet' when it wrote such lines earlier and none recently; 'unknown' when there is none. 'quiet' is an inference,
    not a proof. 'complete' when a completion line comes after the last progress line (a later download starts a new
    load): the scanner's 'CVE feed fully loaded', or its 'Feed update process completed' for a load that is
    an incremental update from a complete database or an initial load whose download completed."""
    last = done = None
    resumable = False          # this load continues a complete database, or its initial download completed
    for line in lines:
        m = _FEED_RX.match(line)
        if m:
            last = m.group(1)
            if "Starting feed download" in line:
                resumable = False
        if _FEED_RESET_RX.search(line):
            resumable, done = False, None
        elif _FEED_INCR_RX.search(line):
            resumable = True
        d = _FEED_DONE_RX.match(line)
        if d:
            done = d.group(1)
        u = _FEED_UPDATE_DONE_RX.match(line)
        if u and resumable:
            done = u.group(1)
    if done and (last is None or done >= last):
        return "complete", done
    if last is None:
        return "unknown", None
    t = time.mktime(time.strptime(last, "%Y/%m/%d %H:%M:%S"))      # the manager writes local time
    return ("loading" if now_s - t < quiet_s else "quiet"), last


def feed_status(log_path="/var/wazuh-manager/logs/wazuh-manager.log"):
    try:
        st, last = feed_load_state(open(log_path, errors="replace"), time.time())
    except OSError as e:
        print(f"feed-status: cannot read {log_path}: {e}")
        return 2
    msg = {"loading": "the vulnerability feed's initial load is IN PROGRESS (last progress line %s): a manager restart now "
                      "discards it, and inventory and vulnerabilities of upgraded agents appear only after a complete load",
           "complete": "the vulnerability feed's load is complete (the scanner logged its completion line at %s)",
           "quiet": "no feed-load progress since %s and no completion line yet (inferred complete, not proven)",
           "unknown": "no feed-load line in the manager log%s"}[st] % (last or "")
    print("feed-status: " + msg)
    return 1 if st == "loading" else 0

_VD_OFF_RX = re.compile(r"<vulnerability-detection>(?:(?!</vulnerability-detection>).)*<enabled>\s*no\s*</enabled>", re.S)


def vd_disabled(conf_path):
    """True when the 5.0 manager's configuration turns vulnerability detection off: no feed is then loaded."""
    try:
        with open(conf_path, errors="replace") as f:
            return bool(_VD_OFF_RX.search(f.read()))
    except OSError:
        return False


def feed_wait(log_path="/var/wazuh-manager/logs/wazuh-manager.log", max_s="3600", conf_path="", poll_s="30",
              _now=time.time, _sleep=time.sleep):
    """Rule 14 (decision of 2026-11-24: wait for the feed): block until the scanner logs a completion line after the last load
    started ('CVE feed fully loaded', or 'Feed update process completed' for an incremental update or a completed initial
    download: feed_load_state; E3 fold, N7: a restart after a complete load logs only the second). A restart during the initial load throws it away and upgraded agents send no packages,
    OS or vulnerabilities until a load completes, so phase 10 waits before its gate and the finish before its restart.
    'quiet' (progress stopped, no completion line) keeps waiting: only the completion line proves the load. Exit 0 when
    complete or when vulnerability detection is off; 1 at max_s, naming how to go on without it."""
    # E4-deb N-F1a: one line at a time into the step's log (block-buffered into a file, 18 minutes of wait showed nothing)
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):
        pass
    max_s, poll_s = int(max_s), int(poll_s)
    if conf_path and vd_disabled(conf_path):
        print("feed-wait: vulnerability detection is off in %s: no feed to wait for" % conf_path)
        return 0
    t0, shown = _now(), None
    while True:
        try:
            with open(log_path, errors="replace") as f:
                st, last = feed_load_state(f, _now())
        except OSError as e:
            st, last = "unreadable", str(e)
        if st == "complete":
            print("feed-wait: the vulnerability feed's load is complete (the scanner logged its completion line at %s), "
                  "after %d s of waiting" % (last, _now() - t0))
            return 0
        if st != shown:
            print("feed-wait: %s%s; waiting up to %d s for the scanner's completion line" % (st, " (last line %s)" % last if last else "", max_s))
            shown = st
        if _now() - t0 >= max_s:
            print("feed-wait: NOT LOADED after %d s (state: %s). Packages, OS and vulnerabilities of upgraded agents stay empty "
                  "until it loads, and a manager restart now starts it again. Check that the manager reaches the CTI feed; "
                  "to go on without it, run the same command again with the wait off, after sudo: sudo FEED_WAIT_MAX=0 %s "
                  "import --upgrade-agents (the step then only reports the state)" % (max_s, st, run_again()))
            return 1
        _sleep(poll_s)


_SYNC_RX = re.compile(r"^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) .*\[CM::Sync\] Successfully synchronized space 'custom'")


def _log_files(log_path, since):
    """The manager log and, when it rotated since, its rotated copies (any wazuh-manager*.log or .log.gz under the logs
    folder written since then): a rotation between the rules' switch and the sync line must not hide the line."""
    out = [log_path]
    base = os.path.dirname(log_path)
    for r, _, fs in os.walk(base):
        for f in fs:
            p = os.path.join(r, f)
            if p != log_path and f.startswith("wazuh-manager") and (f.endswith(".log") or f.endswith(".log.gz")):
                try:
                    if os.path.getmtime(p) >= since - 5:
                        out.append(p)
                except OSError:
                    pass
    return out


def rules_synced(log_path, since):
    """B12 (E24-events): the time of the first "[CM::Sync] Successfully synchronized space 'custom'" line written at or
    after since (an epoch; the manager writes its local time), in the manager log or a copy rotated since; None when
    there is none yet. The engine uses the rules switched on only from that line on (about 2 min later)."""
    since = int(float(since))
    found = None
    for p in _log_files(log_path, since):
        try:
            f = gzip.open(p, "rt", errors="replace") if p.endswith(".gz") else open(p, errors="replace")
        except OSError:
            continue
        with f:
            try:
                for line in f:
                    if "Successfully synchronized space 'custom'" not in line:
                        continue
                    m = _SYNC_RX.match(line)
                    if not m:
                        continue
                    try:
                        t = int(time.mktime(time.strptime(m.group(1), "%Y/%m/%d %H:%M:%S")))
                    except ValueError:
                        continue
                    if t >= since and (found is None or t < found[0]):
                        found = (t, m.group(1))
            except (OSError, EOFError):
                continue
    return found[1] if found else None


def sync_seen(log_path, since):
    """sync-seen <manager log> <epoch>: exit 0 (and the line's time) once the manager synchronized the rules switched on
    at or after epoch; exit 1, quietly, while it has not."""
    t = rules_synced(log_path, since)
    if t:
        print("sync-seen: the manager synchronized your rules at %s (its log's own time)" % t)
        return 0
    return 1


def _outside_comments(text, i):
    return text.rfind("<!--", 0, i) <= text.rfind("-->", 0, i)


def xml_text(v):
    """A value as XML text: a package location read from a file never adds markup to the manager configuration."""
    return str(v).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def task_manager_set(text, values):
    """The 5.0 manager configuration with <task-manager> holding each of values ({option: value}): the option replaced
    where the block has it, added otherwise; the block added before the closing root tag when there is none. 5.0 reads
    the agent upgrade settings there (a 4.x-style <agent-upgrade> section makes the manager refuse to start)."""
    blocks = [m for m in re.finditer(r"<task-manager>(.*?)</task-manager>", text, re.S) if _outside_comments(text, m.start())]
    if blocks:
        m = blocks[0]
        body = m.group(1)
        for k, v in values.items():
            v = xml_text(v)
            if re.search(r"<%s>.*?</%s>" % (k, k), body, re.S):
                body = re.sub(r"<%s>.*?</%s>" % (k, k), lambda _m, k=k, v=v: "<%s>%s</%s>" % (k, v, k), body, count=1, flags=re.S)
            else:
                body = body.rstrip() + "\n    <%s>%s</%s>\n  " % (k, v, k)
        return text[:m.start(1)] + body + text[m.end(1):]
    ends = [m for m in re.finditer(r"</(wazuh_config|ossec_config)>", text) if _outside_comments(text, m.start())]
    if not ends:
        raise ValueError("no <wazuh_config> root in the manager configuration")
    e = ends[-1].start()
    block = "  <task-manager>\n" + "".join("    <%s>%s</%s>\n" % (k, xml_text(v), k) for k, v in values.items()) + "  </task-manager>\n\n"
    return text[:e] + block + text[e:]


def repo_norm(repo):
    """E20-aio-same: one form for a package location, so the same place written another way is the same: no scheme for
    https (the manager adds it), the host in lower case, one trailing slash. http:// is kept (it is another place)."""
    r = (repo or "").strip()
    m = re.match(r"^(https?)://", r, re.I)
    rest = r[m.end():] if m else r
    host, _, path = rest.partition("/")
    path = path.strip("/")
    return ("http://" if m and m.group(1).lower() == "http" else "") + host.lower() + "/" + (path + "/" if path else "")


def repo_norm_cmd(repo):
    """repo-norm <location>: the location in the form repo_norm gives (for migrate.sh's comparisons)."""
    print(repo_norm(repo))
    return 0


def task_manager_repo(conf, repo):
    """task-manager-repo <wazuh-manager.conf> <repository>: exit 0 when the manager already uses that repository for agent
    upgrades (nothing written), 10 when it was written (the manager must restart: modulesd reads it at its start)."""
    text = open(conf).read()
    cur = [m.group(1).strip() for b in re.finditer(r"<task-manager>(.*?)</task-manager>", text, re.S) if _outside_comments(text, b.start())
           for m in re.finditer(r"<wpk_repository>(.*?)</wpk_repository>", b.group(1), re.S)]
    if cur and repo_norm(cur[0]) == repo_norm(repo):   # E20-aio-same: the same place written another way restarted the manager
        print("agent upgrade packages: the manager already uses %s" % cur[0])
        return 0
    new = task_manager_set(text, {"wpk_repository": repo})
    st = os.stat(conf)
    tmp = conf + ".wpk.tmp"
    with open(tmp, "w") as f:
        f.write(new)
    os.chown(tmp, st.st_uid, st.st_gid) if os.geteuid() == 0 else None
    os.chmod(tmp, st.st_mode & 0o7777)
    if not os.path.exists(conf + ".pre-wpk"):
        shutil.copy2(conf, conf + ".pre-wpk")
    os.replace(tmp, conf)
    print("agent upgrade packages: <task-manager><wpk_repository> set to %s in %s (was %s)" % (repo, conf, cur[0] if cur else "unset"))
    return 10


def wpk_repo(manifest):
    """CL1: the agent upgrade package repository a development build's artifact_urls.yaml names: every wazuh_wpk_* entry
    must share the prefix before its platform part (linux/, windows/, macos/), else none is printed (exit 1). The cluster's
    fleet step uses it when WPK_REPO is not set; a published release has no manifest and keeps the manager's default."""
    bases = set()
    for line in open(manifest, errors="replace"):
        m = re.fullmatch(r'\s*wazuh_wpk_[A-Za-z0-9_]+:\s*"?([^"\s]+)"?\s*', line)
        if m:
            u = m.group(1)
            k = min([u.find(p) for p in ("/linux/", "/windows/", "/macos/") if u.find(p) > 0] or [-1])
            if k < 0:
                print("wpk-repo: an entry without a linux/, windows/ or macos/ part: %s" % u, file=sys.stderr)
                return 1
            bases.add(u[:k + 1].split("://", 1)[-1])
    if len(bases) != 1:
        print("wpk-repo: %s" % ("no wazuh_wpk_* entry in %s" % manifest if not bases else "several repositories: %s" % sorted(bases)), file=sys.stderr)
        return 1 if not bases else 3      # E19 A1/E1: none (the screen proposes where they likely are) or several
    print(bases.pop())
    return 0


# the folders a development build's packages sit in, next to each other under one address (nightly or pre-release)
PACKAGE_FOLDERS = ("yum", "apt", "windows", "macos", "installation-assistant", "debug-symbols", "wpk", "artifact-urls")


VERSION_SEGMENT = re.compile(r"^\d+\.(\d+|x)(\.\d+)*$")      # 5.0.4, 5.x, 5.0: a build's own folder


def wpk_guess(manifest):
    """wpk-guess <artifact_urls.yaml>: E19-aio-same A1, E19-cluster-deb E1: a development build's list without agent
    upgrade packages (a nightly published in pieces): where they most likely are, the wpk/ folder under the build's own
    folder (https://HOST/nightly/5.0.4/yum/... -> https://HOST/nightly/5.0.4/wpk/). E20-cluster-rpm J2: that folder is
    the address up to its version part (nightly/5.0.4/), so lines in other folders under it (the OVA under vm/) do not
    stop the guess; an address without a version part counts up to its package folder (yum/, apt/, ...). Printed only
    when every address of the list has the same such folder and it is not the published one (packages.wazuh.com: the
    manager's default is used there); else exit 1."""
    bases = set()
    for line in open(manifest, errors="replace"):
        m = re.fullmatch(r'\s*wazuh_[A-Za-z0-9_]+:\s*"?(https?://[^"\s]+)"?\s*', line)
        if not m:
            continue
        u = m.group(1)
        host_end = u.find("/", u.find("://") + 3)
        if host_end < 0:
            print("wpk-guess: an address without a folder: %s" % u, file=sys.stderr)
            return 1
        segs = u[host_end + 1:].split("/")[:-1]          # the folders, without the file name
        k = next((i for i, x in enumerate(segs) if VERSION_SEGMENT.fullmatch(x)), None)
        if k is not None:
            bases.add(u[:host_end + 1] + "/".join(segs[:k + 1]) + "/")
            continue
        ks = [i for i, x in enumerate(segs) if x in PACKAGE_FOLDERS]
        if not ks:
            print("wpk-guess: an address in no known package folder: %s" % u, file=sys.stderr)
            return 1
        bases.add(u[:host_end + 1] + "".join(x + "/" for x in segs[:ks[0]]))
    if len(bases) != 1:
        print("wpk-guess: %s" % ("no package address in %s" % manifest if not bases else "several places: %s" % sorted(bases)), file=sys.stderr)
        return 1
    b = bases.pop()
    if re.match(r"^https?://packages\.wazuh\.com/", b, re.I):
        print("wpk-guess: the published place (the manager's default is used there)", file=sys.stderr)
        return 1
    print(b + "wpk/")
    return 0


# ------------------------------------------------------------------------------- B2: clusters
def cluster_nodes(side, out):
    """cluster-nodes 4|5 OUT: the managers of the cluster this master runs, from its Server API (/cluster/nodes on
    loopback): [{"name", "role", "address", "version"}] into OUT, the master first. 4: the 4.x API password
    (V4_API_PASSWORD); 5: the one the Wazuh 5.0.4 install published. Unreadable: exit 1 with the reason (rule 19); a
    node name the tool does not take: exit 2, a REFUSED line naming the node."""
    pw = os.environ.get("V4_API_PASSWORD") if side == "4" else api_password5()
    if not pw:
        print("cluster-nodes: no Server API password for Wazuh %s.x" % side)
        return 1
    try:
        api = Api(pw, base=os.environ.get("API4_URL") or "https://localhost:55000") if side == "4" else Api(pw)
    except SystemExit as e:
        print("cluster-nodes: %s" % e)
        return 1
    nodes = api.get("/cluster/nodes?limit=500")
    if isinstance(nodes, dict):
        print("cluster-nodes: the Server API refused /cluster/nodes: %s" % json.dumps(nodes)[:300])
        return 1
    rows = sorted(({"name": n.get("name"), "role": "master" if n.get("type") == "master" else "worker", "address": n.get("ip"),
                    "version": n.get("version")} for n in nodes if isinstance(n, dict)), key=lambda n: (n["role"] != "master", n["name"] or ""))
    # a node's name becomes a folder name and a word of the tool's lines: letters, digits, "_" and "-" only, as Wazuh
    # itself requires from 4.14.6 on (an earlier 4.14 master took any name)
    bad = [n for n in rows if not isinstance(n["name"], str) or not re.fullmatch(r"[A-Za-z0-9_-]+", n["name"])]
    if bad:
        for n in bad:
            print("REFUSED: the %s node %s (%s) has a name with characters other than letters, digits, \"_\" and \"-\", which "
                  "the tool does not take: give it a name of those only (<node_name> in its ossec.conf, then restart it), then "
                  "run again" % (n["role"], vis(n["name"]), vis(n["address"])))
        return 2
    durable_json(out, rows)
    for n in rows:
        print("cluster-nodes: %s %s %s (%s)" % (n["role"], n["name"], n["address"], n["version"]))
    return 0 if rows else 1


def agent_delete5(aid):
    """agent-delete5 ID: one agent removed from Wazuh 5.0.4 through its Server API (this machine's own agent, which holds
    an ID the import needs). Exit 0 removed or not there."""
    api = Api(api_password5())
    code, r = api.call("DELETE", "/agents?agents_list=%s&status=all&older_than=0s&purge=true" % aid)
    items = ((r or {}).get("data") or {}).get("affected_items") if isinstance(r, dict) else None
    print("agent-delete5 %s: HTTP %s, %s" % (aid, code, "removed" if items else "not there"))
    return 0 if code == 200 else 1


def idx4_get(path):
    """idx4-get PATH: a GET on a cluster's 4.x indexer node (MIG_IDX_URL) as its admin, the node's certificate checked
    with the deployment's CA (ctx_for: MIG_REMOTE_CA): the body on stdout, as migrate.sh idx4's curl gives it. Exit 1
    when it does not answer."""
    code, raw = http("GET", os.environ.get("MIG_IDX_URL", "").rstrip("/") + path, user="admin",
                     password=os.environ.get("V4_INDEXER_ADMIN_PASSWORD", ""), timeout=120)
    sys.stdout.write(raw.decode(errors="replace"))
    return 0 if code else 1


def login_check(what, url=""):
    """login-check api|indexer [URL]: whether a Wazuh 4.x password is taken, before anything is stopped. api: the
    Server API user wazuh on this host (V4_API_PASSWORD); indexer: the indexer's admin user at URL (default this host,
    V4_INDEXER_ADMIN_PASSWORD). Exit 0 taken, 1 refused (HTTP 401 or 403), 4 no answer, 3 the CA it is checked with did
    not sign the indexer's certificate (nothing sent), 2 not known (another answer, no CA to check another host with).
    The CA a remote indexer is checked with is printed; the password never is."""
    if what == "api":
        code, _ = http("POST", (os.environ.get("API4_URL") or "https://localhost:55000") + "/security/user/authenticate?raw=true", user="wazuh",
                       password=os.environ.get("V4_API_PASSWORD", ""), timeout=30)
    else:
        url = (url or "https://127.0.0.1:9200").rstrip("/") + "/"
        try:
            code, raw = http("GET", url, user="admin", password=os.environ.get("V4_INDEXER_ADMIN_PASSWORD", ""), timeout=30)
        except SystemExit as e:
            print("login-check %s: %s" % (what, e))
            return 2
        ca = _CA_OF.get(urllib.parse.urlsplit(url).hostname or "")
        if ca:
            print("login-check %s: the certificate of %s is checked with the CA %s" % (what, url, ca))
        if not code and b"CERTIFICATE_VERIFY_FAILED" in raw:
            print("login-check %s: the CA %s did not sign the certificate of %s" % (what, ca or "of this host", url))
            return 3
    print("login-check %s: HTTP %s" % (what, code or "no answer"))
    return 0 if code == 200 else 1 if code in (401, 403) else 4 if not code else 2


def dash_probe(url):
    """dash-probe URL: exit 0 when a dashboard answers on URL (/api/status, any HTTP answer through the deployment's
    CA), else 1."""
    code, _ = http("GET", url.rstrip("/") + "/api/status", timeout=15)
    print("dash-probe: %s answers HTTP %s" % (url, code or "nothing"))
    return 0 if code else 1


def dash4_probe(url):
    """dash4-probe URL: the Wazuh 4.x dashboard the export reads the saved objects from (export-saved-objects) answers on
    URL; checked before Wazuh 4.x is stopped. Any HTTP answer counts; nothing is sent but the request, so the certificate
    is not checked here (the saved objects export checks it). Exit 0 when it does, else 1."""
    code, _ = http("GET", url.rstrip("/") + "/api/status", timeout=15, ctx=CTX)
    print("dash4-probe: %s answers HTTP %s" % (url, code or "nothing"))
    return 0 if code else 1


def bundle_settle(bundle, mode=None):
    """bundle-settle DIR [export]: a dump bundle (alerts or archives) made from a RUNNING 4.x, made consistent (E14 gaps 1, 2).
    Each index's expected count becomes the number of distinct documents its files hold (a document read twice while
    the index was written counts once; the load writes by id, so it lands once), and an index still being written at
    the dump is accepted as cut at the dump's start: what arrived after it is not in the file, and is said (one line per
    index on standard output, the total last: "CUT <time> <after>"). Idempotent: an import settles an older file too.
    An index that was not written during the copy and whose files hold fewer documents than it held (a page the copy
    missed) is never accepted silently: with "export", nothing is changed and each is said ("SHORT <index> <missing>
    <held>"), exit 1; at the import (4.x may be gone), the file loads and the shortfall is kept ("missed") and said."""
    mp = os.path.join(bundle, "manifest.json")
    man = json.load(open(mp))
    short = []
    started, ncut = None, 0
    try:
        runs = sorted(x for x in os.listdir(os.path.join(bundle, "runs")) if x.endswith(".json"))
        started = json.load(open(os.path.join(bundle, "runs", runs[-1]))).get("started") if runs else None
    except (OSError, ValueError):
        pass
    after_tot = 0
    for n, ent in sorted(man.get("indices", {}).items()):
        ids = set()
        for f in ent.get("files", []):
            with gzip.open(os.path.join(bundle, f["file"]), "rb") as g:
                for k, line in enumerate(g):
                    if k % 2 == 0 and line.strip():
                        ids.add(id_digest(json.loads(line)["_id"]))
        if "docs_counted_end" not in ent:           # first settle: what the index held when the dump ended
            ent["docs_counted_end"] = ent.get("docs_expected", len(ids))
        after = max(0, int(ent["docs_counted_end"]) - len(ids)) if not ent.get("complete", True) or ent.get("cut") else 0
        missed = 0
        if not ent.get("complete", True) or ent.get("cut"):
            ent["cut"] = {"at": ent.get("cut", {}).get("at") or started, "after": after}
            ncut += 1
        elif len(ids) < int(ent["docs_counted_end"]):
            missed = int(ent["docs_counted_end"]) - len(ids)
            short.append((n, missed, int(ent["docs_counted_end"])))
            ent["missed"] = missed
        ent["docs_expected"] = len(ids)
        ent["complete"] = True
        after_tot += after
        print("settled %s: %d document(s) in the file%s%s" % (n, len(ids), ("; %d written after the copy started are not in it" % after) if after else "",
                                                             ("; %d of the %d the index held are not in it (the copy missed them)" % (missed, missed + len(ids))) if missed else ""))
    if short and mode == "export":
        for n, missed, held in short:
            print("SHORT %s %d %d" % (n, missed, held))
        return 1
    durable_json(mp, man)
    # E15-cluster: the third field counts the indices still written at the copy: alerts can reach the indexer after the
    # dump's last count (a worker's Filebeat), so a cut is said even when none was counted after it
    print("CUT %s %d %d" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started)) if started else "-", after_tot, ncut))
    return 0


def _seen_lately(ts, within=900):
    """True when an agent's lastKeepAlive (ISO time, as the Server API gives it) is less than `within` seconds old."""
    import calendar
    m = re.match(r"^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)", str(ts or ""))
    if not m:
        return False
    t = calendar.timegm(tuple(int(x) for x in m.groups()) + (0, 0, 0))
    return 0 <= time.time() - t < within


def agents_state(out=None):
    """E16 (D7, A5): where the agents are now, for the last lines of an import: one JSON object with the IDs that are
    connected on Wazuh 5.0.4, connected on 4.x, disconnected, and never connected (the manager itself left out). Exit 1 when
    the Server API does not answer (the import then keeps its general words)."""
    try:
        api = Api(api_password5())
    except SystemExit as e:
        print(json.dumps({"error": str(e)[:200]}))
        return 1
    rows = api.get("/agents?limit=100000&select=id,status,version,lastKeepAlive")
    if isinstance(rows, dict):
        print(json.dumps({"error": "HTTP %s" % rows.get("_error")}))
        return 1
    s = {"on5": [], "on4": [], "disconnected": [], "never": [], "off5": [], "back": []}
    for a in rows:
        i = str(a.get("id", ""))
        if not i or i == "000":
            continue
        st, v = a.get("status"), str(a.get("version") or "")
        if st == "active":
            s["on5" if re.search(r"v?5\.", v) else "on4"].append(i)
        elif st == "never_connected" or not v:
            s["never"].append(i)
        elif re.search(r"v?5\.", v):     # E17-cluster-rpm P4: on Wazuh 5.0.4 and not connecting (pointing it again is not the fix)
            s["off5"].append(i)
        elif _seen_lately(a.get("lastKeepAlive")):
            # E18-cluster-rpm R1: a 4.x agent this Wazuh 5.0.4 heard from already (a restart of this run cut it off a moment
            # ago): it points here and comes back by itself; telling the person to point it here was wrong
            s["back"].append(i)
        else:
            s["disconnected"].append(i)
    d = json.dumps(s)
    if out:
        open(out, "w").write(d + "\n")
    print(d)
    return 0


def node_extract(into, *names):
    """node-extract <dir> <name|pattern>...: a node's tar answer (standard input) into <dir>, as data: only the members
    named (a * in a name stands for any part of a path), each a regular file, written as a new file only root can read;
    a link or any other kind of member is refused (exit 2) and nothing is kept. Folders in the answer are passed over."""
    import fnmatch, tarfile
    done, bad = [], None
    try:
        with tarfile.open(fileobj=sys.stdin.buffer, mode="r|*") as t:
            for m in t:
                n = m.name[2:] if m.name.startswith("./") else m.name
                if m.isdir():
                    continue
                if not m.isfile():
                    bad = "%s is not a regular file (%s)" % (vis(n), "a link" if m.issym() or m.islnk() else "another kind")
                    break
                if n.startswith("/") or ".." in n.split("/") or any(ord(c) < 32 or 127 <= ord(c) < 160 for c in n):
                    bad = "%s is not a name the answer holds" % vis(n)
                    break
                if not any(n == x or ("*" in x and fnmatch.fnmatchcase(n, x)) for x in names):
                    continue                     # not asked for: not written
                dst = os.path.join(into, n)
                os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
                fd, tmp = excl_tmp(dst)
                try:
                    src = t.extractfile(m)
                    with os.fdopen(fd, "wb") as fh:
                        for b in iter(lambda: src.read(1 << 20), b""):
                            fh.write(b)
                    os.replace(tmp, dst)
                except BaseException:
                    if os.path.exists(tmp):
                        os.unlink(tmp)
                    raise
                done.append(dst)
    except (tarfile.TarError, EOFError, OSError) as e:
        bad = "it is not a readable tar (%s)" % vis(str(e))
    if bad:
        for d in done:
            try:
                os.unlink(d)
            except OSError:
                pass
        print("REFUSED: the node's answer was not taken: %s" % bad, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    cmd, args = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    fn = {"export-saved-objects": export_saved_objects,
          "import-saved-objects": import_saved_objects, "feed-status": feed_status, "feed-wait": feed_wait, "sync-seen": sync_seen, "group-versions": group_versions, "retention-4x": retention_4x, "source-version": source_version,
          "decisions-section": decisions_section, "wpk-repo": wpk_repo, "wpk-guess": wpk_guess, "repo-norm": repo_norm_cmd, "task-manager-repo": task_manager_repo, "rmig-check": rmig_check, "ruleset-review": ruleset_review, "ruleset-answers-differ": ruleset_answers_differ, "ruleset-open": ruleset_open, "ruleset-merge": ruleset_merge, "ruleset-hints": ruleset_hints, "rmig-outcome": rmig_outcome, "ruleset-set-aside": ruleset_set_aside, "ruleset-limits": ruleset_limits, "ruleset-refused-rule": ruleset_refused_rule, "ruleset-refused-copy": ruleset_refused_copy, "ruleset-held": ruleset_held, "activate-exit1": activate_exit1, "held-words": held_words, "not-migrated-words": not_migrated_words, "publish-recipes": publish_recipes_cmd, "mask-commands": mask_commands, "ruleset-samples": ruleset_samples, "cluster-nodes": cluster_nodes, "dash-probe": dash_probe, "dash4-probe": dash4_probe, "login-check": login_check, "idx4-get": idx4_get, "agent-delete5": agent_delete5, "bundle-settle": bundle_settle, "hash-check": hash_check, "merged-sums": merged_sums, "index-pattern": index_pattern, "strip-stock-examples": stock_examples, "agents-state": agents_state, "ruleset-notes": cmd_ruleset_notes, "alert-levels": cmd_alert_levels, "alert-level-set": alert_level_set, "node-extract": node_extract, "conf-mask": conf_mask, }.get(cmd)
    if not fn:
        sys.exit(__doc__)
    sys.exit(fn(*args) or 0)
