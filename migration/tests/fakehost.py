"""B1: a fake 4.x all-in-one and a fake 5.x all-in-one for the export and import tests (standard library only).

What is real: migrate.sh itself (export, import, --upgrade-agents), the encrypted file (export_file.py with the host's
gpg), the identity tool's export (the pinned wazuh-migrate-identity.py from refs/, reading a live copy of a fake
/var/ossec with a real SQLite registry), the settings stage and its converter (on the E1 fixture), the questions at the
prompt (ask_terminal.py, through a pseudo-terminal), the console, the secret sweep (bundle_secrets.py).

What stands in: the programs that talk to a server (the 4.x and 5.x indexers, dashboards and Server APIs) and the
ruleset tool. Each stand-in keeps the server's state in a JSON "world" file and behaves the way the real program does
where the tests look: documents created with their own id answer "already there" the second time (dump.py,
history_load.py, load_unchanged.py), agents are refused when another agent holds their id (identity_stage.py), saved
objects that exist are not overwritten (mig_helper.py import-saved-objects). System commands (systemctl, dpkg-query,
curl) are stubs on PATH.
"""
import gzip
import hashlib
import json
import os
import pty
import re
import select
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

import helpers

SRC = helpers.SRC
TOOL = helpers.TOOL
REFS = os.path.join(os.path.dirname(TOOL), "refs")
IDENTITY = os.environ.get("MIG_TEST_IDENTITY_TOOL") or os.path.join(REFS, "wazuh-docs-5.0.1", "wazuh-migrate-identity.py")
FX = helpers.fixture_dir("settings")


def exit_code(status):
    """os.waitstatus_to_exitcode, which came with Python 3.9: the exit code of a wait status, or minus the signal that
    ended the process."""
    if os.WIFSIGNALED(status):
        return -os.WTERMSIG(status)
    return os.WEXITSTATUS(status)
PASS = "correct horse battery staple"

# ------------------------------------------------------------------------------------------------ system stubs
STUBS = {
    "dpkg-query": r'''#!/usr/bin/env bash
pkg="${@: -1}"
v=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2], ""))' "$WM_ROOT/fake/packages.json" "$pkg" 2>/dev/null)
[ -n "$v" ] && echo "installed $v"; exit 0
''',
    "apt-get": "#!/usr/bin/env bash\nexit 0\n",
    "systemctl": r'''#!/usr/bin/env bash
echo "systemctl $*" >> "$WM_ROOT/fake/calls.log"
# B10 (J-B): the units stopped on this host, kept in fake/stopped (start and restart bring them back)
st="$WM_ROOT/fake/stopped"; touch "$st"
op=$1; shift; units=(); for a in "$@"; do case "$a" in -*) ;; *) units+=("${a%.service}");; esac; done
# fake/restart-fail holds N: the next N restarts fail (exit 1), as a unit whose start fails or times out
rf="$WM_ROOT/fake/restart-fail"
if [ "$op" = restart ] && [ -s "$rf" ] && [ "$(cat "$rf")" -gt 0 ]; then echo $(( $(cat "$rf") - 1 )) > "$rf"
  echo "Job for ${units[0]}.service failed because the control process exited with error code." >&2; exit 1; fi
case "$op" in
  is-active) q=""; for a in "$@"; do [ "$a" != --quiet ] || q=1; done
     for u in "${units[@]}"; do if grep -qx "$u" "$st"; then [ -n "$q" ] || echo inactive; exit 3; fi; done; [ -n "$q" ] || echo active;;
  stop) for u in "${units[@]}"; do grep -qx "$u" "$st" || echo "$u" >> "$st"; done;;
  start|restart) for u in "${units[@]}"; do grep -vx "$u" "$st" > "$st.tmp" || true; mv -f "$st.tmp" "$st"; done;;
  show) echo "LoadState=loaded"; echo "ActiveState=active";;
esac
exit 0
''',
    "curl": r'''#!/usr/bin/env bash
echo "curl $*" >> "$WM_ROOT/fake/calls.log"
url=""; quiet=""; prev=""; for a in "$@"; do case "$a" in http*) url="$a";; esac; [ "$prev" = -o ] && quiet=1; prev="$a"; done
# a Wazuh 5.0.1 password changed since the install: its login (the HTTP code only) answers 401
if [ -n "${FAKE_V5_PW_REFUSED:-}" ] && [[ " $* " == *" -w "* ]] && [[ "$url" == *"$FAKE_V5_PW_REFUSED"* ]]; then printf 401; exit 0; fi
[ -z "$quiet" ] || exit 0
# a red index ("red_indices" of the world's side; Wazuh 5.0.1's indexer is called with --cacert, 4.x's with -k): the
# health of the whole cluster, or of the indices named in the path, is red when one of them is; health=red lists them
side=v4; [[ " $* " != *" --cacert "* ]] || side=v5
case "$url" in
  *_cluster/health*|*"health=red"*) python3 -I - "$WM_WORLD" "$side" "$url" <<'PY'
import fnmatch, json, re, sys, urllib.parse
w = json.load(open(sys.argv[1])); red = (w.get(sys.argv[2]) or {}).get("red_indices") or []
u = urllib.parse.urlsplit(sys.argv[3]).path
m = re.match(r"^/(?:_cluster/health|_cat/indices)/(.+)$", u)
pats = urllib.parse.unquote(m.group(1)).split(",") if m else ["*"]
hit = sorted(i for i in red if any(fnmatch.fnmatchcase(i, p) for p in pats))
if "health=red" in sys.argv[3]:
    print("\n".join(hit))
else:
    print(json.dumps({"status": "red" if hit else "green"}))
PY
  ;;
  *"_cat/indices/wazuh-alerts-4.x-*,wazuh-archives-4.x-*"*) echo 1048576;;
  *"_cat/indices/wazuh-archives-4.x-*"*) python3 -I -c 'import json,sys; w=json.load(open(sys.argv[1])); [print(i) for i in sorted(w["v4"]["indices"]) if i.startswith("wazuh-archives-")]' "$WM_WORLD";;
  *security/user/authenticate*) echo eyFAKETOKEN;;
  *"_cat/indices/*wazuh-"*"expand_wildcards=all"*) python3 -I -c 'import json,sys; w=json.load(open(sys.argv[1])); k="alerts" if "wazuh-alerts-" in sys.argv[2] else "archives"; print(json.dumps([x for x in w["v4"].get("other_indices", []) if k in x["index"]]))' "$WM_WORLD" "$url";;
  *) echo '{}';;
esac
exit 0
''',
}

V5BIN = {
    "wazuh-manager-control": r'''#!/usr/bin/env bash
case "$1" in
  status) echo "wazuh-manager-apid is running..."; echo "wazuh-manager-analysisd is running...";;
  info) echo 'WAZUH_VERSION="v5.0.1"'; echo 'WAZUH_REVISION="rc3"';;
esac
exit 0
''',
    "wazuh-manager-conf": "#!/usr/bin/env bash\nexit 0\n",
    # an enrollment token for this machine's own agent (the token's text only, as the real CLI prints it on stdout)
    "wazuh-manager-authd": "#!/usr/bin/env bash\necho \"wazuh-manager-authd $*\" >> \"$WM_ROOT/fake/calls.log\"\necho fake-enrollment-token\n",
    "rbac_control": "#!/usr/bin/env bash\ncat > /dev/null\nexit 0\n",
}
# the 5.x manager's own Python: asked for the Server API's option schema (the settings stage's base), it answers with the
# shipped copy of the 5.0 schema; anything else runs the host's python3
V5PY = r'''#!/usr/bin/env bash
case "$*" in *api_config_schema*) cat "$WM_SCHEMA";; *wazuh.core.cluster*) exit 1;; *) exec python3 "$@";; esac
'''


# ------------------------------------------------------------------------------------------------ stage stand-ins
COMMON = r'''
import gzip, hashlib, json, os, re, sys, time, fnmatch
W = os.environ["WM_WORLD"]
def world():
    return json.load(open(W))
def save(w):
    tmp = W + ".tmp"; json.dump(w, open(tmp, "w"), indent=1); os.replace(tmp, W)
def arg(name, default=None):
    a = sys.argv
    return a[a.index(name) + 1] if name in a else default
def flag(name):
    return name in sys.argv
'''

FAKES = {
    "dump.py": COMMON + r'''
out, pats = arg("--out"), arg("--indices", "wazuh-alerts-4.x-*").split(",")
with open(os.path.join(os.environ.get("WM_ROOT", ""), "fake", "dump-tls.log"), "a") as f:   # how it checks the indexer
    f.write("%s %s\n" % (pats[0], "--cafile " + arg("--cafile") if arg("--cafile") else "--insecure" if flag("--insecure") else "unchecked"))
if os.environ.get("FAKE_DUMP_FAIL") and "alerts" in pats[0]:
    sys.exit("dump: HTTP 500 from the indexer (a test's failure)")
if os.environ.get("FAKE_DUMP_SLEEP") and "alerts" in pats[0]:     # a long copy of the old alerts, for Ctrl-C
    import time; time.sleep(float(os.environ["FAKE_DUMP_SLEEP"]))
w = world()
idx = {n: d for n, d in w["v4"]["indices"].items() if any(fnmatch.fnmatchcase(n, p) for p in pats)}
os.makedirs(os.path.join(out, "data"), exist_ok=True); os.makedirs(os.path.join(out, "indices"), exist_ok=True)
man = {"format": 1, "bundle_id": "dump-" + os.urandom(6).hex(), "indices": {}}
sys.stderr.write("00:00:00 dump: run 1: %d files to write, 0 already finished\n" % len(idx))
live = os.environ.get("FAKE_LIVE") and sorted(idx)[-1]
os.makedirs(os.path.join(out, "runs"), exist_ok=True)
json.dump({"run": 1, "started": 1764236400, "done": True}, open(os.path.join(out, "runs", "run-001.json"), "w"))
for n, docs in sorted(idx.items()):
    f = "data/%s/r001-0.ndjson.gz" % n
    os.makedirs(os.path.join(out, "data", n), exist_ok=True)
    rows = list(docs) + ([docs[0]] if n == live else [])           # E14 gap 2: a document read twice while written
    with gzip.open(os.path.join(out, f), "wb") as g:
        for d in rows:
            g.write(json.dumps({"_id": d}).encode() + b"\n" + json.dumps({"rule": {"id": "5501"}, "id": d}).encode() + b"\n")
    raw = open(os.path.join(out, f), "rb").read()
    # E14 gap 1; E15-cluster: FAKE_LIVE=late, the late alerts reach the indexer after the dump's last count
    # FAKE_DUMP_SHORT=N: the first alert index held N more alerts than its file (a page the copy missed), not written meanwhile
    short = int(os.environ.get("FAKE_DUMP_SHORT") or 0) if "alerts" in pats[0] and n == sorted(idx)[0] else 0
    man["indices"][n] = {"docs_expected": len(docs) + short + (2 if n == live and os.environ.get("FAKE_LIVE") != "late" else 0), "complete": n != live,

                         "files": [{"file": f, "docs": len(rows), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}]}
    json.dump({"settings": {"index": {}}, "mappings": {}}, open(os.path.join(out, "indices", n + ".json"), "w"))
    sys.stderr.write("00:00:00 dump: wrote %s docs=%d bytes=%d\n" % (f, len(docs), len(raw)))
# the closed indices the real dump.py opened for the copy or could not open, as the world says
man["closed"] = {"reopened": [n for n in w["v4"].get("reopened", []) if any(fnmatch.fnmatchcase(n, p) for p in pats)],
                 "left": [e for e in w["v4"].get("closed_left", []) if any(fnmatch.fnmatchcase(e["index"], p) for p in pats)]}
json.dump(man, open(os.path.join(out, "manifest.json"), "w"), indent=1)
print("dump finished: %d indices" % len(idx))
''',
    "history_load.py": COMMON + r'''
cmd = sys.argv[1]
b = arg("--bundle"); man = json.load(open(os.path.join(b, "manifest.json")))
w = world(); v5 = w["v5"]
tg = v5.setdefault("history", {})            # target index -> {"bundle": id, "docs": [ids]}
def month(n): return "wazuh-legacy-4x-alerts-" + re.search(r"(\d{4})\.(\d{2})\.\d{2}$", n).expand(r"\1.\2")
if cmd == "apply":
    bad = [n for n, e in man["indices"].items() if not e.get("complete", True)]
    if bad:
        print("REFUSED: %s: copied while Wazuh 4.x was still writing it" % bad[0]); sys.exit(2)
    exp = os.environ.get("FAKE_EXPIRED_MONTH")
    if exp and arg("--retention") in ("90d", None):
        drop = [n for n in man["indices"] if n.startswith("wazuh-alerts-4.x-" + exp)]
        print("NOT LOADED (retention 90d): %d alert(s) of %s, older than the retention" % (sum(man["indices"][n]["docs_expected"] for n in drop), exp))
        for n in drop:
            man["indices"].pop(n)
if cmd == "apply" and os.environ.get("FAKE_HISTORY_SLOW_STOP"):  # E17: a load that takes its time to stop after Ctrl-C
    import signal
    def _slow(*_):
        time.sleep(float(os.environ["FAKE_HISTORY_SLOW_STOP"])); raise KeyboardInterrupt
    signal.signal(signal.SIGINT, _slow)
    print("100 file(s) to load, 0 already recorded as loaded", flush=True)      # what the console shows as a load under way
    print("history: loaded 1 of 100 file(s)", flush=True)
if cmd == "apply" and os.environ.get("FAKE_HISTORY_SLEEP"):      # E16: a long load, for Ctrl-C
    time.sleep(float(os.environ["FAKE_HISTORY_SLEEP"]))
if cmd == "apply" and os.environ.get("FAKE_HISTORY_FAIL") == "json":     # E17 C1: an answer of the indexer in the line
    print('ERROR attaching the retention policy to wazuh-legacy-4x-alerts-2026.08: {"updated_indices": 0, "failures": true, '
          '"failed_indices": [{"index_name": "wazuh-legacy-4x-alerts-2026.08", "reason": "This index already has a policy"}]}'); sys.exit(1)
if cmd == "apply" and os.environ.get("FAKE_HISTORY_FAIL") == "stop":     # an indexer of another build, as history_load.py says it
    print("STOP: the Wazuh 5.0.1 indexer is a different build from the one this tool was checked with: it stores @timestamp as "
          "keyword, not date_nanos, so the old alerts cannot be loaded as they should. Nothing of the old alerts was loaded."); sys.exit(1)
if cmd == "plan" and flag("--checks-only") and os.environ.get("FAKE_HISTORY_LIMIT"):   # as the real precheck refuses them
    have, new, per = (int(x) for x in os.environ["FAKE_HISTORY_LIMIT"].split(","))
    if arg("--retention") != os.environ.get("FAKE_HISTORY_FITS"):     # the retention whose months fit
        print("shards: %d now, the months to load add at most %d, limit %d" % (have, new, per))
        print("  REFUSE %d + %d shards exceed the limit %d" % (have, new, per))
        print("LIMIT-SHARDS %d %d %d %d 1" % (have, new, per, per)); sys.exit(2)
    print("checks: ok, nothing written"); sys.exit(0)
if cmd == "apply" and os.environ.get("FAKE_HISTORY_FAIL") == "shards":   # the indexer's own refusal of a new month
    print('ERROR create wazuh-legacy-4x-alerts-2026.11: HTTP 400 {"error": {"root_cause": [{"type": "validation_exception", '
          '"reason": "Validation Failed: 1: this action would add [2] total LOCAL_ONLY shards, but this cluster currently has '
          '[999]/[1000] maximum LOCAL_ONLY shards open;"}], "type": "validation_exception", "reason": "Validation Failed: 1: '
          'this action would add [2] total LOCAL_ONLY shards, but this cluster currently has [999]/[1000] maximum LOCAL_ONLY '
          'shards open;"}, "status": 400}'); sys.exit(1)
if cmd == "apply" and os.environ.get("FAKE_HISTORY_FAIL"):
    print("ERROR bulk: HTTP 503 (a test's failure)"); sys.exit(1)
if cmd == "apply":
    for n in man["indices"]:
        t = tg.get(month(n))
        if t and t["bundle"] != man["bundle_id"] and not flag("--add"):
            print("  REFUSE index %s exists and was not created from this bundle" % month(n)); sys.exit(2)
    files = [f for e in man["indices"].values() for f in e["files"]]
    before = set(tg)
    print("%d file(s) to load, 0 already recorded as loaded" % len(files))
    created = existing = 0
    for k, (n, e) in enumerate(sorted(man["indices"].items()), 1):
        t = tg.setdefault(month(n), {"bundle": man["bundle_id"], "docs": []})
        have = set(t["docs"])
        for f in e["files"]:
            with gzip.open(os.path.join(b, f["file"])) as g:
                lines = g.read().splitlines()
            for meta in lines[0::2]:
                i = n + ":" + json.loads(meta)["_id"]
                if i in have:
                    existing += 1
                else:
                    have.add(i); t["docs"].append(i); created += 1
        print("history: loaded %d of %d file(s)" % (k, len(files)))
    # E16: the retention every old-alerts index follows (the real loader moves them all to this run's) and its oldest month
    # E18-aio-same: a month an earlier run loaded gets a changed retention at the indexer's next check (the real loader
    # prints LATER for each index it moved)
    if v5.get("alerts_retention") not in (None, arg("--retention")):
        for t in sorted(before):
            print("LATER %s" % t)
            print("LATER %s" % t.replace("-alerts-", "-cloud-"))
    v5["alerts_retention"] = arg("--retention")
    v5["history_args"] = sys.argv[1:]          # E20: what migrate.sh passes (the retention record kept across imports)
    save(w)
    print("loaded %d docs (%d created, %d already there, 0 retried after 429, 0 rejected; 0 went to the cloud family)" % (created + existing, created, existing))
    import calendar
    m0 = min(tg)[-7:]; y, mo = int(m0[:4]), int(m0[5:])
    last = calendar.timegm((y, mo, calendar.monthrange(y, mo)[1], 0, 0, 0))
    if arg("--retention") != "none":            # as the real loader: no age deletes a month, so none goes first
        print("OLDEST %s %s" % (time.strftime("%Y-%m-%d", time.gmtime(last + int(arg("--retention")[:-1]) * 86400)), m0))
elif cmd == "prove":
    exp = os.environ.get("FAKE_EXPIRED_MONTH")
    if exp and arg("--retention") in ("90d", None):
        for n in [n for n in man["indices"] if n.startswith("wazuh-alerts-4.x-" + exp)]:
            man["indices"].pop(n)
    want = sum(e["docs_expected"] for e in man["indices"].values())
    got = sum(1 for t in tg.values() for d in t["docs"] if d.split(":", 1)[0] in man["indices"])
    print("  %s documents: %d = expected %d" % ("ok  " if got == want else "FAIL", got, want)); print("PROOF: " + ("OK" if got == want else "1 check(s) failed"))
    sys.exit(0 if got == want else 1)
elif cmd == "audit-roles":
    if v5.get("role_loss") and not flag("--accept-role-loss"):
        json.dump({"roles": v5["role_loss"]}, open(arg("--json"), "w")); print("ROLE LOSS: %s" % v5["role_loss"]); sys.exit(3)
    if arg("--json"):      # as the real audit: what it found, written whole (v5 "fls_roles": roles with field-level security,
        # a list of names (their field-level security hides source.ip) or {name: field-level security})
        fr = v5.get("fls_roles", [])
        fr = fr if isinstance(fr, dict) else {r: ["~source.ip"] for r in fr}
        json.dump({"lose_modules": list(v5.get("role_loss") or []), "gain_history": [], "dls": [],
                   "fls_leak": [{"role": r, "fls": f} for r, f in sorted(fr.items())]}, open(arg("--json"), "w"))
    print("role audit: %s" % ("roles that lose access, accepted: %s" % v5["role_loss"] if v5.get("role_loss") else "no role loses access"))
elif cmd == "on":
    if v5.get("role_loss") and not flag("--accept-role-loss"):     # as the real one: the switch audits the roles again
        print("REFUSE: fix or accept the exact-name roles (--accept-role-loss) before switching the history on")
        sys.exit("a role would lose every module: not switching the history on (fix it, or --accept-role-loss)")
    v5["alias"] = True; save(w); print("aliases on")
''',
    "load_unchanged.py": COMMON + r'''
b = arg("--bundle"); man = json.load(open(os.path.join(b, "manifest.json")))
old, new = arg("--rename").split("=")
w = world(); arc = w["v5"].setdefault("archives", {})
print("load: %d files to load, 0 already loaded" % len(man["indices"]))
if w["v5"].get("archives_retention") not in (None, arg("--retention")):     # E18: as the real loader, see history_load.py
    for t in sorted(arc):
        print("LATER %s" % t)
created = existing = 0
for n in sorted(man["indices"]):
    t = new + n[len(old):][:-3]
    cur = arc.get(t)
    if cur and cur["bundle"] != man["bundle_id"] and not flag("--add"):
        sys.exit("refusing: index %s exists and was not created by this bundle" % t)
    cur = arc.setdefault(t, {"bundle": man["bundle_id"], "docs": [], "retention": arg("--retention")})
    for f in man["indices"][n]["files"]:
        with gzip.open(os.path.join(b, f["file"])) as g:
            for meta in g.read().splitlines()[0::2]:
                i = json.loads(meta)["_id"]
                if i in cur["docs"]:
                    existing += 1
                else:
                    cur["docs"].append(i); created += 1
    print("load: loaded %s" % n)
w["v5"]["archives_retention"] = arg("--retention")
w["v5"]["archives_args"] = sys.argv[1:]        # E20: what migrate.sh passes
save(w)
print("loaded %d docs (%d created, %d already there)" % (created + existing, created, existing))
''',
    "indexer_stage.py": COMMON + r'''
cmd = sys.argv[1]; b = arg("--bundle"); w = world()
if cmd == "export":
    os.makedirs(os.path.join(b, "indexer"), exist_ok=True)
    json.dump(w["v4"]["indexer_users"], open(os.path.join(b, "indexer", "internal_users.json"), "w"))
    print("indexer stage export: %d custom user(s)" % len(w["v4"]["indexer_users"]))
elif cmd == "import":   # as the real stage: an object of the same name it did not write (by its record) is refused
    u = json.load(open(os.path.join(b, "indexer", "internal_users.json")))
    sp = arg("--state") or os.path.join(b, "indexer", "import-state.json")
    st = json.load(open(sp)) if os.path.exists(sp) else {}
    have = w["v5"].setdefault("indexer_users", {})
    dg = lambda v: hashlib.sha256(json.dumps(v, sort_keys=True).encode()).hexdigest()    # a digest, as the real record
    refused = [n for n in u if n in have and st.get("internalusers/" + n) != dg(have[n])]
    for n in refused:
        print("  refused          internalusers/%s: 5.0 already has an object of this name that this tool did not create" % n)
    for n, v in u.items():
        if n not in refused:
            # as the real stage: a report line per object, "carried" when written, "already there" when it was the same
            print("  %-16s internalusers/%s: %s" % (("already there", n, "written by an earlier run, unchanged") if have.get(n) == v
                                                   and st.get("internalusers/" + n) == dg(v) else ("carried", n, "written")))
            have[n] = v; st["internalusers/" + n] = dg(v)
    json.dump(st, open(sp, "w")); save(w); print("indexer stage import: %d user(s), %d refused" % (len(u), len(refused)))
    sys.exit(2 if refused else 0)
else:
    print("indexer stage verify: ok")
''',
    "identity_stage.py": COMMON + r'''
cmd = sys.argv[1]; b = sys.argv[2]; w = world(); reg = w["v5"].setdefault("agents", {})
m = json.load(open(os.path.join(b, "manifest.json")))
want = {"%03d" % int(a["id"]): (a["name"], a["key"]) for a in m["agents"]}
wrong = sorted(i for i in reg if i in want and tuple(reg[i][:2]) != want[i])
foreign = sorted(i for i in reg if i not in want)
if cmd == "run":
    w["v5"]["identity_args"] = sys.argv[3:]          # what the import hands the stage (the 4.x group folders, their sums)
    if arg("--merged4"):
        w["v5"]["merged4"] = json.load(open(arg("--merged4")))
    if os.environ.get("FAKE_IDENTITY_FAIL"):      # the agents step stops (the gate found the target not equal)
        print("GATE FAIL: target equals the bundle False"); sys.exit(1)
    if os.environ.get("FAKE_IDENTITY_RENAMED"):   # as the real preflight: an ID of the file held on 5.x under another name
        ids = os.environ["FAKE_IDENTITY_RENAMED"].split(",")
        print("preflight: %d agents, 1 groups, 0 memberships; blockers 1; set aside 0" % len(want))
        print("  BLOCKER: %d agent id(s) on the target carry another name (first %s)" % (len(ids), ids[:5])); sys.exit(2)
    if wrong or (foreign and not flag("--keep-others")):
        print("REFUSE: the 5.0 registry holds agents that are not this bundle's: name or key differs for %s; not in the bundle: %s" % (wrong, foreign)); sys.exit(3)
    if foreign:
        print("agents on 5.x that this bundle does not carry, left as they are: %s" % foreign)
    if arg("--state"):         # as the real stage: each run in its state, the agents it left as they are named
        os.makedirs(arg("--state"), exist_ok=True); sp_ = os.path.join(arg("--state"), "state.json")
        s_ = json.load(open(sp_)) if os.path.exists(sp_) else {"runs": [], "steps": {}}
        s_.setdefault("runs", []).append({"kept_others": foreign} if foreign else {}); json.dump(s_, open(sp_, "w"))
    new = [i for i in want if i not in reg]
    if set(want) & set(reg):
        print("cut import: %d agent(s) already on 5.0, every one equal to the bundle by id, name and key; resuming" % len(set(want) & set(reg)))
    for i in new:
        reg[i] = [want[i][0], want[i][1], "4.14.11"]
    w["v5"]["groups"] = sorted(set(w["v5"].get("groups", [])) | {g["name"] for g in m["groups"]})
    if os.environ.get("FAKE_MERGED_SAME"):        # every group's 5.x merged sum is the 4.x one
        print("shared files: %d group(s) as on Wazuh 4.x (%s): their 4.x agents keep their settings and the events they kept"
              % (len(m["groups"]), ", ".join(g["name"] for g in m["groups"])))
    save(w); print("inserts: %d agents to insert, 1 workers" % len(new)); print("inserts: %d agents inserted" % len(new))
    if os.environ.get("FAKE_IDENTITY_RESTART_BEFORE") and new:   # as the real stage: restarts before the agents only
        print("manager restart (limit raised to 1000): exit 0, API answering after 3s")
        print("manager restart (apply rbac.db, before the agents): exit 0, API answering after 3s")
        print("manager restart skipped: nothing written since the last restart needs one (the agents, groups and memberships take effect without it; no secret or API limit), so the connected agents are not dropped")
    else:
        # as the real stage: a restart only after a write (E16: none when every agent was already there)
        print("manager restart (apply agents): exit 0, API answering after 3s" if new else
              "manager restart skipped: this run wrote nothing since the last restart (no secret, group, file, agent, membership or API limit), so the connected agents are not dropped")
    print("GATE PASS: target equals the bundle True")
else:
    ok = not wrong and all(i in reg for i in want) and (not foreign or flag("--keep-others"))
    print(json.dumps({"summary": {"agents_missing": len([i for i in want if i not in reg])}})); sys.exit(0 if ok else 1)
''',
    "fleet-facts-4x.py": COMMON + r'''
if "wazuh-manager" in open(os.path.join(os.environ["WM_ROOT"], "fake", "stopped")).read().split() if os.path.exists(os.path.join(os.environ["WM_ROOT"], "fake", "stopped")) else False:
    sys.exit("<urlopen error [Errno 111] Connection refused> (the 4.x manager is stopped)")   # B10 (J-B): no Server API
w = world(); out = arg("--out")
open(os.path.join(os.environ["WM_ROOT"], "fake", "fleet-facts-api"), "w").write(arg("--api") or "")   # where it was sent
agents = {i: {"name": a[0], "version": "Wazuh v4.14.11", "os": {"platform": (w["v4"].get("platforms") or {}).get(i, "ubuntu")},
              "status": "never_connected" if a[0].startswith("never") else "active",   # E17: as 4.x lists them (the lab's never-01)
              "dialed": list((w["v4"].get("dials") or {}).get(i, []))} for i, a in w["v4"]["agents"].items()}   # E17: what each agent dials
json.dump({"agents": agents}, open(out, "w"), indent=1)
# as the real one prints its end: the count, the addresses, then one line per agent
print("%d agents written to %s" % (len(agents), out))
print("distinct manager addresses the fleet dials:", ", ".join(sorted({d for x in agents.values() for d in x["dialed"]})) or "(none readable)")
for i, x in sorted(agents.items()):
    print("  %s %-24s %-16s dials=%s" % (i, x["name"], x["version"], ",".join(x["dialed"]) or "?"))
# the connected agents whose live client configuration the 4.x Server API did not give (world v4 "client_unread")
if w["v4"].get("client_unread"):
    print("CLIENT NOT READ %d: %s" % (len(w["v4"]["client_unread"]), ", ".join(w["v4"]["client_unread"])))
''',
    "fleet-upgrade.py": COMMON + r'''
cmd = sys.argv[1]; w = world(); reg = w["v5"].get("agents", {})
st_p = arg("--state")
st = json.load(open(st_p)) if os.path.exists(st_p) else {"agents": {}}
# FAKE_NEVER_MANY=N: N more agents registered on Wazuh 5.0.1 that never connected (a large fleet, as QA inserted 6,000);
# as the real one, each gets its own lines (preflight table, skipped event, report detail, trust audit), or, with
# --never-log FILE, those go to FILE and the screen gets one line for them
many = ["%06d" % (20000 + k) for k in range(int(os.environ.get("FAKE_NEVER_MANY") or 0))]
never_log = arg("--never-log")
def never_lines(title, lines):
    if never_log:
        with open(never_log, "a") as fh:
            fh.write("".join(x + "\n" for x in ["== %s (%d line(s))" % (title, len(lines))] + lines))
        print("%d never connected: nothing to upgrade; the list is in report.md" % len(many))
    else:
        for x in lines:
            print(x)
WHY_NEVER = "no version on record (the agent never reported to this manager); nothing to upgrade from"
if cmd == "preflight":
    print("preflight: %d agent(s), %d connected" % (len(reg) + len(many), sum(1 for a in w["v5"].get("connected", []))))
    if many:
        never_lines("preflight: the agents that never connected", ["  %s never-%s ubuntu x86_64 never_connected None SKIP: %s" % (i, i, WHY_NEVER) for i in many])
    if "--node-address" in sys.argv:     # what the tool passed on (wazuh-migrate.sh --node-address)
        print("node addresses: %s" % " ".join(sys.argv[i + 1] for i, x in enumerate(sys.argv) if x == "--node-address"))
    # E19-cluster-rpm R1: as the real one, the plan names the agents Wazuh 5.0.1 already lists on 5.x (read before any request)
    print("  skipped: none; already on target: %s" % (", ".join(i for i in sorted(reg) if reg[i][2] == "5.0.1") or "none"))
elif cmd == "run":
    if os.environ.get("FAKE_UPGRADE_SLEEP"):
        import time; time.sleep(float(os.environ["FAKE_UPGRADE_SLEEP"]))
    conn = w["v5"].get("connected", [])
    todo = [i for i in sorted(reg) if st["agents"].get(i, {}).get("state") != "upgraded"]
    up = [i for i in todo if i in conn and not str(reg[i][2]).startswith("5")
          and i not in [x.split(":", 1)[0] for x in os.environ.get("FAKE_NAME_AGENTS", "").split()]]
    nv = [i for i in reg if i in os.environ.get("FAKE_NEVER", "").split()] + many
    print("upgrade plan: %d agent(s) to upgrade in this run; %d in all, %d already on Wazuh 5.0.1, %d never connected" % (   # as the real one (E17)
        len(up), len(reg) + len(many) - len(nv), sum(1 for i in reg if st["agents"].get(i, {}).get("state") == "upgraded"), len(nv)))
    for i in many:
        st["agents"][i] = {"name": "never-" + i, "state": "skipped", "reason": WHY_NEVER}
    if many:
        never_lines("upgrade: the agents that never connected, skipped", ["2026-12-03T00:00:00Z [%s] skipped: %s" % (i, WHY_NEVER) for i in many])
    print("wave 1 (canary): %s" % ", ".join(up or ["none"]))
    if os.environ.get("FAKE_NO_PACKAGES") and not arg("--wpk-repo"):   # a 5.x that is no published release: no package
        for i in todo:
            st["agents"][i] = {"name": reg[i][0], "state": "skipped", "reason": "could not download the Wazuh v5.0.1 agent package for ubuntu/x86_64"}
        up, todo = [], []
    for i in [x for x in os.environ.get("FAKE_BELOW_414", "").split() if x in todo]:   # the real planner's 4.14-step words
        st["agents"][i] = {"name": reg[i][0], "state": "skipped", "reason": "agent is below 4.14: it needs a 4.14 package first, "
                           "and the manager takes every agent package from your package location (http://mirror/wpk/), which "
                           "has no 4.14 package for ubuntu/x86_64"}
        up, todo = [x for x in up if x != i], [x for x in todo if x != i]
    names = dict(x.split(":", 1) for x in os.environ.get("FAKE_NAME_AGENTS", "").split() if ":" in x)
    for i in todo:
        if str(reg[i][2]).startswith("5"):       # E20: on 5.x already (upgraded by hand): as the real preflight, never asked
            st["agents"][i] = {"name": reg[i][0], "state": "already-target"}
        elif i in names:                          # E20: an agent that uses a name the 5.x certificate lacks (the real words)
            st["agents"][i] = {"name": reg[i][0], "state": "skipped", "reason": "change its manager address to 198.51.100.28 and "
                               "run again with --agents-moved %s (%s is not in the certificate)" % (i, names[i])}
        elif i in os.environ.get("FAKE_NEVER", "").split():     # E15: registered on 4.x, never connected
            st["agents"][i] = {"name": reg[i][0], "state": "skipped", "reason": "no version on record (the agent never reported to this manager); nothing to upgrade from"}
        elif i in os.environ.get("FAKE_UPGRADE_FAIL", "").split():   # E15-cluster: the agent's installer refused (error 2)
            # E17: the real reason, and the event line the real one logs when it happens
            st["agents"][i] = {"name": reg[i][0], "state": "failed", "reason": "the agent reported upgrade result error 2: Upgrade failed; still on Wazuh v4.14.11"}
            if os.environ.get("FAKE_FAIL_DIALED"):     # the address it dials, which the real planner found in the certificate
                st["agents"][i].update(dialed=[os.environ["FAKE_FAIL_DIALED"]], warn=[])
            print("[%s] failed: the agent reported upgrade result error 2: Upgrade failed; still on Wazuh v4.14.11" % i)
        elif i in os.environ.get("FAKE_DISCONNECTED", "").split():   # the real planner's words for an agent not connected
            st["agents"][i] = {"name": reg[i][0], "state": "skipped", "reason": "agent is disconnected: a task waits at most "
                               "task_ttl (3600s) and then expires; re-run when it is back"}
        elif i in up:
            reg[i][2] = "5.0.1"; st["agents"][i] = {"name": reg[i][0], "state": "upgraded"}
            print("[%s] upgraded: 4.14.11 -> 5.0.1" % i)
        else:
            st["agents"][i] = {"name": reg[i][0], "state": "waiting-for-agent", "reason": "agent is disconnected"}
    if many:      # the report's detail at the end of the run, as the real one: three lines each
        never_lines("report: the agents that never connected", [x for i in many for x in (
            "%s never-%s ubuntu skipped" % (i, i), "     reason:   " + WHY_NEVER, "     action:   ?")])
    json.dump(st, open(st_p, "w")); save(w)
elif cmd == "trust-audit":       # as the real one: every agent Wazuh 5.0.1 lists on 5.x (E20: one upgraded by hand too)
    # FAKE_AUDIT_429=N: the first N audits fail as the real one does when the indexer answers HTTP 429 (RC 3)
    cnt = os.path.join(os.environ["WM_ROOT"], "fake", "trust-audit.count")
    k = int(open(cnt).read()) + 1 if os.path.exists(cnt) else 1
    open(cnt, "w").write(str(k))
    if k <= int(os.environ.get("FAKE_AUDIT_429") or 0):
        sys.exit("urllib.error.HTTPError: HTTP Error 429: Too Many Requests")
    # FAKE_TRUST_GAP="ID=ADDRESS:WITHOUT[:CARRIED] ...": the agent dials ADDRESS, which the certificate of the nodes
    # WITHOUT lacks and the one of CARRIED has (the real audit's words, fleet-upgrade.py trust_audit)
    gap = dict(x.split("=", 1) for x in os.environ.get("FAKE_TRUST_GAP", "").split() if "=" in x)
    for i in sorted(reg):
        if str(reg[i][2]).startswith("5") and i in w["v5"].get("connected", []):
            if i in gap:
                a = (gap[i].split(":") + [""])[:3]
                print("%s %s 5.0.1 trust verification_mode=full, CA set, dials %s  <-- dials %s, not in the listener certificate "
                      "of node(s) %s%s" % (i, reg[i][0], a[0], a[0], a[1], " (carried by node(s) %s)" % a[2] if a[2] else ""))
                continue
            print("%s %s 5.0.1 trust verification_mode=full, CA set, dials manager" % (i, reg[i][0]))
    if many:
        never_lines("trust audit: the agents that never connected", ["%s never-%s None never_connected 4.x agent: verifies nothing by design" % (i, i) for i in many])
''',
}

# the group pass of the settings stage talks to the 5.x Server API: it stands in; plan, convert and apply are the real ones
FAKES["settings_stage.py"] = COMMON + r'''
import subprocess
if sys.argv[1] == "groups":
    w = world(); w["v5"].setdefault("group_passes", []).append(arg("--phase")); save(w)
    print("groups %s: %d group folder(s) checked; nothing a 4.x agent or the 5.x API refuses" % (arg("--phase"), len(os.listdir(arg("--groups")))))
    if arg("--phase") == "post-upgrade" and arg("--versions-file"):
        # as the real pass: a group whose agents below 5.0 all never connected is passed, its Wazuh 4.x-only files (here:
        # every file but agent.conf) removed, and recorded in never-connected.json for the agent upgrade's To do
        vs, rec = json.load(open(arg("--versions-file"))), {}
        for g in sorted(os.listdir(arg("--groups"))):
            a = vs.get(g) or {}
            nc = [i for i, v in a.items() if v == "never_connected"]
            if nc and len(nc) == len(a):
                rec[g] = {"never_connected": len(nc), "removed": sorted(f for f in os.listdir(os.path.join(arg("--groups"), g)) if f != "agent.conf")}
        os.makedirs(arg("--work"), exist_ok=True)
        json.dump(rec, open(os.path.join(arg("--work"), "never-connected.json"), "w"))
    sys.exit(0)
sys.exit(subprocess.run([sys.executable, os.path.join(os.environ["WM_REAL_SRC"], "settings_stage.py")] + sys.argv[1:]).returncode)
'''

MIG_HELPER = COMMON + r'''
import subprocess
REAL = os.environ["WM_REAL_HELPER"]
cmd, rest = sys.argv[1], sys.argv[2:]
w = world()
if cmd == "export-saved-objects":
    stp = os.path.join(os.environ.get("WM_ROOT", ""), "fake", "stopped")
    if os.path.exists(stp) and "wazuh-dashboard" in open(stp).read().split():     # as the real helper on a stopped dashboard
        sys.exit("saved objects export failed: HTTP 0 b'<urlopen error [Errno 111] Connection refused>'")
    objs = w["v4"]["saved_objects"]
    # as the real helper, with its own choice of what counts as changed (the product's settings and the Wazuh 4.x app's
    # own defaults left out)
    adv = w["v4"].get("advanced_settings") or {}
    sys.path.insert(0, os.environ["WM_REAL_SRC"])
    import importlib.util
    spec = importlib.util.spec_from_file_location("real_mig_helper", REAL)
    real = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(real)
    changed = getattr(real, "changed_setting", lambda k, v: k not in ("buildNum", "defaultRoute", "defaultIndex"))
    json.dump({"settings": sorted(k for k, v in adv.items() if changed(k, v))},
              open(os.path.join(os.path.dirname(rest[0]), "advanced-settings-4x.json"), "w"))
    open(rest[0], "w").write("".join(json.dumps(o) + "\n" for o in objs) + json.dumps({"exportedCount": len(objs)}) + "\n")
    print("export-saved-objects: %d object(s)" % len(objs))
elif cmd == "import-saved-objects":
    if os.environ.get("FAKE_DASH_FAIL"):     # the Wazuh 5.0.1 dashboard refuses them (the real helper's last line)
        print("import-saved-objects: problem: the Wazuh 5.0.1 dashboard refused 1 object(s) (visualization v-1: missing_references)")
        sys.exit(1)
    if not w["v5"].get("alias"):   # as the real helper since E14: imported; they read the old alerts once those are on
        print("import-saved-objects: the old alerts are not on yet (no alias matches wazuh-findings-v5*legacy-4x, HTTP 200): the dashboards are imported and show them once they are loaded")
    have = w["v5"].setdefault("saved_objects", [])
    mine = w["v5"].setdefault("saved_objects_tool", [])      # as the real helper's record: the ones the tool wrote
    n = 0
    res = {"new": 0, "updated": 0, "unchanged": 0, "skipped": 0}
    kept = []
    for l in open(rest[0]):
        o = json.loads(l)
        view = o.get("type") in ("dashboard", "visualization", "search")
        if "type" in o and o["id"] in have:
            if o["id"] in mine:
                res["unchanged"] += 1 if view else 0
            elif view:
                res["skipped"] += 1
                kept.append("%s/%s (%s): made on Wazuh 5.0.1, not by this tool" % (o["type"], o["id"], o["attributes"].get("title")))
        elif "type" in o:
            have.append(o["id"]); mine.append(o["id"]); n += 1
            res["new"] += 1 if view else 0
            if o["type"] == "index-pattern":      # as the real helper: the 4.x alerts pattern retitled
                w["v5"].setdefault("index_patterns", {})["wazuh-findings-v5*-legacy-4x"] = {"time": "@timestamp", "id": o["id"]}
                print("import-saved-objects: index pattern %s: title '%s' -> 'wazuh-findings-v5*-legacy-4x', time field @timestamp" % (o["id"], o["attributes"]["title"]))
    save(w); print("import-saved-objects: %d imported, %d already there" % (n, len(have) - n))
    print("import-saved-objects: result new=%(new)d updated=%(updated)d unchanged=%(unchanged)d skipped=%(skipped)d" % res)
    for k in kept:
        print("import-saved-objects: kept as on Wazuh 5.0.1: " + k)
elif cmd == "index-pattern":          # E15: the dashboard keeps the patterns by title
    pats = w["v5"].setdefault("index_patterns", {})
    if os.environ.get("FAKE_NO_DASHBOARD"):
        print("index-pattern %s: the dashboard did not answer the saved objects list (HTTP 0)" % rest[0]); sys.exit(1)
    # E16-cluster-deb: the real helper reads the indexer password from this host's indexer files unless it is given
    if not os.environ.get("MIG_IDX5_PASSWORD") and not os.path.exists(os.path.join(os.environ.get("WM_ROOT", "/"), "etc", "wazuh-indexer", "export", "credentials.env")):
        print("index-pattern %s: the dashboard did not answer the saved objects list (HTTP 401)" % rest[0]); sys.exit(1)
    if rest[0] not in pats:
        pats[rest[0]] = {"time": rest[1], "id": rest[2]}; save(w)
    print("index-pattern %s: HTTP 200" % rest[0])
elif cmd == "agents-state":           # E16: the agents as the 5.x Server API lists them now
    reg, conn = w["v5"].get("agents", {}), w["v5"].get("connected", [])
    s = {"on5": [], "on4": [], "disconnected": [], "never": [], "off5": [], "back": []}
    for i, a in sorted(reg.items()):     # E17: on 5.x and not connected is apart, as the real helper says it
        # E18-cluster-rpm R1: FAKE_BACK, 4.x agents this 5.x heard from a moment ago (a restart of the run cut them off)
        s[("on5" if str(a[2]).startswith("5") else "on4") if i in conn else ("never" if i in os.environ.get("FAKE_NEVER", "").split()
          else "off5" if str(a[2]).startswith("5") else "back" if i in os.environ.get("FAKE_BACK", "").split() else "disconnected")].append(i)
    if rest:
        json.dump(s, open(rest[0], "w"))
    print(json.dumps(s))
elif cmd == "retention-4x":
    kind = rest[1] if len(rest) > 1 else "alerts"
    json.dump({"policies": [], "retention_days": w["v4"]["retention"][kind]}, open(rest[0], "w"))
    json.dump({"policies": [], "attached": {}}, open(os.path.join(os.path.dirname(rest[0]), "ism-4x.json"), "w"))
    print("4.x retention of the %s indices: %s days" % (kind, w["v4"]["retention"][kind]))
elif cmd == "group-versions":
    # FAKE_GROUP_VERSIONS_AGENTS=N: N more agents, never connected, in the group default (a large fleet: one line of JSON)
    n = int(os.environ.get("FAKE_GROUP_VERSIONS_AGENTS") or 0)
    print(json.dumps({"default": {"%06d" % (10000 + i): "never_connected" for i in range(n)}} if n else {}))
elif cmd == "cluster-nodes":         # B2: the managers of the cluster, as the master's Server API lists them
    side = "v4" if rest[0] == "4" else "v5"
    rows = w[side].get("cluster_nodes")
    stp = os.path.join(os.environ.get("WM_ROOT", ""), "fake", "stopped")
    if side == "v4" and os.path.exists(stp) and "wazuh-manager" in open(stp).read().split():
        print("cluster-nodes: <urlopen error [Errno 111] Connection refused> (the 4.x manager is stopped)"); sys.exit(1)   # B10 (J-B)
    if not rows:
        print("cluster-nodes: the Server API refused /cluster/nodes (a test's failure)"); sys.exit(1)
    json.dump(rows, open(rest[1], "w")); print("cluster-nodes: %d manager(s)" % len(rows))
elif cmd == "agent-delete5":          # this machine's own agent removed through the 5.x Server API
    gone = w["v5"].setdefault("agents", {}).pop(rest[0], None)
    w["v5"].setdefault("deleted", []).append(rest[0]); save(w)
    print("agent-delete5 %s: HTTP 200, %s" % (rest[0], "removed" if gone else "not there"))
elif cmd == "idx4-get":              # a cluster's 4.x indexer node read through its CA: the lab's indexer answers as to curl
    sys.exit(subprocess.run(["curl", "-sS", os.environ.get("MIG_IDX_URL", "").rstrip("/") + rest[0]]).returncode)
elif cmd == "login-check":           # a 4.x password checked before the stop: the world's (the install files' by default)
    api = rest[0] == "api"
    if os.environ.get("FAKE_IDX4_DOWN") and not api:      # the 4.x indexer does not answer
        print("login-check indexer: HTTP no answer"); sys.exit(4)
    signed = os.environ.get("FAKE_IDX4_SIGNED_BY")       # what the CA that signed a cluster's indexer node certificate holds
    url = rest[1] if len(rest) > 1 else ""
    if signed and not api and not re.search(r"//(127\.|localhost|\[::1\])", url):
        # the CA a remote indexer is checked with, as the real ctx_for takes it: the run's, then this host's
        ca = next((x for x in [os.environ.get(k) for k in ("MIG_REMOTE_CA", "MIG_IDX_CAFILE", "IDX5_CA")]
                   + [os.environ.get("WM_ROOT", "") + p for p in ("/etc/wazuh-manager/certs/indexer-ca.pem", "/etc/wazuh-indexer/certs/root-ca.pem",
                                                                 "/etc/filebeat/certs/root-ca.pem", "/etc/wazuh-dashboard/certs/root-ca.pem")]
                   if x and os.path.isfile(x)), None)
        print("login-check indexer: the certificate of %s is checked with the CA %s" % (url, ca))
        if not ca or signed not in open(ca).read():
            print("login-check indexer: the CA %s did not sign the certificate of %s" % (ca, url)); sys.exit(3)
    want =w["v4"].get("api_password" if api else "admin_password") or ("fake-v4-api-password" if api else "fake-v4-admin-password")
    got = os.environ.get("V4_API_PASSWORD" if api else "V4_INDEXER_ADMIN_PASSWORD")
    print("login-check %s: HTTP %s" % (rest[0], 200 if got == want else 401)); sys.exit(0 if got == want else 1)
elif cmd == "dash4-probe":           # the Wazuh 4.x dashboard answers unless it was stopped on this host
    stp = os.path.join(os.environ.get("WM_ROOT", ""), "fake", "stopped")
    up = not (os.path.exists(stp) and "wazuh-dashboard" in open(stp).read().split())
    print("dash4-probe: %s answers HTTP %s" % (rest[0], 401 if up else "nothing")); sys.exit(0 if up else 1)
elif cmd == "dash-probe":            # B2: a dashboard answers only at the 5.x dashboard's address
    a = w["v5"].get("dashboard_addr")
    print("dash-probe: %s answers HTTP %s" % (rest[0], 401 if a and "//%s:" % a in rest[0] else "nothing"))
    sys.exit(0 if a and "//%s:" % a in rest[0] else 1)
else:
    sys.exit(subprocess.run([sys.executable, REAL, cmd] + rest).returncode)
'''

RMIG_MAIN = r'''
import json, os, sys, time
a = sys.argv[1:]
cmd = a[0]
def arg(n):
    return a[a.index(n) + 1] if n in a else None
w = arg("--workdir")
REPORT = """# Ruleset migration report

## Review before activate

| Kind | Rules |
| --- | --- |
| migrate | 2 |
| covered by 5.0 stock | 0 |
| needs your decision | 0 |
| manual recipe | 0 |
| not applicable | 0 |

Two custom rules are migrated: 100100 and 100101.

## Details
"""
if cmd == "migrate":
    os.makedirs(os.path.join(w, "out"), exist_ok=True)
    json.dump({"version": 1, "review": None}, open(os.path.join(w, "decisions.json"), "w"))
    rep_ = REPORT.replace("| migrate | 2 |", "| migrate | 0 |") if os.environ.get("FAKE_RMIG_NONE") else REPORT
    items = []
    if os.environ.get("FAKE_RMIG_RECIPE"):      # E20: a rule 5.x cannot express, with its written steps in out/recipes
        dec = os.environ["FAKE_RMIG_RECIPE"] == "decoder"       # a decoder too
        rep_ = rep_.replace("| manual recipe | 0 |", "| manual recipe | %d |" % (2 if dec else 1))
        os.makedirs(os.path.join(w, "out", "recipes"), exist_ok=True)
        open(os.path.join(w, "out", "recipes", "rule-100203.md"), "w").write("# rule 100203\n\nSteps by hand.\n")
        items.append({"kind": "rule", "ref": "rule:100203", "state": "RECIPE"})
        if dec:
            open(os.path.join(w, "out", "recipes", "decoder-migtest.md"), "w").write("# decoder migtest\n\nSteps by hand.\n")
            items.append({"kind": "decoder", "ref": "decoder:migtest", "state": "RECIPE"})
    if os.environ.get("FAKE_RMIG_NOTSTORED"):   # B28: a decoder's own fields with no Wazuh 5.0.1 field (RM-F-NOT-STORED)
        items.append({"kind": "decoder", "ref": "decoder:uxapp", "state": "AUTO",
                      "codes": [{"code": "RM-F-NOT-STORED", "details": ["uxaction", "uxresult"]}]})
        d0 = json.load(open(os.path.join(w, "decisions.json")))
        d0["fields"] = {f: {"action": None, "wcs": None, "required": False, "used_by": ["decoder:uxapp"]} for f in ("uxaction", "uxresult")}
        if os.environ.get("FAKE_RMIG_PROPOSE"):  # the ruleset tool 1.0.0 proposes a field by the end of the name
            d0["fields"]["uxaction"]["proposed"] = "event.action"
            d0["fields"]["uxresult"].update(proposed="event.outcome", proposed_note="success, failure, unknown")
        json.dump(d0, open(os.path.join(w, "decisions.json"), "w"))
    if os.environ.get("FAKE_RMIG_EVENTS"):      # the ruleset tool 1.0.0: rules below log_alert_level give no finding
        n = int(os.environ["FAKE_RMIG_EVENTS"])
        rep_ = rep_.replace("| not applicable | 0 |", "| not applicable | 0 |\n| Events, tagged | %d |\n| Events, untagged | 0 |" % n)
        rep_ = rep_.replace("\n## Details", "log_alert_level 3 (`<alerts>` of ossec.conf): a rule below it raises no finding, as in 4.x.\n\n## Details")
        for k in range(n):
            items.append({"kind": "rule", "ref": "rule:1002%02d" % k, "state": "AUTO", "codes": [{"code": "RM-R-TELEMETRY", "details": ["below log_alert_level 3"]}]})
    if os.environ.get("FAKE_RMIG_STOCK"):       # RC 3: rules that build on 4.x content Wazuh 5.0.1 does not have, and nothing else
        rep_ = rep_.replace("| migrate | 2 |", "| migrate | 0 |").replace("| needs your decision | 0 |", "| needs your decision | 2 |")
        items += [{"kind": "rule", "ref": "rule:100100", "state": "DECISION"}, {"kind": "rule", "ref": "rule:100101", "state": "DECISION"}]
        d0 = json.load(open(os.path.join(w, "decisions.json")))
        d0["stock"] = {"decoder:sshd": {"used_by": ["rule:100100"], "integration": None},
                       "rule:5710": {"used_by": ["rule:100101"], "integration": None, "selection": None}}
        json.dump(d0, open(os.path.join(w, "decisions.json"), "w"))
    if os.environ.get("FAKE_RMIG_STOCK_ONE"):   # one rule on a 4.x stock rule no table holds (rule 100101 on 5710): not built
        # until its stock answer names the integration and selection; rule 100100 is built
        rep_ = rep_.replace("| migrate | 2 |", "| migrate | 1 |").replace("| needs your decision | 0 |", "| needs your decision | 1 |")
        items += [{"kind": "rule", "ref": "rule:100100", "state": "AUTO"}, {"kind": "rule", "ref": "rule:100101", "state": "DECISION"}]
        d0 = json.load(open(os.path.join(w, "decisions.json")))
        d0["stock"] = {"rule:5710": {"used_by": ["rule:100101"], "integration": None, "selection": None}}
        json.dump(d0, open(os.path.join(w, "decisions.json"), "w"))
    if os.environ.get("FAKE_RMIG_SHADOW"):      # B28: a child rule that can fire with its parent (RM-R-SHADOWING)
        items.append({"kind": "rule", "ref": "rule:100101", "state": "AUTO", "codes": [{"code": "RM-R-SHADOWING", "details": []}]})
    open(os.path.join(w, "report.md"), "w").write(rep_)
    json.dump({"items": items}, open(os.path.join(w, "report.json"), "w"))
    import glob, re
    ids = sorted({"rule-" + x for f in glob.glob(os.path.join(arg("--source") or "", "rules", "*.xml")) for x in re.findall(r'rule id="(\d+)"', open(f).read())})
    ids = ids or ["rule-100100", "rule-100101"]
    if os.environ.get("FAKE_RMIG_STOCK_ONE"):   # as the real one: a rule left at DECISION is not in the build
        ids = [x for x in ids if x != "rule-100101"]
    json.dump(ids, open(os.path.join(w, "out", "local-ids.json"), "w"))
    big, refuse = os.environ.get("FAKE_RMIG_BIG"), os.environ.get("FAKE_RMIG_APPLY_REFUSE")
    if big or refuse:   # the build's rule files, as the real one writes them; one rule over Wazuh 5.0.1's 128 operators
        rd = os.path.join(w, "out", "integrations", "wazuh4-local", "rules")
        os.makedirs(rd, exist_ok=True)
        for rid in ("100100", "100101"):
            cond = " and ".join(["sel%d" % k for k in range(169 if rid == big else 3)])
            json.dump({"local_id": "rule-" + rid, "source": {"id": rid}, "resource": {"metadata": {"title": "local rule %s" % rid},
                       "detection": {"condition": cond}}}, open(os.path.join(rd, "%s.json" % rid), "w"))
        os.makedirs(os.path.join(w, "out", "detectors"), exist_ok=True)
        json.dump({"name": "wazuh4-local-1", "rules": ["rule-100100", "rule-100101"]}, open(os.path.join(w, "out", "detectors", "wazuh4-local-1.json"), "w"))
        open(os.path.join(w, "out", "mapping.csv"), "w").write("rule_id_4x,local_id\n100100,rule-100100\n100101,rule-100101\n")
    print("migrate: 2 rules, 1 decoder, 1 list"); sys.exit(0)
if cmd in ("plan", "build"):
    # as the ruleset tool 1.2.0: a stock answer written by hand (an integration, and a selection for a rule) builds the
    # rules that use it; one left out (or unanswered) stays at DECISION, outside the build
    import re
    d0 = json.load(open(os.path.join(w, "decisions.json"))) if os.path.isfile(os.path.join(w, "decisions.json")) else {}
    got = {u.split(":", 1)[-1] for k, e in (d0.get("stock") or {}).items() if isinstance(e, dict) and not e.get("leave_out")
           and e.get("integration") and (k.startswith("decoder:") or e.get("selection")) for u in e.get("used_by") or []}
    rp = os.path.join(w, "report.json")
    if got and os.path.isfile(rp):
        r0 = json.load(open(rp))
        for it in r0.get("items") or []:
            if it.get("kind") == "rule" and it.get("state") == "DECISION" and it.get("ref", "").split(":", 1)[-1] in got:
                it["state"] = "AUTO"
        json.dump(r0, open(rp, "w"))
        n_dec = sum(1 for it in r0.get("items") or [] if it.get("kind") == "rule" and it.get("state") == "DECISION")
        rm = os.path.join(w, "report.md")
        if os.path.isfile(rm):
            t0 = open(rm).read()
            t0 = re.sub(r"\| needs your decision \| \d+ \|", "| needs your decision | %d |" % n_dec, t0)
            t0 = re.sub(r"\| migrate \| \d+ \|", "| migrate | %d |" % sum(1 for it in r0.get("items") or []
                        if it.get("kind") == "rule" and it.get("state") == "AUTO"), t0)
            open(rm, "w").write(t0)
        li = os.path.join(w, "out", "local-ids.json")
        if os.path.isfile(li):
            json.dump(sorted(set(json.load(open(li))) | {"rule-" + x for x in got}), open(li, "w"))
    print("%s: done" % cmd); sys.exit(0)
# E15: the 5.x content manager's spaces as the real one keeps them (draft -> test -> custom, each a copy), the tool's
# detector over its rules of custom, and a workdir's state (local id -> server id). A promotion test -> custom that
# would leave a detector with no enabled rule is refused with the real message (E15-aio-same, the second import).
SERVER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server.json")
def server():
    try:
        return json.load(open(SERVER))
    except (OSError, ValueError):
        return {"next": 1, "draft": {}, "test": {}, "custom": {}, "detectors": {}}
def save_server(v):
    json.dump(v, open(SERVER, "w"), indent=1)
def local_ids():
    """The rules of this build, by local id (deterministic: the same 4.x rule gives the same local id)."""
    import glob
    files = sorted(glob.glob(os.path.join(w, "out", "integrations", "*", "rules", "*.json")))
    if files or os.path.isdir(os.path.join(w, "out", "integrations")):
        return [json.load(open(f))["local_id"] for f in files]
    p = os.path.join(w, "out", "local-ids.json")
    return json.load(open(p)) if os.path.isfile(p) else ["rule-100100", "rule-100101"]
def state():
    p = os.path.join(w, "work", "state.json")
    d = json.load(open(p)) if os.path.isfile(p) else {}
    d.setdefault("resources", {}); d.setdefault("detectors", {})
    return d
def save_state(d):
    os.makedirs(os.path.join(w, "work"), exist_ok=True); json.dump(d, open(os.path.join(w, "work", "state.json"), "w"))
DET = "wazuh4-local-1"
if cmd == "apply":
    v, st, lids = server(), state(), local_ids()
    import glob, re
    rf = os.environ.get("FAKE_RMIG_APPLY_REFUSE")
    for f in glob.glob(os.path.join(w, "out", "integrations", "*", "rules", "*.json")):   # as Wazuh 5.0.1: over 128 operators
        n = len(re.findall(r"\b(and|or|not)\b", json.load(open(f))["resource"]["detection"]["condition"], re.I))
        if n > 128:
            rf = json.load(open(f))["source"]["id"]
    if rf and "rule-" + rf in lids and "--dry-run" not in a:   # Wazuh 5.0.1 refuses one rule: its integration is set aside
        msg = "create rule local rule %s: Sigma condition has 168 logical operators, more than the 128 allowed" % rf
        print("apply: the engine refused wazuh4-local; setting it aside: %s" % msg)
        st.setdefault("set_aside", {})["wazuh4-local"] = {"message": msg, "when": "2026-12-08T00:00:00Z"}
        save_state(st); print("apply: set aside: 1"); sys.exit(1)
    st.pop("set_aside", None)      # as the real one: an integration promoted is no longer set aside
    for lid in lids:   # create or update in draft: a local id the state knows, still in draft, is updated in place
        sid = st["resources"].get(lid)
        if sid and sid in v["draft"]:
            print("PUT /_plugins/_content_manager/rules/%s  (update rule %s)" % (sid, lid))
            continue
        sid = "sid-%04d" % v["next"]; v["next"] += 1
        v["draft"][sid] = lid; st["resources"][lid] = sid
        print("POST /_plugins/_content_manager/rules  (create rule %s)" % lid)
    for lid in [x for x in st["resources"] if x not in lids]:   # retired: removed from draft
        v["draft"].pop(st["resources"].pop(lid), None)
    own = set(st["resources"].values())
    for sid in [x for x in v["test"] if v["test"][x] in lids and x not in own]:
        v["test"].pop(sid)
    for sid in own:
        v["test"][sid] = v["draft"][sid]
    print("POST /_plugins/_content_manager/promote  (promote draft -> test: %d rules)" % len(own))
    if os.environ.get("FAKE_RMIG_SET_ASIDE"):   # the engine refused one integration (a CDB list too large): set aside
        key = os.environ["FAKE_RMIG_SET_ASIDE"]
        msg = "Request body exceeds maximum allowed size of 50000 bytes for type 'kvdb'"
        st["set_aside"] = {key: {"message": msg, "when": "2026-12-02T00:00:00Z"}}
        save_state(st)
        open(os.path.join(w, "work", "mapping-applied.csv"), "w").write(
            "rule_id_4x,state,reasons,integration,resource_title,local_id,server_id\n"
            "100100,MIGRATED,,%s,r1,rule-100100,\n100101,MIGRATED,,%s,r2,rule-100101,\n" % (key, key))
        save_server(v); save_state(st)
        print("apply: the engine refused %s; setting it aside: %s" % (key, msg)); print("apply: set aside: 1"); sys.exit(1)
    # as the real one: each rule applied with its server id (work/mapping-applied.csv)
    os.makedirs(os.path.join(w, "work"), exist_ok=True)
    open(os.path.join(w, "work", "mapping-applied.csv"), "w").write(
        "rule_id_4x,state,reasons,integration,resource_title,local_id,server_id\n" + "".join(
            "%s,AUTO,,wazuh4-local,r,%s,%s\n" % (l.split("-", 1)[-1], l, st["resources"][l]) for l in lids if st["resources"].get(l)))
    save_server(v); save_state(st); print("apply: ok"); sys.exit(0)
if cmd == "verify":
    if "--alerts" in a and not os.environ.get("FAKE_RMIG_SHADOW"):   # as the real one: each sample alert's location is kept
        evs = []
        for f in a[a.index("--alerts") + 1:]:
            if f.startswith("--"):
                break
            try:
                lines = open(f, errors="replace").read().splitlines()
            except OSError:
                continue
            for l in lines:
                try:
                    al = json.loads(l)
                except ValueError:
                    continue
                if isinstance(al, dict) and al.get("location"):
                    evs.append({"source": "alert", "location": al["location"], "event": al.get("full_log", "")})
        json.dump({"version": 1, "rules": [{"rule_id_4x": "100100", "result": "REPRODUCED", "events": evs[:20]}]},
                  open(os.path.join(w, "verification.json"), "w"))
    if os.environ.get("FAKE_RMIG_SHADOW"):      # B28: the child's old events also gave the parent's finding
        json.dump({"version": 1, "rules": [
            {"rule_id_4x": "100100", "result": "REPRODUCED", "shadowing": []},
            {"rule_id_4x": "100101", "result": "REPRODUCED", "shadowing": ["100100"], "codes": ["RM-R-SHADOWING"]}]},
            open(os.path.join(w, "verification.json"), "w"))
    nr = os.environ.get("FAKE_RMIG_NOT_REPRODUCED", "0")
    print("verify: REPRODUCED %s, NOT_REPRODUCED %s, NOT_SILENCED 0, NO_SAMPLE %s" % (os.environ.get("FAKE_RMIG_REPRODUCED", "2"), nr, os.environ.get("FAKE_RMIG_NO_SAMPLE", "0"))); sys.exit(1 if nr != "0" else 0)
if cmd == "activate":
    d = json.load(open(os.path.join(w, "decisions.json")))
    if d.get("review") != "accepted":
        print("RM-P-REVIEW-PENDING"); sys.exit(2)
    if os.environ.get("FAKE_RMIG_REFUSE"):   # a refusal of the content manager that a rerun meets again
        print("POST /_plugins/_content_manager/promote  (promote test -> custom: 1 rules)")
        print("activate: stopped: The promotion test -> custom failed.")
        print("  - Rule [sid-0001] is refused: the field rule.level is not mapped in the custom space.")
        print("activate: stopped"); sys.exit(1)
    v, st, lids = server(), state(), local_ids()
    known = set(lids) | set(st["resources"])
    own = lambda sid, lid: lid in known      # the tool's mark: a local id this workdir knows
    new = {sid: lid for sid, lid in v["custom"].items() if not own(sid, lid) or sid in v["test"]}
    new.update({sid: lid for sid, lid in v["test"].items() if own(sid, lid)})
    for name, rules in sorted(v["detectors"].items()):
        if rules and not any(r in new for r in rules):
            print("POST /_plugins/_content_manager/promote  (promote test -> custom: %d rules)" % len(set(new) ^ set(v["custom"])))
            print("activate: stopped: The promotion test -> custom failed.")
            print("  - Rule [%s] cannot be promoted because it would leave detector [%s] without enabled rules. Disable or "
                  "delete the detector, or keep one of its rules enabled." % (rules[0], name))
            print("activate: stopped"); sys.exit(1)
    if new == v["custom"]:
        print("activate: test and custom already match for the tool's content")
    else:
        print("POST /_plugins/_content_manager/promote  (promote test -> custom: %d rules)" % len(set(new) ^ set(v["custom"])))
        # B12: as the 5.x managers do about 2 min later, each one's log says it synchronized the custom space
        # (FAKE_NO_SYNC: a manager that never says it)
        if not os.environ.get("FAKE_NO_SYNC"):
            r0 = os.environ.get("WM_ROOT", "")
            roots = [r0] + [os.path.join(os.path.dirname(r0), d) for d in os.listdir(os.path.dirname(r0) or ".") if d.startswith("n5-")]
            for r in roots:
                lg = os.path.join(r, "var", "wazuh-manager", "logs")
                if os.path.isdir(os.path.join(r, "var", "wazuh-manager")):
                    os.makedirs(lg, exist_ok=True)
                    with open(os.path.join(lg, "wazuh-manager.log"), "a") as f:
                        f.write(time.strftime("%Y/%m/%d %H:%M:%S") + " wazuh-manager-analysisd: INFO: [CM::Sync] Successfully synchronized space 'custom'\n")
    v["custom"] = new
    ids = sorted(st["resources"][l] for l in lids if st["resources"].get(l) in v["custom"])
    # FAKE_RMIG_NO_DETECTOR=1, the detector is skipped (no rule in custom); =one, it is created without one of its
    # rules; as the real one since 1.3.0, each rule no detector runs is named on screen and in report.json
    # activate.rules_without_detector, and the run exits 1 ("activate: done, ..."); the state's detectors keep the real
    # shape. FAKE_RMIG_ACTIVATE_EXIT1=1: an exit 1 that names no rule (any other exit 1)
    nod = os.environ.get("FAKE_RMIG_NO_DETECTOR")
    before = list(ids)
    det = {"name": DET, "integration": "wazuh4-local", "index": "wazuh-events-v5-other", "rules": 0, "status": ""}
    if nod == "one" and ids:
        ids = ids[1:]
    if ids and nod != "1":
        print("%s detector %s (%d rules)" % ("update" if DET in v["detectors"] else "create", DET, len(ids)))
        det.update(rules=len(ids), status="updated" if DET in v["detectors"] else "created")
        v["detectors"][DET] = ids; st["detectors"][DET] = {"id": "det-0001", "rules": ids, "index": det["index"]}
    elif nod:
        det["status"] = "skipped (no rule in custom)"
    rp = os.path.join(w, "report.json")
    rep = json.load(open(rp)) if os.path.isfile(rp) else {}
    rid = {sid: l.split("-", 1)[-1] for l, sid in st["resources"].items()}
    found = [{"rule": rid.get(sid, sid), "detector": DET, "integration": "wazuh4-local", "reason": "not in custom"}
             for sid in before if sid not in ids or nod == "1"]
    result = "done, %d rule(s) with no detector: %s" % (len(found), ", ".join(f["rule"] for f in found)) if found else "ok"
    if os.environ.get("FAKE_RMIG_ACTIVATE_EXIT1"):
        result = "done, something the tool does not name"
    rep["activate"] = {"detectors": [det], "result": result, "rules_without_detector": found, "rules_on_earlier_version": []}
    json.dump(rep, open(rp, "w"))
    save_server(v); save_state(st)
    if found:
        print("activate: rules not in the custom space after the promotion, so no detector runs them: %s (run apply, then "
              "verify and activate again)." % ", ".join(f["rule"] for f in found))
    print("activate: %s" % result); sys.exit(0 if result == "ok" else 1)
if cmd == "rollback":
    v, st, lids = server(), state(), local_ids()
    known = set(lids) | set(st["resources"])
    for sp in ("draft", "test"):
        for sid in [x for x, l in v[sp].items() if l in known]:
            v[sp].pop(sid)
            if sp == "draft":
                print("DELETE /_plugins/_content_manager/rules/%s" % sid)
    if "--yes" in a:     # the tool's detectors go first, then its content leaves custom too
        for name in sorted(set(st["detectors"]) | {DET}):
            if name in v["detectors"]:
                v["detectors"].pop(name); print("DELETE detector %s" % name)
        for sid in [x for x, l in v["custom"].items() if l in known]:
            v["custom"].pop(sid)
        st["detectors"] = {}
    else:
        left = [x for x, l in v["custom"].items() if l in known]
        if left:
            print("rollback: These resources of the tool stay in custom, where the manager runs them, and its detectors stay too.")
    st["resources"] = {}
    save_server(v); save_state(st); print("rollback: ok"); sys.exit(0)
sys.exit(2)
'''


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)
    return path


class Lab:
    """A fake 4.x all-in-one (v4root) and a fake 5.x all-in-one (v5root) sharing one world file (their servers)."""

    def __init__(self, archives=True, agents=(("001", "web-01"), ("002", "db-01"), ("003", "never-01"))):
        self.tmp = tempfile.mkdtemp(prefix="b1lab-")
        self.v4root = os.path.join(self.tmp, "v4")
        self.v5root = os.path.join(self.tmp, "v5")
        self.bin = os.path.join(self.tmp, "bin")
        self.fakes = os.path.join(self.tmp, "stages")
        self.world = os.path.join(self.tmp, "world.json")
        for name, body in STUBS.items():
            write(os.path.join(self.bin, name), body, 0o755)
        for name, body in FAKES.items():
            write(os.path.join(self.fakes, name), body, 0o755)
        write(os.path.join(self.fakes, "mig_helper.py"), MIG_HELPER, 0o755)
        self.rmig = os.path.join(self.tmp, "ruleset-migration")
        write(os.path.join(self.rmig, "rmig", "__main__.py"), RMIG_MAIN)
        write(os.path.join(self.rmig, "rmig", "__init__.py"), "")
        write(os.path.join(self.rmig, "rmig", "reasons.py"), "RM_P = 'RM-P-REVIEW-PENDING'\n")
        write(os.path.join(self.rmig, "rmig", "cli.py"), "FLAGS = ['--findings']\n")
        write(os.path.join(self.rmig, "rmig", "api", "commands.py"), "FLAGS = ['--engine-limit']\n")
        self.keys = {i: hashlib.sha256(("key-of-" + i).encode()).hexdigest()[:64] for i, _ in agents}
        self.agents = dict(agents)
        self.authd = "enrollment-password-0123456789"
        self.alerts = {"wazuh-alerts-4.x-2026.10.01": ["a1", "a2", "a3"], "wazuh-alerts-4.x-2026.11.26": ["b1", "b2"]}
        idx = dict(self.alerts)
        if archives:
            idx["wazuh-archives-4.x-2026.11.26"] = ["x1", "x2", "x3", "x4"]
        json.dump({"v4": {"indices": idx, "agents": {i: [n, self.keys[i]] for i, n in agents},
                          "indexer_users": {"analyst": {"hash": "$2y$12$abcdefghijklmnopqrstuuMyHashOfTheAnalystUserX1234567"}},
                          "saved_objects": [{"type": "dashboard", "id": "d-1", "attributes": {"title": "SOC"}},
                                            {"type": "visualization", "id": "v-1", "attributes": {"title": "Top"}}],
                          "retention": {"alerts": 90, "archives": 30}},
                   "v5": {}}, open(self.world, "w"), indent=1)
        self.build_v4()
        self.build_v5()

    # -------------------------------------------------------------------------------------------- the hosts
    def build_v4(self):
        r = self.v4root
        os.makedirs(os.path.join(r, "fake"), exist_ok=True)
        open(os.path.join(r, "fake", "calls.log"), "w").close()
        json.dump({"wazuh-manager": "4.14.11-1", "wazuh-indexer": "4.14.11-1", "wazuh-dashboard": "4.14.11-1"},
                  open(os.path.join(r, "fake", "packages.json"), "w"))
        o = os.path.join(r, "var", "ossec")
        write(os.path.join(o, "VERSION.json"), json.dumps({"version": "v4.14.11"}))
        write(os.path.join(o, "etc", "client.keys"), "".join("%s %s any %s\n" % (i, n, self.keys[i]) for i, n in sorted(self.agents.items())))
        write(os.path.join(o, "etc", "authd.pass"), self.authd + "\n")
        for f in ("ossec.conf", "local_internal_options.conf", "internal_options.conf"):
            shutil.copy(os.path.join(FX, "e1x-aio", f), os.path.join(o, "etc", f))
        write(os.path.join(o, "api", "configuration", "api.yaml"), open(os.path.join(FX, "e1x-aio", "api.yaml")).read())
        shutil.copytree(os.path.join(FX, "groups"), os.path.join(o, "etc", "shared"))
        os.makedirs(os.path.join(o, "etc", "shared", "default"), exist_ok=True)
        write(os.path.join(o, "etc", "shared", "default", "agent.conf"), "<agent_config>\n</agent_config>\n")
        groups = sorted(x for x in os.listdir(os.path.join(o, "etc", "shared")) if x != "default")
        os.makedirs(os.path.join(o, "queue", "db"), exist_ok=True)
        c = sqlite3.connect(os.path.join(o, "queue", "db", "global.db"))
        c.executescript("CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT); INSERT INTO metadata VALUES ('db_version', '12');"
                        "CREATE TABLE `group`(id INTEGER PRIMARY KEY, name TEXT); CREATE TABLE belongs(id_agent INTEGER, id_group INTEGER, priority INTEGER);")
        for k, g in enumerate(["default"] + groups, 1):
            c.execute("INSERT INTO `group` VALUES (?, ?)", (k, g))
        c.execute("INSERT INTO belongs VALUES (1, 1, 0)")
        if groups:
            c.execute("INSERT INTO belongs VALUES (1, 2, 1)")
        c.execute("INSERT INTO belongs VALUES (2, 1, 0)")
        c.commit(); c.close()
        os.makedirs(os.path.join(o, "api", "configuration", "security"), exist_ok=True)
        c = sqlite3.connect(os.path.join(o, "api", "configuration", "security", "rbac.db"))
        c.executescript("CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT);"
                        "INSERT INTO users VALUES (1, 'wazuh', 'pbkdf2:sha256:600000$aaaa$bbbb'), (100, 'auditor', 'pbkdf2:sha256:600000$cccc$dddd');")
        c.commit(); c.close()
        write(os.path.join(o, "etc", "rules", "local_rules.xml"), '<group name="local,"><rule id="100100" level="5"><if_sid>5716</if_sid><description>x</description></rule></group>\n')
        write(os.path.join(o, "etc", "decoders", "local_decoder.xml"), "<decoder name=\"local\"><prematch>x</prematch></decoder>\n")
        write(os.path.join(o, "etc", "lists", "my-list"), "a:b\n")
        write(os.path.join(o, "ruleset", "rules", "0095-sshd_rules.xml"), "<group name=\"sshd,\"></group>\n")
        write(os.path.join(o, "ruleset", "decoders", "0310-ssh_decoders.xml"), "<decoder name=\"sshd\"></decoder>\n")
        write(os.path.join(o, "logs", "alerts", "alerts.json"), json.dumps({"rule": {"id": "100100"}}) + "\n")
        # the 4.x assistant's install files: the passwords
        pw = os.path.join(self.tmp, "wif", "wazuh-install-files")
        write(os.path.join(pw, "wazuh-passwords.txt"), "# Admin user for the web user interface and Wazuh indexer.\n  indexer_username: 'admin'\n  indexer_password: 'fake-v4-admin-password'\n\n# Password for wazuh API user\n  api_username: 'wazuh'\n  api_password: 'fake-v4-api-password'\n")
        os.makedirs(os.path.join(r, "root"), exist_ok=True)
        subprocess.run(["tar", "-cf", os.path.join(r, "root", "wazuh-install-files.tar"), "-C", os.path.join(self.tmp, "wif"), "wazuh-install-files"], check=True)
        os.chmod(os.path.join(r, "root", "wazuh-install-files.tar"), 0o600)
        write(os.path.join(r, "etc", "os-release"), 'ID=ubuntu\nVERSION_ID="24.04"\n')

    def build_v5(self):
        r = self.v5root
        os.makedirs(os.path.join(r, "fake"), exist_ok=True)
        open(os.path.join(r, "fake", "calls.log"), "w").close()
        json.dump({"wazuh-manager": "5.0.1-1", "wazuh-indexer": "5.0.1-1", "wazuh-dashboard": "5.0.1-1"},
                  open(os.path.join(r, "fake", "packages.json"), "w"))
        base = helpers.ref_dir("base-5.0.0-aio")
        e = os.path.join(r, "etc", "wazuh-manager")
        shutil.copy(os.path.join(base, "wazuh-manager.conf"), os.path.join(e, "wazuh-manager.conf")) if os.makedirs(e, exist_ok=True) is None else None
        for f in ("wazuh-manager-internal-options.conf", "wazuh-manager.schema.json"):
            if os.path.exists(os.path.join(base, f)):
                shutil.copy(os.path.join(base, f), os.path.join(e, f))
        if not os.path.exists(os.path.join(e, "wazuh-manager-internal-options.conf")):
            write(os.path.join(e, "wazuh-manager-internal-options.conf"), "# 5.x internal options\n")
        write(os.path.join(e, "export", "credentials.env"), "WAZUH_MANAGER_API_PASSWORD='fake-v5-api-password'\nWAZUH_MANAGER_WUI_PASSWORD='fake-v5-wui-password'\n", 0o600)
        os.makedirs(os.path.join(e, "shared", "default"), exist_ok=True)
        h = os.path.join(r, "var", "wazuh-manager")
        write(os.path.join(h, "api", "configuration", "api.yaml"), open(os.path.join(base, "api.yaml")).read())
        os.makedirs(os.path.join(h, "api", "configuration", "security"), exist_ok=True)
        # as Wazuh 5.0.1 installs it: its default users (IDs under 100)
        c = sqlite3.connect(os.path.join(h, "api", "configuration", "security", "rbac.db"))
        c.executescript("CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT);"
                        "INSERT INTO users VALUES (1, 'wazuh', 'x'), (2, 'wazuh-internal-client', 'y');")
        c.commit(); c.close()
        os.makedirs(os.path.join(h, "logs"), exist_ok=True)
        open(os.path.join(h, "logs", "wazuh-manager.log"), "w").close()
        for name, body in V5BIN.items():
            write(os.path.join(h, "bin", name), body, 0o755)
        write(os.path.join(h, "framework", "python", "bin", "python3"), V5PY, 0o755)
        write(os.path.join(r, "etc", "wazuh-indexer", "export", "credentials.env"), "WAZUH_INDEXER_ADMIN_PASSWORD='fake-v5-indexer-password'\n", 0o600)
        write(os.path.join(r, "etc", "wazuh-indexer", "opensearch.yml"), "network.host: 127.0.0.1\n")
        os.makedirs(os.path.join(r, "root"), exist_ok=True)

    # -------------------------------------------------------------------------------------------- running
    def home(self, root):
        return os.path.join(root, "root", "wazuh-migrate")

    def env(self, root, **extra):
        e = dict(os.environ)
        e.update({"PATH": self.bin + ":" + os.environ["PATH"], "WM_ROOT": root, "WM_WORLD": self.world, "WM_FAKE": self.fakes,
                  "WM_REAL_HELPER": os.path.join(SRC, "mig_helper.py"), "WM_REAL_SRC": SRC, "WAZUH_MIGRATE_HOME": self.home(root),
                  "WAZUH_EXPORT_DIR": os.path.join(root, "root"), "IDENTITY_TOOL": IDENTITY, "RMIG_DIR": self.rmig,
                  "V4_INSTALL_FILES_TAR": os.path.join(root, "root", "wazuh-install-files.tar"), "PYTHONDONTWRITEBYTECODE": "1",
                  "MIG_OS_RELEASE": os.path.join(self.v4root, "etc", "os-release"), "API5_WAIT_STEP": "0", "PASSWORD_WAIT": "0",
                  "TRUST_TRIES": "1", "AGENTS_SETTLE": "0", "IDX_WAIT_STEP": "0", "MIG_V5_CREDENTIALS": os.path.join(root, "etc", "wazuh-manager", "export", "credentials.env"),
                  "HOME": os.path.join(root, "root"), "LC_ALL": "C.UTF-8",
                  "WM_SCHEMA": os.path.join(helpers.ref_dir("base-5.0.0-aio"), "api.schema.json")})
        for k in ("V4_INDEXER_ADMIN_PASSWORD", "V4_API_PASSWORD", "MIGRATION_DECISIONS", "NX_PROMPT", "NX_QUIET", "SUDO_USER"):
            e.pop(k, None)
        # B10 (J-A): the default run takes the recommended answers; the tests written before it answer the decisions
        # file themselves, as a script does with --no-prompt (NX_PROMPT="" runs the default, as a person does)
        e["NX_PROMPT"] = "0"
        e.update(extra)
        if not e.get("NX_PROMPT"):
            e.pop("NX_PROMPT", None)
        return e

    def passfile(self, text=PASS, mode=0o600):
        p = os.path.join(self.tmp, "pass-%d" % len(os.listdir(self.tmp)))
        write(p, text + "\n", mode)
        return p

    def run(self, root, *args, **extra):
        """migrate.sh without a terminal: (exit code, output). A new session, so no controlling terminal either, also when
        the suite runs from one (the tool asks its questions at the controlling terminal when it has one)."""
        p = subprocess.run(["bash", os.path.join(SRC, "migrate.sh")] + list(args), env=self.env(root, **extra),
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300, cwd=self.tmp,
                           start_new_session=True)
        return p.returncode, p.stdout.decode(errors="replace")

    def export(self, *args, **extra):
        return self.run(self.v4root, "export", *args, **extra)

    def import_(self, *args, **extra):
        return self.run(self.v5root, "import", *args, **extra)

    def tty(self, root, args, answers, timeout=300, **extra):
        """migrate.sh in a pseudo-terminal, as a person runs it: each (prompt pattern, typed text) is answered when the
        prompt shows. Returns (exit code, the screen as the person saw it)."""
        extra.setdefault("NX_PROMPT", "")      # B10: in a terminal, the default run (as a person runs it)
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(self.tmp)
            os.execve("/bin/bash", ["bash", os.path.join(SRC, "migrate.sh")] + list(args), self.env(root, **extra))
        screen, todo, t0 = b"", list(answers), time.time()
        while True:
            if time.time() - t0 > timeout:
                os.kill(pid, 9)
                break
            r, _, _ = select.select([fd], [], [], 0.5)
            if r:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                screen += chunk
            if todo:
                pat, text = todo[0]
                tail = screen.decode(errors="replace")
                if re.search(pat, tail[getattr(self, "_mark", 0):]):
                    self._mark = len(tail)
                    todo.pop(0)
                    time.sleep(0.2)
                    os.write(fd, (text + "\r").encode())
        _, st = os.waitpid(pid, 0)
        self._mark = 0
        return exit_code(st), screen.decode(errors="replace").replace("\r\n", "\n")

    def tty_piped(self, root, args, answers, timeout=300, background=False, **extra):
        """migrate.sh with a terminal, its output into a pipe, as `sudo ./wazuh-migrate.sh export 2>&1 | tee LOG` runs it:
        the pseudo-terminal is its controlling terminal and its standard input; standard output and error are a pipe. Each
        (prompt pattern, typed text) is answered when the prompt shows on the terminal. background: the run is not the
        terminal's foreground job (as `nohup ... &`). Returns (exit code, what the terminal showed, what went into the
        pipe)."""
        extra.setdefault("NX_PROMPT", "")
        r, w = os.pipe()
        pid, fd = pty.fork()
        if pid == 0:
            os.close(r)
            os.dup2(w, 1)
            os.dup2(w, 2)
            os.close(w)
            os.chdir(self.tmp)
            argv = ["bash", os.path.join(SRC, "migrate.sh")] + list(args)
            if background:          # a process group of its own, which is not the terminal's foreground one
                k = os.fork()
                if k == 0:
                    os.setpgid(0, 0)
                    os.execve("/bin/bash", argv, self.env(root, **extra))
                _, st = os.waitpid(k, 0)
                os._exit(exit_code(st) & 0xff)
            os.execve("/bin/bash", argv, self.env(root, **extra))
        os.close(w)
        term, piped, todo, t0, mark, open_ = b"", b"", list(answers), time.time(), 0, {fd, r}
        while open_:
            if time.time() - t0 > timeout:
                os.kill(pid, 9)
                break
            ready, _, _ = select.select(list(open_), [], [], 0.5)
            for x in ready:
                try:
                    chunk = os.read(x, 65536)
                except OSError:
                    chunk = b""
                if not chunk:
                    open_.discard(x)
                elif x == fd:
                    term += chunk
                else:
                    piped += chunk
            if todo and fd in open_:
                pat, text = todo[0]
                tail = term.decode(errors="replace")
                if re.search(pat, tail[mark:]):
                    mark = len(tail)
                    todo.pop(0)
                    time.sleep(0.2)
                    os.write(fd, (text + "\r").encode())
        os.close(r)
        _, st = os.waitpid(pid, 0)
        return (exit_code(st), term.decode(errors="replace").replace("\r\n", "\n"),
                piped.decode(errors="replace"))

    def world_(self):
        return json.load(open(self.world))

    def set_world(self, f):
        w = self.world_()
        f(w)
        json.dump(w, open(self.world, "w"), indent=1)

    def export_file(self, out):
        m = re.search(r"Export finished\. The file: (\S+) \(", out)
        return m.group(1) if m else None

    def secrets(self):
        """The secret values a carried part holds, to search for after the runs."""
        return [self.authd] + list(self.keys.values()) + ["MyHashOfTheAnalystUser", "pbkdf2:sha256:600000$cccc$dddd"]

    def find_secrets(self, *dirs):
        """Every file under dirs that holds a secret value in clear (gzip members opened): [(file, value)]."""
        hits = []
        vals = [v.encode() for v in self.secrets()]
        for d in dirs:
            for r, _, fs in os.walk(d):
                for f in fs:
                    p = os.path.join(r, f)
                    try:
                        data = open(p, "rb").read()
                    except OSError:
                        continue
                    if data[:2] == b"\x1f\x8b":
                        try:
                            data += gzip.decompress(data)
                        except (OSError, EOFError):
                            pass
                    for v in vals:
                        if v in data:
                            hits.append((p, v.decode()))
        return hits

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)
