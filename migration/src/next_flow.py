#!/usr/bin/env python3
"""next_flow.py - the questions of wazuh-migrate export and import. Python 3.8+, standard library only.

Every question the tool asks a person lives in a decisions file (JSON). This module finds the open ones and prints them,
asks the flow's own questions (the inputs it cannot find, the role loss of the old alerts, whether to activate rules
that did not verify cleanly) and reads their answers, and for a cluster (B2) the node lists, the SSH access question and
the matching of the export's managers to this Wazuh 5.0.0's.

  next_flow.py question FILE...                   print the first open question (exit 0), or nothing (exit 1)
  next_flow.py open FILE...                       exit 0 when any question is open, else 1 (prints nothing)
  next_flow.py answer FILE SECTION ID             print the answer ("action") of a flow question; exit 1 when open
  next_flow.py ask FILE SECTION ID JSON           write a flow question (kept as is when it is already answered)
  next_flow.py role-loss FILE AUDIT-JSON          the role-loss question of the history (rule 9)
  next_flow.py inputs FILE NAME=PATH|-...         for each input: the given or found path, else the answered one, else
                                                  a question; prints NAME=value lines (shell-quoted); exit 3 if one is open
  next_flow.py finish-notes FILE                  the last lines of an import (rules left out, items not needed, where
                                                  the migrated rules' alerts are)
  next_flow.py last-failure RESULTS-DIR           "<description>\\t<log>" of the newest failed step result
  next_flow.py cluster-role OSSEC-CONF            single, master, or "worker <master address>" (4.x ossec.conf or Wazuh 5.0.0
                                                  wazuh-manager.conf)
  next_flow.py nodes4 OUT TAR MANAGERS FILEBEAT   the 4.x cluster's node list (B2), kept with its answered SSH access
  next_flow.py nodes5 OUT MANAGERS CONF [DASH]    the Wazuh 5.0.0 cluster's node list (B2)
  next_flow.py nodes LIST [ROLE...]               "name role address" lines of a node list
  next_flow.py ssh LIST FILE                      fill the node list's SSH user and key from the answer (exit 0; a
                                                  corrected answer replaces the earlier one), or ask (exit 3)
  next_flow.py ssh-args LIST                      "user key port" of the SSH access in a node list
  next_flow.py ssh-refused FILE WHY               the answered SSH access did not work: asked again at once, saying why
  next_flow.py ssh-worked FILE                    it worked on every node: the earlier "did not work" note goes
  next_flow.py match OUT FILE M4 W4 M5 W5 SAME    the 4.x manager whose settings each Wazuh 5.0.0 manager gets; exit 3 when asked
  next_flow.py node-dec get|put FILE NODE F [1]   a node's own questions as a file of their own, and back
  next_flow.py prompt [--auto] COMMAND FILE...    ask every open question at the terminal, in plain words; write the
                                                  answers (0), nothing open (1), stopped by the person (130), stop
                                                  here on purpose (3); --auto: the recommended answers taken, only the
                                                  rest asked (4: open ones left, no terminal)
  next_flow.py ruleset-pending FILE               exit 0 when a ruleset question is open (a rule left out is not)
  next_flow.py left-out FILE                      the custom rules left out of the migration, for after it
"""
import glob
import json
import os
import re
import shlex
import shutil
import sys
import tarfile
import tempfile
import time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oneline import vis, print1 as print  # noqa: E402  one visible line per message (oneline.py)

FLOW_SECTIONS = ("inputs", "ssh-access", "agent-packages", "dashboard-address", "node-match", "ruleset-activate", "history-roles")
SETTINGS_ANSWERS = ("keep", "replace", "omit")


# ------------------------------------------------------------------------------------------------ the decisions file
def load(path):
    try:
        with open(path) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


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


def save(path, d):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd, tmp = excl_tmp(path)        # never a fixed name: a link placed there is not followed; 0600 from the start
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(d, f, indent=1, sort_keys=True)
            f.write("\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def flow_entries(d, section):
    sec = d.get(section)
    return sec if isinstance(sec, list) else []


def flow_entry(d, section, ident):
    return next((e for e in flow_entries(d, section) if isinstance(e, dict) and e.get("id") == ident), None)


def flow_open(e):
    """A flow question is open while its answer is missing: "action" null, or a required field still null."""
    if not isinstance(e, dict):
        return False
    need = e.get("fill") or []
    if need:
        return any(e.get(k) in (None, "") for k in need)
    return e.get("action") in (None, "")


def not_built(rs):
    """The custom rules ("rule:<id>") the ruleset tool will not build: covered by 5.0 and not answered "migrate", or left
    out of the migration by an answer. A question about a field or a finding only they use is no question."""
    out = set()
    for rid, e in (rs.get("covered") or {}).items():
        if isinstance(e, dict) and e.get("action") != "migrate":
            out.add("rule:%s" % rid)
    for e in (rs.get("stock") or {}).values():
        if isinstance(e, dict) and e.get("leave_out"):
            out.update(e.get("used_by") or [])
    return out


def only_unbuilt(e, skip):
    used = set((e or {}).get("used_by") or [])
    return bool(used) and used <= skip


def open_questions(d):
    """(section, id, text, how to answer) of every open question of one decisions file, in the order the flow asks."""
    out = []
    for sec in ("inputs", "ssh-access", "agent-packages", "dashboard-address"):
        for e in flow_entries(d, sec):
            if flow_open(e):
                out.append((sec, e.get("id"), e.get("question", ""), e.get("answer", "")))
    for sec in ("settings", "groups-pre-upgrade", "groups-post-upgrade"):
        s = d.get(sec) or {}
        if not isinstance(s, dict):
            continue
        items = [(None, i, e) for i, e in sorted(s.items())] if sec == "settings" else \
            [(g, i, e) for g, ent in sorted(s.items()) if isinstance(ent, dict) for i, e in sorted(ent.items())]
        for g, i, e in items:
            if isinstance(e, dict) and e.get("action") not in SETTINGS_ANSWERS:
                q = e.get("question") or {}
                text = q.get("asks") if isinstance(q, dict) else str(q)
                where = ("group %s, " % g) if g else ""
                opt = q.get("option") if isinstance(q, dict) else None
                ans = q.get("answers") if isinstance(q, dict) else None
                allowed = q.get("allowed") if isinstance(q, dict) else None
                how = "set \"action\" to %s" % (" or ".join('"%s"' % k for k in (ans or {"keep": 1, "replace": 1, "omit": 1})))
                if allowed:
                    how += " (%s)" % allowed
                if ans and "replace" in ans:
                    how += "; \"replace\" takes the new value in \"value\" (a number can be written 10 or \"10\")"
                how += "; a few words in \"reason\" are optional (kept in the settings report)"
                out.append((sec, (g + "/" if g else "") + i, "%s%s: %s" % (where, opt or i, text or "see the converter's report"), how))
    rs = d.get("ruleset")
    if isinstance(rs, dict) and rs:
        skip = not_built(rs)
        for name, e in sorted((rs.get("fields") or {}).items()):
            if isinstance(e, dict) and e.get("action") is None and e.get("required", True) is not False and not only_unbuilt(e, skip):
                prop = e.get("proposed") if isinstance(e.get("proposed"), str) else None
                out.append(("ruleset", "fields/" + name, "the 4.x field %s (used by %s) has no 5.0 field" % (name, ", ".join(e.get("used_by") or [])),
                            "set \"action\" to \"map\" with the 5.0 field in \"wcs\", or to \"drop\"" + (
                                "; to accept the proposed field, \"action\": \"map\" and \"wcs\": \"%s\"" % prop if prop else "")))
        hints = d.get("ruleset-hints") if isinstance(d.get("ruleset-hints"), dict) else {}
        for key, e in sorted((rs.get("stock") or {}).items()):
            if isinstance(e, dict) and not e.get("leave_out") and (not e.get("integration") or (not key.startswith("decoder:") and not e.get("selection"))):
                h = hints.get("stock/" + key) or {}
                text = "the stock 4.x %s is used by custom content (%s): name the 5.0 integration that receives its events" % (key, ", ".join(e.get("used_by") or []))
                if h.get("decoders_4x") or h.get("groups_4x"):
                    text += " (on 4.x: decoder %s, groups %s)" % (", ".join(h.get("decoders_4x") or []) or "none", ", ".join(h.get("groups_4x") or []) or "none")
                if h.get("candidates"):
                    text += "; 5.0 integrations whose names match, to check: %s" % ", ".join(h["candidates"])
                how = "fill \"integration\" with a 5.0 integration name"
                if not key.startswith("decoder:"):
                    how += (" and \"selection\" with the 5.0 fields and values that pick this rule's events, as an object "
                            "(for example {\"process.name\": \"sshd\", \"event.outcome\": \"failure\"})")
                    if h.get("fields_file"):
                        how += "; the 5.0 field names are listed in %s" % h["fields_file"]
                if h.get("proposal"):
                    how += "; the tool proposes \"integration\": %s, \"selection\": %s (%s)" % (
                        json.dumps(h["proposal"]["integration"]), json.dumps(h["proposal"]["selection"]), h["proposal"]["why"])
                how += "; or set \"leave_out\" to true to leave %s out of the migration (listed for after it)" % ", ".join(e.get("used_by") or ["the custom rule"])
                out.append(("ruleset", "stock/" + key, text, how))
        for rid, e in sorted((rs.get("feeds") or {}).items()):
            if isinstance(e, dict) and e.get("selector_needed") and not e.get("selector"):
                out.append(("ruleset", "feeds/" + rid, "the root rule %s needs a decoder check that selects its events" % rid,
                            "write the check in \"selector\""))
        for rid, e in sorted((rs.get("findings") or {}).items()):
            if isinstance(e, dict) and e.get("action") is None and not e.get("mitre") and "rule:%s" % rid not in skip:
                out.append(("ruleset", "findings/" + rid, "the 4.x rule %s has no MITRE technique but looks like a security finding (%s)" % (rid, e.get("why", "")),
                            "add techniques in \"mitre\", or set \"action\" to \"finding\" or \"telemetry\""))
        if rs.get("review") != "accepted":
            out.append(("ruleset", "review", "read the ruleset tool's review (the block \"Review before activate\" of its report.md, "
                        "in the import folder's work/ruleset-build/report.md)",
                        "set \"review\" to \"accepted\""))
    for sec in ("node-match", "ruleset-activate", "history-roles"):
        for e in flow_entries(d, sec):
            if flow_open(e):
                ch = e.get("choices") or []
                out.append((sec, e.get("id"), e.get("question", ""), e.get("answer") or ("set \"action\" to %s" % " or ".join('"%s"' % c for c in ch))))
    # a cluster: every node's questions in the controller's one file, under "nodes" -> "<node>"
    nodes = d.get("nodes") if isinstance(d.get("nodes"), dict) else {}
    for node, nd in sorted(nodes.items()):
        if isinstance(nd, dict):
            for sec, ident, text, how in open_questions(nd):
                out.append(("nodes\", \"%s\", \"%s" % (node, sec), ident, "node %s: %s" % (node, text), how))
    return out


def left_out(d):
    """[(stock key, custom rules)] of the stock questions answered "leave out"."""
    rs = d.get("ruleset") if isinstance(d.get("ruleset"), dict) else {}
    return [(k, e.get("used_by") or []) for k, e in sorted((rs.get("stock") or {}).items()) if isinstance(e, dict) and e.get("leave_out")]


def cmd_ruleset_pending(path):
    """ruleset-pending FILE: exit 0 when a ruleset question is open (one left out of the migration is not), else 1."""
    return 0 if any(sec == "ruleset" for sec, *_ in open_questions(load(path))) else 1


def cmd_left_out(path):
    """left-out FILE: one line per custom rule left out of the migration, to set up again on 5.0 after it."""
    d = load(path)
    rows = left_out(d)
    for (key, used), _ in zip(rows, range(50)):
        print("left for after the migration: %s (it builds on the 4.x stock %s); it is not migrated. Set it up again on "
              "5.0 once the migration is finished" % (", ".join(u.replace(":", " ") for u in used) or "a custom rule", key.replace(":", " ")))
    return 0 if rows else 1


def cmd_finish_notes(path):
    """finish-notes FILE: the last lines of a finished migration, in plain words: the custom rules left out (to set up
    again on 5.0), the custom items the ruleset tool found nothing to migrate in, and where the alerts of the migrated
    rules are."""
    d = load(path)
    for (key, used), _ in zip(left_out(d), range(50)):
        rules = ", ".join(u.replace(":", " ") for u in used) or "a custom rule"
        print("Not migrated: %s, because it builds on the 4.x %s, which Wazuh 5.0.0 does not have. Set it up again on "
              "Wazuh 5.0.0 if you need it." % (rules, key.replace(":", " ")))
    h = d.get("ruleset-hints") if isinstance(d.get("ruleset-hints"), dict) else {}
    r = h.get("review") if isinstance(h.get("review"), dict) else {}
    # E16-aio-same A6: a review an earlier tool wrote may still name a list the 4.x package ships, and say "5.0"
    items = [re.sub(r"(?<![\d.])(?:Wazuh )?5\.0(?!\.?\d)", "Wazuh 5.0.0", x) for x in r.get("not_applicable_items") or []
             if not re.search(r"etc/lists/(audit-keys|security-eventchannel|amazon/aws-(eventnames|sources)|"
                              r"malicious-ioc/(malicious-ip|malicious-domains|malware-hashes))\b", str(x))]
    if items:
        print("Not needed on Wazuh 5.0.0: %s." % "; ".join(items))
    if r.get("migrate"):
        # each migrated rule's findings go to the findings index of its integration's category, not one index for all,
        # and carry the tag wazuh4.rule.<its 4.x ID>
        print("The findings of your migrated rules are in the Wazuh 5.0.0 dashboard, Threat Hunting > Findings: search "
              "wazuh.rule.tags: wazuh4.rule.* for all of them, or wazuh4.rule.ID for one (ID: its Wazuh 4.x rule ID).")
    return 0


def files_of(args):
    out = []
    for a in args:
        out += sorted(glob.glob(a)) if any(c in a for c in "*?[") else [a]
    return [f for f in out if os.path.isfile(f)]


def cmd_question(*files):
    """The first open question in full, then every other open question of every file given, each with what its answer
    needs (and its file when it is another one): one stop shows all that the person answers before running again."""
    allq = [(f, q) for f in files_of(files) for q in open_questions(load(f))]
    if not allq:
        return 1
    f, (sec, ident, text, how) = allq[0]
    print("QUESTION: %s" % text)
    print("  answer in: %s" % f)
    print("  entry:     section \"%s\", \"%s\"" % (sec, ident))
    print("  how:       %s" % how)
    if len(allq) > 1:
        print("  %d more question(s) are open; answer them all before running again:" % (len(allq) - 1))
        for f2, (sec2, ident2, text2, how2) in allq[1:30]:
            print("  - section \"%s\", \"%s\"%s: %s" % (sec2, ident2, "" if f2 == f else " (in %s)" % f2, text2))
            print("      how: %s" % how2)
        if len(allq) > 30:
            print("  - and %d more: every entry with \"action\": null (or an empty field) in the files above" % (len(allq) - 30))
    return 0


def cmd_open(*files):
    return 0 if any(open_questions(load(f)) for f in files_of(files)) else 1


def cmd_answer(path, section, ident):
    e = flow_entry(load(path), section, ident)
    if e is None or flow_open(e):
        return 1
    print(e.get("action") if not e.get("fill") else json.dumps({k: e.get(k) for k in e["fill"]}))
    return 0


def ask(path, section, entry):
    d = load(path)
    old = flow_entry(d, section, entry["id"])
    if old is not None and not flow_open(old):
        return False
    if old is not None:
        for k in (entry.get("fill") or []) + ["action"]:
            if old.get(k) not in (None, ""):
                entry[k] = old[k]
    entry.setdefault("asked", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    d[section] = [e for e in flow_entries(d, section) if not (isinstance(e, dict) and e.get("id") == entry["id"])] + [entry]
    save(path, d)
    return True


def cmd_ask(path, section, ident, js):
    e = json.loads(js)
    e["id"] = ident
    ask(path, section, e)
    return 0


def cmd_role_loss(path, audit):
    roles = []
    try:
        a = json.load(open(audit))
        roles = sorted(a.get("lose_modules") or [])
    except (OSError, ValueError, AttributeError, TypeError):
        pass
    ask(path, "history-roles", {
        "id": "role-loss", "action": None, "choices": ["accept"],
        "question": "These indexer roles name finding streams exactly, so they lose every module when the old alerts are "
                    "switched on: %s (the whole audit: %s). Fix the roles on the 5.0 indexer and run again, or answer "
                    "\"accept\" to switch the old alerts on anyway." % (", ".join(map(str, roles[:20])) or "see the audit", audit),
        "roles": roles[:100]})
    return 0


# ------------------------------------------------------------------------------------------------ inputs
INPUTS = {
    "V4_INSTALL_FILES_TAR": ("file", "wazuh-install-files.tar, the file the 4.x installation assistant wrote (passwords and certificates)",
                             ["wazuh-install-files.tar"]),
    "IDENTITY_TOOL": ("file", "wazuh-migrate-identity.py, the identity tool of wazuh/wazuh 5.0 (tools/migration)",
                      ["wazuh-migrate-identity.py", "mig-tools/wazuh-migrate-identity.py"]),
    "RMIG_DIR": ("dir", "the ruleset migration tool directory (tools/ruleset-migration of the ruleset repository, with its rmig/ folder)",
                 ["ruleset-migration", "mig-tools/ruleset-migration"]),
}


def found(kind, p):
    if not p:
        return False
    if kind == "dir":
        return os.path.isdir(os.path.join(p, "rmig"))
    return os.path.isfile(p)


def unsafe(p):
    """Why a file or folder this tool runs as root could be changed by another user, or None: it (any file in it, for a
    folder) or a folder above it is not owned by root (or by the user running the tool), or group or others may write
    to it (a folder with the sticky bit, such as /tmp, only above it)."""
    import stat
    me = os.geteuid()
    mask = 0o022 if me == 0 else 0o002      # as root (every real run) group-writable is refused too; tests run as a user

    def bad(q, top):
        try:
            s = os.lstat(q)
        except OSError:
            return None
        if s.st_uid not in (0, me):
            return "%s is owned by another user (uid %d)" % (q, s.st_uid)
        if s.st_mode & mask and not stat.S_ISLNK(s.st_mode) and not (not top and stat.S_ISDIR(s.st_mode) and s.st_mode & stat.S_ISVTX):
            return "%s can be written by %s" % (q, "group and others" if s.st_mode & 0o022 == 0o022 else ("others" if s.st_mode & 0o002 else "its group"))
        return None
    p = os.path.realpath(p)
    todo = [p]
    if os.path.isdir(p):
        for r, ds, fs in os.walk(p):
            todo += [os.path.join(r, x) for x in ds + fs if "__pycache__" not in r]
    for q in todo:
        w = bad(q, True)
        if w:
            return w
    q = os.path.dirname(p)
    while True:
        w = bad(q, False)
        if w:
            return w
        if q == os.path.dirname(q):
            return None
        q = os.path.dirname(q)


PLAIN = {"V4_INSTALL_FILES_TAR": "The 4.x installation files", "IDENTITY_TOOL": "The identity tool",
         "RMIG_DIR": "The ruleset tool folder"}
# the inputs that are code the tool runs as root: never copied from a place another user can change (they could change
# it before the copy is made); refused, with the way past. A data file (the installation files) is copied.
RUN_AS_ROOT = ("IDENTITY_TOOL", "RMIG_DIR")
# the inputs that are data the run trusts (passwords, the indexer's CA): always read once, no link followed, from a file
# of root, into a copy only root can read (data_copy)
DATA_COPIED = ("V4_INSTALL_FILES_TAR",)


def private_copy(name, kind, src, copies):
    """A copy of an input another user could change, that only this tool can change: <copies>/<name>/<its name>, in
    folders of mode 700, files 600 (700 for a file its owner could run), owned by the user running the tool (root on a
    real run); symbolic links are followed and copied as files. The copy is what runs, so nobody else can change it
    during the run (M6). It is made once: a later round of the same run uses it again when it came from the same place
    (<copies>/<name>.source). Returns (path of the copy, True when made now), or (None, why) when no safe copy can be
    made (a folder above <copies> can be changed by another user)."""
    if not copies:
        return None, "no private folder for a copy"
    import stat
    src = os.path.realpath(src)
    dest_dir = os.path.join(copies, name)
    dest = os.path.join(dest_dir, os.path.basename(src.rstrip("/")) or name)
    side = os.path.join(copies, name + ".source")
    try:
        old = open(side).read().strip()
    except OSError:
        old = None
    if old == src and found(kind, dest) and not unsafe(dest):
        return dest, False
    old_umask = os.umask(0o077)
    try:
        os.makedirs(copies, exist_ok=True)
        os.chmod(copies, 0o700)
        tmp = tempfile.mkdtemp(prefix=".%s." % name, dir=copies)
        os.chmod(tmp, 0o700)
        t_dest = os.path.join(tmp, os.path.basename(dest))
        if kind == "dir":
            shutil.copytree(src, t_dest, symlinks=False, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git"))
        else:
            shutil.copyfile(src, t_dest)
        for r, ds, fs in os.walk(tmp):
            for x in ds:
                os.chmod(os.path.join(r, x), 0o700)
            for x in fs:
                q = os.path.join(r, x)
                os.chmod(q, 0o700 if os.stat(q).st_mode & stat.S_IXUSR else 0o600)
        if os.path.lexists(dest_dir):
            shutil.rmtree(dest_dir)
        os.rename(tmp, dest_dir)
        with open(side + ".tmp", "w") as f:
            f.write(src + "\n")
        os.replace(side + ".tmp", side)
    except OSError as e:
        return None, "the copy failed: %s" % e
    finally:
        os.umask(old_umask)
    w = unsafe(dest)
    if w:
        return None, w
    return dest, True


def data_copy(name, src, copies):
    """The installation files (passwords, certificates, the trust anchor of the indexer), whatever route chose them,
    opened once without following a link (O_NOFOLLOW), checked on that open file (a regular file of root, or of the
    user running the tool in the tests, that its group and others cannot write) and copied from it into
    <copies>/<name>/, folders 700 and file 600: every later read uses that copy, never the path again. Returns (path of
    the copy, None), or (None, why) in plain words."""
    import stat
    if not copies:
        return None, "no private folder for a copy"
    try:
        fd = os.open(src, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError as e:
        return None, ("it is a symbolic link" if os.path.islink(src) else "it cannot be opened (%s)" % e.strerror)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "it is not a regular file"
        if st.st_uid not in (0, os.geteuid()):
            return None, "it is owned by another user (uid %d)" % st.st_uid
        if st.st_mode & 0o022:
            return None, "its group or others can write it"
        old_umask = os.umask(0o077)
        try:
            os.makedirs(copies, exist_ok=True)
            os.chmod(copies, 0o700)
            tmp = tempfile.mkdtemp(prefix=".%s." % name, dir=copies)
            dest_dir = os.path.join(copies, name)
            out = os.open(os.path.join(tmp, "wazuh-install-files.tar"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(out, "wb") as w:
                while True:
                    b = os.read(fd, 1 << 20)
                    if not b:
                        break
                    w.write(b)
            if os.path.lexists(dest_dir):
                shutil.rmtree(dest_dir)
            os.rename(tmp, dest_dir)
            # the place the person gave or the tool found, for the lines the person reads (never the private copy's)
            side = os.path.join(copies, name + ".source")
            with open(side + ".tmp", "w") as f:
                f.write(src + "\n")
            os.replace(side + ".tmp", side)
        finally:
            os.umask(old_umask)
        return os.path.join(dest_dir, "wazuh-install-files.tar"), None
    except OSError as e:
        return None, "the copy failed: %s" % e.strerror
    finally:
        os.close(fd)


def reask(path, section, entry):
    """Write a flow question even when an answer is there: the answer was refused (kept under "refused")."""
    d = load(path)
    old = flow_entry(d, section, entry["id"])
    if old is not None and not flow_open(old):
        entry["refused"] = {"answer": {k: old.get(k) for k in (old.get("fill") or ["action"])},
                            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    entry.setdefault("asked", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    d[section] = [e for e in flow_entries(d, section) if not (isinstance(e, dict) and e.get("id") == entry["id"])] + [entry]
    save(path, d)


def drop_open(path, section, ident):
    """The open question <ident> of <section> removed from the decisions file (an answered one is kept)."""
    d = load(path)
    keep = [e for e in flow_entries(d, section) if not (isinstance(e, dict) and e.get("id") == ident and flow_open(e))]
    if len(keep) != len(flow_entries(d, section)):
        d[section] = keep
        save(path, d)


def home_places(name):
    """The installation files where the 4.x installation assistant leaves them: it writes wazuh-install-files.tar in the
    folder it ran in, most often a user's home or a folder in it (/home/ubuntu/wazuh-install/). Looked for after the
    usual places, in name order."""
    if name != "V4_INSTALL_FILES_TAR":
        return []
    root = os.environ.get("WM_ROOT", "")
    return sorted(set(glob.glob(root + "/home/*/wazuh-install-files.tar") + glob.glob(root + "/home/*/wazuh-install*/wazuh-install-files.tar")))


def has_control(p):
    """True when a path holds a control character (a line break, a tab, an escape): such a path is never used."""
    return any(ord(ch) < 32 or 127 <= ord(ch) < 160 for ch in p or "")


def shown(p):
    """A path as it is printed: its control characters escaped (a line break as \\n), so a printed line stays one line."""
    return "".join(ch if not (ord(ch) < 32 or 127 <= ord(ch) < 160) else
                   {"\n": "\\n", "\t": "\\t", "\r": "\\r"}.get(ch, "\\x%02x" % ord(ch)) for ch in p or "")


def root_file(p):
    """True when p itself (not a link) is a regular file owned by root (or, in the tests, by the user running them): the
    assistant, run with sudo, writes the installation files as root. A file in a user's home owned by anyone else could
    have been put there by that user."""
    import stat
    try:
        st = os.lstat(p)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_uid in (0, os.geteuid())


def not_taken(p):
    """Why the tool does not take the file at p as it is, in plain words (the first reason that holds), or None."""
    import stat
    try:
        st = os.lstat(p)
    except OSError as e:
        return "it cannot be read (%s)" % e.strerror
    if stat.S_ISLNK(st.st_mode):
        return "it is a symbolic link"
    if not stat.S_ISREG(st.st_mode):
        return "it is not a regular file"
    if st.st_uid not in (0, os.geteuid()):
        return "it is owned by another user (uid %d)" % st.st_uid
    if st.st_mode & 0o022:
        return "its group or others can write it"
    return None


def fix_for(p, why):
    """The command that makes the file at p one the tool takes, for the reason given: chmod for a file only its mode
    keeps out (install into /root would fail for a file already there: "are the same file"); a copy into /root for
    another user's file or a link (the file it points to is copied)."""
    q = shlex.quote(shown(p))
    if why == "its group or others can write it":
        return "sudo chmod 600 %s, then give that path" % q
    if os.path.dirname(os.path.abspath(p)) != "/root":
        return "sudo install -m 600 -o root %s /root/, then give /root/%s" % (q, shlex.quote(shown(os.path.basename(p))))
    return "sudo chown root:root %s, then sudo chmod 600 %s and give that path" % (q, q) if why.startswith("it is owned") \
        else "give the path of the file itself"


def passed_text(passed):
    """The files found and not taken, each once, with why and the command that fixes it."""
    return "; ".join("%s (%s; to use it: %s)" % (shown(c), why, fix_for(c, why)) for c, why in passed)


WHERE_USUALLY = {"V4_INSTALL_FILES_TAR": "The 4.x installation assistant writes it in the folder where you ran it, such as "
                                         "/home/<user>/wazuh-install/. To find it: sudo find / -name wazuh-install-files.tar"}


def input_candidates(path, name, given):
    """Where an input is looked for, in order: the given path, the answer in the decisions file, the usual places, then
    (the installation files) the users' homes."""
    e = flow_entry(load(path), "inputs", name)
    answered = e.get("path") if e is not None and not flow_open(e) else None
    roots = [os.getcwd(), "/root", os.environ.get("WM_ORIGIN_DIR", "")]
    return [given, answered] + [os.path.join(r, n) for r in roots if r for n in INPUTS[name][2]] + home_places(name)


def cmd_input_found(path, name, given=""):
    """input-found DECISIONS NAME GIVEN: exit 0 when the input is at one of the places cmd_inputs looks (the run then
    takes it there), else 1, and a question about it that an earlier run left open is removed (it is not needed)."""
    kind = INPUTS[name][0]
    if any(c and found(kind, c) for c in input_candidates(path, name, given)):
        return 0
    drop_open(path, "inputs", name)
    return 1


def cmd_filebeat_admin(path):
    """filebeat-admin FILEBEAT_YML: the password Filebeat sends to the indexer, printed, when it sends it as the indexer's
    admin user and writes it in its settings (a 4.x deployment made with Ansible does; the installation assistant keeps
    it in Filebeat's keystore instead: nothing is printed then). Exit 1 when there is none."""
    try:
        lines = open(path, errors="replace").read().splitlines()
    except OSError:
        return 1
    vals, inside = {}, False
    for line in lines:
        m = re.match(r"^output\.elasticsearch\.(username|password):\s*(.*?)\s*$", line)
        if m:
            vals[m.group(1)] = m.group(2)
            continue
        if re.match(r"^output\.elasticsearch:\s*$", line):
            inside = True
            continue
        if inside and line.strip() and not line.startswith((" ", "\t", "#")):
            inside = False
        m = re.match(r"^\s+(username|password):\s*(.*?)\s*$", line) if inside else None
        if m:
            vals.setdefault(m.group(1), m.group(2))
    unq = lambda v: v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'" else re.sub(r"\s+#.*$", "", v)
    user, pw = unq(vals.get("username", "")), unq(vals.get("password", ""))
    if user != "admin" or not pw or pw.startswith("${"):
        return 1
    sys.stdout.write(pw + "\n")
    return 0


def cmd_inputs(path, *pairs):
    """NAME=given (the environment's value or the default) per input; a NAME given as NAME! was set explicitly and is
    used as it is. Search order: the given path, the answer in the decisions file, the usual places (the current
    directory, /root, the directory the one-file tool was started from). A copy another user could change (unsafe) is
    replaced by a private copy (private_copy, in WM_INPUT_COPIES) that the run uses, and one plain line (NOTE<tab>...)
    says so; only when no safe copy can be made is it passed over, and the question says why. Code the tool runs as
    root (RUN_AS_ROOT) is never copied that way: it is passed over, and the question says why and the way past."""
    d = load(path)
    copies = os.environ.get("WM_INPUT_COPIES", "")
    notes = []
    roots = [os.getcwd(), "/root", os.environ.get("WM_ORIGIN_DIR", "")]
    out, rc = [], 0
    for p in pairs:
        name, _, given = p.partition("=")
        explicit = name.endswith("!")
        name = name.rstrip("!")
        kind, what, names = INPUTS[name]
        e = flow_entry(d, "inputs", name)
        answered = e.get("path") if e is not None and not flow_open(e) else None
        # a path given or answered with a control character in it is refused, in plain words; one the tool finds is
        # passed over (a refusal would let any account stop an honest export with a folder named so)
        bad = [p_ for p_ in ([given] if explicit else []) + [answered] if p_ and has_control(p_)]
        if bad:
            reask(path, "inputs", {"id": name, "fill": ["path"], "path": None,
                                   "question": "Where is %s? The path %s holds a control character (such as a line break), "
                                               "which the tool does not take: move it to a path without one and give that "
                                               "path." % (what, shown(bad[0])),
                                   "answer": "write the absolute path in \"path\""})
            rc = 3
            continue
        if explicit and not os.path.exists(given):
            out.append((name, given))       # set by the person: used as it is (assess says it is missing)
            continue
        homes = [] if explicit else home_places(name)
        cands = [given] if explicit else [given, answered] + [os.path.join(r, n) for r in roots if r for n in names] + homes
        if explicit and answered:
            cands.append(answered)           # an explicit copy refused as unsafe: the answer given since
        seen = set()
        cands = [c for c in cands if not (c and c in seen) and not seen.add(c)]     # the same path once (cwd may be /root)
        val, refused = None, None
        passed = []
        for c in cands:
            if not c or not (os.path.exists(c) if explicit and c == given else found(kind, c)):
                continue
            if has_control(c):
                continue                     # found, not given: passed over
            if c in homes and not root_file(c):
                passed.append((c, not_taken(c)))    # another user's file (or a link) in a home: named, not taken
                continue
            if name in DATA_COPIED and not explicit and c != answered and c != given and not root_file(c):
                passed.append((c, not_taken(c)))    # found where the tool looks, not a regular file of root: not taken
                continue
            src_found = c
            if name in DATA_COPIED:
                cp, why = data_copy(name, c, copies)
                if not cp:
                    if c == given and explicit or c == answered:
                        refused = refused or (c, why)
                    else:
                        passed.append((c, why))      # found, not acceptable: named, not taken
                    continue
                c = cp
                w = None
            else:
                w = unsafe(c)
            if w and name in RUN_AS_ROOT:
                refused = refused or (c, w, True)
                continue
            if w:
                cp, made = private_copy(name, kind, c, copies)
                if not cp:
                    refused = refused or (c, made)
                    continue
                if made:
                    notes.append("%s at %s could be changed by users other than root, so the tool uses a copy of it that only root can change." % (PLAIN[name], shown(c)))
                c = cp
            if src_found in homes:     # not where the tool looks first: said, with the others found
                more = [h for h in homes if h != src_found and not has_control(h) and root_file(h)]
                notes.append("%s: taken from %s (not in the current folder or /root)%s." % (
                    PLAIN[name], shown(src_found), "; also found: %s" % ", ".join(map(shown, more)) if more else ""))
            val = c
            break
        if passed:
            notes.append("%s: not taken, as only a file of root that only root can change is safe to read as root: %s"
                         % (PLAIN[name], passed_text(passed)))
        if val:
            out.append((name, val))
            if e is not None and flow_open(e):
                drop_open(path, "inputs", name)     # an earlier run's question (left open by Ctrl-C) is not asked again
            continue
        if refused and len(refused) > 2:
            reask(path, "inputs", {"id": name, "fill": ["path"], "path": None,
                                   "question": "Where is %s? The tool runs it as root, and the one at %s can be changed by "
                                               "another user (%s), so the tool does not use it. Make it, and the folders "
                                               "above it, owned by root and writable only by root (for example: sudo chown "
                                               "-R root:root %s; sudo chmod -R go-w %s), or give a copy kept by root, for "
                                               "example in /root." % (what, shown(refused[0]), shown(refused[1]), shown(refused[0]), shown(refused[0])),
                                   "answer": "write the absolute path in \"path\""})
        elif refused:
            reask(path, "inputs", {"id": name, "fill": ["path"], "path": None,
                                   "question": "Where is %s? The tool does not take the one at %s: %s. To use it: %s." % (
                                               what, shown(refused[0]), refused[1], fix_for(refused[0], refused[1])),
                                   "answer": "write the absolute path in \"path\""})
        else:
            bad = e.get("path") if e and e.get("path") else None
            # /root is named once: the default place is in /root
            looked = "in the current directory or /root" if not given or os.path.dirname(given) == "/root" else \
                "at %s nor in the current directory or /root" % shown(given)
            if passed:          # found: what is wrong with it and the fix come first, not "it was not found"
                q = "Where is %s? Found but not taken: %s. Or give the path of another copy." % (what, passed_text(passed))
            else:
                q = "Where is %s? It was not found %s%s%s.%s" % (
                    what, looked, ", nor in the users' homes" if name in WHERE_USUALLY else "",
                    (" (the path answered, %s, does not hold it)" % shown(bad)) if bad else "",
                    (" " + WHERE_USUALLY[name]) if name in WHERE_USUALLY else "")
            ask(path, "inputs", {"id": name, "fill": ["path"], "path": None, "question": q,
                                 "answer": "write the absolute path in \"path\""})
        rc = 3
    for n in notes:
        print("NOTE\t%s" % shown(n))
    for name, val in out:
        if has_control(val):         # never printed as a line of its own: migrate.sh reads one NAME=value per line
            continue
        print("%s=%s" % (name, val))     # read by migrate.sh as data (split at the first "="), never run
    return rc


# ------------------------------------------------------------------------------------------------ failures
def cmd_last_failure(results):
    best = None
    for f in glob.glob(os.path.join(results, "*.json")):
        try:
            r = json.load(open(f))
        except (OSError, ValueError):
            continue
        if r.get("result") == "failed" and (best is None or os.path.getmtime(f) > best[0]):
            best = (os.path.getmtime(f), r, f[:-5] + ".log")
    if not best:
        return 1
    why = ""
    try:      # the step's own shell names the command that errexit stopped on (migrate.sh STEP_ERR_TRAP)
        stops = [l.split("STEP STOPPED: ", 1)[1].strip() for l in open(best[2], errors="replace") if "STEP STOPPED: " in l]
        why = ("; it stopped at: %s" % stops[-1]) if stops else ""
    except OSError:
        pass
    print("%s (step %s, exit %s)%s\t%s" % (best[1].get("description"), best[1].get("step"), best[1].get("exit"), why, best[2]))
    return 0


# ------------------------------------------------------------------------------------------------ clusters
def cluster_conf(text):
    """(disabled, node_type, master address) of the <cluster> block of an ossec.conf."""
    m = re.search(r"<cluster>(.*?)</cluster>", re.sub(r"<!--.*?-->", "", text, flags=re.S), re.S)
    if not m:
        return True, None, None
    b = re.sub(r"<!--.*?-->", "", m.group(1), flags=re.S)
    get = lambda t: (re.search(r"<%s>\s*([^<]*?)\s*</%s>" % (t, t), b) or [None, None])[1]
    nodes = re.findall(r"<node>\s*([^<]*?)\s*</node>", b)
    return (get("disabled") or "yes") != "no", get("node_type"), (nodes[0] if nodes else None)


def cmd_cluster_role(path, version="4"):
    """cluster-role CONF [4|5]: single, master or "worker <master address>". 4.x: the <cluster> section's <disabled>; Wazuh 5.0.0
    has no <disabled> (the cluster is always on): a master whose <nodes> are loopback only is a single manager."""
    try:
        text = open(path, errors="replace").read()
    except OSError:
        print("single")
        return 0
    disabled, kind, master = cluster_conf(text)
    if version == "5":
        m = re.search(r"<cluster>(.*?)</cluster>", re.sub(r"<!--.*?-->", "", text, flags=re.S), re.S)
        nodes = re.findall(r"<node>\s*([^<]*?)\s*</node>", m.group(1)) if m else []
        disabled = not m or bool(re.search(r"<disabled>\s*yes\s*</disabled>", m.group(1)))
        if not disabled and kind != "worker" and all(n in ("127.0.0.1", "localhost", "::1", "NODE_IP", "") for n in nodes):
            disabled = True
    if disabled:
        print("single")
    elif kind == "worker":
        print("worker %s" % (master or "?"))
    else:
        print("master")
    return 0


def parse_config_yml(text):
    """The nodes of the assistant's config.yml: {"indexer": [{"name", "ip", ...}], "server"/"manager": [...],
    "dashboard": [...]}. Only the shape the assistants write: two-space indents, "- name:" items, scalar or list values."""
    nodes, role, item, key = {}, None, None, None
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].rstrip() if not raw.lstrip().startswith("#") else ""
        if not line.strip():
            continue
        ind = len(line) - len(line.lstrip())
        s = line.strip()
        if ind == 2 and s.endswith(":"):
            role = s[:-1]
            nodes[role] = []
            item = key = None
        elif role and s.startswith("- ") and ind <= 6 and ":" in s:
            item = {}
            nodes[role].append(item)
            k, _, v = s[2:].partition(":")
            key = k.strip()
            item[key] = v.strip().strip("'\"") or []
        elif role and item is not None and s.startswith("- "):
            if isinstance(item.get(key), list):
                item[key].append(s[2:].strip().strip("'\""))
        elif role and item is not None and ":" in s:
            k, _, v = s.partition(":")
            key = k.strip()
            item[key] = v.strip().strip("'\"") or []
    for r in nodes.values():
        for n in r:
            for k, v in list(n.items()):
                if isinstance(v, list):
                    n[k] = v[0] if v else ""
    return nodes


def install_files(tar):
    """config.yml and the API user's password from wazuh-install-files.tar (never printed)."""
    conf, pw = None, {}
    with tarfile.open(tar) as t:
        for m in t.getmembers():
            base = os.path.basename(m.name)
            if base == "config.yml" and m.isfile():
                conf = t.extractfile(m).read().decode(errors="replace")
            elif base == "wazuh-passwords.txt" and m.isfile():
                txt = t.extractfile(m).read().decode(errors="replace")
                for k, u, p in re.findall(r"(\w+)_username:\s*'([^']*)'\s*\n\s*\w*_password:\s*'([^']*)'", txt):
                    pw.setdefault((k, u), p)
    return conf, pw


def filebeat_hosts(path):
    """The indexer addresses a 4.x manager's Filebeat sends to (output.elasticsearch.hosts), without the scheme and the
    port. Only that list is read: as a block (`output.elasticsearch:` then `hosts:` among its keys) or a dotted key
    (`output.elasticsearch.hosts:`), its value inline ([a, b], on one or more lines, or one address) or as "- a" lines.
    Other lists of the file (certificate authorities, seccomp names, modules) are not addresses."""
    try:
        lines = open(path, errors="replace").read().splitlines()
    except OSError:
        return []

    def code(line):            # the line without a comment ("#" at the start or after a space, outside quotes)
        out, q = [], None
        for i, c in enumerate(line):
            if q:
                q = None if c == q else q
            elif c in "\"'":
                q = c
            elif c == "#" and (i == 0 or line[i - 1] in " \t"):
                break
            out.append(c)
        return "".join(out).rstrip()

    def indent(line):
        return len(line) - len(line.lstrip(" "))

    def value(k, ind, rest):    # the hosts value: the rest of line k, or the "- item" lines after it
        rest = rest.strip()
        if rest.startswith("["):
            text = rest
            while "]" not in text and k + 1 < len(lines):
                k += 1
                text += " " + code(lines[k]).strip()
            return [v for v in (x.strip().strip("\"'") for x in text.strip("[] ").split("]")[0].split(",")) if v]
        if rest:
            return [rest.strip("\"'")]
        vals = []
        for line in lines[k + 1:]:
            c = code(line)
            if not c.strip():
                continue
            m = re.match(r"^(\s*)-\s*(.*)$", c)
            if not m or len(m.group(1)) < ind:
                break
            vals.append(m.group(2).strip().strip("\"'"))
        return vals

    # The whole file is read: the 4.x installation assistant writes an `output.elasticsearch:` block without hosts at the
    # top and adds `output.elasticsearch.hosts:` at the end, so a block without hosts does not end the search, and the
    # dotted key, wherever it is, wins over a block's hosts.
    dotted, block = None, None
    for n, line in enumerate(lines):
        c = code(line)
        m = re.match(r"^(\s*)output\.elasticsearch\.hosts:(.*)$", c)
        if m:
            if dotted is None:
                dotted = value(n, indent(c), m.group(2))
            continue
        m = re.match(r"^output\.elasticsearch:\s*$", c)
        if not m or block is not None:
            continue
        child = None
        for k in range(n + 1, len(lines)):
            c2 = code(lines[k])
            if not c2.strip():
                continue
            if indent(c2) == 0:
                break
            child = indent(c2) if child is None else child
            m2 = re.match(r"^\s*hosts:(.*)$", c2)
            if m2 and indent(c2) == child:
                block = value(k, child, m2.group(1))
                break
    vals = dotted if dotted is not None else (block or [])
    out = []
    for v in vals:
        v = re.sub(r"^https?://", "", v).rstrip("/")
        h = v.rsplit(":", 1)[0] if re.search(r":\d+$", v) else v
        if h and h not in out:
            out.append(h)
    return out


def node_list(managers, indexers, dashboards, how):
    return {"nodes": sorted(managers, key=lambda n: (n["role"] != "master", n["name"]))
                     + [dict(n, role="indexer") for n in indexers] + [dict(n, role="dashboard") for n in dashboards[:1]],
            "built_by": how}


def keep_ssh(out, inv):
    """A node list written again keeps the SSH access already answered for it."""
    try:
        old = load(out)
        if isinstance(old.get("ssh"), dict):
            inv["ssh"] = old["ssh"]
    except (OSError, ValueError):
        pass
    inv.setdefault("ssh", {"user": None, "key": None})
    save(out, inv)
    os.chmod(out, 0o600)


def cmd_nodes4(out, tar, managers_json, filebeat="/etc/filebeat/filebeat.yml"):
    """nodes4 OUT TAR MANAGERS FILEBEAT: the 4.x cluster's nodes. The managers from the cluster API on this master
    (MANAGERS: [{"name","role","address"}], from mig_helper.py cluster-nodes); the indexer and dashboard nodes from the
    install files' config.yml when it has them, else the indexers this master's Filebeat sends to (no dashboard then)."""
    managers = json.loads(open(managers_json).read())
    conf = None
    try:
        conf, _ = install_files(tar) if tar else (None, None)      # none: Wazuh 4.x installed another way (Ansible)
    except (OSError, tarfile.TarError):
        pass
    nodes = parse_config_yml(conf or "")
    idx = [{"name": n.get("name"), "address": n.get("ip")} for n in nodes.get("indexer") or [] if n.get("ip")]
    dash = [{"name": n.get("name"), "address": n.get("ip")} for n in nodes.get("dashboard") or [] if n.get("ip")]
    how = "managers from the cluster API; indexer and dashboard nodes from the install files' config.yml"
    if not idx:
        idx = [{"name": h, "address": h} for h in filebeat_hosts(filebeat)]
        how = "managers from the cluster API; indexers from Filebeat's hosts (no config.yml of the installation assistant names them)"
    if not idx:
        print("REFUSED: the indexer's address is not known: no config.yml of the installation assistant names it, and %s names no indexer" % filebeat)
        return 2
    keep_ssh(out, node_list(managers, idx, dash, how))
    return 0


def indexer_hosts5(conf):
    """The indexer addresses of a Wazuh 5.0.0 manager's <indexer><hosts> (https://ADDRESS:PORT), without scheme and port."""
    try:
        text = re.sub(r"<!--.*?-->", "", open(conf, errors="replace").read(), flags=re.S)
    except OSError:
        return []
    m = re.search(r"<indexer>.*?<hosts>(.*?)</hosts>", text, re.S)
    out = []
    for h in re.findall(r"<host>\s*([^<]+?)\s*</host>", m.group(1) if m else ""):
        h = re.sub(r"^https?://", "", h)
        h = h.rsplit(":", 1)[0] if re.search(r":\d+$", h) else h
        if h and h not in out:
            out.append(h)
    return out


def names5(install_tar):
    """B12 (E23-cluster-deb D8): address -> node name, from the Wazuh 5.0.0 install files' config.yml on this master ({} without)."""
    names = {}
    try:
        conf, _ = install_files(install_tar) if install_tar and os.path.isfile(install_tar) else (None, None)
    except (OSError, tarfile.TarError):
        conf = None
    for role in ("indexer", "dashboard"):
        for n in (parse_config_yml(conf).get(role) or []) if conf else []:
            ip = n.get("ip")
            for x in (ip if isinstance(ip, list) else [ip]):
                if x and n.get("name") and re.fullmatch(r"[A-Za-z0-9_.-]+", str(n["name"])):
                    names.setdefault(str(x), str(n["name"]))
    return names


def cmd_nodes5(out, managers_json, conf, dashboard="", install_tar=""):
    """nodes5 OUT MANAGERS CONF [DASHBOARD-ADDRESS [INSTALL-FILES-TAR]]: the Wazuh 5.0.0 cluster's nodes: the managers from its
    cluster API, the indexers this master's <indexer><hosts> names, the dashboard when its address is known; an indexer or
    dashboard the install files' config.yml names gets that name (else its address)."""
    managers = json.loads(open(managers_json).read())
    nm = names5(install_tar)
    idx = [{"name": nm.get(h, h), "address": h} for h in indexer_hosts5(conf)]
    if not idx:
        print("REFUSED: %s names no indexer in <indexer><hosts>" % conf)
        return 2
    dash = [{"name": nm.get(dashboard, dashboard), "address": dashboard}] if dashboard else []
    keep_ssh(out, node_list(managers, idx, dash, "managers from the cluster API; indexers from <indexer><hosts>"))
    return 0


def cmd_nodes(inv, *roles):
    """nodes INVENTORY [ROLE...]: "name role address" lines."""
    for n in load(inv).get("nodes") or []:
        if not roles or n.get("role") in roles:
            print("%s %s %s" % (n.get("name"), n.get("role"), n.get("address")))
    return 0


def cmd_ssh_args(inv):
    """ssh-args INVENTORY: "user key port" of the answered SSH access."""
    s = load(inv).get("ssh") or {}
    if not s.get("user") or not s.get("key"):
        return 1
    print("%s %s %s" % (s["user"], s["key"], int(s.get("port") or 22)))
    return 0


def cmd_ssh_refused(path, why):
    """ssh-refused FILE WHY: the SSH access answered did not work on a node: asked again at once, saying why."""
    d = load(path)
    e = flow_entry(d, "ssh-access", "ssh")
    if e is None or flow_open(e):
        return 1
    ssh_reopen(path, d, e, why)
    return 0


def cmd_ssh_worked(path):
    """ssh-worked FILE: the answered SSH access worked on every node: the earlier refused answer and its "did not work"
    note are taken out of the entry (E15-cluster-deb: they stayed after the right key worked)."""
    d = load(path)
    e = flow_entry(d, "ssh-access", "ssh")
    if e is not None and e.pop("refused", None) is not None:
        e["question"] = re.sub(r" The last answer did not work: .*$", "", e.get("question") or "")
        save(path, d)
    return 0


# ---- managers of the export matched to the managers of this Wazuh 5.0.0 (B2)
def match_plan(m4, w4, m5, w5, same, answers):
    """(pairs {Wazuh 5.0.0 manager: 4.x manager or "" (keep its installed settings)}, decided lines, questions). m4/m5: the
    masters; w4/w5: the workers in order; same: True when every 4.x worker's settings are the same; answers: the
    person's answers {Wazuh 5.0.0 worker: 4.x manager or ""}. Master to master; workers in order; asked only when the counts
    differ and the 4.x workers' settings differ."""
    pairs, said, asks = {m5: m4}, [], []
    if not w5:
        if w4:
            said.append("decided by the tool: the settings of the Wazuh 4.x worker%s %s are not loaded: this Wazuh 5.0.0 has no worker" % ("" if len(w4) == 1 else "s", ", ".join(w4)))
        return pairs, said, asks
    if not w4:
        for w in w5:
            pairs[w] = m4
        said.append("decided by the tool: the Wazuh 5.0.0 worker%s %s get%s the settings of the Wazuh 4.x manager %s, the only one in the file"
                    % ("" if len(w5) == 1 else "s", ", ".join(w5), "s" if len(w5) == 1 else "", m4))
        return pairs, said, asks
    if len(w4) == len(w5):
        for a, b in zip(w5, w4):
            pairs[a] = b
        said.append("decided by the tool: the workers are paired in order: %s" % ", ".join("%s gets the settings of %s" % (a, b) for a, b in zip(w5, w4)))
        return pairs, said, asks
    if same:
        for w in w5:
            pairs[w] = w4[0]
        said.append("decided by the tool: every Wazuh 4.x worker had the same settings: the Wazuh 5.0.0 worker%s %s get%s them"
                    % ("" if len(w5) == 1 else "s", ", ".join(w5), "s" if len(w5) == 1 else ""))
        return pairs, said, asks
    for k, w in enumerate(w5):
        if w in answers:
            pairs[w] = answers[w]
            continue
        rec = w4[k] if k < len(w4) else m4
        asks.append({"id": w, "action": None, "choices": w4 + [m4, "keep"], "recommended": rec, "workers4": w4, "master4": m4,
                     "question": "Wazuh 4.x had %d worker(s) (%s) and this Wazuh 5.0.0 has %d (%s): which settings go to the Wazuh 5.0.0 "
                                 "worker %s? Answer with a 4.x manager's name in \"action\", or \"keep\" to keep the settings Wazuh 5.0.0 "
                                 "installed on it" % (len(w4), ", ".join(w4), len(w5), ", ".join(w5), w),
                     "answer": "set \"action\" to one of %s, or \"keep\" to keep its installed settings" % ", ".join(w4 + [m4])})
    if not asks:
        left = [w for w in w4 if w not in pairs.values()]
        if left:
            said.append("the settings of the Wazuh 4.x worker%s %s are not loaded (as you chose)" % ("" if len(left) == 1 else "s", ", ".join(left)))
    return pairs, said, asks


def cmd_match(out, dec, m4, w4, m5, w5, same):
    """match OUT FILE M4 W4 M5 W5 SAME: the 4.x managers whose settings go to each Wazuh 5.0.0 manager (W4, W5: comma lists in
    order; SAME: 1 when every 4.x worker's settings are the same) into OUT; exit 3 when the person must choose (the
    questions are in FILE, section "node-match")."""
    w4 = [x for x in w4.split(",") if x]
    w5 = [x for x in w5.split(",") if x]
    d = load(dec)
    answers = {}
    for e in flow_entries(d, "node-match"):
        if isinstance(e, dict) and e.get("id") in w5 and not flow_open(e):
            a = e.get("action")
            if a == "keep":
                answers[e["id"]] = ""
            elif a in w4 + [m4]:
                answers[e["id"]] = a
    pairs, said, asks = match_plan(m4, w4, m5, w5, same == "1", answers)
    if asks:
        for q in asks:
            ask(dec, "node-match", q)
        print("a question is open: which Wazuh 4.x settings go to %s" % ", ".join(q["id"] for q in asks))
        return 3
    json.dump({"pairs": pairs, "said": said}, open(out, "w"), indent=1)
    for l in said:
        print(l)
    for a, b in pairs.items():
        print("settings for the Wazuh 5.0.0 manager %s: %s" % (a, ("from the Wazuh 4.x manager %s" % b) if b else "its installed settings are kept (as you chose)"))
    return 0


def cmd_node_dec(verb, path, node, other, seed=""):
    """node-dec get FILE NODE OUT [MASTER-ANSWERS-TOO]: the node's own questions (FILE's "nodes" -> NODE) as a decisions
    file of their own, for the settings stage; with 1, the master's answered settings fill what the node has not
    answered (its 4.x settings are the master's). node-dec put FILE NODE IN: the node's file back into FILE."""
    d = load(path)
    nodes = d.setdefault("nodes", {})
    if verb == "get":
        nd = nodes.get(node) if isinstance(nodes.get(node), dict) else {}
        if seed == "1":
            s = nd.setdefault("settings", {})
            for i, e in (d.get("settings") or {}).items():
                if isinstance(e, dict) and e.get("action") in SETTINGS_ANSWERS and not (isinstance(s.get(i), dict) and s[i].get("action") in SETTINGS_ANSWERS):
                    s[i] = dict(e, carried_from="the master's answer (the same 4.x settings)")
        fd = os.open(other, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(nd, f, indent=1, sort_keys=True)
        return 0
    nodes[node] = load(other)
    save(path, d)
    return 0


SSH_QUESTION = ("Which SSH user and private key does this host use to reach the other nodes of the cluster? "
                "Nodes: %s. The user is root, or has sudo without a password.")


def ssh_problem(e):
    """What is wrong with an SSH answer that can be seen on this host (the key file), or None."""
    if not re.fullmatch(r"[a-z_][a-z0-9_-]*", str(e.get("user") or "")):
        return "the user %r is not a login name (lower-case letters, digits, _ and -)" % e.get("user")
    try:
        if not 1 <= int(e.get("port") or 22) <= 65535:
            raise ValueError
    except (TypeError, ValueError):
        return "the port %r is not a number from 1 to 65535" % e.get("port")
    key = os.path.expanduser(str(e.get("key") or ""))
    if not os.path.isfile(key):
        return "the key %s does not exist on this host" % e.get("key")
    try:
        head = open(key, "rb").read(4096)
    except OSError as x:
        return "the key %s cannot be read (%s)" % (e.get("key"), x.strerror)
    if head.startswith((b"ssh-", b"ecdsa-")) or key.endswith(".pub"):
        return "the key %s is a public key: give the private key (the same name without .pub)" % e.get("key")
    if b"PRIVATE KEY" not in head:
        return "the file %s is not an SSH private key" % e.get("key")
    return None


def ssh_reopen(path, d, e, why):
    """The SSH answer did not work: the entry is asked again, the refused answer kept beside it with why."""
    e["refused"] = {"answer": {k: e.get(k) for k in ("user", "key", "port")}, "why": why,
                    "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    e["key"] = None
    save(path, d)


def cmd_ssh(inventory, path, *only):
    """The answer in the decisions file is the one used: it is written into the inventory whenever it differs from what
    the inventory holds (a corrected answer replaces the first one). An answer whose key does not exist on this host is
    asked again. An inventory of the person's own with SSH access and no answer in the decisions file is used as it is."""
    inv = load(inventory)
    ssh = inv.get("ssh") or {}
    d = load(path)
    e = flow_entry(d, "ssh-access", "ssh")
    if e is not None and not flow_open(e):
        bad = ssh_problem(e)
        if bad:
            ssh_reopen(path, d, e, bad)
            print("SSH ACCESS ASKED AGAIN: %s." % bad)
            return 3
        want = {"user": e["user"], "key": e["key"], "port": int(e.get("port") or 22)}
        if any(ssh.get(k) != v for k, v in want.items()):
            inv["ssh"] = dict(ssh, **want)
            save(inventory, inv)
            print("SSH access from the answer in %s: user %s, key %s, port %s (written into %s)" % (path, want["user"], want["key"], want["port"], inventory))
        return 0
    if e is None and ssh.get("user") and ssh.get("key"):
        return 0
    names = ", ".join(n["name"] if n["name"] == n["address"] else "%s (%s)" % (n["name"], n["address"])
                      for n in inv.get("nodes") or [] if not only or n["name"] in only)
    q = {"id": "ssh", "fill": ["user", "key"], "user": None, "key": None, "port": 22, "question": SSH_QUESTION % names,
         "answer": "write the user in \"user\" and the private key's absolute path on this host in \"key\" (\"port\" if not 22)"}
    if e is not None:                       # asked again: what was answered and why it did not work stay beside it
        for k in ("user", "port", "refused"):
            if e.get(k) not in (None, ""):
                q[k] = e[k]
        if e.get("refused"):
            q["question"] += " The last answer did not work: %s." % e["refused"].get("why")
        d["ssh-access"] = [x for x in flow_entries(d, "ssh-access") if not (isinstance(x, dict) and x.get("id") == "ssh")] + [q]
        save(path, d)
    else:
        ask(path, "ssh-access", q)
    return 3


def cmd_ssh_open(inventory, path):
    """ssh-open INVENTORY FILE: exit 0 when the SSH access to the other nodes is still to be asked (no answer in the
    decisions file, none in the inventory), 1 when it is known: a question asked before it can count it."""
    e = flow_entry(load(path), "ssh-access", "ssh")
    if e is not None:
        return 0 if flow_open(e) else 1
    ssh = load(inventory).get("ssh") or {}
    return 1 if ssh.get("user") and ssh.get("key") else 0


DASHBOARD5_QUESTION = ("Where is the Wazuh 5.0.0 dashboard? The tool did not find it: DASHBOARD5_URL is not set, no installation "
                      "files on this machine name it, and no node of this cluster answers as a dashboard. Your dashboards are "
                      "loaded through it.")


def dashboard5_url(text):
    """https://HOST[:PORT] from what a person types (an address, a name, with or without https:// and a port), or None."""
    m = re.match(r"^\s*(?:https?://)?(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.-]+)(?::(\d{1,5}))?/?\s*$", text or "")
    return "https://%s:%s" % (m.group(1), m.group(2) or "443") if m else None


def cmd_dashboard5(path, *args):
    """dashboard5 FILE [--again-if-later] [WHY]: the Wazuh 5.0.0 dashboard's address, when the tool cannot find it, asked
    once: the answer is printed (https://HOST:PORT, or "later": load the dashboards on a later run) and exit 0; open,
    exit 3. WHY: the address answered does not answer as a dashboard: asked again, saying so. --again-if-later (a run
    that names the dashboards part with --only): a "later" answer is asked again."""
    return dashboard_ask(path, "dashboard5", DASHBOARD5_QUESTION, "later",
                         "write in \"address\" the dashboard's address (for example https://192.0.2.31), or \"later\" to load "
                         "the dashboards on a later run (--only dashboards)", *args)


DASHBOARD4_QUESTION = ("Where is the Wazuh 4.x dashboard? The export reads your dashboards from it, and the tool did not find "
                       "it: DASHBOARD4_URL is not set, and no config.yml of the installation assistant names it. Wazuh 4.x "
                       "still runs: nothing is stopped before this is answered.")


def cmd_dashboard4(path, *args):
    """dashboard4 FILE [--again-if-later] [WHY]: the Wazuh 4.x dashboard's address, on a cluster whose installation files
    do not name it, asked before Wazuh 4.x is stopped: the answer is printed (https://HOST:PORT, or "skip": export
    without the dashboards) and exit 0; open, exit 3. WHY and --again-if-later as dashboard5 ("skip" asked again)."""
    return dashboard_ask(path, "dashboard4", DASHBOARD4_QUESTION, "skip",
                         "write in \"address\" the dashboard's address (for example https://192.0.2.31), or \"skip\" to "
                         "export without your dashboards", *args)


def dashboard_ask(path, ident, question, other, how, *args):
    again = "--again-if-later" in args
    refused = next((a for a in args if a != "--again-if-later"), "")
    d = load(path)
    e = flow_entry(d, "dashboard-address", ident)
    entry = {"id": ident, "fill": ["address"], "address": None, "question": question, "answer": how}
    if refused:
        entry["question"] = question + " The address answered, %s, %s." % ((e or {}).get("address"), refused)
        reask(path, "dashboard-address", entry)
        return 3
    if e is not None and not flow_open(e):
        a = str(e.get("address")).strip()
        if a.lower() == other:
            if again:
                drop_answered(path, "dashboard-address", ident)
                ask(path, "dashboard-address", entry)
                return 3
            print(other)
            return 0
        u = dashboard5_url(a)
        if u:
            print(u)
            return 0
        entry["question"] = question + " The answer %r is not an address." % a
        reask(path, "dashboard-address", entry)
        return 3
    ask(path, "dashboard-address", entry)
    return 3


def drop_answered(path, section, ident):
    d = load(path)
    d[section] = [e for e in flow_entries(d, section) if not (isinstance(e, dict) and e.get("id") == ident)]
    save(path, d)


PACKAGES_QUESTION = ("The Wazuh 5.0.0 agent upgrade packages for this Wazuh 5.0.0 could not be downloaded from the published "
                     "place (packages.wazuh.com): this Wazuh 5.0.0 is not a published release. Where are they?")


def cmd_packages_ask(path):
    """packages-ask FILE: the question of where the agent upgrade packages are (E14-new I), asked once."""
    ask(path, "agent-packages", {"id": "packages", "fill": ["location"], "location": None, "question": PACKAGES_QUESTION,
                                 "answer": "write in \"location\" the packages' web address (https://...), or the path of the "
                                           "artifact_urls.yaml Wazuh 5.0.0 was installed with"})
    return 3


def cmd_prompt(command, *files):
    """prompt [--auto] COMMAND FILE...: --auto (J-A, the default run) takes every recommended answer that needs nothing
    typed and asks only the rest (at the terminal; without one, exit 4 leaves them open)."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import ask_terminal
    auto = command == "--auto"
    if auto:
        command, files = files[0], files[1:]
    # the terminal is the controlling one: standard output may be a pipe or a file (| tee) and the questions are still
    # asked there; with no terminal at all, the open ones are left (4) and printed by the caller
    t = ask_terminal.open_terminal()
    return ask_terminal.run(command, files_of(files), auto=auto, can_ask=t is not None, tty=t)


def main(argv):
    if len(argv) < 2:
        sys.exit(__doc__)
    fn = {"question": cmd_question, "open": cmd_open, "answer": cmd_answer, "ask": cmd_ask, "role-loss": cmd_role_loss, "inputs": cmd_inputs, "dashboard5": cmd_dashboard5, "dashboard4": cmd_dashboard4, "input-found": cmd_input_found, "filebeat-admin": cmd_filebeat_admin, "finish-notes": cmd_finish_notes, "last-failure": cmd_last_failure, "cluster-role": cmd_cluster_role,
          "nodes4": cmd_nodes4, "nodes5": cmd_nodes5, "nodes": cmd_nodes, "ssh": cmd_ssh, "ssh-open": cmd_ssh_open, "ssh-args": cmd_ssh_args,
          "ssh-refused": cmd_ssh_refused, "ssh-worked": cmd_ssh_worked, "match": cmd_match, "node-dec": cmd_node_dec, "packages-ask": cmd_packages_ask,
          "ruleset-pending": cmd_ruleset_pending, "left-out": cmd_left_out, "prompt": cmd_prompt, }.get(argv[1])
    if not fn:
        sys.exit(__doc__)
    return fn(*argv[2:]) or 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
