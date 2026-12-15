#!/usr/bin/env python3
"""settings_stage.py - the manager-config stage inside the flow: the settings converter and the group cleaner, applied
this way: save the installed files once, validate the candidate, stage, `wazuh-manager-control check`, restart; restore
the saved files when the check fails. Rules 21 and 22.
Python 3.8+, standard library only.

    settings_stage.py plan    --v4 DIR --stock DIR --base DIR --decisions FILE --work DIR [--groups DIR]
    settings_stage.py convert --v4 DIR --stock DIR --base DIR --decisions FILE --out DIR
    settings_stage.py apply   --candidate DIR --saved DIR --targets JSON --check-cmd CMD [--validate-cmd CMD]
    settings_stage.py restore --saved DIR --targets JSON
    settings_stage.py groups  --phase pre-upgrade|post-upgrade --groups DIR --decisions FILE --work DIR
                              --shared DIR [--versions JSON | --versions-file FILE] [--dry-run]

The flow's decisions file (migrate.sh MIGRATION_DECISIONS) holds every question the flow asks a person. This stage
uses three sections of it: "settings" (the converter's option ids), "groups-pre-upgrade" and "groups-post-upgrade"
(per group, the cleaner's option ids). `plan` writes every question it cannot answer into the file as an entry with
"action": null, keeps every answer already there, and exits 3 while any entry is unanswered; the flow stops then.
An answer is {"action": "keep" | "replace" | "omit", "value": "..." (replace), "reason": "..." (optional)}. A question
with one possible answer (a section 5.0 removed, an option set twice) is not asked: the stage answers it, says so in one
line and records it as "decided_by": "tool".

Targets (JSON): {"wazuh-manager.conf": "/etc/wazuh-manager/wazuh-manager.conf", ...}: candidate file -> installed path.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oneline import vis, print1 as print  # noqa: E402  one visible line per message (oneline.py)

HERE = os.path.dirname(os.path.abspath(__file__))
CONV = os.path.join(HERE, "converter")
RANGES = os.path.join(CONV, "ranges-5.0.0.json")
INPUTS = (("ossec-conf", "ossec.conf"), ("internal-options", "internal_options.conf"),
          ("local-internal-options", "local_internal_options.conf"), ("api-yaml", "api.yaml"), ("cluster-json", "cluster.json"))
OPEN, ANSWERED = "open", "answered"


# ------------------------------------------------------------------------------------------- the decisions file
def read_decisions(path):
    if not path or not os.path.exists(path):
        return {}
    with open(path) as f:
        d = json.load(f)
    if not isinstance(d, dict):
        raise SystemExit("the decisions file %s is not a JSON object" % path)
    return d


def write_decisions(path, d):
    fd, tmp = excl_tmp(path, mode=0o600)      # never a fixed name: a link placed there is not followed; 0600 from the start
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


def open_entries(d):
    """(section, group or None, id) of every entry still open, for the stop message."""
    for sec in ("settings", "groups-pre-upgrade", "groups-post-upgrade"):
        s = d.get(sec) or {}
        if sec == "settings":
            for i, e in sorted(s.items()):
                if not answered(e):
                    yield sec, None, i
        else:
            for g, ent in sorted(s.items()):
                for i, e in sorted((ent or {}).items()):
                    if not answered(e):
                        yield sec, g, i


def answered(entry):
    return isinstance(entry, dict) and entry.get("action") in ("keep", "replace", "omit")


def section(d, name, group=None):
    s = d.setdefault(name, {})
    return s.setdefault(group, {}) if group is not None else s


ANSWERS = {
    "settings": {"keep": "carry the 4.x value as it is; it must satisfy what 'asks' and 'allowed' say, else the answer is refused",
                 "replace": "write the value given in \"value\" instead; it must satisfy the same constraint",
                 "omit": "do not carry this option: the installed Wazuh 5.0.0 file keeps its own value or default"},
    "groups": {"keep": "keep the option in the group's agent.conf as it is",
               "replace": "write the value given in \"value\" instead",
               "omit": "remove the option from the group's agent.conf"},
}
OMIT_ONLY = ("xml.duplicate", "internal.syntax", "remote.syslog", "remote.second-listener", "agent.syntax", "remote.local-ip-elsewhere")   # the converter accepts only omit
LISTENER = ("remote.syslog", "remote.second-listener")   # a <remote> Wazuh 5.0.0 cannot carry: one question for the whole block
NO_REASON = "no reason given"                        # what the converter's report records for an answer given without one
DECIDED = []                                         # one line per question with one possible answer, answered by the stage


V4_PATHS = {"ossec.conf": "/var/ossec/etc/ossec.conf", "local_internal_options.conf": "/var/ossec/etc/local_internal_options.conf",
            "internal_options.conf": "/var/ossec/etc/internal_options.conf", "api.yaml": "/var/ossec/api/configuration/api.yaml",
            "cluster.json": "/var/ossec/framework/cluster.json"}


def internal_facts(path, key):
    """(comment, value) of an internal option in an internal_options.conf-like file: the comment lines just above it
    (what the option does, as the 4.x package says it) and its value; (None, None) when the file does not set it."""
    try:
        lines = open(path, errors="replace").read().splitlines()
    except OSError:
        return None, None
    for n, l in enumerate(lines):
        if re.match(r"^\s*%s\s*=" % re.escape(key), l):
            com, j = [], n - 1
            while j >= 0 and lines[j].lstrip().startswith("#"):
                com.insert(0, lines[j].lstrip("# ").strip())
                j -= 1
            return " ".join(com) or None, l.split("=", 1)[1].strip()
    return None, None


def explain(d, v4, stock):
    """For the person reading a settings question at the prompt: where the option is on this host, what it does (the
    4.x package's own comment), the value 4.x has when it is a number (an internal option holds no credential; any other
    value is never copied), and the 4.x stock value as the recommended one when it fits the 5.0 range."""
    for sec in ("settings",):
        for i, e in (d.get(sec) or {}).items():
            q = e.get("question") if isinstance(e, dict) else None
            if not isinstance(q, dict) or e.get("action") in ("keep", "replace", "omit"):
                continue
            src = q.get("file") or (i.split(":", 1)[0] if ":" in i else "")
            q["path_4x"] = V4_PATHS.get(src, "/var/ossec/etc/" + src if src else None)
            key = (q.get("option") or i).rsplit("/", 1)[-1]
            if src.endswith("internal_options.conf") and re.fullmatch(r"[a-z_]+\.[a-z_0-9]+", key):
                what, std = internal_facts(os.path.join(stock or "", "internal_options.conf"), key)
                _, mine = internal_facts(os.path.join(v4 or "", src), key)
                if what:
                    q["what"] = re.sub(r"\s*\[[-0-9.]+\]", "", what)
                if mine is not None and re.fullmatch(r"-?[0-9]+", mine):
                    q["value_4x"] = mine
                m = re.search(r"from (-?[0-9]+) to (-?[0-9]+)", q.get("allowed") or "")
                if std is not None and re.fullmatch(r"-?[0-9]+", std) and m and int(m.group(1)) <= int(std) <= int(m.group(2)):
                    q["recommended"] = std
                    q["recommended_why"] = "the 4.x default"


def tool_decides(e, key, q, group=None):
    """A question with one possible answer is not asked: the entry is answered with it, marked as decided by the tool,
    and one line says what was done and what the person can do about it later."""
    ans = list((q or {}).get("answers") or {})
    if len(ans) != 1 or answered(e):
        return False
    if ((e.get("refused") or {}).get("answer") or {}).get("action") == ans[0]:
        return False                         # the converter refused that very answer: taking it again would loop
    e.update({"action": ans[0], "decided_by": "tool", "reason": e.get("reason") or "the only possible answer"})
    opt = (q or {}).get("option") or key
    src = (q or {}).get("file") or (key.split(":", 1)[0] if ":" in key else "ossec.conf")
    name = re.sub(r"\[[0-9]+\]", "", opt.replace("/ossec_config/", "", 1)).strip("/")
    where = ("group %s, " % group) if group else ""
    if (q or {}).get("rule") == "agent.syntax":
        DECIDED.append("%sagent.conf is not well-formed XML%s: the group is carried and its agents assigned, without that file "
                       "(Wazuh 5.0.0 keeps its default agent.conf for the group). Correct the file and set it on the group in Wazuh 5.0.0 "
                       "if you need what it set" % (where, (" (line %s)" % q["line"]) if q.get("line") else ""))
    elif (q or {}).get("rule") == "agent.attribute":
        DECIDED.append("%s%s in %s: an attribute the tool does not know for Wazuh 5.0.0 agents; it is kept as it is (the tool "
                       "cannot leave out an attribute alone). Check it on your Wazuh 5.0.0 agents" % (where, re.sub(r"^agent_config/", "", name), src))
    elif (q or {}).get("rule") in LISTENER + ("remote.local-ip-elsewhere",):
        DECIDED.append("%s%s: it is left out. %s" % (where, q.get("what_left") or "a <remote> listener in %s" % src, q.get("todo") or ""))
    elif (q or {}).get("rule") == "xml.duplicate" or "accepts the option once" in ((q or {}).get("allowed") or ""):
        DECIDED.append("%s%s in %s is set more than once in one section; Wazuh 5.0.0 accepts it once, so Wazuh 5.0.0 keeps its own value. Set your value "
                       "again on Wazuh 5.0.0 after the migration if you need it" % (where, name, src))
    elif "has no such section" in ((q or {}).get("allowed") or "") and name.rsplit("/", 1)[-1] == "agent-upgrade":
        DECIDED.append("%sagent-upgrade in %s: Wazuh 5.0.0 has no such section; its repository and on/off setting are carried to "
                       "<task-manager> (wpk_repository, upgrade_enabled), the rest is left out" % (where, src))
    elif "has no such section" in ((q or {}).get("allowed") or ""):
        DECIDED.append("%s%s output in %s: Wazuh 5.0.0 has none; it is left out. Set it up again on Wazuh 5.0.0 if you need it"
                       % (where, re.sub(r"_output$", "", name.rsplit("/", 1)[-1]), src) if name.endswith("_output") else
                       "%s%s in %s: Wazuh 5.0.0 has no such section; it is left out. Set it up again on Wazuh 5.0.0 if you need it" % (where, name, src))
    else:
        DECIDED.append("%s%s in %s: Wazuh 5.0.0 cannot use it; it is left out (Wazuh 5.0.0 uses its own value)" % (where, name, src))
    return True


def question(name, row):
    """OF1: the question an entry asks, from the converter's report row: the option, what is asked (the
    converter's own text, e.g. "Read by wazuh-manager-modulesd with range 1..600: this value would stop ..."), the
    answers allowed and what each does, and for an internal option the Wazuh 5.0.0 build's range. The 4.x value itself is not
    repeated: the converter masks every value, which may hold a credential."""
    if not row:
        return {"asks": "see the converter's report (no report row for this id)", "answers": ANSWERS["groups" if name.startswith("groups") else "settings"]}
    q = {"option": row.get("option"), "file": row.get("source"), "asks": row.get("action"),
         "classification": row.get("classification"), "guide": row.get("guide"), "rule": row.get("rule")}
    ans = dict(ANSWERS["groups" if name.startswith("groups") else "settings"])
    if name.startswith("groups"):
        ans.pop("replace", None)            # the group cleaner keeps or leaves out an option; it never rewrites a value
    if row.get("rule") in OMIT_ONLY:
        ans = {"omit": ans["omit"]}
        q["allowed"] = "omit only: reconcile the 4.x file by hand if the option must stay"
    if row.get("rule") == "agent.attribute":
        # the cleaner can only keep an attribute (leaving it out alone would rewrite the element): keep is the one answer,
        # taken by the tool. Recommending "leave it out" here was refused by the cleaner and asked again, round after round
        q["asks"] = ("An attribute of this group setting that the tool does not know for Wazuh 5.0.0 agents. It can only be kept "
                     "as it is; to drop it, leave out the setting itself, or change the group's agent.conf on Wazuh 5.0.0 after "
                     "the migration.")
        q["allowed"] = "keep only: the cleaner keeps an attribute as it is"
        ans = {"keep": "keep the attribute as it is"}
    if row.get("rule") == "agent.syntax":
        m = re.search(r"at line (\d+)", row.get("action") or "")
        q["line"] = m.group(1) if m else ""
        q["asks"] = ("This group's agent.conf is not well-formed XML%s (4.x keeps such a file, but nothing can read or clean it), so it "
                     "cannot be carried. Answer \"omit\": the group is created and its agents assigned, without this file; Wazuh 5.0.0 "
                     "keeps its default agent.conf for the group." % ((" (line %s)" % q["line"]) if q["line"] else ""))
        q["allowed"] = "omit only: the file is not well-formed XML"
        ans = {"omit": "carry the group and its agents without this agent.conf"}
    if row.get("rule") == "remote.local-ip-elsewhere":
        q["what_left"] = ("the address the agent listener of the 4.x %s was bound to (<remote><local_ip>), which is not an "
                          "address of this machine" % (row.get("source") or "ossec.conf"))
        q["todo"] = ("Wazuh 5.0.0 listens for agents on every address of this machine. To bind it to one, set remote > legacy > "
                     "local_ip in /etc/wazuh-manager/wazuh-manager.conf, then restart the manager")
        q["asks"] = "%s cannot be carried: the manager could not open its agent port on it. Answer \"omit\" to go on without it." % (
            q["what_left"][:1].upper() + q["what_left"][1:])
        q["allowed"] = "omit only: the address is not on this machine"
        ans = {"omit": "do not carry the address; Wazuh 5.0.0 listens on all of this machine's addresses"}
    m = re.search(r"range (-?[0-9]+)\.\.(-?[0-9]+)", row.get("action") or "")   # the converter's text names the Wazuh 5.0.0 range of the renamed key
    if m:
        q["allowed"] = "an integer from %s to %s (the Wazuh 5.0.0 build's range table)" % m.groups()
    q["answers"] = ans
    return q


def removed_section(i, row):
    """The one entry a row is asked under, or None. A removed-section row belongs to its section
    ("ossec.conf:/ossec_config[3]/syslog_output[1]"): Wazuh 5.0.0 removed the whole section and only "omit" is accepted for each of
    its options, so the section is asked once, not once per option (syslog_output asked format, level, port and server
    separately). A duplicate-option row belongs to the option without its positions ("ossec.conf:/ossec_config/remote/
    queue_size"): every copy takes the same one answer, omit, so the duplicate is asked once, not once per copy."""
    if not row:
        return None
    if row.get("rule") == "xml.duplicate":
        opt = re.sub(r"\[[0-9]+\]", "", row.get("option") or "")
        return "%s:%s" % (row.get("source") or i.split(":", 1)[0], opt) if opt else None
    if row.get("rule") not in ("xml.remove-section",) + LISTENER:
        return None
    parts = (row.get("option") or "").split("/")
    if len(parts) < 4:
        return None
    return "%s:%s" % (row.get("source") or i.split(":", 1)[0], "/".join(parts[:3]))


def section_question(name, key, row, n):
    """The question of one grouped entry, in the person's words: the converter's own text for these rows names its
    guide's files and asks to "select an alternative with the owners" or to "reconcile a working copy"."""
    q = question(name, row)
    q["option"] = key.split(":", 1)[1] if ":" in key else key
    src = (row or {}).get("source") or (key.split(":", 1)[0] if ":" in key else "ossec.conf")
    if (row or {}).get("rule") == "xml.duplicate":
        opt = q["option"].replace("/ossec_config/", "", 1).strip("/")
        q["asks"] = ("The 4.x %s sets %s %d times where Wazuh 5.0.0 accepts it once, so none of the copies is carried: the Wazuh 5.0.0 "
                     "file keeps its own value. Answer \"omit\" to go on that way; if you need your own value, set it again "
                     "on Wazuh 5.0.0 after the migration. One answer covers every copy." % (src, opt, n))
        q["allowed"] = "omit only: Wazuh 5.0.0 accepts the option once"
        q["answers"] = {"omit": "do not carry the option; the Wazuh 5.0.0 file keeps its own value"}
        return q
    if (row or {}).get("rule") in LISTENER:
        m = re.search(r"port (\S+), protocol (\S+?)\)", (row or {}).get("action") or "")
        pp = "port %s/%s" % m.groups() if m else "its port"
        if row["rule"] == "remote.syslog":
            q["what_left"] = "the syslog listener of the 4.x %s (a <remote> receiving syslog on %s)" % (src, pp)
            q["todo"] = ("Wazuh 5.0.0 has no syslog listener. To keep receiving those logs, send them to a syslog server (rsyslog, for "
                         "example) that writes them to a file, and read that file with a Wazuh agent; point the devices that sent "
                         "syslog to Wazuh 4.x (%s) at that syslog server" % pp)
        else:
            q["what_left"] = "the second agent listener of the 4.x %s (a second secure <remote>, on %s)" % (src, pp)
            q["todo"] = ("Wazuh 5.0.0 has one agent listener, carried from your first <remote>. Agents that connect on %s must use "
                         "that listener's port" % pp)
        q["asks"] = "%s cannot be carried: %s. Answer \"omit\" to go on without it. One answer covers the whole block." % (
            q["what_left"][:1].upper() + q["what_left"][1:], q["todo"])
        q["allowed"] = "omit only: Wazuh 5.0.0 cannot carry this listener"
        q["answers"] = {"omit": "do not carry this listener"}
        return q
    sec = re.sub(r"\[[0-9]+\]$", "", q["option"].rsplit("/", 1)[-1])
    q["asks"] = ("Wazuh 5.0.0 has no %s section: the 4.x %s sets it (%d option(s) that differ from the 4.x defaults), and it cannot be "
                 "carried. Answer \"omit\" to go on without it; if you need what it did, set it up again on Wazuh 5.0.0 after the "
                 "migration. One answer covers the whole section." % (sec, src, n))
    q["allowed"] = "omit only: Wazuh 5.0.0 has no such section"
    q["answers"] = {"omit": "do not carry this section; Wazuh 5.0.0 removed it"}
    return q


def group_answer(s, i):
    """The answer of the removed-section entry that covers option id i, or None."""
    for k, e in s.items():
        if isinstance(e, dict) and i in (e.get("covers") or []) and answered(e):
            return e
    return None


def merge_open(d, name, required, group=None, rows=None):
    """Add every unresolved id of a run as an entry with action null and its question; never touch an answer. The
    options of one removed section are one entry ("covers" lists them). Returns the open entries' keys."""
    s = section(d, name, group)
    rows = rows or {}
    sections, single = {}, []
    for i in required:
        if answered(s.get(i)) or group_answer(s, i):
            if answered(s.get(i)) and "question" not in s[i]:
                s[i]["question"] = question(name, rows.get(i))
            continue
        k = removed_section(i, rows.get(i))
        if k:
            sections.setdefault(k, []).append(i)
            if isinstance(s.get(i), dict) and not answered(s.get(i)):
                del s[i]                           # an older run's entry for one option: the section entry replaces it
        else:
            single.append(i)
    for i in single:
        e = s.get(i) if isinstance(s.get(i), dict) else {}
        e.update({"action": None, "reason": e.get("reason", ""), "asked_by": "settings stage",
                  "question": question(name, rows.get(i))})
        tool_decides(e, i, e["question"], group)
        s[i] = e
    for k, ids in sorted(sections.items()):
        e = s.get(k) if isinstance(s.get(k), dict) else {}
        e.update({"action": e.get("action") if answered(e) else None, "reason": e.get("reason", ""), "asked_by": "settings stage",
                  "covers": sorted(set(e.get("covers") or []) | set(ids)),
                  "question": section_question(name, k, rows.get(ids[0]), len(ids))})
        tool_decides(e, k, e["question"], group)
        s[k] = e
    # open = this run's questions not answered. An entry this run does not ask (one the
    # pre-copy's plan asked against the shipped base, perhaps reopened by an older tool) stays in the file as it is and
    # does not stop the run: counting every unanswered entry of the section stopped the cluster master on a question
    # nobody asked any more and no answer could close
    return sorted(set(i for i in single if not answered(s.get(i))) | set(k for k in sections if not answered(s.get(k))))


def refuse(d, name, i, why, group=None):
    """OF1: an answer the converter refused is taken out of force: the entry is open again (action null),
    the refused answer is kept beside it with the reason, so the next run shows what was wrong and where."""
    s = section(d, name, group)
    e = s.get(i) if isinstance(s.get(i), dict) else {}
    old = {k: e[k] for k in ("action", "value", "reason") if k in e}
    e["refused"] = {"answer": old, "why": why, "at": __import__("time").strftime("%Y-%m-%dT%H:%M:%SZ", __import__("time").gmtime())}
    e["action"] = None
    s[i] = e
    return "%s%s / %s" % (name, (" / " + group) if group else "", i)


def answers_for(d, name, ids, group=None):
    """Only the answered entries whose id is in ids (the questions this run asks): the converter refuses decisions it did
    not use."""
    s = (d.get(name) or {})
    if group is not None:
        s = s.get(group) or {}
    out = {i: {k: v for k, v in e.items() if k in ("action", "value", "reason")} for i, e in s.items() if i in ids and answered(e)}
    for e in s.values():                     # a removed section's one answer, for each of its options
        if isinstance(e, dict) and e.get("covers") and answered(e):
            for i in e["covers"]:
                if i in ids and i not in out:
                    out[i] = {k: v for k, v in e.items() if k in ("action", "reason")}
    for e in out.values():                   # "value": 10 is the number the question asks for; the converter reads text
        if not isinstance(e.get("reason"), str) or not e["reason"].strip():
            e["reason"] = NO_REASON          # a reason is optional for the person; the converter wants a non-empty one
        v = e.get("value")
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            e["value"] = str(int(v)) if float(v).is_integer() else str(v)
    return out


# ------------------------------------------------------------------------------------------------ the converter
def _run(cmd):
    p = subprocess.run(cmd, cwd=CONV, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    return p.returncode, p.stdout.decode(errors="replace")


def _report(out, rows=False):
    with open(os.path.join(out, "report.json")) as f:
        rep = json.load(f)
    with open(os.path.join(out, "decisions.required.json")) as f:
        req = json.load(f)
    if rows:
        return {r["id"]: r for r in rep["options"]}, sorted(req)
    return {r["id"] for r in rep["options"]}, sorted(req)


def manager_args(v4, stock, base):
    a = [sys.executable, os.path.join(CONV, "convert_manager_conf.py")]
    for flag, name in INPUTS:
        p = os.path.join(v4, name)
        if os.path.isfile(p):
            a += ["--" + flag, p]
    a += ["--stock-4x", stock, "--ranges", RANGES]
    if base:
        a += ["--base-5x", base]
    return a


REFUSED = []        # "<section> / <id>: why" for every answer refused in this process, printed by the commands


def _converter_with(args_wo_out, ans, work, label):
    dec = os.path.join(work, label + "-decisions.json")
    with open(dec, "w") as f:
        json.dump(ans, f)
    os.chmod(dec, 0o600)
    out = tempfile.mkdtemp(prefix=label + "-", dir=work)
    os.rmdir(out)
    try:
        rc, txt = _run(args_wo_out + ["--decisions", dec, "--out", out])
    finally:
        os.unlink(dec)
    return rc, txt, out


def two_pass(args_wo_out, d, name, work, label, group=None):
    """Run once without decisions to learn the ids, once with the answers that apply. Returns (rc, out, open ids).
    OF1: an answer the converter refuses no longer stops the stage with the converter's bare message: the
    answer that caused it is found (named in the message, or by trying each answer alone), set aside in its entry with
    the reason (refuse), and the run goes on without it, so the entry is reported open with its question."""
    os.makedirs(work, exist_ok=True)
    first = tempfile.mkdtemp(prefix=label + "-ids-", dir=work)
    os.rmdir(first)
    rc, txt = _run(args_wo_out + ["--out", first])
    if rc not in (0, 2):
        raise SystemExit("converter refused (%s): %s" % (label, txt.strip()[-600:]))
    _, required = _report(first)
    shutil.rmtree(first, ignore_errors=True)
    # E5 fold (E5-cluster-rpm 07 = E5-cluster-deb 05): only the answers to the questions THIS run asks (its
    # decisions.required.json), not to every option id the report lists. A question the pre-copy asked against the
    # shipped base (a cluster node's node_name) is a plain row against the installed base ("Same as the 5.0 install");
    # its answer was sent anyway, the converter refused the whole set ("Unused decision ids"), the entry was reopened and
    # the run stopped on every attempt with the master's listeners closed. The converter uses a decision only for an
    # unresolved row, which is exactly what decisions.required.json lists, so no answer it could use is held back.
    s = section(d, name, group)
    ans = answers_for(d, name, set(required), group)     # a reason is optional (answers_for fills one for the converter)
    rc, txt, out = _converter_with(args_wo_out, ans, work, label)
    while rc not in (0, 2) and ans:
        msg = txt.strip().splitlines()[-1] if txt.strip() else "refused"
        named = msg.split("constraint for ", 1)[1].strip() if "constraint for " in msg else None
        bad = [named] if named in ans else []
        if not bad:              # the message names no id this run answered: try each answer alone
            for i in sorted(ans):
                r1, t1, o1 = _converter_with(args_wo_out, {i: ans[i]}, work, label + "-try")
                shutil.rmtree(o1, ignore_errors=True)
                if r1 not in (0, 2):
                    bad.append(i)
                    msg = t1.strip().splitlines()[-1] if t1.strip() else msg
        if not bad:
            break
        for i in bad:
            if i not in ans:
                continue
            why = "the converter refused this answer: %s" % msg.replace("Conversion refused: ", "")
            # an answer that came from the entry covering several ids (a removed section, a duplicate, a listener) is that
            # entry's: it is the one reopened, never a new entry per id that the covering answer would close again unseen
            cover = None if answered(s.get(i)) else next((k for k, e in s.items() if isinstance(e, dict) and answered(e)
                                                          and i in (e.get("covers") or [])), None)
            REFUSED.append(refuse(d, name, cover or i, why, group) + ": " + why)
            for j in (s[cover]["covers"] if cover else [i]):
                ans.pop(j, None)
        shutil.rmtree(out, ignore_errors=True)
        rc, txt, out = _converter_with(args_wo_out, ans, work, label)
    if rc not in (0, 2):
        raise SystemExit("converter refused (%s): %s" % (label, txt.strip()[-600:]))
    rows, required = _report(out, rows=True)
    before = len(DECIDED)
    opened = merge_open(d, name, required, group, rows)
    if len(DECIDED) > before:                # answered by the tool: convert again with those answers in
        shutil.rmtree(out, ignore_errors=True)
        return two_pass(args_wo_out, d, name, work, label, group)
    if rc == 2 and not opened:
        # the converter did not finish, yet no question is open: never "0 question(s) open" over files that were not
        # written, and never "run the same command again" when a rerun ends the same way
        left = [i for i in required if not answered(s.get(i)) and not group_answer(s, i)] or required
        raise SystemExit("the settings of %s could not be converted: %d setting(s) stay unresolved although each has an answer "
                         "(%s). Running the same command again ends the same way." % (
                             label, len(required), ", ".join(left[:3]) + (" ..." if len(left) > 3 else "")))
    return rc, out, opened


def shown(path):
    """The decisions file the person answers: on a cluster node, the controller's (DECISIONS_SHOWN), not the node's copy."""
    return os.environ.get("DECISIONS_SHOWN") or path


def print_refused(path):
    path = shown(path)
    for r in REFUSED:
        print("REFUSED ANSWER in %s: %s. The entry is open again (\"action\": null); the refused answer is kept under its \"refused\" key" % (path, r))


def group_dirs(groups):
    if not groups or not os.path.isdir(groups):
        return []
    return sorted(g for g in os.listdir(groups) if os.path.isfile(os.path.join(groups, g, "agent.conf")))


def cleaner_args(groups, g, phase):
    gd = os.path.join(groups, g)
    a = [sys.executable, os.path.join(CONV, "clean_agent_conf.py"), os.path.join(gd, "agent.conf"), "--phase", phase, "--group-dir", gd]
    if g == "default":
        a.append("--default-group")
    return a


def stock_note(stock, out):
    """OF1: which 4.x stock reference the conversion compared with (migrate.sh settings_stock writes it in
    <stock>/SOURCE), printed and added to the manager report, so a deb host's shipped reference is said, not silent."""
    try:
        src = open(os.path.join(stock, "SOURCE")).read().strip()
    except OSError:
        src = "not recorded (no SOURCE file beside the reference)"
    md = os.path.join(out, "report.md")
    print("settings: the 4.x stock reference compared with is said in the settings report (%s)" % md)
    if os.path.isfile(md):
        with open(md, "a") as f:
            f.write("\n## Stock 4.x reference\n\n%s\n" % src)
    return src


def cmd_plan(a):
    shutil.rmtree(a.work, ignore_errors=True)       # the stage's own scratch: every plan starts clean
    d = read_decisions(a.decisions)
    total = []
    _, out, open_ = two_pass(manager_args(a.v4, a.stock, a.base), d, "settings", a.work, "manager")
    print("settings plan: manager files -> %s; %d question(s) open" % (out, len(open_)))
    stock_note(a.stock, out)
    total += open_
    for phase in ("pre-upgrade", "post-upgrade"):
        for g in group_dirs(a.groups):
            _, gout, gopen = two_pass(cleaner_args(a.groups, g, phase), d, "groups-" + phase, a.work, "%s-%s" % (phase, g), group=g)
            if gopen:
                print("settings plan: group %s, %s pass: %d question(s) open" % (g, phase, len(gopen)))
            total += gopen
    explain(d, a.v4, a.stock)
    write_decisions(a.decisions, d)
    print_refused(a.decisions)
    for line in dict.fromkeys(DECIDED):      # one line per decision, even when two passes took it
        print("decided by the tool: %s." % line)
    if total:
        print("DECISIONS NEEDED: %d question(s) of the settings stage are open in %s (each "
              "entry's \"question\" says what is asked, the answers allowed and what each does). Answer each with keep, "
              "replace (with \"value\") or omit (a reason is optional), then run again. Nothing was staged." % (len(total), shown(a.decisions)))
        for sec, grp, i in open_entries(d):
            if i not in total:           # an entry this run does not ask is not listed as open
                continue
            q = (section(d, sec, grp).get(i) or {}).get("question") or {}
            print("  open: %s%s / %s: %s%s" % (sec, (" / " + grp) if grp else "", i, q.get("asks") or "",
                                                (" Allowed: " + q["allowed"]) if q.get("allowed") else ""))
        return 3
    print("settings plan: every question answered; nothing is left to a person in the converted files")
    return 0


def agent_upgrade_4x(v4):
    """{"wpk_repository": ..., "upgrade_enabled": ...} from the 4.x manager's <agent-upgrade> sections (comments ignored)."""
    try:
        text = re.sub(r"<!--.*?-->", "", open(os.path.join(v4, "ossec.conf"), errors="replace").read(), flags=re.S)
    except OSError:
        return {}
    out = {}
    for b in re.findall(r"<agent-upgrade>(.*?)</agent-upgrade>", text, re.S):
        m = re.search(r"<wpk_repository>\s*([^<]*?)\s*</wpk_repository>", b)
        if m and m.group(1) and not re.match(r"^(https?://)?packages\.wazuh\.com/", m.group(1)):
            out["wpk_repository"] = m.group(1)   # Wazuh's own 4.x repository is not carried: 5.0 picks its own
        m = re.search(r"<enabled>\s*(yes|no)\s*</enabled>", b)
        if m:
            out["upgrade_enabled"] = m.group(1)
    return out


def carry_agent_upgrade(v4, out):
    """5.0 moved the manager's upgrade settings to <task-manager> and refuses a 4.x-style <agent-upgrade> section (the
    manager does not start): the candidate never holds one, and the 4.x repository and on/off setting are carried."""
    conf = os.path.join(out, "wazuh-manager.conf")
    if not os.path.exists(conf):
        return
    text = open(conf).read()
    if re.search(r"<agent-upgrade>", re.sub(r"<!--.*?-->", "", text, flags=re.S)):
        raise SystemExit("the converted wazuh-manager.conf holds an <agent-upgrade> section, which 5.0 refuses: not staging")
    vals = agent_upgrade_4x(v4)
    if not vals:
        return
    sys.path.insert(0, HERE)
    import mig_helper
    open(conf, "w").write(mig_helper.task_manager_set(text, vals))
    print("settings: the 4.x <agent-upgrade> carried to <task-manager>: %s" % ", ".join("%s %s" % kv for kv in sorted(vals.items())))


# <global><agents_disconnection_time>: Wazuh 5.0.0 writes an agent's keep-alive at most once a minute
# (remoted.control_keepalive_throttle, 60 s) and a Wazuh 5.0.0 agent notifies every 10 s, so an agent that answers can
# look silent for up to 70 s; remoted warns when the throttle is half of the window or more. A 4.x window shorter than
# DISCONNECTION_MIN (the wazuh-ansible 4.x role writes 20s) marks live agents disconnected most of the time: it is set to
# the Wazuh 5.0.0 default instead.
DISCONNECTION_MIN = 180
DISCONNECTION_DEFAULT = "15m"


def duration_seconds(v):
    m = re.fullmatch(r"\s*(\d+)\s*([smhdw]?)\s*", v or "")
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)] if m else None


def raise_disconnection_time(out):
    """The converted <global><agents_disconnection_time>, when shorter than DISCONNECTION_MIN, set to the Wazuh 5.0.0
    default; the settings report's row says so. Returns the value replaced, or None."""
    conf, md = os.path.join(out, "wazuh-manager.conf"), os.path.join(out, "report.md")
    if not os.path.exists(conf):
        return None
    text = open(conf).read()
    m = re.search(r"(<global>(?:(?!</global>).)*?<agents_disconnection_time>)\s*([^<]*?)\s*(</agents_disconnection_time>)", text, re.S)
    secs = duration_seconds(m.group(2)) if m else None
    if secs is None or secs >= DISCONNECTION_MIN:
        return None
    open(conf, "w").write(text[:m.start()] + m.group(1) + DISCONNECTION_DEFAULT + m.group(3) + text[m.end():])
    if os.path.exists(md):
        t = open(md).read()
        # only the row of the value carried (a value an earlier <ossec_config> block set is a row of its own)
        t = re.sub(r"(?m)^(\| [^|]*/global(?:\[\d+\])?/agents_disconnection_time(?:\[\d+\])? \| )carried_[a-z_]+( \| [^|]* \| )[^\n]*\|$",
                   lambda r: r.group(1) + "raised_to_default" + r.group(2) + "Raised from %s to %s, the Wazuh 5.0.0 default. |" % (m.group(2), DISCONNECTION_DEFAULT), t)
        open(md, "w").write(t)
    DECIDED.append("agents_disconnection_time %s is set to %s, the Wazuh 5.0.0 default: Wazuh 5.0.0 agents keep alive about once "
                   "a minute, so a time under %d minutes shows connected agents as disconnected" % (m.group(2), DISCONNECTION_DEFAULT, DISCONNECTION_MIN // 60))
    print("settings: agents_disconnection_time %s raised to %s (under %d s, Wazuh 5.0.0 agents would show as disconnected)" % (
        m.group(2), DISCONNECTION_DEFAULT, DISCONNECTION_MIN))
    return m.group(2)


# Enrollment stays as strict as Wazuh 5.0.0 installed it: a 4.x <auth> setting that opens enrollment (a 4.x install
# enrolls without a password by default, <use_password>no</use_password>) is not carried, so no agent enrolls without a
# password, during the import (before the agents are written, when it could take an ID the import needs) or after it.
# The other <auth> settings are carried as before; a carried 4.x enrollment password (authd.pass) is put in place after
# the agents by the identity stage. Each entry: the option, the value that opens enrollment.
ENROLLMENT_OPENS = (("use_password", "no"), ("disabled", "no"))
AUTH_KEPT = "auth-kept-5x.json"
AUTH_RE = re.compile(r"<auth>.*?</auth>", re.S)


def auth_block(text):
    """(start, end) of the first <auth> section of a manager configuration outside comments, or None."""
    bare = re.sub(r"<!--.*?-->", lambda m: " " * len(m.group(0)), text, flags=re.S)
    m = AUTH_RE.search(bare)
    return (m.start(), m.end()) if m else None


def auth_value(text, opt):
    span = auth_block(text)
    if not span:
        return None
    m = re.search(r"<%s>\s*([^<]*?)\s*</%s>" % (opt, opt), text[span[0]:span[1]])
    return m.group(1) if m else None


def keep_5x_enrollment(out, base):
    """A converted <auth> option that opens enrollment (ENROLLMENT_OPENS) gets back the value Wazuh 5.0.0 installed; the
    settings report's row says "kept the Wazuh 5.0.0 rule", and AUTH_KEPT records it for the To-do list. Returns
    {option: [4.x value, Wazuh 5.0.0 value]}."""
    conf, inst = os.path.join(out, "wazuh-manager.conf"), os.path.join(base or "", "wazuh-manager.conf")
    if not (os.path.exists(conf) and os.path.exists(inst)):
        return {}
    text, installed = open(conf).read(), open(inst).read()
    kept = {}
    for opt, opens in ENROLLMENT_OPENS:
        mine, theirs = auth_value(text, opt), auth_value(installed, opt)
        if mine is None or mine.lower() != opens or (theirs or "").lower() == opens:
            continue
        s, e = auth_block(text)
        blk = text[s:e]
        blk = re.sub(r"(<%s>)\s*[^<]*?\s*(</%s>)" % (opt, opt), lambda m: m.group(1) + theirs + m.group(2), blk, count=1) if theirs \
            else re.sub(r"[ \t]*<%s>\s*[^<]*?\s*</%s>[ \t]*\n?" % (opt, opt), "", blk, count=1)
        text = text[:s] + blk + text[e:]
        kept[opt] = [mine, theirs or "its default"]
    if not kept:
        return {}
    open(conf, "w").write(text)
    with open(os.path.join(out, AUTH_KEPT), "w") as f:
        json.dump(kept, f)
    md = os.path.join(out, "report.md")
    if os.path.exists(md):
        t = open(md).read()
        for opt in kept:
            t = re.sub(r"(?m)^(\| [^|]*/auth(?:\[\d+\])?/%s(?:\[\d+\])? \| )[a-z_]+( \| [^|]* \| )[^\n]*\|$" % re.escape(opt),
                       lambda r: r.group(1) + "kept_wazuh_rule" + r.group(2) + "Kept the Wazuh 5.0.0 value %s. |" % kept[opt][1], t)
        open(md, "w").write(t)
    print("settings: enrollment keeps the Wazuh 5.0.0 rule (%s): no agent enrolls without a password" % ", ".join(
        "%s %s, not the 4.x %s" % (o, v[1], v[0]) for o, v in sorted(kept.items())))
    return kept


def cmd_convert(a):
    d = read_decisions(a.decisions)
    if os.path.exists(a.out):
        shutil.rmtree(a.out)
    rc, out, open_ = two_pass(manager_args(a.v4, a.stock, a.base), d, "settings", os.path.dirname(os.path.abspath(a.out)), "convert")
    stock_note(a.stock, out)
    write_decisions(a.decisions, d)
    print_refused(a.decisions)
    if not open_:
        raise_disconnection_time(out)
        keep_5x_enrollment(out, a.base)
    for line in dict.fromkeys(DECIDED):      # one line per decision, even when two passes took it
        print("decided by the tool: %s." % line)
    if open_:
        print("DECISIONS NEEDED: %d settings question(s) open in %s; not staging" % (len(open_), shown(a.decisions)))
        return 3
    carry_agent_upgrade(a.v4, out)
    os.rename(out, a.out)
    print("candidate files in %s: %s" % (a.out, ", ".join(sorted(os.listdir(a.out)))))
    return 0


def cmd_cluster_base(a):
    """E5 fold: a cluster node's pre-copy plan was made against the shipped
    all-in-one base, so every node got questions the installed base never asks: "$topology/mismatch" (cluster against a
    single node), "cluster/node_name" and, on a worker, "node_type" ("This 4.x file is for another node"). The base for a
    cluster node is the shipped one with its <cluster> section as the 5.0 install writes it on that node: the node's
    inventory name (install5.sh -wm <name>), its role, every node bound (0.0.0.0) and the master's address as the only
    entry of <nodes>. The installed base is still read at the import, and plans again (rp_settings_plan)."""
    if os.path.exists(a.out):
        shutil.rmtree(a.out)
    shutil.copytree(a.base_from, a.out)
    p = os.path.join(a.out, "wazuh-manager.conf")
    t = open(p).read()
    m = re.search(r"<cluster>.*?</cluster>", t, re.S)
    if not m:
        raise SystemExit("cluster-base: no <cluster> section in %s" % p)
    c = m.group(0)
    for tag, val in (("node_name", a.node_name), ("node_type", a.node_type), ("bind_addr", "0.0.0.0")):
        c, n = re.subn(r"<%s>[^<]*</%s>" % (tag, tag), "<%s>%s</%s>" % (tag, val, tag), c)
        if n != 1:
            raise SystemExit("cluster-base: <%s> not found once in the shipped <cluster> section" % tag)
    c, n = re.subn(r"<nodes>.*?</nodes>", "<nodes>\n        <node>%s</node>\n    </nodes>" % a.master, c, flags=re.S)
    if n != 1:
        raise SystemExit("cluster-base: <nodes> not found once in the shipped <cluster> section")
    c = re.sub(r"<disabled>[^<]*</disabled>", "<disabled>no</disabled>", c)
    with open(p, "w") as f:
        f.write(t[:m.start()] + c + t[m.end():])
    with open(os.path.join(a.out, "SOURCE"), "w") as f:
        f.write("the shipped base %s with <cluster> as the 5.0 install writes it on %s (%s, master %s)\n" % (
            os.path.basename(a.base_from), a.node_name, a.node_type, a.master))
    print("settings: the pre-copy plan uses a cluster base: %s (%s), master %s" % (a.node_name, a.node_type, a.master))
    return 0


# --------------------------------------------------------------------------------------------- stage and restore
def _stat(p):
    st = os.stat(p)
    return {"uid": st.st_uid, "gid": st.st_gid, "mode": st.st_mode & 0o7777}


def save_once(targets, saved):
    """live.sh save-installed: the installed files are saved once, before anything is staged; a rerun keeps the first copy."""
    os.makedirs(saved, mode=0o700, exist_ok=True)
    meta_p = os.path.join(saved, "saved.json")
    if os.path.exists(meta_p):
        return False
    # E3 fold (E3-rpm item 17 sweep): saved.json is what a rerun trusts ("already saved, kept the first copy") and what a
    # failed check restores from, so every copy is on disk before it exists: on XFS (RHEL) a rename can reach the disk
    # before the data it names, and a restore from a 0-byte copy would stop the manager
    meta = {}
    for name, dst in targets.items():
        if os.path.exists(dst):
            shutil.copy2(dst, os.path.join(saved, name))
            _fsync_path(os.path.join(saved, name))
            meta[name] = dict(_stat(dst), path=dst)
        else:
            meta[name] = {"path": dst, "absent": True}
    with open(meta_p + ".tmp", "w") as f:
        json.dump(meta, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(meta_p + ".tmp", meta_p)
    _fsync_path(saved)
    return True


def _fsync_path(p):
    try:
        fd = os.open(p, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def excl_tmp(path, suffix=".tmp", mode=0o666):
    """A new temporary file beside path whose name nobody can guess (path.<random><suffix>), created by this call
    alone: O_EXCL, and a symbolic link placed there is never followed (O_NOFOLLOW). The mode is what open() gives a new
    file. Returns (fd open for writing, its path)."""
    for _ in range(100):
        tmp = "%s.%s%s" % (path, os.urandom(8).hex(), suffix)
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
            if mode != 0o666:
                os.fchmod(fd, mode)      # on the open descriptor, whatever the umask
            return fd, tmp
        except FileExistsError:
            continue
    raise FileExistsError("no free temporary name beside %s" % path)


def _place(src, dst, st):
    fd, tmp = excl_tmp(dst, ".migtmp")     # never a fixed name: a link placed there is not followed
    try:
        with os.fdopen(fd, "wb") as h, open(src, "rb") as f:
            shutil.copyfileobj(f, h)
        try:
            os.chown(tmp, st["uid"], st["gid"])
        except PermissionError:
            pass                        # tests run unprivileged; on the manager this runs as root
        os.chmod(tmp, st["mode"])
        os.replace(tmp, dst)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def stage(candidate, targets, saved):
    """live.sh stage: each candidate file replaces the installed one, keeping the installed owner and mode."""
    meta = json.load(open(os.path.join(saved, "saved.json")))
    staged = []
    for name, dst in targets.items():
        src = os.path.join(candidate, name)
        if not os.path.isfile(src):
            continue
        st = meta[name] if not meta[name].get("absent") else {"uid": os.getuid(), "gid": os.getgid(), "mode": 0o640}
        _place(src, dst, st)
        staged.append(dst)
    return staged


def restore(saved, targets):
    """live.sh restore: the saved installed files back, with their owner and mode."""
    meta = json.load(open(os.path.join(saved, "saved.json")))
    done = []
    for name, dst in targets.items():
        m = meta.get(name)
        if not m:
            continue
        if m.get("absent"):
            if os.path.exists(dst):
                os.unlink(dst)
            continue
        _place(os.path.join(saved, name), dst, m)
        done.append(dst)
    return done


def cmd_apply(a):
    targets = json.loads(a.targets)
    first = save_once(targets, a.saved)
    print("installed files %s in %s" % ("saved" if first else "already saved (kept the first copy)", a.saved))
    if a.validate_cmd:
        p = subprocess.run(a.validate_cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        print("validate: exit %d %s" % (p.returncode, p.stdout.decode(errors="replace").strip()[-300:]))
        if p.returncode != 0:
            print("the candidate does not validate: nothing staged")
            return 1
    staged = stage(a.candidate, targets, a.saved)
    print("staged: %s" % ", ".join(staged))
    p = subprocess.run(a.check_cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print("check (%s): exit %d %s" % (a.check_cmd, p.returncode, p.stdout.decode(errors="replace").strip()[-600:]))
    if p.returncode != 0:
        back = restore(a.saved, targets)
        print("CHECK FAILED: the saved installed files are back (%s); the manager was not restarted" % ", ".join(back))
        return 1
    print("check passed: the next restart runs on the converted settings")
    return 0


def cmd_restore(a):
    back = restore(a.saved, json.loads(a.targets))
    print("restored: %s" % ", ".join(back))
    return 0


# ---------------------------------------------------------------------------------------------- the group passes
def major(version):
    """5 for 'Wazuh v5.0.0' or 'v5.0.1', 4 for 'Wazuh v4.14.10', None when the agent never reported a version."""
    import re
    m = re.search(r"(\d+)\.\d+", str(version or ""))
    return int(m.group(1)) if m else None


def cmd_groups(a):
    """Pre-upgrade in phase 6 (while any agent of the group is 4.x), post-upgrade in phase 11 for each group whose agents
    all run 5.0. The agent.conf of a group other than default goes through the API; carried files are installed
    into the group folder; the post-upgrade pass deletes the files it lists."""
    d = read_decisions(a.decisions)
    versions = json.load(open(a.versions_file)) if a.versions_file else json.loads(a.versions) if a.versions else {}
    plan, left, open_all, ncs = [], [], [], {}
    for g in group_dirs(a.groups):
        if a.phase == "post-upgrade":
            # an agent that never connected runs nothing that could refuse the cleaned file, so it does
            # not hold the pass back (before this, default never got it while such an agent was kept); a key it holds
            # later enrolls a 5.0 agent on 1517 or a 4.x one on the legacy port, which then gets the post-upgrade files
            vs = versions.get(g, {})
            nc = sorted(i for i, v in vs.items() if v == "never_connected")
            old = sorted(i for i, v in vs.items() if v != "never_connected" and major(v) != 5)
            if old:
                left.append((g, old))
                continue
            if nc:
                print("group %s: never-connected agent(s) %s do not hold the post-upgrade pass back" % (g, nc))
                ncs[g] = len(nc)
        _, out, open_ = two_pass(cleaner_args(a.groups, g, a.phase), d, "groups-" + a.phase, a.work, "%s-%s" % (a.phase, g), group=g)
        if open_:
            open_all += ["%s:%s" % (g, i) for i in open_]
            continue
        plan.append((g, out))
    write_decisions(a.decisions, d)
    print_refused(a.decisions)
    for line in dict.fromkeys(DECIDED):      # what the tool answered itself, as plan and convert say it
        print("decided by the tool: %s." % line)
    for g, old in left:
        print("group %s: kept as the pre-upgrade pass left it: agents below 5.0: %s (run finish again after their upgrade)" % (g, old))
    if open_all:
        print("DECISIONS NEEDED: %d group question(s) open in %s; no group changed" % (len(open_all), a.decisions))
        return 3
    result = {"applied": [], "left": [g for g, _ in left]}
    post = getattr(a, "post_record", None) if a.phase == "pre-upgrade" else None
    for g, out in plan:
        src = conf_digest(os.path.join(a.groups, g, "agent.conf"))
        e = post_done(post, a.groups, g)
        if e is not None:
            pconf = os.path.join(os.path.dirname(os.path.abspath(post)), e["agent_conf"]) if e.get("agent_conf") else None
            if pconf is None or same_conf(os.path.join(a.shared, g, "agent.conf"), pconf):
                # E18-cluster-deb D1: the agent upgrade set this group for Wazuh 5.0.0 agents, from the same 4.x file
                print("group %s: as the agent upgrade left it for Wazuh 5.0.0 agents: not changed" % g)
                if pconf and not a.dry_run:
                    record_upload(a.work, g, pconf, src, a.phase)
                result["applied"].append({"group": g, "actions": [], "kept": "post-upgrade"})
                continue
        conf = os.path.join(out, "agent.conf")
        carry = os.path.join(out, "carry")
        dele = os.path.join(out, "delete-from-group.txt")
        actions = []
        if g != "default" and os.path.isfile(conf):
            actions.append(("upload", conf))
        if os.path.isdir(carry):
            actions += [("carry", os.path.join(carry, f)) for f in sorted(os.listdir(carry))]
        if os.path.isfile(dele):
            actions += [("delete", n.strip()) for n in open(dele) if n.strip()]
        result["applied"].append({"group": g, "actions": [[k, os.path.basename(v)] for k, v in actions]})
        if a.dry_run:
            continue
        for kind, v in actions:
            if kind == "upload":
                if same_conf(os.path.join(a.shared, g, "agent.conf"), v):
                    # E17 (S4): Wazuh 5.0.0 holds this file already: not sent again (by content); recorded as the expected one
                    print("group %s: agent.conf already as cleaned: not sent again" % g)
                    record_upload(a.work, g, v, src, a.phase)
                    continue
                code, resp = upload_group_conf(g, open(v, "rb").read())
                if code != 200 or (isinstance(resp, dict) and resp.get("error") not in (0, None)):
                    raise SystemExit("group %s: the API refused the cleaned agent.conf: HTTP %s %s" % (g, code, json.dumps(resp)[:300]))
                record_upload(a.work, g, v, src, a.phase)
            elif kind == "carry":
                dst = os.path.join(a.shared, g, os.path.basename(v))
                st = _stat(os.path.join(a.shared, g)) if os.path.isdir(os.path.join(a.shared, g)) else {"uid": os.getuid(), "gid": os.getgid()}
                _place(v, dst, {"uid": st["uid"], "gid": st["gid"], "mode": 0o660})
            elif kind == "delete":
                p = os.path.join(a.shared, g, os.path.basename(v))
                if os.path.exists(p):
                    os.unlink(p)
        if a.phase == "post-upgrade" and not a.dry_run and not any(k == "upload" for k, _ in actions):
            record_upload(a.work, g, None, src, a.phase)      # E18: done for this group, with no agent.conf to send
    if a.phase == "post-upgrade" and not a.dry_run:
        record_never_connected(a.work, {g: {"never_connected": ncs[g], "removed": [os.path.basename(v) for k, v in acts if k == "delete"]}
                                        for g, acts in ((x["group"], x["actions"]) for x in result["applied"])
                                        if ncs.get(g) and any(k == "delete" for k, _ in acts)},
                               [x["group"] for x in result["applied"]] + result["left"])
    print(json.dumps(result))
    return 0


NEVER_CONNECTED = "never-connected.json"


def record_never_connected(work, now, seen):
    """The groups whose Wazuh 4.x-only files the post-upgrade pass removed while agents that never connected are in them
    (they do not hold the pass back): WORK/never-connected.json, {group: {"never_connected": count, "removed": [files]}},
    for the agent upgrade's "To do later". A group this run passed or kept is replaced by what this run found."""
    p = os.path.join(work, NEVER_CONNECTED)
    try:
        d = json.load(open(p))
        d = d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        d = {}
    for g in seen:
        d.pop(g, None)
    d.update(now)
    os.makedirs(work, exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w") as f:
        json.dump(d, f, indent=1, sort_keys=True)
    os.replace(tmp, p)


UPLOADED = "uploaded.json"


def _norm_conf(p):
    """An agent.conf as two are compared: without the XML declaration, comments and blank lines, each line stripped (the
    same as identity_stage.py strip_conf); None when it cannot be read."""
    import re as _re
    try:
        t = open(p, errors="replace").read()
    except OSError:
        return None
    t = _re.sub(r"<!--.*?-->", "", _re.sub(r"^\ufeff?\s*<\?xml[^>]*\?>", "", t), flags=_re.S)
    return "\n".join(x.strip() for x in t.splitlines() if x.strip())


def same_conf(have, want):
    """Two agent.conf files say the same (lines stripped, blank lines and comments aside)."""
    a, b = _norm_conf(have), _norm_conf(want)
    return a is not None and a == b


def conf_digest(path):
    """E18-cluster-deb D1: the digest of a 4.x group agent.conf as identity_stage.py takes it (expected_for), so the
    stage knows which 4.x file each pass's output was made from."""
    import hashlib
    return hashlib.sha256((_norm_conf(path) or "").encode()).hexdigest()


def post_done(record, groups, g):
    """E18-cluster-deb D1: the post-upgrade pass's record of group g (its agents all run Wazuh 5.0.0) when it was made from
    the same 4.x file as this one; else None. An unchanged later import leaves such a group as the agent upgrade left it:
    before, the pre-upgrade pass carried the 4.x files back, and the identity stage sent the 4.x agent.conf back and
    restarted the manager (pci-scope: the upgrade had taken out its labels, which Wazuh 5.0.0 agents do not use)."""
    if not record:
        return None
    try:
        e = json.load(open(record)).get(g)
    except (OSError, ValueError, AttributeError):
        return None
    if not isinstance(e, dict) or e.get("phase") != "post-upgrade" or e.get("src") != conf_digest(os.path.join(groups, g, "agent.conf")):
        return None
    return e


def record_upload(work, group, conf, src=None, phase=None):
    """E2 fold (reconciled): what this pass uploaded, by exact group name, in
    <work>/uploaded.json ({group: {"agent_conf": path relative to work, "sha256": ..., "at": ...}}). Both comparisons of
    phase 8 (mig_helper.py compare and identity_stage.py --expected-conf) read it to accept a group the pass cleaned on
    purpose. The runs found the pass's output by globbing pre-upgrade-<group>-*: that also matches the directories of a
    group whose name starts with "<group>-" (acme and acme-audit), and counts default's agent.conf, which is never uploaded."""
    import hashlib
    import time
    p = os.path.join(work, UPLOADED)
    try:
        d = json.load(open(p))
    except (OSError, ValueError):
        d = {}
    e = {"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if conf:
        e.update({"agent_conf": os.path.relpath(conf, work), "sha256": hashlib.sha256(open(conf, "rb").read()).hexdigest()})
    if src:
        e["src"] = src            # E18: the digest of the 4.x file the pass started from (conf_digest)
    if phase:
        e["phase"] = phase
    d[group] = e
    with open(p + ".tmp", "w") as f:
        json.dump(d, f, indent=1, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(p + ".tmp", p)


def upload_group_conf(group, data):
    sys.path.insert(0, HERE)
    import mig_helper as mh
    api = mh.Api(mh.api_password5())
    return api.call("PUT", "/groups/%s/configuration" % group, body=data, headers={"Content-Type": "application/xml"})


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    for x in ("--v4", "--stock", "--decisions", "--work"):
        p.add_argument(x, required=True)
    p.add_argument("--base")
    p.add_argument("--groups")
    p = sub.add_parser("convert")
    for x in ("--v4", "--stock", "--base", "--decisions", "--out"):
        p.add_argument(x, required=True)
    p = sub.add_parser("apply")
    for x in ("--candidate", "--saved", "--targets", "--check-cmd"):
        p.add_argument(x, required=True)
    p.add_argument("--validate-cmd")
    p = sub.add_parser("restore")
    for x in ("--saved", "--targets"):
        p.add_argument(x, required=True)
    p = sub.add_parser("groups")
    p.add_argument("--phase", choices=("pre-upgrade", "post-upgrade"), required=True)
    for x in ("--groups", "--decisions", "--work", "--shared"):
        p.add_argument(x, required=True)
    p.add_argument("--versions", help='JSON {group: {agent id: version}} (post-upgrade)')
    p.add_argument("--versions-file", help="a file holding that JSON (a large fleet's does not fit in one argument)")
    p.add_argument("--post-record", help="E18: the post-upgrade pass's uploaded.json (pre-upgrade): a group it set from the "
                   "same 4.x file is left as it is")
    p.add_argument("--dry-run", action="store_true")
    p = sub.add_parser("cluster-base")
    for x in ("--base-from", "--out", "--node-name", "--master"):
        p.add_argument(x, required=True)
    p.add_argument("--node-type", choices=("master", "worker"), required=True)
    a = ap.parse_args(argv)
    for k in ("v4", "stock", "base", "decisions", "work", "out", "groups", "candidate", "saved", "shared", "base_from"):   # the converter runs in its own directory
        if getattr(a, k, None):
            setattr(a, k, os.path.abspath(getattr(a, k)))
    return {"plan": cmd_plan, "convert": cmd_convert, "apply": cmd_apply, "restore": cmd_restore, "groups": cmd_groups, "cluster-base": cmd_cluster_base}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
