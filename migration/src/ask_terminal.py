#!/usr/bin/env python3
"""ask_terminal.py - the one command's questions asked at the terminal, in plain words. Python 3.8+, standard library.

The migration keeps every question in its decisions file (JSON), as before: this module reads the open ones, asks each
at the prompt one at a time (what the setting is, what it does, what Wazuh 5.0.4 needs, the choices and the recommended one,
taken with Enter), and writes the answers into the same entries a person would edit by hand. Nothing is written until
the last question is answered: Ctrl-C (or the end of input) leaves every file as it was.

    run(command, files) -> 0 answers written, the run goes on; 1 nothing open; 3 the person stopped here on purpose
                           (the answers given so far are written); 76 the person chose to go back to 4.x; 130 stopped
                           with Ctrl-C, nothing written.
    run(command, files, auto=True) -> J-A, the default run: the recommended answers that need nothing typed are taken
                           (the run's log and WM_AUTO_LOG say which), only the rest is asked; 4 some are left open and
                           there is no terminal; 5 a recommended "stop here" was taken (one plain line said).

A reason is never asked. A question with one possible answer never reaches this module: the stage that writes it
answers it and says so (settings_stage.py tool_decides).
"""
import json
import os
import re
import socket
import sys
import time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oneline import vis  # noqa: E402  one visible line per message (oneline.py)

HERE = os.path.dirname(os.path.abspath(__file__))


def _next_flow():
    """next_flow.py, beside this file (the decisions file helpers)."""
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import next_flow
    return next_flow
INTEGRATION = ("Wazuh 5.0.4 groups events by the source they come from (for example \"system-auth\" for login events)")
STOP, BACK = "stop", "back"


class Q:
    """One question: a title, facts (label, text), choices, the recommended choice (1-based) or None."""

    def __init__(self, title, facts, choices, default=None, where="", when=None):
        self.title, self.facts, self.choices, self.default, self.where = title, facts, choices, default, where
        self.when = when      # asked only while this holds (a field of a rule an earlier answer left out is not)
        self.entry = None     # the decisions entry it answers (settings and the flow's own questions; B10: marked when the tool answers)


def choice(label, apply, ask=None, confirm=None, result=None):
    """apply(value) writes the answer; ask = [(prompt, default, check)] values to read first (check(text) -> (ok, value
    or why)); confirm = a word the person must type (never taken from Enter); result = STOP or BACK."""
    return {"label": label, "apply": apply, "ask": ask or [], "confirm": confirm, "result": result}


# ------------------------------------------------------------------------------------------------ checks
def check_int(lo, hi):
    def f(s):
        if re.match(r"^-?[0-9]+$", s.strip()) and lo <= int(s) <= hi:
            return True, int(s)
        return False, "a whole number from %d to %d" % (lo, hi)
    return f


def check_text(s):
    return (True, s.strip()) if s.strip() else (False, "an answer is needed")


def check_file(kind, what="file", copied=False):
    """copied: the run makes its own private copy of a file another user could change (an input), so it is taken."""
    def f(s):
        p = os.path.expanduser(s.strip())
        if (kind == "dir" and os.path.isdir(os.path.join(p, "rmig"))) or (kind == "file" and os.path.isfile(p)):
            next_flow = _next_flow()
            w = None if copied else next_flow.unsafe(p)
            if w:
                return False, "another user can change this %s; give one that only root can change (for example in /root)" % what
            return True, os.path.abspath(p)
        if not s.strip():
            return False, "type a path"
        if kind == "dir":
            return False, "that folder does not exist or has no rmig/ folder inside: %s" % s.strip()
        return False, "that %s does not exist: %s" % (what, s.strip())
    return f


def check_user(s):
    s = s.strip()
    return (True, s) if re.match(r"^[a-z_][a-z0-9_-]*$", s) else (False, "a login name (lower-case letters, digits, _ and -)")


def check_key(s):
    """B2: the private key of the SSH access, refused at once when it is no private key (a public key, another file)."""
    ok, v = check_file("file", "key file")(s)
    if not ok:
        return ok, v
    try:
        head = open(v, "rb").read(4096)
    except OSError as e:
        return False, "it cannot be read (%s)" % e.strerror
    if head.startswith(b"ssh-") or head.startswith(b"ecdsa-") or v.endswith(".pub"):
        return False, "this is a public key: give the private key (the same name without .pub)"
    if b"PRIVATE KEY" not in head:
        return False, "this file is not an SSH private key"
    return True, v


def check_port(s):
    return check_int(1, 65535)(s)


def check_field(s):
    s = s.strip()
    return (True, s) if re.match(r"^[a-z0-9_@]+(\.[a-z0-9_@]+)+$", s) else (False, "a Wazuh 5.0.4 field name such as rule.name")


def check_selection(s):
    try:
        v = json.loads(s)
    except ValueError:
        return False, 'fields and values as JSON, for example {"process.name": "sshd", "event.outcome": "failure"}'
    if isinstance(v, dict) and v:
        return True, v
    return False, "at least one field and its value"


# ------------------------------------------------------------------------------------------------ the questions
def plain_option(q, ident):
    opt = (q.get("option") or ident.split(":", 1)[-1]) if isinstance(q, dict) else ident
    opt = re.sub(r"^/line\[[0-9]+\]/", "", opt)
    return re.sub(r"\[[0-9]+\]", "", opt.replace("/ossec_config/", "", 1)).strip("/")


def on_5(asks, q):
    """What Wazuh 5.0.4 needs, from the converter's text, without its instructions to the reader."""
    out = []
    # E15: the Wazuh 5.0.4 name of a renamed setting is not said here (a name like wazuh_modules.manager_task_log_day_wait means
    # nothing to the person); the converter's report and the run's log keep it
    m = re.search(r"from (-?[0-9]+) to (-?[0-9]+)", q.get("allowed") or "")
    if m:
        out.append("it must be between %s and %s" % m.groups())
    if "would stop" in (asks or ""):
        out.append("%s would stop the manager from starting" % (q.get("value_4x") if q.get("value_4x") is not None else "the 4.x value"))
    if not out:
        keep = [s for s in re.split(r"(?<=\.)\s+", asks or "") if s and not re.search(r"\b(Answer|Replace|omit|Select|reconcile)\b", s)]
        out.append(" ".join(keep) or "Wazuh 5.0.4 cannot use it as it is")
    return "; ".join(out)


# what an option does, in plain words, where the 4.x package's own comment reads wrong out of its file; checked against
# the Wazuh 5.0.4 source (task_manager.h: day_wait, "Seconds past local midnight for the daily slot"; read as std::chrono::seconds)
PLAIN = {
    "monitord.day_wait": ("how many seconds after midnight the manager waits before it closes the day's log files "
                          "(it packs them away and starts new ones)", "seconds"),
}
UNIT = re.compile(r"^(?:Amount|Number) of (seconds|minutes|hours|days)\b|\bin (seconds|minutes|hours|days)\b", re.I)


def unit_of(name, what):
    """The unit of an option's value (seconds, days...), from PLAIN or the 4.x comment; "" when it says none."""
    if name in PLAIN:
        return PLAIN[name][1]
    m = UNIT.search(what or "")
    return (m.group(1) or m.group(2)).lower() if m else ""


def settings_q(e, ident, group, where):
    q = e.get("question") if isinstance(e.get("question"), dict) else {}
    ans = q.get("answers") or {"keep": 1, "replace": 1, "omit": 1}
    # an answer the converter refused for this entry is not offered again (a value to replace is checked each time): taken
    # again as the recommended one, the same question came back round after round
    refused = ((e.get("refused") or {}).get("answer") or {}).get("action") if isinstance(e.get("refused"), dict) else None
    if refused in ("keep", "omit") and refused in ans and len(ans) > 1:
        ans = {k: v for k, v in ans.items() if k != refused}
    name = plain_option(q, ident)
    src = q.get("path_4x") or q.get("file") or (ident.split(":", 1)[0] if ":" in ident else "")
    unit = unit_of(name, q.get("what"))
    u = (" " + unit) if unit else ""
    # E14-old H: what it does first, in words; its name and file (no folder) after, for who wants to look it up
    facts = []
    if name in PLAIN:
        facts.append(("What it does", PLAIN[name][0]))
    elif q.get("what"):
        facts.append(("What it does", re.sub(r"^[A-Z][a-z]+ [a-z_]+\.\s*", "", q["what"]) or q["what"]))
    facts.append(("Setting", "%s%s, in %s" % (name, " = %s%s" % (q["value_4x"], u) if q.get("value_4x") is not None else "",
                                            ("the agent.conf of group %s" % group) if group else "4.x's " + os.path.basename(src or "") if src else "4.x")))
    facts.append(("On Wazuh 5.0.4", re.sub(r"(it must be between -?[0-9]+ and -?[0-9]+)", r"\1" + u, on_5(q.get("asks"), q))))

    def put(action, value=None):
        def f(*_):
            e["action"] = action
            if value is not None:
                e["value"] = value
        return f

    def put_value(v):
        e["action"], e["value"] = "replace", v
    rng = re.search(r"from (-?[0-9]+) to (-?[0-9]+)", q.get("allowed") or "")
    chk = check_int(int(rng.group(1)), int(rng.group(2))) if rng else check_text
    choices, default = [], None
    if q.get("recommended") is not None and "replace" in ans:
        choices.append(choice("set it to %s%s (recommended%s)" % (q["recommended"], u, ": " + q["recommended_why"] if q.get("recommended_why") else ""), put("replace", q["recommended"])))
        default = 1
    if "replace" in ans:
        choices.append(choice("set another value", lambda vals: put_value(vals[0]), ask=[(("New value, in %s: " % unit) if unit else "New value: ", None, chk)]))
    if "omit" in ans:
        choices.append(choice("leave it out (%s)" % ("the group's agent.conf goes without it" if group else "Wazuh 5.0.4 uses its default"), put("omit")))
        if default is None and ("would stop" in (q.get("asks") or "") or "keep" not in ans or not rng):
            default = len(choices)
    if "keep" in ans and "would stop" not in (q.get("asks") or ""):
        choices.append(choice("keep the 4.x value", put("keep")))
    title = "an agent group setting Wazuh 5.0.4 cannot use as it is" if group else "a manager setting Wazuh 5.0.4 cannot use as it is"
    if refused in ("keep", "omit") and list(ans) == [refused]:
        default = None          # its one answer was refused: the person decides (never taken by the tool again)
    q_ = Q(title, facts, choices, default, where)
    q_.entry, q_.name = e, name
    return q_


def input_q(e, where):
    next_flow = _next_flow()
    name = e.get("id")
    kind, what, _ = next_flow.INPUTS.get(name, ("file", name, []))
    facts = [("Needed", what), ("Looked in", re.sub(r"^Where is .*?\? ", "", e.get("question", "")))]

    def put(vals):
        e["path"] = vals[0]
    return Q("where is a file the migration needs", facts,
             [choice("give its path", put, ask=[("Path: ", None, check_file(kind, copied=True))])], 1, where)


def ssh_q(e, where):
    nodes = re.search(r"Nodes: (.*?)\. The user", e.get("question", ""))
    facts = [("Nodes", nodes.group(1) if nodes else "every node of the cluster"),
             ("Needed", "an SSH user (root, or one with sudo without a password) and its private key on this host")]
    if isinstance(e.get("refused"), dict):
        facts.append(("Last answer", "did not work: %s" % e["refused"].get("why")))
    keys = [e.get("key")] if e.get("key") else []
    keys += [os.path.expanduser("~/.ssh/" + k) for k in ("wazuh-migration", "id_ed25519", "id_rsa", "id_ecdsa")]
    key0 = next((k for k in keys if k and os.path.isfile(k)), None)

    def put(vals):
        e["user"], e["key"], e["port"] = vals[0], vals[1], vals[2]
    return Q("how this host reaches the other nodes over SSH", facts,
             [choice("give the user and the key", put, ask=[
                 ("SSH user", (e.get("refused") or {}).get("answer", {}).get("user") or e.get("user") or "root", check_user),
                 ("Private key", key0, check_key),
                 ("Port", str(e.get("port") or 22), check_port)])], 1, where)


def check_location(s):
    s = s.strip()
    if re.match(r"^https?://[^\s/]+(/\S*)?$", s):
        return True, s if s.endswith("/") else s + "/"
    p = os.path.expanduser(s)
    if p and os.path.isfile(p):
        return True, os.path.abspath(p)
    return False, "a web address (https://...) or the path of an artifact_urls.yaml file on this machine"


def packages_q(e, where):
    """E14-new I: where the Wazuh 5.0.4 agent upgrade packages are, for a Wazuh 5.0.4 that is no published release."""
    def put(vals):
        e["location"] = vals[0]
    return Q("where the Wazuh 5.0.4 agent packages are", [
        ("Why", "they could not be downloaded from packages.wazuh.com: this Wazuh 5.0.4 is not a published release"),
        ("Needed", "their web address, or the artifact_urls.yaml Wazuh 5.0.4 was installed with")],
        [choice("give their place", put, ask=[("Web address or file", None, check_location)])], 1, where)


def check_dashboard(s):
    u = _next_flow().dashboard5_url(s)
    return (True, u) if u else (False, "its address, for example https://192.0.2.31 or dashboard.example.com")


def dashboard5_q(e, where):
    """The Wazuh 5.0.4 dashboard's address, when the tool cannot find it (a dashboard on its own host, no installation
    files to name it); at the export, the Wazuh 4.x dashboard's (entry dashboard4: a cluster whose installation files do
    not name it), asked before Wazuh 4.x is stopped."""
    four = e.get("id") == "dashboard4"
    if four:
        facts = [("Why", "the export reads your dashboards from it, and the tool did not find it (no config.yml of the "
                         "installation assistant names it); Wazuh 4.x still runs, nothing is stopped before you answer"),
                 ("Needed", "its address, as you open it in your browser")]
    else:
        facts = [("Why", "your dashboards are loaded through it, and the tool did not find it (no installation files name it, "
                         "and no node of this cluster answers as a dashboard)"),
                 ("Needed", "its address, as you open it in your browser")]
    if isinstance(e.get("refused"), dict):
        facts.append(("Last answer", "%s did not answer as a Wazuh dashboard" % (e["refused"].get("answer") or {}).get("address")))

    def put(vals):
        e["address"] = vals[0]

    def later(*_):
        e["address"] = "skip" if four else "later"
    if four:
        return Q("where the Wazuh 4.x dashboard is", facts,
                 [choice("give its address", put, ask=[("Address", None, check_dashboard)]),
                  choice("export without your dashboards", later)], 1, where)
    return Q("where the Wazuh 5.0.4 dashboard is", facts,
             [choice("give its address", put, ask=[("Address", None, check_dashboard)]),
              choice("load the dashboards later: run the same import again with --only dashboards", later)], 1, where)


def stock_q(rs, key, e, h, where):
    rules = ", ".join(u.replace("rule:", "") for u in (e.get("used_by") or [])) or "a custom rule"
    kind, _, name = key.partition(":")
    on4 = []    # E14 (words): what the 4.x rule is about, in the words of its own groups, not decoder and group lists
    if h.get("description_4x"):        # E17-aio-same S8: the 4.x rule's own description ("sshd, syslog" before)
        on4.append('"%s"' % h["description_4x"].rstrip("."))
    elif h.get("groups_4x"):
        on4.append("events of %s" % ", ".join(g.replace("_", " ") for g in h["groups_4x"][:4]
                                               if g.lower() not in ("syslog", "sshd", "pam", "ossec", "local")) or "its kind")
    what = "rule" if kind == "rule" else "event format (decoder)"
    prop = h.get("proposal")
    mine = h.get("used_by_descriptions") or {}
    does = ('"%s"' % list(mine.values())[0].rstrip(".")) if len(mine) == 1 else \
        "; ".join('%s: "%s"' % (r, d.rstrip(".")) for r, d in sorted(mine.items()))
    # E16-aio-same A8: plain words for someone who does not know Wazuh's inside (no "Wazuh ships", "decisions file").
    # E17-aio-same S8: what the person's own rule does, in its own description
    facts = [("Your rule", "%s%s adds to the Wazuh 4.x %s %s%s" % (rules, " (%s)" % does if does else "", what, name,
                                                                 " (%s)" % "; ".join(on4) if on4 else "")),
             ("On Wazuh 5.0.4", (INTEGRATION + ". The tool needs to know which source%s stand for this 4.x %s"
                         % ("" if kind == "decoder" else " and which of its events", what)) if prop else
              "Wazuh 5.0.4 sorts events in another way, and the tool cannot tell which of them match the 4.x %s %s" % (what, name))]
    cands = h.get("candidates") or []
    if prop:
        facts.append(("Proposal", "%s: %s" % (prop["integration"], prop.get("why", ""))))

    def use(integ, sel):
        def f(*_):
            e["integration"] = integ
            if kind != "decoder":
                e["selection"] = sel
            e.pop("leave_out", None)
            e.pop("decided_by", None)      # the person's answer (the tool marks its own after it, B11 F1)
        return f

    def leave(*_):
        e["leave_out"] = True
        e["integration"], e["selection"] = None, None
        e.pop("decided_by", None)

    out = []
    if prop:
        out.append(choice("use the integration %s, all of its events (recommended)" % prop["integration"], use(prop["integration"], prop["selection"])))
    out.append(choice("leave rule %s out for now: it is listed at the end, to set up again on Wazuh 5.0.4%s" % (rules, "" if prop else " (recommended)"), leave))
    # naming a Wazuh 5.0.4 integration and its fields needs Wazuh 5.0.4 knowledge a 4.x user does not have: not typed at the prompt; who
    # knows Wazuh 5.0.4 stops here and writes them in the answers file (its entry says how), then runs the same command again
    out.append(choice("stop here, so someone who knows Wazuh 5.0.4 can say which events match, then run the same command again",
                      lambda *_: None, result=STOP))
    q = Q("one of your rules depends on a Wazuh 4.x %s that Wazuh 5.0.4 does not have" % ("rule" if kind == "rule" else "event format"),
          facts, out, 1, where)
    q.entry = e        # B11 (E23-cluster-rpm F1): a rule the tool left out is marked as the tool's ("decided_by")
    return q


def field_q(e, name, where):
    used = ", ".join(u.replace("rule:", "rule ") for u in (e.get("used_by") or [])) or "a custom rule"
    prop = e.get("proposed") if isinstance(e.get("proposed"), str) else None
    facts = [("Field", "%s, used by %s" % (name, used)),
             ("On Wazuh 5.0.4", "events use a fixed list of field names; this 4.x field is not one of them")]
    if prop:     # the ruleset tool's suggestion, by the end of the field's name: used only when accepted
        facts.append(("Proposed", "%s%s (a guess from the field's name: check that its values fit)" % (
            prop, ", which takes only %s" % e["proposed_note"] if e.get("proposed_note") else "")))

    def drop(*_):
        e["action"], e["wcs"] = "drop", None

    def keep(vals):
        e["action"], e["wcs"] = "map", vals[0]
    ch = [choice("drop it: Wazuh 5.0.4 does not keep its value; a rule that needs it is left for after the migration, with a written "
                 "recipe (recommended)", drop)]
    if prop:
        ch.append(choice("keep its value in the proposed field, %s" % prop, lambda *_: keep([prop])))
    ch.append(choice("keep its value in a Wazuh 5.0.4 field you name", keep, ask=[("Wazuh 5.0.4 field", prop, check_field)]))
    return Q("a 4.x field Wazuh 5.0.4 has no place for", facts, ch, 1, where)


def feed_q(e, rid, where):
    def put(vals):
        e["selector"] = vals[0]
    return Q("a custom rule that needs a check to pick its events",
             [("Custom rule", "%s is tied to its events in a way Wazuh 5.0.4 cannot copy (%s)" % (rid, e.get("kind") or "location")),
              ("On Wazuh 5.0.4", INTEGRATION + "; the rule needs a decoder check that picks its events")],
             [choice("write the check", put, ask=[("Check: ", e.get("default_selector"), check_text)])], 1, where)


def finding_q(e, rid, where):
    def put(a):
        def f(*_):
            e["action"] = a
        return f

    def mitre(vals):
        e["mitre"] = [x.strip() for x in vals[0].split(",") if x.strip()]
    if str(e.get("why") or "").startswith("no tag possible"):
        # RMIG_FINDINGS=mitre: its events cannot carry the rule's tag, so it stays a finding unless the loss is accepted
        return Q("a custom rule with no MITRE technique whose events cannot be marked",
                 [("Custom rule", "%s (%s)" % (rid, e["why"]))],
                 [choice("keep it as a finding, as Wazuh 4.x alerted on its events (recommended)", put("finding")),
                  choice("keep only its events, without a finding and without the rule's tag", put("telemetry")),
                  choice("add MITRE techniques", mitre, ask=[("Techniques, for example T1110,T1078: ", None, check_text)])], 1, where)
    return Q("a custom rule with no MITRE technique that looks like a security finding",
             [("Custom rule", "%s (%s)" % (rid, e.get("why") or "a high level or a security group"))],
             [choice("keep it as a finding (a detection rule without technique) (recommended)", put("finding")),
              choice("make it telemetry: its events are tagged, no finding is raised", put("telemetry")),
              choice("add MITRE techniques", mitre, ask=[("Techniques, for example T1110,T1078: ", None, check_text)])], 1, where)


def review_q(rs, hints, where):
    s = hints.get("review") if isinstance(hints.get("review"), dict) else {}
    left = sum(1 for e in (rs.get("stock") or {}).values() if isinstance(e, dict) and e.get("leave_out"))
    facts = []
    if s:
        # a line whose count is 0 is not printed
        if s.get("migrate"):
            facts.append(("Migrated", "%s custom rule(s): loaded on Wazuh 5.0.4 and checked against your 4.x alerts; the tool activates them when every check passes, else it asks you" % s["migrate"]))
        cov = s.get("covered_rules") or {}
        if s.get("covered", len(cov)):
            facts.append(("Covered by Wazuh 5.0.4", "%s custom rule(s), not migrated: a Wazuh 5.0.4 rule of the same source detects the same "
                          "MITRE technique%s" % (s.get("covered", len(cov)), "".join(
                              "; rule %s by %s" % (r, re.sub(r"\s*\([0-9a-f-]{8,}\)", "", st).replace(" (exact)", ""))
                              for r, st in list(cov.items())[:5]))))
        ev = s.get("telemetry", 0) + s.get("untagged", 0)
        if ev:
            facts.append(("Events, no finding", "%s custom rule(s) below the level Wazuh 4.x alerted from (log_alert_level %s): "
                          "Wazuh 4.x stored their events without an alert, and so does Wazuh 5.0.4, with no finding" % (
                              ev, s.get("log_alert_level", "3"))))
        # #1322: the rules the ruleset tool failed on (RM-X-INTERNAL) are an error of the tool, not a Wazuh 5.0.4 limit
        internal = [str(x) for x in s.get("internal_items") or []]
        later = max(int(s.get("recipe") or 0) - len(internal), 0)
        if later or left or internal:
            facts.append(("For after it", "; ".join(x for x in (
                ("%s rule(s) Wazuh 5.0.4 cannot express (a written recipe each, in %s)" % (later, s.get("recipes"))) if later else "",
                ("the ruleset tool failed on %s, an error of the tool and not a Wazuh 5.0.4 limit: set %s up by hand with the "
                 "written steps in %s, and report the problem to Wazuh with the file %s" % (
                     ", ".join(internal), "it" if len(internal) == 1 else "them", s.get("recipes"),
                     s.get("internal_errors"))) if internal else "",
                ("%d left out by your answers" % left) if left else "") if x)))
        if s.get("not_applicable"):
            items = s.get("not_applicable_items") or []
            facts.append(("Not needed", "; ".join(items) if items else
                          "%s custom item(s) with nothing to migrate: a rule that only groups other rules "
                          "(its rules carry its conditions), a stock list, or content 4.x itself never loads" % s["not_applicable"]))
        facts.append(("Full report", s.get("report")))
    else:
        facts.append(("Report", "the ruleset tool's review, printed in the run's log"))

    def accept(*_):
        rs["review"] = "accepted"

    def accept_all(*_):
        rs["review"] = "accepted"
        for e in (rs.get("covered") or {}).values():
            if isinstance(e, dict):
                e["action"] = "migrate"
    ch = [choice("yes, accept it (recommended)", accept)]
    if (s.get("covered_rules") or rs.get("covered")):
        ch.append(choice("yes, and migrate the rules Wazuh 5.0.4 covers as well", accept_all))
    ch.append(choice("no, stop here to read the full report first", lambda *_: None, result=STOP))
    return Q("the ruleset review: accept it?", facts, ch, 1, where)


def flow_q(sec, e, d, path, where):
    q = _flow_q(sec, e, d, path, where)
    q.entry = e
    return q


def _flow_q(sec, e, d, path, where):
    act = lambda a: (lambda *_: e.__setitem__("action", a))
    if sec == "node-match":     # B2: a Wazuh 5.0.4 worker when the two clusters have different numbers of workers
        w4, m4, rec = e.get("workers4") or [], e.get("master4") or "", e.get("recommended")
        ch = [(w, "the settings of the Wazuh 4.x worker %s" % w) for w in w4] + [(m4, "the settings of the Wazuh 4.x master %s" % m4),
              ("keep", "keep the settings Wazuh 5.0.4 installed on it")]
        default = next((k for k, (v, _) in enumerate(ch, 1) if v == rec), 1)
        return Q("which settings go to the Wazuh 5.0.4 worker %s" % e.get("id"), [
            ("Why", "Wazuh 4.x had %d worker(s) (%s); this Wazuh 5.0.4 has another number, so the tool cannot pair them in order"
             % (len(w4), ", ".join(w4) or "none")),
            ("Proposal", "in order: %s" % (rec if rec != "keep" else "keep its installed settings"))],
            [choice(label + (" (recommended)" if k == default else ""), act(v)) for k, (v, label) in enumerate(ch, 1)], default, where)
    if sec == "ruleset-activate":
        rec = 1 if e.get("recommended", "activate") == "activate" else 2
        facts = [("Now", "your rules are loaded in Wazuh 5.0.4, not active yet, and were checked against your old alerts"),
                 ("Result", plain_verify(e.get("summary") or "")),
                 ("Details", e.get("report") or "the ruleset report")]
        return Q("your rules: activate them now?", facts, [
            choice("activate them: they classify your agents' events from now on%s" % (" (recommended)" if rec == 1 else ""), act("activate")),
            choice("keep them loaded but not active, and activate them later yourself%s" % (" (recommended: some rules did not "
                   "reproduce their old alerts; read the report first)" if rec == 2 else ""), act("test"))], rec, where)
    if sec == "history-roles":
        roles = ", ".join(map(str, (e.get("roles") or [])[:10])) or "see the audit"
        return Q("indexer roles that lose access to the old alerts", [
            ("Roles", roles), ("Why", "they name the finding streams exactly; when the old alerts are switched on they lose every module")], [
            choice("stop here: fix these roles on the Wazuh 5.0.4 indexer, then run the same command again (recommended)", lambda *_: None, result=STOP),
            choice("switch the old alerts on anyway; these roles lose access", act("accept"))], 1, where)
    ch = e.get("choices") or []
    return Q(sec.replace("-", " "), [("Question", e.get("question", ""))],
             [choice(c, act(c)) for c in ch], 1 if ch else None, where)


def plain_verify(summary):
    """rmig's verification line in plain words: how many rules reproduced their 4.x alerts, how many did not, and how
    many had no old alert to check with."""
    nums = dict((k, int(v)) for k, v in re.findall(r"\b(REPRODUCED|NOT_REPRODUCED|NOT_SILENCED|NO_SAMPLE|WITH_OTHERS) (\d+)", summary or ""))
    if not nums:
        return "the check gave no summary"
    # WITH_OTHERS (migrate.sh, from the ruleset tool's verification.json): rules whose old events gave their finding and
    # also another rule's (one the ruleset tool could not leave out): Wazuh 4.x gave one alert per event, so those are
    # not "the same alerts"
    other = min(nums.get("WITH_OTHERS", 0), nums.get("REPRODUCED", 0))
    return "%d rule(s) gave the same alerts as on 4.x, %s%d did not, %d had no old alert to check with" % (
        nums.get("REPRODUCED", 0) - other,
        "%d gave them plus a finding of another of your rules for the same events (a related rule the ruleset tool could not leave out: see the ruleset report), " % other
        if other else "", nums.get("NOT_REPRODUCED", 0) + nums.get("NOT_SILENCED", 0), nums.get("NO_SAMPLE", 0))


def dashboard(path, d):
    """Where the dashboard answers, said as a hint beside "the address you use for it": the address a person opens may
    be another one (a cloud host's public address, a name, a proxy), and nothing here asks a cloud API for it. The
    cluster's dashboard node (inventory beside the decisions file), else this host's address on its route out."""
    try:
        inv = json.load(open(os.path.join(os.path.dirname(os.path.abspath(path)), "inventory.json")))
        n = next(x for x in inv.get("nodes") or [] if x.get("role") == "dashboard")
        return "on the dashboard node it answers on https://%s" % n["address"]
    except (OSError, ValueError, StopIteration, KeyError, TypeError):
        pass
    try:   # this host's main address: the one its route out leaves from (a UDP connect sends nothing)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))
            return "on this host it answers on https://%s" % s.getsockname()[0]
    except OSError:
        return "on this host it answers on https://<this host's address>"


def questions(d, path, where=""):
    """Every open question of one decisions file (and its cluster nodes'), in the order the flow asks them."""
    next_flow = _next_flow()
    out = []
    for sec in ("inputs", "ssh-access", "agent-packages", "dashboard-address"):
        for e in next_flow.flow_entries(d, sec):
            if next_flow.flow_open(e):
                out.append(input_q(e, where) if sec == "inputs" else ssh_q(e, where) if sec == "ssh-access" else
                           dashboard5_q(e, where) if sec == "dashboard-address" else packages_q(e, where))
    for sec in ("settings", "groups-pre-upgrade", "groups-post-upgrade"):
        s = d.get(sec) or {}
        if not isinstance(s, dict):
            continue
        items = [(None, i, e) for i, e in sorted(s.items())] if sec == "settings" else \
            [(g, i, e) for g, ent in sorted(s.items()) if isinstance(ent, dict) for i, e in sorted(ent.items())]
        for g, i, e in items:
            if isinstance(e, dict) and e.get("action") not in next_flow.SETTINGS_ANSWERS:
                out.append(settings_q(e, i, g, where))
    rs = d.get("ruleset")
    if isinstance(rs, dict) and rs:
        hints = d.get("ruleset-hints") if isinstance(d.get("ruleset-hints"), dict) else {}
        skip = next_flow.not_built(rs)
        for key, e in sorted((rs.get("stock") or {}).items()):
            if isinstance(e, dict) and not e.get("leave_out") and (not e.get("integration") or (not key.startswith("decoder:") and not e.get("selection"))):
                out.append(stock_q(rs, key, e, hints.get("stock/" + key) or {}, where))
        for name, e in sorted((rs.get("fields") or {}).items()):
            if isinstance(e, dict) and e.get("action") is None and e.get("required", True) is not False and not next_flow.only_unbuilt(e, skip):
                q = field_q(e, name, where)
                q.when = (lambda e=e: not next_flow.only_unbuilt(e, next_flow.not_built(rs)))
                out.append(q)
        for rid, e in sorted((rs.get("feeds") or {}).items()):
            if isinstance(e, dict) and e.get("selector_needed") and not e.get("selector"):
                out.append(feed_q(e, rid, where))
        for rid, e in sorted((rs.get("findings") or {}).items()):
            if isinstance(e, dict) and e.get("action") is None and not e.get("mitre") and "rule:%s" % rid not in skip:
                q = finding_q(e, rid, where)
                q.when = (lambda rid=rid: "rule:%s" % rid not in next_flow.not_built(rs))
                out.append(q)
        if rs.get("review") != "accepted":
            out.append(review_q(rs, hints, where))
    for sec in ("node-match", "ruleset-activate", "history-roles"):
        for e in next_flow.flow_entries(d, sec):
            if next_flow.flow_open(e):
                out.append(flow_q(sec, e, d, path, where))
    nodes = d.get("nodes") if isinstance(d.get("nodes"), dict) else {}
    for node, nd in sorted(nodes.items()):
        if isinstance(nd, dict):
            out += questions(nd, path, "node %s" % node)
    return out


# ------------------------------------------------------------------------------------------------ the prompt
def say(out, text=""):
    out.write(text + "\n")
    out.flush()


class Logged:
    """The console, with a copy of every line in the run's log (WM_ANSWER_LOG, logs/run-NN.log): the questions as the
    person reads them and, after each prompt, what they typed ("(Enter)" for the recommended answer or the default)."""

    def __init__(self, out, path):
        self.out, self.log = out, None
        try:
            self.log = open(path, "a")
        except OSError:
            pass

    def write(self, text):
        self.out.write(text)
        if self.log:
            self.log.write(text)

    def flush(self):
        self.out.flush()
        if self.log:
            self.log.flush()

    def typed(self, text):
        if self.log:
            self.log.write((text if text.strip() else "(Enter)") + "\n")
            self.log.flush()


def ask_line(inp, out, prompt):
    """One line typed by the person; EOFError at the end of input (a closed terminal, a pipe that ran dry)."""
    out.write(prompt)
    out.flush()
    s = inp()
    if not s:
        if hasattr(out, "typed"):
            out.typed("(the input ended)")
        raise EOFError
    if hasattr(out, "typed"):
        out.typed(s.rstrip("\n"))
    return s.rstrip("\n")


def terminal_line():
    if sys.stdin.isatty():
        return input() + "\n"
    return sys.stdin.readline()


def open_terminal():
    """Where the questions are asked: (read one line, write) or None. Standard input and output when both are the
    terminal; else the controlling terminal itself (/dev/tty), read and written directly, so a run whose output goes to
    a pipe or a file (| tee) still asks, as the passphrase does (export_file.py tty_streams). None when there is no
    terminal at all (cron, a CI job, ssh without -t), or when the run is not the terminal's foreground job (nohup ... &,
    whose read would stop it): the run stops with exit 3 on the questions, as before."""
    if sys.stdin.isatty() and sys.stdout.isatty():
        return terminal_line, sys.stdout
    try:
        r = open("/dev/tty", "r")
    except OSError:
        return None
    try:
        fg = os.tcgetpgrp(r.fileno()) == os.getpgrp()
    except OSError:
        fg = False
    if not fg:
        r.close()
        return None
    return r.readline, open("/dev/tty", "w")


def ask_one(q, i, n, inp, out):
    say(out)
    say(out, "Question %d of %d: %s%s" % (i, n, q.title, " (%s)" % q.where if q.where else ""))
    w = max([len(l) for l, _ in q.facts] + [len("Choices")]) + 1
    for label, text in q.facts:
        say(out, "  %s %s" % ((label + ":").ljust(w), text))
    if len(q.choices) == 1 and q.choices[0]["ask"]:
        c = q.choices[0]
    else:
        for k, c in enumerate(q.choices, 1):
            say(out, "  %s %d) %s" % (("Choices:" if k == 1 else "").ljust(w), k, c["label"]))
        while True:
            s = ask_line(inp, out, "  Your choice%s: " % (" [%d]" % q.default if q.default else "")).strip()
            if not s and q.default:
                k = q.default
            elif s.isdigit() and 1 <= int(s) <= len(q.choices):
                k = int(s)
            else:
                say(out, "  Type a number from 1 to %d%s." % (len(q.choices), " or press Enter for %d" % q.default if q.default else ""))
                continue
            c = q.choices[k - 1]
            if c["confirm"]:
                s = ask_line(inp, out, "  Type %s to %s, anything else to choose again: " % (c["confirm"], c["label"].split(":")[0])).strip()
                if s.lower() != c["confirm"]:
                    continue
            break
    vals = []
    for prompt, default, check in c["ask"]:
        while True:
            p = "  %s%s: " % (prompt.rstrip(": "), " [%s]" % default if default else "")
            s = ask_line(inp, out, p).strip()
            if not s and default:
                s = default
            ok, v = check(s)
            if ok:
                vals.append(v)
                break
            say(out, "  Not taken: %s." % v)
    c["apply"](vals)
    return c["result"]


def decidable(q):
    """J-A (user test, 2026-11-30): the recommended choice the tool takes by itself: one that needs nothing typed. A question
    whose answer only the person can give (a path, the SSH access, a value) is not decidable."""
    if not q.default:
        return None
    c = q.choices[q.default - 1]
    return None if (c["ask"] or c["confirm"]) else c


def auto_line(path, text):
    """One line per answer the tool took, for the report (WM_AUTO_LOG)."""
    if not path:
        return
    try:
        old = os.umask(0o077)
        with open(path, "a") as f:
            f.write(text + "\n")
        os.umask(old)
    except OSError:
        pass


def stop_words(q):
    """The one line a recommended "stop here" says when the tool takes it (J-A): what happened and what to do."""
    roles = next((t for l, t in q.facts if l == "Roles"), "")
    if q.title.startswith("indexer roles"):
        return ("Stopped: your old alerts are loaded but not shown yet: the indexer roles %s would lose access to them. Fix "
                "these roles on the Wazuh 5.0.4 indexer, then run the same command again (or run it with --ask to show them "
                "anyway)." % roles)
    return "Stopped: %s. Run the same command again with --ask to answer it yourself." % q.title


def env_int(name):
    try:
        return max(0, int(os.environ.get(name) or 0))
    except ValueError:
        return 0


def asked_before():
    """How many questions this run asked at the terminal before this round (WM_Q_ASKED_FILE), 0 when none or not kept."""
    p = os.environ.get("WM_Q_ASKED_FILE")
    try:
        return max(0, int(open(p).read().strip() or 0)) if p else 0
    except (OSError, ValueError):
        return 0


def asked_now(n):
    p = os.environ.get("WM_Q_ASKED_FILE")
    if p:
        try:
            with open(p, "w") as f:
                f.write("%d\n" % n)
        except OSError:
            pass


def run(command, files, inp=None, out=None, auto=False, can_ask=True, tty=None):
    """auto (J-A, the default run): every question with a recommended answer that needs nothing typed is answered with it
    (said in the run's log and in WM_AUTO_LOG, never on the screen); the others are asked at the terminal (can_ask), or
    left open (4: no terminal; the caller prints them). A recommended "stop here" stops the run with one plain line (5).
    tty: (read, write) of open_terminal(), where the questions are asked; the lines before them go to out."""
    next_flow = _next_flow()
    inp = inp or terminal_line
    out = out or sys.stdout
    if os.environ.get("WM_ANSWER_LOG"):
        out = Logged(out, os.environ["WM_ANSWER_LOG"])

    def to_terminal():
        """The questions at the terminal: the run's own output may be a pipe or a file."""
        nonlocal inp, out
        if tty and tty[1] is not sys.stdout:
            inp, out = tty[0], tty[1]
            if os.environ.get("WM_ANSWER_LOG"):
                out = Logged(out, os.environ["WM_ANSWER_LOG"])
    docs = {f: next_flow.load(f) for f in files}
    qs = [(f, q) for f in files for q in questions(docs[f], f)]
    if not qs:
        return 1
    if auto:
        left = []
        for f, q in qs:
            if q.when and not q.when():
                continue
            c = decidable(q)
            if c is None:
                left.append((f, q))
                continue
            label = re.sub(r"\s*\(recommended[^)]*\)", "", c["label"])
            title = q.title.split(":")[0] if q.title.endswith("?") else q.title
            if getattr(q, "name", None):
                title = "%s (%s)" % (q.name, title)
            line = "%s%s: %s" % (title, " (%s)" % q.where if q.where else "", label)
            if getattr(out, "log", None):
                out.log.write("The tool took the recommended answer: %s\n" % vis(line))
                out.log.flush()
            if c["result"] == STOP:
                for g in files:
                    if docs[g] != next_flow.load(g):
                        next_flow.save(g, docs[g])
                say(out, stop_words(q))
                return 5
            c["apply"]([])
            ent = getattr(q, "entry", None)
            if isinstance(ent, dict):     # whose answer it is (the settings report never says "as you chose" for it)
                ent["decided_by"] = "tool-recommended"
                if hasattr(q, "name"):
                    ent.setdefault("reason", "the tool's recommended answer")
            auto_line(os.environ.get("WM_AUTO_LOG"), line)
        for g in files:
            if docs[g] != next_flow.load(g):
                next_flow.save(g, docs[g])
        if not left:
            return 0
        if not can_ask:
            return 4
        qs = left
    to_terminal()
    # E18-aio-same A4: at a later round of an import, parts are loaded already: Ctrl-C keeps them and drops these answers
    loaded = (os.environ.get("WM_LOADED") or "").strip()
    # One count for the whole run: the questions a run asks in separate rounds (the Wazuh 5.0.4 dashboard's address,
    # then the SSH access) are numbered on from the ones asked before (WM_Q_ASKED_FILE keeps how many), and a round that
    # knows more come after it counts them too (WM_Q_MORE)
    before, more = asked_before(), env_int("WM_Q_MORE")
    say(out)
    say(out, "%d %squestion%s before the %s can go on. Press Enter to take the recommended answer; Ctrl-C stops %s." % (
        len(qs) + more, "more " if before else "", "" if len(qs) + more == 1 else "s",
        "export" if " export" in " " + command else "import",
        "here: what is loaded stays (%s), these answers are not saved" % loaded if loaded else "without writing anything"))
    result = None
    try:
        i = 0
        for k, (f, q) in enumerate(qs):
            if q.when and not q.when():
                continue        # an earlier answer made it no question (a field of a rule left out)
            i += 1
            n = i + sum(1 for _, q2 in qs[k + 1:] if not q2.when or q2.when())   # counted again after each answer
            r = ask_one(q, before + i, before + n + more, inp, out)
            asked_now(before + i)
            if r in (STOP, BACK):
                result = r
                break
    except (KeyboardInterrupt, EOFError):
        say(out)
        # E19-aio-same A3: migrate.sh says the one stop line (what is loaded, the command with sudo): not a second one
        # here, and never "answer them in" a JSON file
        if not os.environ.get("WM_STOP_SAID"):
            say(out, "Stopped: %s. Run %s again to answer the questions."
                % ("these answers were not saved; what is loaded stays" if loaded else "nothing was written", command))
        return 130
    for f in files:
        if docs[f] != next_flow.load(f):
            next_flow.save(f, docs[f])
    say(out)
    if result == STOP:
        say(out, "Stopped here as you chose. The answers you gave are saved in %s. Run %s again when you are ready: it "
                 "asks the rest." % (" and ".join(files), command))
        return 3
    if result == BACK:
        say(out, "Going back to 4.x (the same as %s back)." % command)
        return 76
    say(out, "Answers saved in %s. Going on." % " and ".join(files))
    return 0
