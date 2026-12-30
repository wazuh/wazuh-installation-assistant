#!/usr/bin/env python3
"""report.py - the short end of export, import and --upgrade-agents, and the one report file that holds what left the
screen (B10, the user test of 2026-11-30: "be more concise, and think that users may not have technical background";
"the user need to think the less as possible, so maybe just write what it couldn't be migrated and point what to do
later"; "yet too much logs"). Python 3.8+, standard library only.

    report.py part-line export|import PART   "PART <Name>: <status>" for the part that just ended ("Agents: done (3)"),
                                              read from the run's part notes (PARTNOTES) and, at import, the record of
                                              what an earlier run of the same file loaded; nothing when the part did not
                                              run
    report.py point-now FACTS PARTS           the line said once the agents are registered, when the old alerts or archives
                                              (PARTS, the parts still to load) come next: point the agents now
    report.py import-end SUMMARY KEPT...      import/report.md (the import's section, the agent upgrade's when there is
                                              one); prints the "To do later" items, one per line
    report.py export-end SUMMARY OUT SIZE STOPPED   the export's report.md beside its logs; prints its "To do" items
    report.py upgrade-end GATE-LOG            the agent upgrade's section of import/report.md; prints its "To do later"
    report.py fleet-refresh REPORT TRUST      import/fleet/report.json brought up to date from the run's trust audit (B11)
                                              items (an agent left on Wazuh 4.x and what to do; one line on upgrading by
                                              hand)
    report.py monitoring BUNDLE               what the 4.x manager watched on its own machine (agent 000) that differs
                                              from what the 4.x package sets: the XML a Wazuh 5.0.4 agent on that machine needs

The environment of the run names the rest (BUNDLE_DIR, PARTNOTES, STATE, IMPORT_HOME, RUNLOG, MIGRATION_DECISIONS,
CLUSTER, NODES_FILE, PARTS_SEL, AUTO_LOG, WM_SELF_CMD).
"""
import glob
import json
import os
import re
import sys
import time
import xml.etree.ElementTree as ET
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oneline import vis, print1 as print  # noqa: E402  one visible line per message (oneline.py)

NAMES = {"agents": "Agents", "users": "Users", "settings": "Settings", "ruleset": "Your rules", "dashboards": "Dashboards",
         "alerts": "Old alerts", "archives": "Archives"}
ORDER = ("agents", "users", "settings", "ruleset", "dashboards", "alerts", "archives")


def env(k, d=""):
    return os.environ.get(k) or d


def jload(p, d=None):
    try:
        with open(p) as f:
            return json.load(f)
    except (OSError, ValueError, TypeError):
        return d


def read(p):
    try:
        with open(p, errors="replace") as f:
            return f.read()
    except (OSError, TypeError):
        return ""


def num(rx, s):
    m = re.search(rx, s or "")
    return int(m.group(1)) if m else None


# ------------------------------------------------------------------------------------------------ one line per part
def tools_line():
    """The tool and the ruleset tool this run used: the tool fingerprint, and the ruleset tool's version and commit the
    one-file build recorded, said "not the pinned version" when the build took another one (or the folder given
    instead, with the version it says)."""
    if env("WM_RMIG_COMMIT") and (not env("RMIG_DIR") or env("RMIG_DIR") == env("WM_RMIG_DIR")):
        rmig = "the ruleset tool %s at commit %s%s" % (env("WM_RMIG_VERSION") or "(version unknown)", env("WM_RMIG_COMMIT"),
                                                     "" if env("WM_RMIG_PIN") == "pinned" else ", not the pinned version")
    elif env("RMIG_DIR"):
        m = re.search(r'__version__\s*=\s*"([^"]+)"', read(os.path.join(env("RMIG_DIR"), "rmig", "__init__.py")))
        rmig = "the ruleset tool in %s%s" % (env("RMIG_DIR"), " (version %s)" % m.group(1) if m else "")
    else:
        rmig = "no ruleset tool"
    return "Tools: wazuh-migrate %s, with %s." % (env("WM_TOOL_FP") or "?", rmig)


def note_of(part, imported=True):
    """(note, earlier): this run's note of the part, else (import) the record of an earlier run of the same file."""
    n = jload(os.path.join(env("PARTNOTES"), part + ".json"))
    if n is not None or not imported:
        return n, False
    fmt = jload(os.path.join(env("BUNDLE_DIR"), "FORMAT.json"), {}) or {}
    rec = (jload(os.path.join(env("IMPORT_HOME"), "imported.json"), {}) or {}).get(part) or {}
    if rec and rec.get("export_id") == fmt.get("export_id"):
        return {"carried": True, "summary": rec.get("summary", "")}, True
    if rec and os.path.exists(os.path.join(env("STATE"), MARK.get(part, part))) and \
            not os.path.exists(os.path.join(env("STATE"), part + ".failed")):
        # E16-aio-same A6: an earlier run of this file found the part unchanged (its step is done; the record is the
        # earlier file's)
        return {"carried": False, "summary": "unchanged since the import of %s" % rec.get("at", "an earlier import")}, True
    return None, False


MARK = {"agents": "agents.register", "users": "users.api", "settings": "settings.apply", "ruleset": "ruleset.apply",
        "dashboards": "dashboards.load", "alerts": "alerts.on", "archives": "archives.load"}


def rules_count(s):
    m = re.search(r"(\d+) rule\(s\) gave the same alerts as on 4\.x, (?:(\d+) gave them plus [^,]*, )?(\d+) did not, (\d+) had no old alert", s or "")
    return sum(int(x) for x in m.groups() if x) if m else None


def ruleset_on_words():
    """RC 3 test (slot 10): a rerun said "Your rules unchanged" and nothing on whether they are on. What an earlier import
    left: " (switched on)", " (not switched on)" (import/ruleset.off), with the rules no detector runs; nothing when it
    had no rule to switch on."""
    home = env("IMPORT_HOME")
    if os.path.exists(os.path.join(home, "ruleset.off")):
        return " (not switched on)"
    rec = ((jload(os.path.join(home, "imported.json"), {}) or {}).get("ruleset") or {}).get("summary") or ""
    if not rec or "nothing to switch on" in rec:
        return ""
    loaded, nr = not_running(os.path.join(home, "ruleset-no-detector.json"))
    if nr:
        if loaded is not None and len(nr) < loaded:
            return " (switched on, except %d not running: no detector, see To do later)" % len(nr)
        return " (loaded, not running: no detector, see To do later)"
    return " (switched on)"


def import_status(part):
    st = _import_status(part)
    if part in ("alerts", "archives") and st and st.startswith("done (") and st.endswith(")"):
        # an older export file whose copy missed some documents of an index: how many are not in it, on the part line too
        n, _ = note_of(part)
        miss = num(r"; (\d+) (?:alert\(s\)|archived event\(s\)) the Wazuh 4\.x indices held are not in the file", (n or {}).get("summary") or "")
        if miss:
            st = "%s; %s not in the file: the export missed them)" % (st[:-1], big(miss))
    return st


def _import_status(part):
    n, _ = note_of(part)
    if n is None:
        return None
    s = n.get("summary") or ""
    if n.get("carried") is not True:
        if "unchanged since" in s:
            return "unchanged%s" % (ruleset_on_words() if part == "ruleset" else "")
        return "not loaded (see To do later)"
    if part == "agents":
        if s.startswith("no agents"):
            return "done (no agents)"
        k = num(r"^(\d+) agents?\b", s)
        if "nothing written" in s:       # E17 S5: no line claims work that was not done
            return "unchanged (%s)" % big(k) if k is not None else "unchanged"
        m = re.match(r"^(\d+) agents? with their IDs and keys \((\d+) new, (\d+) already there\)", s)
        if m:       # after an earlier import: added or already there
            return "done (%s: %s new, %s already there)" % tuple(big(int(x)) for x in m.groups())
    elif part == "users":
        if "(unchanged, kept as they were)" in s and "mappings (unchanged)" in s:
            return "unchanged"
        k = None
    elif part == "ruleset":
        if s.startswith("no rule of yours needed"):
            return "done (none needed)"
        # RC 3: the rules left out or to set up by hand are counted on this line too
        nm = re.search(r"\b(\d+) of your (\d+) rules not migrated\b", s)
        nm = "%s of your %s not migrated, see To do later" % nm.groups() if nm else ""
        if nm and s.startswith(nm.split(" not migrated")[0]):
            return "done (%s)" % nm
        k = rules_count(s)
        on = "not switched on" if "not active" in s else "switched on"
        if "no detector runs" in s and "not active" not in s:
            # a rule no detector runs gives no finding: never counted as switched on
            loaded, nr = not_running(os.path.join(env("IMPORT_HOME"), "ruleset-no-detector.json"))
            if nr:
                tail = "; " + nm if nm else ", see To do later"
                if loaded is not None and len(nr) < loaded:
                    return "done (%d loaded: %d switched on, %d not running: no detector%s)" % (loaded, loaded - len(nr), len(nr), tail)
                return "done (%d loaded, not running: no detector%s)" % (len(nr), tail)
        return "done (%s%s)" % ("%d, %s" % (k, on) if k is not None else on, "; " + nm if nm else "")
    elif part == "dashboards":
        k = num(r"^(\d+) (?:dashboard|saved object)", s)
    elif part == "alerts":
        k = num(r"^(\d+) alert", s)
        m = re.match(r"^(\d+) alert\(s\) \((\d+) new, (\d+) already there\)", s)
        new = ": %s new, %s already there" % (big(int(m.group(2))), big(int(m.group(3)))) if m else ""
        # B11 (E23-cluster-rpm F9): the export said 102,206 and the import 97,515: the alerts older than the 4.x
        # retention were said only in the report
        old = num(r"not loaded: (\d+) alert\(s\) of [^;]*?, older than the retention", s)
        if k is not None and old:
            # the retention kept: Wazuh 4.x's or the one given (not "your 4.x retention"); none deleted on 4.x: none here
            kept = re.search(r"\bkept (\d+ (?:days|hours|minutes))\b", s)
            return "done (%s%s; %s older than the retention%s were not loaded)" % (big(k), new, big(old), " (%s)" % kept.group(1) if kept else "")
        if new and k is not None:
            return "done (%s%s)" % (big(k), new)
    elif part == "archives":
        k = num(r"^(\d+) archived event", s)
    else:
        k = None
    return "done (%s)" % big(k) if k is not None else "done"


def big(k):
    """B11 (F9): a count as a person reads it: 97,515."""
    return "{:,}".format(k)


def export_status(part):
    n, _ = note_of(part, imported=False)
    if n is None:
        return None
    s = n.get("summary") or ""
    if not n.get("carried"):
        if s.startswith("not asked for"):
            return None
        if part == "archives" and "no archive indices" in s:
            return "written to files, not indexed: not carried" if "written to files" in s else "none on Wazuh 4.x"
        return "not copied (see the report)"
    k = {"agents": r"^(\d+) agents?\b", "ruleset": r"^(\d+) file", "dashboards": r"^(\d+) (?:dashboard|saved object)", "alerts": r"^(\d+) alert",
         "archives": r"^(\d+) archived event"}.get(part)
    k = num(k, s) if k else None
    if k is None:
        return "done"
    # RC 3 test (slot 10): "done (4 files)" did not say what the files are
    return "done (%d file%s of rules, decoders and lists)" % (k, "" if k == 1 else "s") if part == "ruleset" else "done (%s)" % big(k)


def cmd_point_now(facts_path, rest):
    """Right after the agents are registered, when the old alerts or archives load next: the agents can be pointed to
    Wazuh 5.0.4 now; nothing to say when they already use this machine's address (Wazuh 5.0.4 on the same machine) or
    when the file carries no agents."""
    doc = jload(facts_path, {}) or {}
    facts = doc.get("agents") or {}
    here = env("WM_HOST_ADDRS").split()
    if env("CLUSTER") == "1":      # a cluster on the same hosts: the agents dial the managers' own names and addresses
        here += managers_here(env("NODES_FILE"))
    if not facts or same_address(sorted(facts), facts, here):     # no agents in the file: none to point
        return 0
    # on the same hosts, a cluster's agents on an address the Wazuh 5.0.4 certificate carries (a load balancer) have
    # nothing to point either
    if env("CLUSTER") == "1" and same_hosts(doc, managers_here(env("NODES_FILE"))) and len(agents_wait(sorted(facts), facts, None, [], here, env("WM_REMOTED_PEM") or None)) == len(facts):
        return 0
    parts = rest.split(",")
    what = " and ".join(w for p, w in (("alerts", "old alerts"), ("archives", "archives")) if p in parts)
    print('   Your agents are registered: you can point them to Wazuh 5.0.4 now (migration guide, "Pointing the Wazuh agents to Wazuh 5.0"). '
          "The %s keep loading meanwhile." % what)
    return 0


def cmd_part_line(kind, part):
    st = export_status(part) if kind == "export" else import_status(part)
    if st:
        print("PART %s: %s" % (NAMES[part], st))
    return 0


# ------------------------------------------------------------------------------------------------ what the run logged
def log_lines(path, rx):
    """The lines of the run's log that match rx (time stamps and the console's copies left out), each once, in order."""
    out, seen = [], set()
    for l in read(path).splitlines():
        if "(console)" in l or "(screen)" in l:
            continue
        b = re.sub(r"^\s*\[[^]]*\]\s*", "", l)
        b = re.sub(r"^\[[A-Za-z0-9_.-]+\]\s+", "", b).strip()
        m = rx.search(b)
        if m:
            t = m.group(1).strip().rstrip(".")
            if t and t not in seen:
                seen.add(t)
                out.append(t)
    return out


DECIDED = re.compile(r"^decided by the tool: (.*)$")
TOOK = re.compile(r"^The tool took the recommended answer: (.*)$")
WARN = re.compile(r"^WARN\s+(.*)$")


# ------------------------------------------------------------------------------------------------ agent 000 (J-D)
MON = ("syscheck", "rootcheck", "sca", "localfile")


def conf_root(text):
    """The <ossec_config> blocks of an ossec.conf under one root (4.x files may hold several), or None."""
    t = re.sub(r"<\?xml[^>]*\?>", "", text or "")
    try:
        return ET.fromstring("<root>%s</root>" % t)
    except ET.ParseError:
        return None


def canon(e):
    """An element as text with its children sorted, blanks folded: equal blocks compare equal."""
    kids = sorted(canon(c) for c in e)
    return "<%s %s>%s%s</%s>" % (e.tag, " ".join("%s=%s" % kv for kv in sorted(e.attrib.items())), re.sub(r"\s+", " ", (e.text or "").strip()),
                                  "".join(kids), e.tag)


def pretty(e, ind="  ", place=None, who="the 4.x manager"):
    """An element as XML text a person can paste into an agent's ossec.conf. With `place` (the element's place in the
    4.x ossec.conf, such as /ossec_config[1]/localfile[3]), the text of a <command> child is not written: a command line
    can hold a password. A mask naming its place in the 4.x ossec.conf stands for it (command_mask)."""
    a = "".join(' %s="%s"' % kv for kv in e.attrib.items())
    t = (e.text or "").strip()
    if place is not None and e.tag == "command":
        t = command_mask(place, who)
    if not len(e):
        return "%s<%s%s>%s</%s>" % (ind, e.tag, a, t, e.tag)
    return "\n".join(["%s<%s%s>" % (ind, e.tag, a)] + [pretty(c, ind + "  ", None if place is None else "%s/%s" % (place, c.tag), who) for c in e]
                     + ["%s</%s>" % (ind, e.tag)])


def command_mask(place, who="the 4.x manager"):
    """What the report writes for the value of a 4.x <command>: where to copy it from (the manager, the file, the block)."""
    return "COPY FROM %s /var/ossec/etc/ossec.conf: %s" % (who, place)


def localfile_places(r):
    """{id(localfile element): its place in the 4.x ossec.conf, /ossec_config[n]/localfile[m]} (r: conf_root)."""
    out = {}
    for n, oc in enumerate(r.findall("ossec_config"), 1):
        for m, e in enumerate(oc.findall("localfile"), 1):
            out[id(e)] = "/ossec_config[%d]/localfile[%d]" % (n, m)
    return out


def watched(conf):
    """True when the 4.x manager watched its own machine: any of syscheck, rootcheck, sca or localfile not switched off."""
    r = conf_root(conf)
    if r is None:
        return bool(re.search(r"<(syscheck|rootcheck|sca|localfile)>", conf or ""))
    for tag in MON:
        for e in r.iter(tag):
            if (e.findtext("disabled") or "no").strip() != "yes" and (e.findtext("enabled") or "yes").strip() != "no":
                return True
    return False


# B11 (E23-cluster-rpm F6): the stock reference is the Ubuntu (deb) package's ossec.conf; the rpm package (RHEL, Amazon
# Linux) sets other log files, such as audit.log, which a Wazuh 5.0.4 agent already reads (pasting it again gave "Log file
# '/var/log/audit/audit.log' is duplicated"). A log file some 4.x Linux package (rpm or deb) sets is never listed: when
# unsure, a stock line is left out.
PACKAGE_LOGS = {("audit", "/var/log/audit/audit.log"), ("syslog", "/var/ossec/logs/active-responses.log"),
                ("syslog", "/var/log/messages"), ("syslog", "/var/log/secure"), ("syslog", "/var/log/maillog"),
                ("syslog", "/var/log/syslog"), ("syslog", "/var/log/auth.log"), ("syslog", "/var/log/dpkg.log"),
                ("syslog", "/var/log/kern.log"), ("journald", "journald")}


def package_log(e):
    """True for a <localfile> that only names a log file a 4.x Linux package sets (no other option in it)."""
    kids = {c.tag: (c.text or "").strip() for c in e}
    if set(kids) - {"log_format", "location"} or e.attrib:
        return False
    return (kids.get("log_format"), kids.get("location")) in PACKAGE_LOGS


def own_settings(conf, stock, who="the 4.x manager"):
    """[(section, XML)] of the 4.x manager's own monitoring that differs from what the 4.x package sets: a localfile the
    package does not have, and each child of syscheck, rootcheck or sca that differs."""
    r, s = conf_root(conf), conf_root(stock)
    if r is None:
        return []
    out = []
    base = {canon(e) for e in (s.iter("localfile") if s is not None else [])}
    places = localfile_places(r)
    for e in r.iter("localfile"):
        if canon(e) not in base and not package_log(e):
            out.append(("localfile", pretty(e, place=places.get(id(e), "/ossec_config/localfile"), who=who)))
    for tag in ("syscheck", "rootcheck", "sca"):
        sk = {}
        for e in (s.iter(tag) if s is not None else []):
            for c in e:
                sk.setdefault(canon(c), 0)
                sk[canon(c)] += 1
        diff = []
        for e in r.iter(tag):
            for c in e:
                k = canon(c)
                if sk.get(k):
                    sk[k] -= 1
                else:
                    diff.append(pretty(c, "    "))
        if diff:
            out.append((tag, "  <%s>\n%s\n  </%s>" % (tag, "\n".join(diff), tag)))
    return out


def managers4(bundle):
    """[(name, ossec.conf text, stock ossec.conf text)] of the 4.x managers in the file (a cluster: master and workers)."""
    fmt = jload(os.path.join(bundle, "FORMAT.json"), {}) or {}
    src = fmt.get("source") or {}
    master = next((n.get("name") for n in src.get("nodes") or [] if n.get("role") == "master"), src.get("host") or "the 4.x manager")
    out = []
    c = os.path.join(bundle, "v4", "config")
    if os.path.isfile(os.path.join(c, "ossec.conf")):
        out.append((master, read(os.path.join(c, "ossec.conf")), read(os.path.join(c, "stock", "ossec.conf"))))
    nd = os.path.join(bundle, "nodes")
    for w in sorted(os.listdir(nd)) if os.path.isdir(nd) else []:
        c = os.path.join(nd, w, "v4", "config")
        if os.path.isfile(os.path.join(c, "ossec.conf")):
            out.append((w, read(os.path.join(c, "ossec.conf")), read(os.path.join(c, "stock", "ossec.conf"))))
    return out


def monitoring_section(bundle):
    """(watched at all, report lines) for agent 000."""
    mans = managers4(bundle)
    if not any(watched(c) for _, c, _ in mans):
        return False, []
    lines = ["## Wazuh 4.x watched its own machine (agent 000)", "",
             "On Wazuh 4.x the manager also watched the machine it ran on, as agent 000: file integrity (syscheck), log "
             "collection (localfile), rootcheck and SCA. The Wazuh 5.0.4 manager does not: its configuration has none of "
             "these. Nothing was installed for this. To keep watching that machine, install a Wazuh agent on it (migration "
             "guide, \"Monitoring the Wazuh manager host\"). The alerts agent 000 raised on Wazuh 4.x stay in the old alerts.", ""]
    any_own = False
    for name, conf, stock in mans:
        own = own_settings(conf, stock, name)
        if own:
            any_own = True
            lines += ["Settings of %s that differ from what the Wazuh 4.x package sets (put them in that agent's ossec.conf, "
                      "inside <ossec_config>):" % name, "", "```xml"]
            for _, x in own:
                lines.append(x)
            lines += ["```", ""]
            if any("<command>COPY FROM " in x for _, x in own):
                lines += ["The value of each <command> is not written here, as a command line can hold a password: copy it "
                          "from /var/ossec/etc/ossec.conf of %s (on the same machine, from the copy you kept before Wazuh "
                          "4.x was removed), at the place named: /ossec_config[1]/localfile[2]/command is the <command> of "
                          "the second <localfile> of the first <ossec_config>." % name, ""]
    if not any_own:
        lines += ["The 4.x manager used the settings the Wazuh 4.x package sets for these: a new agent's own defaults are "
                  "close to them.", ""]
    return True, lines


def cmd_monitoring(bundle):
    w, lines = monitoring_section(bundle)
    for line in ("\n".join(lines) if w else "the 4.x manager did not watch its own machine").split("\n"):
        print(line)
    return 0


# ------------------------------------------------------------------------------------------------ the import's end
FRIENDLY = {"email_alerts": ("Email alerts", True), "global/email_notification": ("Email alerts", True),
            "syslog_output": ("Syslog output", False), "syslog": ("Syslog output", False), "reports": ("Email reports", True),
            "integration": ("Integrations", True), "database_output": ("Database output", False),
            "active-response": ("Active responses", True), "command": ("Active response commands", True)}


def plain_name(q, ident):
    opt = (q.get("option") or ident.split(":", 1)[-1]) if isinstance(q, dict) else ident
    opt = re.sub(r"^/line\[[0-9]+\]/", "", opt or "")
    return re.sub(r"\[[0-9]+\]", "", opt.replace("/ossec_config/", "", 1)).strip("/")


def settings_left(d, names=None):
    """The settings the import left out (an answer "omit", the person's or the tool's), in plain words, each once; with
    names (a list), those with a plain name (syslog output, email alerts) go into it instead (B11, F2)."""
    out, seen = [], set()

    def walk(sec, where):
        for i, e in sorted((sec or {}).items()):
            if not isinstance(e, dict) or e.get("action") != "omit":
                continue
            q = e.get("question") if isinstance(e.get("question"), dict) else {}
            name = plain_name(q, i)
            leaf = name.rsplit("/", 1)[-1]
            fr = FRIENDLY.get(name) or FRIENDLY.get(leaf)
            section = "has no such section" in (q.get("allowed") or "") or leaf.endswith("_output")
            if fr and names is not None:     # B11 (F2): said in the one line of settings to set up again
                n = {"Email alerts": "email alerts", "Email reports": "email reports", "Syslog output": "syslog output",
                     "Database output": "database output", "Active responses": "active response",
                     "Active response commands": "active response"}.get(fr[0])
                if n:
                    if n not in names:
                        names.append(n)
                    continue
            if fr:
                key = fr[0]
                t = "%s %s not migrated: set %s up again in Wazuh 5.0.4 if you need %s." % (fr[0], "were" if fr[1] else "was",
                                                                                          "them" if fr[1] else "it", "them" if fr[1] else "it")
            elif section and leaf == "wodle" and names is not None:
                continue                     # each module has its own line (modules_todo), not "the wodle settings"
            elif section:
                if names is not None:        # B11 (D1): in the one line of settings to set up again
                    n = "the %s settings" % leaf.replace("_", " ")
                    if n not in names:
                        names.append(n)
                    continue
                key = leaf
                t = "The %s section of %s was not migrated: Wazuh 5.0.4 has none. Set it up again in Wazuh 5.0.4 if you need it." % (
                    leaf, where or os.path.basename(q.get("file") or "ossec.conf"))
            elif q.get("rule") == "xml.duplicate":
                # one section sets it several times, which Wazuh 5.0.4 does not accept: the person's value is not there
                key = name
                t = ("The setting %s is set more than once in one section of %s, which Wazuh 5.0.4 does not accept: it was not "
                     "migrated, and Wazuh 5.0.4 uses its own value. Set it again in Wazuh 5.0.4 if you need it." % (
                         name, where or os.path.basename(q.get("file") or "ossec.conf")))
            elif names is not None:
                # B11 (E23-cluster-deb D4: "The setting remote/queue_size was not migrated", a path and no action): Wazuh
                # Wazuh 5.0.4 uses its own value, nothing to do; the settings report says it
                continue
            else:
                key = name
                t = "The setting %s%s was not migrated: Wazuh 5.0.4 uses its own value. Set it again in Wazuh 5.0.4 if you need it." % (
                    name, " (%s)" % where if where else "")
            if key not in seen:
                seen.add(key)
                out.append(t)
    walk(d.get("settings"), "")
    # a group setting left out is gone from what its agents get (no Wazuh 5.0.4 value takes its place): one line per group
    # names them, from either pass. A file that is not well-formed has its own line (group_files_left)
    pre, post = d.get("groups-pre-upgrade") or {}, d.get("groups-post-upgrade") or {}
    for g in sorted(set(pre) | set(post)):
        left = []
        for ent in (pre.get(g), post.get(g)):
            for i, e in sorted(ent.items() if isinstance(ent, dict) else []):
                q = e.get("question") if isinstance(e, dict) and isinstance(e.get("question"), dict) else {}
                if not isinstance(e, dict) or e.get("action") != "omit" or q.get("rule") == "agent.syntax":
                    continue
                n = re.sub(r"^agent_config/", "", plain_name(q, i))
                if n not in left:
                    left.append(n)
        if left:
            it = "it" if len(left) == 1 else "them"
            out.append("Agent group %s: %s %s left out of its agent.conf for Wazuh 5.0.4 agents. Check %s, and set %s on the group in "
                       "Wazuh 5.0.4 if your agents need %s." % (g, ", ".join(left), "was" if len(left) == 1 else "were", it, it, it))
    for node, nd in sorted((d.get("nodes") or {}).items()):
        if isinstance(nd, dict):
            walk(nd.get("settings"), "")
    return out


# B11 (E23-cluster-rpm F2): every 4.x setting whose report row says "set it up again" is one name in one "To do later"
# line ("Email alerts, the integration (custom-webhook) and active response were not migrated: ..."); only syslog was
# listed before, the rest was said in the settings report alone
REDO = (("email", "email alerts"), ("email_alerts", "email alerts"), ("reports", "email reports"),
        ("syslog_output", "syslog output"), ("syslog", "syslog output"), ("database_output", "database output"),
        ("integration", None), ("active-response", "active response"), ("command", "active response"))
OWN_MACHINE = ("localfile", "syscheck", "rootcheck", "sca", "wodle", "rootkit_files", "rootkit_trojans")


def integration_names(bundle):
    names = []
    nd = os.path.join(bundle or "", "nodes")
    tops = [os.path.join(bundle or "", "v4")] + [os.path.join(nd, w, "v4") for w in (sorted(os.listdir(nd)) if os.path.isdir(nd) else [])]
    for root, _, files in (x for t in tops for x in os.walk(t)):
        for f in files:
            if f == "ossec.conf":
                for blk in re.findall(r"<integration>(.*?)</integration>", read(os.path.join(root, f)), re.S):
                    m = re.search(r"<name>\s*([A-Za-z0-9_.-]+)\s*</name>", blk)
                    if m and m.group(1) not in names:
                        names.append(m.group(1))
    return names


# the 4.x manager modules with another place in Wazuh 5.0.4 (the agent's inventory, SCA): not named as data sources lost
MODULES_ELSEWHERE = ("syscollector", "open-scap", "cis-cat")


def raw_events_todo(bundle, host="", ca="/etc/wazuh-indexer/certs/root-ca.pem"):
    """RC3: Wazuh 4.x kept a copy of every event (<logall> or <logall_json> yes, its archives). Wazuh 5.0.4 keeps raw events
    instead (engine.index_raw_events, the data stream wazuh-events-raw-v5), off by default; the import does not switch
    them on. One line: how to, and that they are kept a short time."""
    on = False
    nd = os.path.join(bundle or "", "nodes")
    tops = [os.path.join(bundle or "", "v4")] + [os.path.join(nd, w, "v4") for w in (sorted(os.listdir(nd)) if os.path.isdir(nd) else [])]
    for root, _, files in (x for t in tops for x in os.walk(t)):
        if "ossec.conf" in files:
            text = re.sub(r"<!--.*?-->", "", read(os.path.join(root, "ossec.conf")), flags=re.S)
            on = on or bool(re.search(r"<logall(_json)?>\s*yes\s*</logall", text))
    if not on:
        return []
    return ["Switch raw events on to keep every event, as the archives of Wazuh 4.x did: Wazuh 5.0.4 keeps them in "
            "wazuh-events-raw-v5, off by default, and the import does not switch them on. To switch them on, run on this "
            "machine (it asks for the indexer's admin password): curl --cacert %s -u admin -X PUT "
            "https://%s:9200/_plugins/_setup/settings -H 'Content-Type: application/json' -d '{\"engine\":{\"index_raw_events\":true}}'. "
            "Wazuh 5.0.4 keeps raw events a short time (each index is deleted soon after it rolls over): they are not a "
            "long-term archive. Your old archives, loaded by this import, keep their own retention." % (ca, host or "127.0.0.1")]


def modules_todo(bundle):
    """One line per module (<wodle name=...>, not switched off) a Wazuh 4.x manager ran: aws-s3, docker-listener, osquery,
    command... A Wazuh 5.0.4 manager runs none, so the events of that source stop until an agent runs it."""
    names = []
    nd = os.path.join(bundle or "", "nodes")
    tops = [os.path.join(bundle or "", "v4")] + [os.path.join(nd, w, "v4") for w in (sorted(os.listdir(nd)) if os.path.isdir(nd) else [])]
    for root, _, files in (x for t in tops for x in os.walk(t)):
        for f in files:
            if f == "ossec.conf":
                text = re.sub(r"<!--.*?-->", "", read(os.path.join(root, f)), flags=re.S)
                for n, blk in re.findall(r"<wodle\s+name\s*=\s*[\"']([^\"']+)[\"']\s*>(.*?)</wodle>", text, re.S):
                    if n not in MODULES_ELSEWHERE and n not in names and not re.search(r"<disabled>\s*yes\s*</disabled>", blk):
                        names.append(n)
    return ["The %s module ran on your Wazuh 4.x manager and was not migrated: a Wazuh 5.0.4 manager runs no such module, so "
            "its events are not collected until a Wazuh 5.0.4 agent runs it (the same <wodle name=\"%s\"> block in that agent's "
            "ossec.conf)." % (n, n) for n in names]


def redo_name(setting, bundle):
    """The plain name of a settings report row's setting ("ossec.conf: global > email_notification, smtp_server"), None for
    a row another line of the list covers (the rules part, the manager's own monitoring: agent 000)."""
    path = setting.split(": ", 1)[1] if ": " in setting else setting
    sec, _, subs = path.partition(" > ")
    sec = sec.strip()
    if sec == "ruleset" or sec in OWN_MACHINE:
        return None
    if sec == "global" and "email" in subs:
        sec = "email"
    for k, v in REDO:
        if sec == k:
            if v is None:
                n = integration_names(bundle)
                return ("the integration (%s)" % n[0]) if len(n) == 1 else ("the integrations (%s)" % ", ".join(n)) if n else "the integrations"
            return v
    return "the %s settings" % sec


def settings_redo(home, bundle):
    """The names of the settings to set up again on Wazuh 5.0.4, from the settings report(s), each once, in order."""
    out = []
    d = os.path.join(home, "reports")
    for x in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if not (x.startswith("settings-report") and x.endswith(".md")):
            continue
        for l in read(os.path.join(d, x)).splitlines():
            m = re.match(r"^\| (.*?) \| (.*?) \| (.*?) \|$", l)
            if m and "set it up again" in m.group(3):
                n = redo_name(m.group(1), bundle)
                if n and n not in out:
                    out.append(n)
    return out


def port_todo(home):
    """The Server API port row of the settings report(s) (migrate.sh report_applied): when the Wazuh 4.x port was not the
    one Wazuh 5.0.4 keeps, what its last column says, once."""
    out = []
    d = os.path.join(home, "reports")
    for x in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if not (x.startswith("settings-report") and x.endswith(".md")):
            continue
        for l in read(os.path.join(d, x)).splitlines():
            m = re.match(r"^\| api\.yaml: port \| .*? \| (scripts or integrations that called .*) \|$", l)
            if m:
                t = m.group(1)[:1].upper() + m.group(1)[1:] + "."
                if t not in out:
                    out.append(t)
    return out


def redo_line(names):
    first = names[0][:1].upper() + names[0][1:]
    if len(names) == 1:
        one = not (names[0].endswith("s") or names[0].startswith("the integrations"))
        return "%s %s not migrated: set %s up again in Wazuh 5.0.4 if you need %s." % (
            first, "was" if one else "were", "it" if one else "them", "it" if one else "them")
    return "%s and %s were not migrated: set them up again in Wazuh 5.0.4 if you need them." % (
        ", ".join([first] + names[1:-1]), names[-1])


def named_items(items):
    """" (rules 100203, 100603)" for the ruleset tool's named items ("rule 100203"), "" when it named none."""
    items = [str(x) for x in items or [] if x]
    if not items:
        return ""
    if all(x.startswith("rule ") for x in items):
        ids = [x[5:] for x in items]
        return " (rule%s %s)" % ("" if len(ids) == 1 else "s", ", ".join(ids))
    return " (%s)" % ", ".join(items)


def own_rule_items(d, home):
    """The rules that have a "To do later" item of their own (rules_left, rules_refused), as the ruleset tool names its
    items ("rule 100203"): a grouped item does not list them again."""
    own = {r for r in rules_left_by(d, home)}
    r = jload(os.path.join(home, "ruleset-set-aside.json")) if home else None
    for v in (r or {}).values() if isinstance(r, dict) else []:
        own |= {"rule %s" % x for x in (v.get("rules") or [] if isinstance(v, dict) else [])}
    return own


def recipe_todo(rv, own, home):
    """The rules and decoders Wazuh 5.0.4 cannot express, to set up by hand: one item, its count every one of them, as the
    ruleset report counts them. A rule that has an item of its own (left out, refused) is counted and said to be named
    above, never listed as if it were another; the count is the number of names the item gives. [] when none."""
    items = []
    for x in rv.get("recipe_items") or []:
        x = str(x)
        if x and x not in items:
            items.append(x)
    if rv.get("recipe_items"):
        n = len(items)
    else:
        try:
            n = int(rv.get("recipe") or 0)
        except (TypeError, ValueError):
            n = 0
    if not n:
        return []
    # the ruleset tool failed on these (RM-X-INTERNAL): an error of the tool, not a Wazuh 5.0.4 limit, with an item of their own
    internal = [x for x in items if x in set(str(i) for i in rv.get("internal_items") or [])]
    out = []
    if internal:
        items, n = [x for x in items if x not in internal], n - len(internal)
        one = len(internal) == 1
        out = ["The ruleset tool failed on %s: that is an error of the tool, not a Wazuh 5.0.4 limit. Set %s up by hand with "
               "the written steps in %s, and report the problem to Wazuh with the file %s." % (
                   ", ".join(internal), "it" if one else "them", os.path.join(home, "reports", "recipes"),
                   rv.get("internal_errors") or os.path.join(home, "work", "ruleset-build", "work", "errors.txt"))]
    if n <= 0:
        return out
    main, above = [x for x in items if x not in own], [x for x in items if x in own]
    named = named_items(main)
    if above:
        named = " (%s%s named above)" % (named[2:-1] + ", and " if named else "", named_items(above)[2:-1])
    return ["%d of your rules cannot be written as Wazuh 5.0.4 rules%s: set %s up by hand with the written steps in %s.%s" % (
        n, named, "it" if n == 1 else "them", os.path.join(home, "reports", "recipes"), decoders_unread(main))] + out


def recipe_place(item, home):
    """Where the written steps of one rule are: its own file in import/reports/recipes when there, else the folder."""
    d = os.path.join(home or "", "reports", "recipes")
    f = os.path.join(d, str(item).replace(" ", "-") + ".md")
    return f if os.path.isfile(f) else d


def decoders_unread(items):
    """A decoder of the person's left as written steps: no decoder reads its source on Wazuh 5.0.4, and Wazuh 5.0.4 keeps no
    event that no decoder reads, so that source's events are not stored until it is set up again. "" for none."""
    dec = [str(x)[8:] for x in items or [] if str(x).startswith("decoder ")]
    if not dec:
        return ""
    one = len(dec) == 1
    return " Wazuh 5.0.4 does not store the events of the source%s your decoder%s %s read until %s set up again." % (
        "" if one else "s", "" if one else "s", ", ".join(dec), "it is" if one else "they are")


def listeners_left(d):
    """A 4.x <remote> Wazuh 5.0.4 cannot carry (a syslog listener, a second agent listener): one line each, what was left
    out and what to do (settings_stage.py section_question words it)."""
    out = []
    secs = [d.get("settings")] + [(nd or {}).get("settings") for _, nd in sorted((d.get("nodes") or {}).items()) if isinstance(nd, dict)]
    for sec in secs:
        for _, e in sorted((sec or {}).items()):
            q = e.get("question") if isinstance(e, dict) else None
            if not isinstance(q, dict) or q.get("rule") not in ("remote.syslog", "remote.second-listener", "remote.local-ip-elsewhere") \
                    or e.get("action") != "omit":
                continue
            w = q.get("what_left") or "a listener of the 4.x ossec.conf"
            t = "%s was not migrated. %s." % (w[:1].upper() + w[1:], (q.get("todo") or "").rstrip("."))
            if q.get("rule") == "remote.local-ip-elsewhere" and q.get("todo"):
                # one sentence, in the settings report row's words (migrate.sh report_applied): what, then what to do
                first, _, rest = q["todo"].rstrip(".").partition(". ")
                t = ("The agent listener address in the 4.x %s (<remote><local_ip>) is not an address of this machine, so it was "
                     "not carried: %s%s." % (q.get("file") or "ossec.conf", first, ("; " + rest[:1].lower() + rest[1:]) if rest else ""))
            if t not in out:
                out.append(t)
    return out


def group_files_left(d, home=""):
    """A group whose 4.x agent.conf is not well-formed XML: carried without it (settings_stage.py, rule agent.syntax). One
    line per group: which group, what it means for its agents, and what to fix."""
    out, seen = [], set()
    for phase in ("groups-pre-upgrade", "groups-post-upgrade"):
        for g, ent in sorted((d.get(phase) or {}).items()):
            for _, e in sorted((ent or {}).items() if isinstance(ent, dict) else []):
                q = e.get("question") if isinstance(e, dict) else None
                if g in seen or not isinstance(q, dict) or q.get("rule") != "agent.syntax" or e.get("action") != "omit":
                    continue
                seen.add(g)
                copy = os.path.join(home, "groups4", g, "agent.conf") if home else ""
                out.append("The agent group %s was carried without its agent.conf, which is not well-formed XML%s: its agents get the "
                           "Wazuh 5.0.4 default group settings. Correct the file%s and set it on the group in Wazuh 5.0.4 if you need what "
                           "it set." % (g, (" (line %s)" % q["line"]) if q.get("line") else "", (" (a copy: %s)" % copy) if copy else ""))
    return out


def built_left(home):
    """The rules the ruleset tool did not build in the rules the import last loaded (its report.json, state DECISION:
    a stock question answered "leave out"), as "rule 100203"; None when no load left a readable report."""
    r = jload(os.path.join(home, "work", "ruleset-migration", "report.json")) if home else None
    if not isinstance(r, dict) or not isinstance(r.get("items"), list):
        return None
    return {"rule " + str(it.get("ref", "")).split(":", 1)[-1] for it in r["items"]
            if isinstance(it, dict) and it.get("kind") == "rule" and it.get("state") == "DECISION"}


def rules_left_by(d, home=""):
    """{"rule 100203": [the Wazuh 4.x stock items it builds on that Wazuh 5.0.4 does not have]}: the custom rules the import
    left out (rules_left). RC 3 test (slot 13): an answer changed to bring a rule back took the item away while the rule
    was still not loaded. What the last load built decides: a rule it did not build stays here whatever the answer says
    now; one it built is gone (the answers alone count when no load left its report)."""
    rs = d.get("ruleset") if isinstance(d.get("ruleset"), dict) else {}
    held = built_left(home)
    on = {}
    for k, e in sorted((rs.get("stock") or {}).items()):
        if not isinstance(e, dict):
            continue
        for u in e.get("used_by") or ["a rule of yours"]:
            r = u.replace("rule:", "rule ")
            if (r in held) if held is not None else e.get("leave_out"):
                on.setdefault(r, []).append(k)
    return on


def left_out_since_built(line, d, home):
    """True for a recommended answer "leave rule N out for now" whose rules a later load built: the person changed the
    answer (RC 3 test: the line stayed in "What the tool decided for you" after the rule was migrated)."""
    m = re.search(r"leave rules? (\d+(?:(?:, | and )\d+)*) out for now", line)
    if not m:
        return False
    ids = {"rule " + x for x in re.findall(r"\d+", m.group(1))}
    return not ids & set(rules_left_by(d, home))


def rules_left(d, recipes=(), home=""):
    """The custom rules the import left out (they build on a 4.x stock rule or decoder Wazuh 5.0.4 does not have): one
    line per custom rule (the rules that build on the same stock items share it), the stock items named in short. One
    rule with <if_level> builds on some 200 stock rules: one line per stock item buried the rest of the list. A rule the
    ruleset tool wrote steps for (recipes: "rule 100806") is named with them, never "set it up again" alone."""
    on = rules_left_by(d, home)
    recipes = {str(x) for x in recipes or []}
    # IDR review (RC 3): a rule that raised its 4.x rule's level or narrowed its match: its own line, what is lost
    lost = ((jload(os.path.join(home, "ruleset-notes.json"), {}) if home else {}) or {}).get("raised") or {}
    out, said = [], set()
    for r in sorted(on):
        w = lost.get(r.split(" ", 1)[-1]) if isinstance(lost, dict) and r not in recipes else None
        if w:
            said.add(r)
            out.append("%s was not migrated: it builds on the Wazuh 4.x %s, which Wazuh 5.0.4 does not have. It %s. Set it "
                       "up again in Wazuh 5.0.4 if you need it." % (r[:1].upper() + r[1:], " and ".join(k.replace(":", " ") for k in on[r]),
                                                                    w.split(" ", 2)[-1]))
    on = {r: k for r, k in on.items() if r not in said}
    by = {}
    for r, keys in sorted(on.items()):
        by.setdefault(tuple(keys), []).append(r)
    for keys, used in sorted(by.items(), key=lambda x: x[1]):
        one, names = len(used) == 1, ", ".join(used)
        what = [k.replace(":", " ") for k in keys]
        if len(what) <= 3:
            what = "the Wazuh 4.x %s" % " and ".join(what)
        else:
            kinds = sorted({k.split(":", 1)[0] for k in keys})
            what = "%d Wazuh 4.x stock %s (%s and %d more)" % (len(what), " and ".join(x + "s" for x in kinds),
                                                               ", ".join(what[:3]), len(what) - 3)
        written = [r for r in used if r in recipes]
        if written and len(written) == len(used):
            todo = "Set %s up by hand with the written steps in %s." % ("it" if one else "them", ", ".join(
                sorted({recipe_place(r, home) for r in written})))
        else:
            todo = "Set %s up again in Wazuh 5.0.4 if you need %s.%s" % ("it" if one else "them", "it" if one else "them", (
                " The written steps for %s are in %s." % (", ".join(written), ", ".join(sorted({recipe_place(r, home) for r in written}))))
                if written else "")
        out.append("%s%s %s not migrated: %s on %s, which Wazuh 5.0.4 does not have. %s" % (
            names[:1].upper(), names[1:], "was" if one else "were", "it builds" if one else "they build", what, todo))
    return out


def managers_here(nodes_file):
    """The names and addresses of the Wazuh 5.0.4 managers (master and workers) of the nodes file."""
    return [str(x) for n in (jload(nodes_file, {}) or {}).get("nodes") or [] if isinstance(n, dict)
            and n.get("role") in ("master", "worker") for x in (n.get("name"), n.get("address")) if x]


RESOLVE_WAIT = 2.0     # seconds for all the names together: a name that does not answer by then is not this machine's


def resolves_here(names, here, wait=RESOLVE_WAIT):
    """RC 3 testing: agents that dial a DNS name of this machine were told, on a same-machine import, that they "still
    report to Wazuh 4.x" and to point their address. The names (not addresses) among `names` that resolve, here and now,
    to an address of this machine (`here`: its addresses and names), lower case. Each name is looked up once, all at
    once, in threads the run does not wait for beyond `wait`."""
    import socket
    import threading
    low = {str(h).lower() for h in here if h}
    ips = {str(h).strip("[]").lower() for h in here if h and is_address(h)}
    todo = sorted({str(n).lower() for n in names if n and not is_address(n) and str(n).lower() not in low})[:50]
    if not todo or not ips:
        return set()
    got = {}

    def look(n):
        try:
            got[n] = {a[4][0].split("%")[0].lower() for a in socket.getaddrinfo(n, None)}
        except (OSError, UnicodeError, ValueError):
            got[n] = set()
    ts = [threading.Thread(target=look, args=(n,), daemon=True) for n in todo]
    for t in ts:
        t.start()
    end = time.time() + wait
    for t in ts:
        t.join(max(0.0, end - time.time()))
    return {n for n in todo if got.get(n) and got[n] & ips}


def same_address(ids, facts, here):
    """True when every one of these agents used, on Wazuh 4.x, only addresses of this machine (the fleet facts' "dialed"):
    Wazuh 5.0.4 on the same machine as Wazuh 4.x. They connect again by themselves; there is nothing to point. A name
    they dial counts as this machine's when it resolves to one of its addresses."""
    here = {str(h).lower() for h in here if h}
    if not (ids and here):
        return False
    here |= resolves_here([d for i in ids for d in (facts.get(i) or {}).get("dialed") or []], here)
    return all((facts.get(i) or {}).get("dialed") and all(str(d).lower() in here for d in facts[i]["dialed"]) for i in ids)


def cert_carries(names, sans):
    """The names and addresses among `names` that the certificate's subjectAltName entries (`sans`) carry, a "*.domain"
    entry included, lower case."""
    low = {str(x).lower() for x in sans or []}
    return {str(n).lower() for n in names if str(n).lower() in low or (
        not is_address(n) and "." in str(n) and "*." + str(n).lower().split(".", 1)[1] in low)}


def same_hosts(facts_doc, managers):
    """True when the address of every Wazuh 4.x manager node (the fleet facts file's "nodes4") is one of the Wazuh 5.0.4
    managers' (`managers`): a cluster migrated on the same hosts. False when the 4.x addresses are not known."""
    old = {str(a).lower() for a in (facts_doc or {}).get("nodes4") or [] if a}
    return bool(old) and old <= {str(h).lower() for h in managers if h}


def agents_wait(ids, facts, now, managers, here, cert=None):
    """RC 3 testing: on a cluster, agents behind a load balancer that were still coming back when the import ended were
    told to be pointed to a manager and named with --agents-moved, although nothing had to change on them. The agents
    among `ids` with nothing to change: every address they dial is (a) a Wazuh 5.0.4 manager's or this machine's (a name
    that resolves to one counts), (b) one the Wazuh 5.0.4 certificate carries (`cert`: the agent listener's certificate
    file; given only when Wazuh 5.0.4 is on the 4.x managers' hosts, same_hosts: on new hosts the address can still lead
    to Wazuh 4.x, see agents_move), or (c) one that another agent already came back through to Wazuh 5.0.4 (connected now, `now`)."""
    dial = lambda i: [str(d).lower() for d in (facts.get(i) or {}).get("dialed") or []]
    ids = [i for i in ids if dial(i)]
    if not ids:
        return []
    ok = {str(h).lower() for h in list(managers) + list(here) if h}
    names = {d for i in ids for d in dial(i)}
    ok |= resolves_here(names, ok)
    sans = cert_names(cert) if cert else None
    ok |= cert_carries(names, sans or [])
    back = set((now or {}).get("on5") or []) | set((now or {}).get("on4") or []) | set((now or {}).get("back") or [])
    ok |= {d for i in back for d in dial(i)}
    return [i for i in ids if all(d in ok for d in dial(i))]


def agents_move(ids, facts, now, managers, here, cert):
    """#1356: the agents among `ids`, on a cluster on new hosts, that only the certificate relates to Wazuh 5.0.4: the
    certificate carries the address they use, but nothing says that it was moved here. Nothing changes on them; the
    address may have to be moved."""
    wait = set(agents_wait(ids, facts, now, managers, here))
    return [i for i in agents_wait(ids, facts, now, managers, here, cert) if i not in wait]


def cmd_agents_wait(facts_path, now_path, nodes_file, cert="", kind="wait"):
    """agents-wait FACTS NOW NODES [CERT] [wait|move]: the IDs of the agents not connected yet with nothing to change on
    them (agents_wait), or whose address may have to be moved here (agents_move), space separated; NOW is the agents'
    state at the end of the import (agents.now)."""
    doc = jload(facts_path, {}) or {}
    facts = doc.get("agents") or {}
    now = jload(now_path)
    if now is None:
        return 0
    pending = [i for i in now.get("disconnected", []) + now.get("never", [])
               if i in now.get("disconnected", []) or (facts.get(i) or {}).get("status") == "active"]
    managers, here, pending = managers_here(nodes_file), env("WM_HOST_ADDRS").split(), sorted(set(pending))
    same = same_hosts(doc, managers)
    if kind == "move":
        got = [] if same else agents_move(pending, facts, now, managers, here, cert or None)
    else:
        got = agents_wait(pending, facts, now, managers, here, (cert or None) if same else None)
    print(" ".join(sorted(got)))
    return 0


def cmd_host_names(facts_path):
    """host-names FACTS: the names the agents dial (fleet facts) that resolve to an address of this machine
    (WM_HOST_ADDRS), space separated: they count as this machine's own."""
    facts = (jload(facts_path, {}) or {}).get("agents") or {}
    print(" ".join(sorted(resolves_here([d for f in facts.values() if isinstance(f, dict) for d in f.get("dialed") or []],
                                        env("WM_HOST_ADDRS").split()))))
    return 0


def cert_names(path):
    """The names and addresses the Wazuh 5.0.4 agent listener's certificate carries (its subjectAltName), or None when it
    cannot be read here."""
    import subprocess
    try:
        p = subprocess.run(["openssl", "x509", "-in", path, "-noout", "-ext", "subjectAltName"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None
    if p.returncode != 0:
        return None
    return [m.strip() for m in re.findall(r"(?:DNS|IP Address):([^,\s]+)", p.stdout.decode(errors="replace"))]


def is_address(x):
    import ipaddress
    try:
        ipaddress.ip_address(str(x).strip("[]"))
        return True
    except ValueError:
        return False


VBOX_NAT = "10.0.2.0/24"     # VirtualBox's NAT network: its address (10.0.2.15) reaches nothing outside the machine


def nat_only(a):
    import ipaddress
    try:
        return ipaddress.ip_address(str(a).strip("[]")) in ipaddress.ip_network(VBOX_NAT)
    except ValueError:
        return False


def agent_addresses(ip, here=(), cert=None, facts=None, nets=None):
    """The addresses of this machine to offer the agents as their manager address, best first: those the Wazuh 5.0.4
    certificate carries and that are on the network the agents' connections came from (the address Wazuh 4.x saw each
    agent at), else either of them (several: all, the person picks), else this machine's first address. A VirtualBox NAT
    address (10.0.2.15 on the OVA) is never offered when another one is known: the agents cannot reach it. nets: this
    machine's addresses with their prefix ("198.51.100.30/24"; WM_HOST_NETS)."""
    import ipaddress
    addrs = []
    for a in [ip] + list(here or []):
        a = str(a or "").strip()
        if a and is_address(a) and a not in addrs and not ipaddress.ip_address(a.strip("[]")).is_loopback:
            addrs.append(a)
    if not addrs:
        return [ip] if ip else []
    sans = {x.lower() for x in (cert_names(cert) or [])} if cert else set()
    incert = [a for a in addrs if a.lower() in sans]
    seen = []
    for f in (facts or {}).values():
        x = str((f or {}).get("ip") or "")
        if is_address(x):
            seen.append(ipaddress.ip_address(x))
    near = []
    for n in (env("WM_HOST_NETS").split() if nets is None else nets):
        try:
            i = ipaddress.ip_interface(n)
        except ValueError:
            continue
        if str(i.ip) in addrs and str(i.ip) not in near and any(x in i.network and x != i.ip for x in seen):
            near.append(str(i.ip))
    pick = [a for a in incert if a in near] or incert or near
    reach = [a for a in pick if not nat_only(a)]
    if reach:
        return reach
    # nothing tells which one the agents reach: this machine's first address (its main one), never a NAT-only one when
    # it has another
    return ([a for a in addrs if not nat_only(a)] or addrs)[:1]


def addresses_words(addrs, inside=False):
    """One address as it is; several: each, and to pick the one the agents reach (inside: for a parenthesis)."""
    addrs = list(addrs)
    if len(addrs) <= 1:
        return addrs[0] if addrs else ""
    s = ", ".join(addrs[:-1]) + " or " + addrs[-1]
    return s + (": pick the one your agents reach" if inside else " (pick the one your agents reach)")


def cmd_agent_address(facts_path="", cert=""):
    """agent-address [FACTS [CERT]]: the address(es) of this machine to offer the agents (agent_addresses), in words for
    a parenthesis; this machine's first address when nothing better is known."""
    facts = (jload(facts_path, {}) or {}).get("agents") if facts_path else {}
    here = env("WM_HOST_ADDRS").split()
    print(addresses_words(agent_addresses(here[0] if here else "", here, cert or None, facts or {}), inside=True))
    return 0


def names_todo(names, cert, ip):
    """A name the agents dial must be in the Wazuh 5.0.4 certificate for their upgrade (the installer checks it): one
    line when the certificate does not carry it (or cannot be read, then said as a condition)."""
    sans = cert_names(cert) if cert else None
    low = {x.lower() for x in sans or []}
    miss = [n for n in names if not is_address(n) and n.lower() not in low
            and not any(s.startswith("*.") and "." in n and n.lower().split(".", 1)[1] == s[2:] for s in low)]
    if not miss:
        return []
    how = ("which the Wazuh 5.0.4 certificate does not carry" if sans is not None else
           "which must be in the Wazuh 5.0.4 certificate (sudo openssl x509 -in /etc/wazuh-manager/certs/remoted.pem -noout "
           "-ext subjectAltName shows what it carries)")
    return ["Your agents reach the manager by the name%s %s, %s: their upgrade to Wazuh 5.0.4 needs it there (migration guide, "
            "\"Adding an address to the Wazuh manager certificate\"), or change their manager address to %s before you "
            "upgrade them." % ("s" if len(miss) > 1 else "", ", ".join(miss), how, ip or "this machine's address")]


def old_machines_todo(fmt, here):
    """A migration to new machines leaves Wazuh 4.x where it was, as the export left it (manager and Filebeat stopped and
    disabled; the indexer, the dashboard and the data in place): one line saying so and what to do with it. Nothing when
    this machine is the 4.x one (its name or address is one of this machine's)."""
    src = (fmt or {}).get("source") or {}
    here = {str(h).lower() for h in here if h}
    here |= {h.split(".", 1)[0] for h in here if not is_address(h)}
    nodes = [n for n in src.get("nodes") or [] if isinstance(n, dict)]
    if nodes:
        names = [str(n.get("name") or n.get("address")) for n in nodes]
        seen = {str(x).lower() for n in nodes for x in (n.get("name"), n.get("address")) if x}
        seen |= {x.split(".", 1)[0] for x in seen if not is_address(x)}
    else:
        names = [str(src.get("host") or "")] if src.get("host") else []
        seen = {names[0].lower(), names[0].lower().split(".", 1)[0]} if names else set()
    if not names or not here or seen & here:
        return []
    many = len(names) > 1
    who = (", ".join(names[:-1]) + " and " + names[-1]) if many else names[0]
    return ["Wazuh 4.x on %s (the machine%s the file was exported from) stays as the export left it: the manager%s and Filebeat "
            "stopped and disabled (unless you started them again), the indexer, the dashboard and the data still there. Once Wazuh 5.0.4 works as you want, "
            "remove Wazuh 4.x from %s, or retire %s; until then %s your way back." % (
                who, "s" if many else "", "s" if many else "", "them" if many else "it", "them" if many else "the machine",
                "they are" if many else "it is")]


# what the "Point your agents to Wazuh 5.0.4" section of report.md fills in (agents_todo sets it): the addresses the agents
# use now, the address(es) to give them, the agents to name with --agents-moved, the commands
POINT = {}


def agents_todo(cmd, cluster, nodes_file, ip, state, facts_path, here=(), cert=None):
    POINT.clear()
    now = jload(os.path.join(state, "agents.now"))
    alt, repointed = "", []     # the other way to point them, with its own command; a cluster's agents to name
    doc = jload(facts_path, {}) or {}
    facts = doc.get("agents", {})
    if not cluster:     # the address(es) to offer: one the agents can reach, never a NAT-only one when another is known
        own = [ip] + [h for h in here if is_address(h)]
        ip_words = addresses_words(agent_addresses(ip, here, cert, facts)) or ip
        ip_inside = addresses_words(agent_addresses(ip, here, cert, facts), inside=True) or ip
    else:
        own, ip_words, ip_inside = [ip], ip, ip
    on4x = [i for i in (now or {}).get("never", []) if (facts.get(i) or {}).get("status") == "active"]
    # the agents the "Point" line is about: those not connected yet (every agent when Wazuh 5.0.4 could not be read)
    pending = sorted(set((now or {}).get("disconnected", []) + on4x)) if now is not None else sorted(facts)
    waiting, wait_line, move_line = [], "", ""
    if cluster:
        m = [n for n in (jload(nodes_file, {}) or {}).get("nodes") or [] if n.get("role") in ("master", "worker")]
        # RC 3 testing: agents still coming back through a load balancer were told to be pointed to a manager and named
        # with --agents-moved. Nothing changes on an agent whose addresses are the managers', ones the Wazuh 5.0.4
        # certificate carries (on the same hosts), or ones other agents already came back through (agents_wait): they
        # are told to wait. On new hosts, the certificate's addresses may still lead to Wazuh 4.x (agents_move)
        managers = managers_here(nodes_file)
        same5 = same_hosts(doc, managers)
        waiting = agents_wait(pending, facts, now, managers, here, cert if same5 else None)
        moving = [] if same5 else agents_move(pending, facts, now, managers, here, cert)
        n4w = len((now or {}).get("on4", [])) + len((now or {}).get("back") or [])
        if waiting:
            nw = len(waiting)
            dials = sorted({str(d) for i in waiting for d in (facts.get(i) or {}).get("dialed") or []})
            wait_line = "%s already use%s the address of this cluster (%s): nothing to change on %s. Once %s connected, run: " \
                        "sudo %s import --upgrade-agents%s" % (
                            "Your agents" if not n4w and nw == len(pending) else "The %d agent%s not connected yet" % (nw, "" if nw == 1 else "s"),
                            "s" if (n4w or nw < len(pending)) and nw == 1 else "", ", ".join(dials),
                            "it" if nw == 1 else "them", "it shows as" if nw == 1 else "they show as", cmd,
                            " (it upgrades the connected ones too)" if n4w else "")
        if moving:
            nm = len(moving)
            dials = sorted({str(d) for i in moving for d in (facts.get(i) or {}).get("dialed") or []})
            whole = not n4w and nm == len(pending)
            move_line = "%s use%s %s, which the Wazuh 5.0.4 certificate carries. If %s still lead%s to Wazuh 4.x, point %s to " \
                        "this cluster now. Once %s connected, run: sudo %s import --upgrade-agents%s" % (
                            "Your agents" if whole else "The %d agent%s not connected yet" % (nm, "" if nm == 1 else "s"),
                            "s" if not whole and nm == 1 else "", ", ".join(dials),
                            "it" if len(dials) == 1 else "they", "s" if len(dials) == 1 else "",
                            "it" if len(dials) == 1 else "them",
                            "it shows as" if not whole and nm == 1 else "they show as", cmd,
                            " (it upgrades the connected ones too)" if n4w else "")
        pending = [i for i in pending if i not in waiting and i not in moving]
        where = "the Wazuh 5.0.4 managers (%s)" % ", ".join("%s %s" % (n["name"], n["address"]) for n in m)
        by_node = node_words(m, {i: f for i, f in facts.items() if i in pending}, jload(os.path.join(state, "match.json"), {}) or {})
        if by_node:
            where = by_node
        # an agent whose 4.x address is none of those is re-pointed by the person, which the tool cannot see: it is
        # upgraded only when named (--agents-moved), as on an all-in-one; the IDs are the tool's own (digits only)
        repointed = sorted(i for i in pending if re.fullmatch(r"\d+", str(i)) and (facts.get(i) or {}).get("dialed"))
    else:
        where = "this machine%s" % (" (%s)" % ip_inside if ip_inside else "")
        # the address the agents use, when it is not this machine's own (an Elastic IP, a NAT or load balancer address, a
        # DNS name): moving it here is the change; this machine's private address is the other way
        dials = sorted({str(d) for i in pending for d in (facts.get(i) or {}).get("dialed") or []} - set(own) - set(here))
        if dials:
            where = "this machine: move the address they use (%s) to it, for example an Elastic IP, a NAT rule or a DNS " \
                    "name" % ", ".join(dials)
            # an agent whose address is changed on it is upgraded only when it is named (--agents-moved): the tool cannot
            # see the change, and the address it knows is not in the certificate
            moved = sorted(i for i in pending if set(map(str, (facts.get(i) or {}).get("dialed") or [])) & set(dials))
            alt = "; or change it on each agent to %s, then run: sudo %s import --upgrade-agents --agents-moved %s" % (
                ip_words or "this machine's address", cmd, ",".join(moved))
    up = "sudo %s import --upgrade-agents" % cmd
    point_up = "%s --agents-moved %s" % (up, ",".join(repointed)) if cluster and repointed else up
    old4 = sorted({str(d) for i in pending for d in (facts.get(i) or {}).get("dialed") or [] if is_plain_address(d)})
    POINT.update(old=old4, new=("" if cluster else ip_words), where=where, up=up, cluster=cluster,
                 moved=",".join(sorted(i for i in pending if re.fullmatch(r"\d+", str(i)) and (
                     not (facts.get(i) or {}).get("dialed") or set(map(str, facts[i]["dialed"])) - set(own) - set(here))))
                 if not cluster else ",".join(repointed))
    out = []
    same = not cluster and same_address([i for i in pending if (facts.get(i) or {}).get("status") == "active"] if now is None
                                        else pending, facts, here)
    if now is None:
        if same:
            return ["Your agents already use the address of %s: nothing to change on them. Once they show as connected, "
                    "run: %s" % (where, up)] + windows_line(facts, {}, up)
        told = [l for l in (wait_line, move_line) if l]
        if told and not pending:
            return told + windows_line(facts, {}, up)
        return told + [
            "Point your agents to %s; once they show as connected, run: %s%s" % (where, point_up, alt)] + windows_line(facts, {}, up)
    n4 = len(now.get("on4", [])) + len(now.get("back") or [])
    nd = len(pending) if cluster else len(now.get("disconnected", [])) + len(on4x)
    if wait_line:
        out.append(wait_line)
        n4 += len(waiting)        # the point line below is about the others: "the N agents not connected yet"
    if move_line:
        out.append(move_line)
        n4 += len(moving)
    if now.get("off5"):
        out.append("Agent%s %s %s on Wazuh 5.0.4 but %s not connect: the log on the agent (ossec.log) says why; most often the "
                   "address %s for the manager is not one Wazuh 5.0.4 accepts." % (
                       "" if len(now["off5"]) == 1 else "s", ", ".join(now["off5"]), "is" if len(now["off5"]) == 1 else "are",
                       "does" if len(now["off5"]) == 1 else "do", "it uses" if len(now["off5"]) == 1 else "they use"))
    if nd and same:
        out.append("%s already use%s the address of %s: nothing to change on %s. Once %s connected, run: %s%s" % (
            "Your agents" if not n4 else "The %d agent%s not connected yet" % (nd, "" if nd == 1 else "s"),
            "s" if n4 and nd == 1 else "", where, "it" if n4 and nd == 1 else "them",
            "it shows as" if n4 and nd == 1 else "they show as", up, " (it upgrades the connected ones too)" if n4 else ""))
    elif nd and not n4:
        out.append("Point your agents to %s, then run: %s%s" % (where, point_up, alt))
    elif nd and n4:
        out.append("Point the %d agent%s not connected yet to %s, then run: %s (it upgrades the connected ones too)%s" % (
            nd, "" if nd == 1 else "s", where, point_up, alt))
    elif n4 and not (wait_line or move_line):
        out.append("Upgrade your agents to Wazuh 5.0.4: %s" % up)
    w = windows_line(facts, now, up)
    if w:      # the plain upgrade line gives way to it (the same command)
        out = [l for l in out if not l.startswith("Upgrade your agents to Wazuh 5.0.4: ")]
    if not cluster:      # a cluster's agent upgrade says it per node (the certificate of the node each agent reaches)
        on4 = [i for i in set(pending) | set(now.get("on4") or []) | set(now.get("back") or [])]
        out += names_todo(sorted({str(d) for i in on4 for d in (facts.get(i) or {}).get("dialed") or []} - set(here)), cert, ip_words)
    return out + w


def node_words(nodes5, facts, match):
    """Which Wazuh 5.0.4 manager each agent goes to, on a cluster: the one that took the settings of the Wazuh 4.x manager
    the agent reported to (fleet facts "node4", match.json "pairs"). Without the agents' 4.x managers (an older export),
    which Wazuh 5.0.4 manager took which 4.x manager's place. "" when neither is known."""
    addr = {n["name"]: n.get("address") for n in nodes5}
    back = {}
    for n5, n4 in (match.get("pairs") or {}).items():
        if n4 and n5 in addr:
            back.setdefault(n4, n5)
    if not back:
        return ""
    groups = {}
    for i, f in sorted(facts.items()):
        n5 = back.get(f.get("node4"))
        if n5:
            groups.setdefault(n5, []).append(i)
    if groups and sum(len(v) for v in groups.values()) == len(facts):
        return "their Wazuh 5.0.4 manager: %s" % "; ".join(
            "%s to %s %s" % (", ".join(ids), n5, addr[n5]) for n5, ids in sorted(groups.items(), key=lambda x: x[1][0]))
    return "the Wazuh 5.0.4 manager that took the place of the Wazuh 4.x manager each one used (%s)" % "; ".join(
        "%s's agents to %s %s" % (n4, n5, addr[n5]) for n4, n5 in sorted(back.items()))


def windows_line(facts, now, up):
    """B12 (E24-events): a 4.x Windows agent's event-log events are not analysed by Wazuh 5.0.4 until the agent runs Wazuh 5.0.4: one
    plain line when the file has Windows agents not on Wazuh 5.0.4 yet."""
    on5 = set(now.get("on5") or []) | set(now.get("off5") or [])
    if any(((a or {}).get("os") or {}).get("platform") == "windows" and i not in on5 for i, a in (facts or {}).items()):
        # the trade-off, as the guide says it: an upgraded agent cannot go back to Wazuh 4.x
        return ["Windows event logs from your Windows agents are not analysed until those agents are upgraded (%s). An "
                "upgraded agent cannot go back to Wazuh 4.x: upgrade them once you no longer need the rollback." % up]
    return []


def ruleset_notes_todo(home, cmd, infile, flow, not_loaded=()):
    """What the person's rules do differently on Wazuh 5.0.4 (mig_helper ruleset-notes, import/ruleset-notes.json): the
    rules that can still give a finding together with another rule for the same event, the cluster's managers that
    alerted from different levels, and the decoder fields whose values are not kept, each with what to do. The
    conversion itself is the ruleset tool's."""
    n = jload(os.path.join(home, "ruleset-notes.json")) if home else None
    if not isinstance(n, dict):
        return []
    rep = os.path.join(home, "reports", "ruleset-report.md")
    out = []
    sh, pos = n.get("shadowed") or {}, [p for p in n.get("possible") or [] if str(p) not in set(not_loaded)]
    if sh or pos:
        said = "; ".join("the events of rule %s also give a finding of rule %s" % (r, " and ".join(o)) for r, o in sorted(sh.items()))
        if pos:     # with none seen in the check, the rules that can do it are the list itself ("can do the same" of nothing)
            said += ("; rule%s %s can do the same" if said else "rule%s %s") % ("" if len(pos) == 1 else "s", ", ".join(sorted(pos)))
        out.append("Some events %s a finding of two of your rules where Wazuh 4.x gave one alert: %s. Each migrated rule "
                   "leaves out the events of its child rules and of the rules Wazuh 4.x tried before it, but not when the "
                   "other rule is a Wazuh 5.0.4 rule or its conditions cannot be left out. What to do: read \"Rules that "
                   "can give a finding together\" in %s." % ("give" if sh else "can give", said, rep))
    lv = n.get("alert_levels") or {}
    if lv:
        levels = ", ".join(["the master %s" % lv.get("master")] + ["%s %s" % (k, v) for k, v in sorted((lv.get("nodes") or {}).items())])
        out.append("Your Wazuh 4.x managers alerted from different levels (<alerts><log_alert_level> of ossec.conf: %s). "
                   "Your rules follow the lowest, %s, so a rule that gave alerts on any manager gives findings; on the "
                   "managers that had a higher level, the rules between the two levels now give findings Wazuh 4.x did not "
                   "give there. What to do: nothing, unless you do not want those findings (read \"Your managers alerted "
                   "from different levels\" in %s)." % (levels, lv.get("used"), rep))
    ns = n.get("not_stored") or {}
    if ns:
        pr = n.get("proposed") or {}
        out.append("Some fields of your decoders are not kept on Wazuh 5.0.4 (%s): your rules still check them, but their "
                   "values are not stored in the events, and finding titles leave them out.%s To keep one, map it to a "
                   "Wazuh 5.0.4 field in %s (section \"ruleset\", \"fields\": \"action\": \"map\", \"wcs\": the field; the "
                   "field names are in %s), "
                   "then run: sudo %s import %s --only ruleset (migration guide, \"Differences in rule behavior\")." % (
                       "; ".join("decoder %s: %s" % (d, ", ".join(f)) for d, f in sorted(ns.items())),
                       (" The decisions file proposes a field for %s: to accept one, set \"wcs\" to the proposed field." % "; ".join(
                           "%s (%s)" % (f, w) for f, w in sorted(pr.items()))) if pr else "",
                       flow or "the decisions file", os.path.join(home, "reports", "wazuh-5.0.4-fields.csv"), cmd, infile))
    return out


END_WORDS = {"agents": "your agents", "users": "users", "settings": "settings", "ruleset": "your rules", "dashboards": "dashboards",
             "alerts": "old alerts", "archives": "archives"}


def and_list(xs):
    xs = list(xs)
    return xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " and " + xs[-1] if xs else ""


def agents_known5(state):
    """How many agents Wazuh 5.0.4 has registered (the manager itself aside), read at the end of a run that did not take
    the file's agents (state/agents.known); 0 when it could not be read. A run that does not take the agents part does not
    open it, so the file's own agent IDs are not at hand here."""
    k = jload(os.path.join(state, "agents.known"))
    if not isinstance(k, dict):
        return 0
    return len({str(i) for v in k.values() if isinstance(v, list) for i in v} - {"000"})


TODO_GROUPS = ("agents.notloaded", "parts.notloaded", "users", "alerts.roles", "settings", "ruleset", "alerts.retention", "archives.retention", "dashboards.left", "users.left",
               "alerts.left", "archives.left", "settings.agent000", "agents", "oldhosts")


def is_plain_address(x):
    """An address as the tool prints it in a command or a file line: an IP address or a host name of letters, digits,
    dots, hyphens and underscores (the agents' own reports are checked where they enter; this keeps the report's lines
    to the same set)."""
    x = str(x or "")
    return bool(x) and len(x) <= 253 and (is_address(x) or bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", x)))


POINT_GUIDE = "migration guide, \"Pointing the Wazuh agents to Wazuh 5.0\""


def point_section(cmd, fmt=None):
    """report.md's "Point your agents to Wazuh 5.0.4": the two ways, with the addresses the tool knows filled in (the one
    the agents use now, the one to give them), the file and the restart on each system, and the commands that follow.
    [] when no agent is to be pointed (POINT empty: the agents already use this machine's address)."""
    if not POINT:
        return []
    olds = list(POINT.get("old") or [])
    if not olds and not POINT.get("cluster"):     # what the agents dial was not read: the Wazuh 4.x machine's addresses
        here = set(env("WM_HOST_ADDRS").split())
        olds = [a for a in ((fmt or {}).get("source") or {}).get("addresses") or [] if is_plain_address(a) and a not in here][:3]
    old = ", ".join(olds) or "the address of your Wazuh 4.x manager"
    new = POINT.get("new") or ""
    one_old = olds[0] if len(olds) == 1 else "OLD-ADDRESS"
    one_new = new if is_plain_address(new) else "NEW-ADDRESS"
    up = POINT.get("up") or "sudo %s import --upgrade-agents" % cmd
    moved = POINT.get("moved") or ""
    r = ["## Point your agents to Wazuh 5.0.4", "",
         "Your agents still send to Wazuh 4.x, at %s. Wazuh 4.x cannot change an agent's manager address from the manager: "
         "this step is yours. There are two ways." % old, "",
         "**The simplest: move the address.** Give the address the agents use (%s) to the Wazuh 5.0.4 machine: move the DNS "
         "name, the Elastic IP, the NAT rule or the load balancer target. Nothing changes on the agents: they reconnect by "
         "themselves. Once they show as connected, run: %s" % (old, up), "",
         "**Or change the address on each agent.** In the agent's ossec.conf, inside `<client><server>`, change "
         "`<address>%s</address>` to `<address>%s</address>`%s%s, then restart the agent:" % (
             one_old, one_new, " (OLD-ADDRESS: the one your agents use now)" if one_old == "OLD-ADDRESS" else "",
             (" (%s: the address of %s)" % (one_new, POINT.get("where") or "this machine")) if one_new == "NEW-ADDRESS"
             else (" (or another address of this machine your agents reach: %s)" % new if "," in new or " or " in new else "")), "",
         "| System | File | Restart |", "| - | - | - |",
         "| Linux | `/var/ossec/etc/ossec.conf` | `sudo systemctl restart wazuh-agent` |",
         "| Windows | `C:\\Program Files (x86)\\ossec-agent\\ossec.conf` | `Restart-Service WazuhSvc` (PowerShell, as Administrator) |",
         "| macOS | `/Library/Ossec/etc/ossec.conf` | `sudo /Library/Ossec/bin/wazuh-control restart` |", "",
         "The restart drops the events the agent kept while Wazuh 4.x was stopped. With many agents, make the change with "
         "your own tools (Ansible, a Windows GPO, ...). Once they show as connected, run: %s" % (
             ("%s --agents-moved %s" % (up.split(" --agents-moved")[0], moved)) if moved else up), "",
         "More in the %s." % POINT_GUIDE, ""]
    return r


NOT_CARRIED = re.compile(r"\b(?:was|were) not migrated\b|\b(?:is|are) not carried\b")
SHORT_ORDER = {"agents.notloaded": 0, "parts.notloaded": 0, "agents": 2, "users": 3, "alerts.roles": 3, "settings.agent000": 6,
               "oldhosts": 7}
SHORT_MAX = 80     # the words of a short line before its pointer (each line stays near 110 characters)


def first_clause(t, limit=SHORT_MAX):
    """The lead of a "To do later" line: up to its first ": ", ". " or "; " outside parentheses and quotes; parentheses
    dropped and the words cut when it is still long."""
    depth, quoted = 0, False
    for i, ch in enumerate(t):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == '"':
            quoted = not quoted
        elif depth == 0 and not quoted and t[i:i + 2] in (": ", ". ", "; "):
            t = t[:i]
            break
    t = t.rstrip(" .,;:")
    if len(t) > limit:
        t = re.sub(r"\s*\([^()]*\)", "", t)
    if len(t) > limit:
        t = t[:limit].rsplit(" ", 1)[0].rstrip(" ,;:") + " ..."
    return t


def carried_count(group, line):
    """(what, how many) of a "not migrated" / "not carried" line, for the one short line that groups them; None for any
    other line."""
    if not NOT_CARRIED.search(line):
        return None
    if re.match(r"^The \S+ module ran on your Wazuh 4\.x manager", line):
        return "manager module", 1
    m = re.search(r"Advanced settings are not carried: (.*?)\. Set them", line)
    if m:
        return "dashboard setting", len([x for x in m.group(1).split(", ") if x.strip()])
    subject = re.split(r"\s+(?:was|were) not migrated\b", line, 1)[0]
    if group == "ruleset":
        return "rule", max(1, len(re.findall(r"\b\d{3,}\b", subject)))
    if group == "settings" and re.match(r"^(The setting |The \S+ section |An? )", subject):
        return "setting", 1
    if group == "settings":
        bare = re.sub(r"\s*\([^()]*\)", "", subject)
        return "setting", max(1, len([x for x in re.split(r",\s*|\s+and\s+", bare) if x.strip()]))
    return None


def plural(n, what):
    return "%d %s%s" % (n, what, "" if n == 1 else "s")


def recipe_kinds(l):
    """ "1 rule and 1 decoder" from a To do line naming them ("2 of your rules ... (rule 100203, decoder migtest): ..."),
    the count alone ("2 rules") when it names none."""
    m = re.search(r"\(([^)]*)\)", l.split(":")[0])
    counts, kind = {}, "rule"
    for x in (m.group(1).split(", ") if m else []):
        w = x.split(" ", 1)
        if len(w) == 2 and w[0].rstrip("s") in ("rule", "decoder", "list"):
            kind = w[0].rstrip("s")
        counts[kind] = counts.get(kind, 0) + 1
    if not counts:
        return plural(int(l.split(" ", 1)[0]), "rule")
    return " and ".join(plural(n, k) for k, n in counts.items())


# agents_todo's line for a cluster's agents on new hosts whose address the certificate carries (agents_move)
MOVE_LINE = r"^(?:Your agents use |The \d+ agents? not connected yet uses? )\S.*, which the Wazuh 5\.0\.\d+ certificate carries\. "


def short_todo(pairs, cmd):
    """J1 (manual test: "to do later is huge"): the screen's "To do later", one short line per item, the most
    urgent first (pointing and upgrading the agents), each ending with where its details are (report.md's item, or a
    guide page); the things not carried, which ask nothing unless the person needs them, in one line with counts. The
    report keeps every line whole. pairs: [(group, line)] in the report's order (its items numbered from 1)."""
    out, grouped = [], []
    for k, (g, l) in enumerate(pairs, 1):
        at = "report.md, item %d" % k
        c = carried_count(g.split(".")[0], l)
        if c and g.split(".")[0] in ("settings", "ruleset", "dashboards"):
            grouped.append((k, c))
            continue
        rank = SHORT_ORDER.get(g, 5)
        if g == "agents" and re.match(r"^(Point your agents to |Point the \d+ agents? not connected yet to )", l):
            rank = 1
            t = ("Point your Wazuh agents to Wazuh 5.0, then upgrade them (guide \"Pointing the Wazuh agents to Wazuh 5.0\")"
                 if l.startswith("Point your") else
                 "Point the Wazuh agents not connected yet to Wazuh 5.0, then upgrade them (%s)" % at)
        elif g == "agents" and re.match(r"^(Your agents already use the address of |The \d+ agents? not connected yet already uses? )", l):
            rank = 1
            t = "Upgrade your Wazuh agents once they show as connected: %s" % l.rsplit("run: ", 1)[-1].split(" (it upgrades")[0]
        elif g == "agents" and re.match(MOVE_LINE, l):
            rank = 1
            t = "Point the address your Wazuh agents use to Wazuh 5.0 if you have not, then upgrade them (%s)" % at
        elif g == "agents" and l.startswith("Upgrade your agents to Wazuh 5.0.4: "):
            rank, t = 1, l
        elif g == "agents" and l.startswith("Windows event logs from your Windows agents"):
            rank, t = 2, "Upgrade your Windows Wazuh agents: Wazuh 5.0 doesn't analyze their event logs until then (%s)" % at
        elif g == "settings.agent000":
            t = "Install a Wazuh agent on %s to monitor it (guide \"Monitoring the Wazuh manager host\")" % (
                "this host" if "its own machine" in l else "each manager host")
        elif g == "oldhosts":
            m = re.match(r"^Wazuh 4\.x on (.*?) \(the machines? ", l)
            t = "Remove Wazuh 4.14 from %s when Wazuh 5.0 works as you expect (%s)" % (
                m.group(1) if m else "the old machine", at)
        elif re.match(r"^(\d+) of your rules cannot be written as Wazuh 5\.0\.\d+ rules", l):
            dec = re.search(r"\(.*\b(decoders?) ", l.split(":")[0])
            t = "Set up %s by hand%s (%s)" % (recipe_kinds(l), "; the %s events are lost until then" % (
                "decoders'" if "decoders" in recipe_kinds(l) else "decoder's") if dec else ". The report has the steps", at)
        elif g == "ruleset" and l.startswith("The ruleset tool failed on "):     # #1322 (recipe_todo, RM-X-INTERNAL)
            m = re.match(r"^The ruleset tool failed on (.+?): ", l)
            t = "Set %s up by hand and report the ruleset tool's error to Wazuh (%s)" % (m.group(1) if m else "the rules", at)
        elif l.startswith("Switch raw events on to keep every event"):
            t = "Switch raw events on to keep every event, as Wazuh 4.14 archives did (%s)" % at
        elif g == "ruleset" and l.startswith("Set up by hand on Wazuh 5.0.4 your rule "):
            m = re.match(r"^Set up by hand on Wazuh 5\.0\.\d+ your rule ([^\s,:]+)", l)
            t = "Set up rule %s by hand: Wazuh 5.0 refuses it (%s)" % (m.group(1), at)
        elif g == "ruleset" and re.match(r"^Your rules? [\d, ]+(?: and \d+ more)?(?: \(of [^)]*\))? (?:is|are) loaded, but no detector runs", l):
            m = re.match(r"^Your (rules?) ([\d, ]+(?: and \d+ more)?)", l)
            one = m.group(1) == "rule"
            t = "Your %s %s %s no findings: no detector runs %s (%s)" % (m.group(1), m.group(2).strip(), "gives" if one else "give",
                                                                       "it" if one else "them", at)
        elif g == "ruleset" and l.startswith("Switch your rules on: "):
            t = "Switch your rules on when ready: %s (%s)" % ("sudo " + l.rsplit("sudo ", 1)[1], at)
        elif g in ("agents.notloaded", "parts.notloaded") and "sudo " in l:
            m = re.match(r"^Not loaded yet: ([^(.]+?)(?: \(|\.)", l)       # "Old alerts and archives not loaded yet: sudo ..."
            t = "%s: %s" % (m.group(1)[:1].upper() + m.group(1)[1:] + " not loaded yet" if m else first_clause(l, 60),
                            "sudo " + l.rsplit("sudo ", 1)[1])
        else:
            t = "%s (%s)" % (first_clause(l), at)
        out.append((rank, k, t))
    if grouped:
        counts = {}
        for _, (what, n) in grouped:
            counts[what] = counts.get(what, 0) + n
        what = and_list([plural(n, w) for w, n in counts.items()])
        where = "(report.md, item%s %s)" % ("" if len(grouped) == 1 else "s", and_list([str(k) for k, _ in grouped]))
        line = "Set up again, if you need them: %s that the migration doesn't carry %s" % (what, where)
        if len(docs_words(line)) > 110:                 # the screen's limit: the report.md items say what is not carried
            line = "Set up again, if you need them: %s %s" % (what, where)
        out.append((5.5, grouped[0][0], line))
    return [docs_words(t) for _, _, t in sorted(out, key=lambda x: (x[0], x[1]))]


def docs_words(t):
    """The docs team's words for the screen's "To do later" (RC3): "Wazuh agents", "Wazuh 4.14" and "Wazuh 5.0", "analyze".
    A command, a path or an option is left as it is: a line's command runs from "sudo " to its end."""
    t, sudo, cmd = t.partition("sudo ")
    t = re.sub(r"Wazuh 4\.x\b", "Wazuh 4.14", t)
    t = re.sub(r"(?<![\w./-])4\.x\b", "Wazuh 4.14", t)
    t = re.sub(r"Wazuh 5\.0\.\d+\b", "Wazuh 5.0", t)
    # a tag (<agent>) or a file name (agent.conf) is left as it is
    t = re.sub(r"(?<![\w./<-])(?<!Wazuh )agent(s?)\b(?![\w>-]|\.\w)", r"Wazuh agent\1", t)
    t = re.sub(r"(?<![\w./<-])(?<!Wazuh )Agent(s?)\b(?![\w>-]|\.\w)", r"Wazuh agent\1", t)
    return t.replace("analysed", "analyzed").replace("analyse ", "analyze ") + sudo + cmd


def todo_union(home, groups, sel):
    return [l for _, l in todo_pairs(home, groups, sel)]


def todo_pairs(home, groups, sel):
    """B12 (E23-aio-same A4): the "To do later" list shrank on a later run that loaded only some parts (--only): a part this
    run did not take keeps the lines an earlier run gave it (import/todo-open.json); a part it took has this run's."""
    p = os.path.join(home, "todo-open.json")
    saved = jload(p, {}) or {}
    for g in TODO_GROUPS:
        if g.split(".")[0] in sel or g in ("agents.notloaded", "parts.notloaded", "oldhosts"):
            saved[g] = groups.get(g, [])
        elif (g not in saved or g == "users") and groups.get(g):
            # a part an earlier run loaded and then stopped before its report (a later step failed): its lines are this
            # run's, never left out. The users replaced are read from the import's own file (users-replaced.json, kept
            # until the next users import), so this run's lines are right even over an earlier run's empty ones
            saved[g] = groups[g]
    try:
        write(p, json.dumps(saved, indent=1) + "\n")
    except OSError:
        pass
    return [(g, l) for g in TODO_GROUPS for l in (saved.get(g) or [])]


def enrollment_todo(bundle, home="", cluster=False, nodes_file="", match=None):
    """Wazuh 4.x let agents enroll without a password, and Wazuh 5.0.4 kept its own rule (settings_stage.py
    keep_5x_enrollment): one line saying what that means and how a new agent enrolls. Read from the import's own state
    (home/enrollment-kept/<Wazuh 5.0.4 manager>.json, written by the settings step), which a stopped run's cleanup leaves
    in place, and from the candidate folders when this run still has them. On a cluster each manager has its own file:
    the line names the Wazuh 4.x managers it applies to (match.json "pairs": whose settings each one took), since another
    manager may have had a password, which the import carried."""
    nodes = [n for n in (jload(nodes_file, {}) or {}).get("nodes") or [] if isinstance(n, dict)] if nodes_file else []
    master5 = next((n.get("name") for n in nodes if n.get("role") == "master"), "")
    kept = {}
    for p in (glob.glob(os.path.join(home, "enrollment-kept", "*.json")) if home else []):
        kept[os.path.basename(p)[:-len(".json")]] = jload(p, {}) or {}
    for p in glob.glob(os.path.join(bundle, "settings", "candidate", "auth-kept-5x.json")):
        kept.setdefault(master5, jload(p, {}) or {})
    for p in glob.glob(os.path.join(bundle, "settings", "nodes", "*", "candidate", "auth-kept-5x.json")):
        kept.setdefault(os.path.basename(os.path.dirname(os.path.dirname(p))), jload(p, {}) or {})
    opened = [n for n, k in sorted(kept.items()) if isinstance(k, dict) and (k.get("use_password") or k.get("disabled"))]
    if not opened:
        return []
    who = "Wazuh 4.x"
    if cluster:
        pairs = (match or {}).get("pairs") or {}
        role5 = {n.get("name"): n.get("role") for n in nodes}
        m4 = pairs.get(master5)
        named = {}
        for n5 in opened:
            if n5:
                n4 = pairs.get(n5) or n5
                named.setdefault(n4, "master" if (n4 == m4 if m4 else role5.get(n5) == "master") else "worker")
        if named:
            by = [(r, [n for n in sorted(named) if named[n] == r]) for r in ("master", "worker")]
            who = "Your Wazuh 4.x " + " and ".join("%s%s %s" % (r, "s" if len(ns) > 1 else "", ", ".join(ns)) for r, ns in by if ns)
    return [who + " let new agents enroll without a password; Wazuh 5.0.4 keeps asking for one. Your agents already "
            "registered are not affected. A new agent enrolls with the password in /etc/wazuh-manager/authd.pass, or with a "
            "one-time token: sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address <the "
            "manager's address your agents use> --max-uses 1"]


def users_todo(home):
    """The users import replaced Server API users, roles or policies made on Wazuh 5.0.4 (migrate.sh rbac_replaced): which,
    where the copy is, and how to get them back."""
    r = jload(os.path.join(home, "users-replaced.json")) if home else None
    if not isinstance(r, dict) or not r.get("replaced"):
        return []
    what = "; ".join("%s %s" % (w, ", ".join(v)) for w, v in r["replaced"].items())
    return ["The users import replaced the Server API users, roles and policies Wazuh 5.0.4 had, and these are not in the file: %s. "
            "Create them again on Wazuh 5.0.4 (Server management > Security), or read them from the copy kept before the import, "
            "%s (a SQLite database, root only)." % (what, r.get("copy", "rbac.db.before-import-*"))]


def rules_refused(home):
    """The rules of an integration Wazuh 5.0.4 refused at the apply (migrate.sh im_ruleset, mig_helper ruleset-set-aside):
    one line each, with the rules, Wazuh 5.0.4's own message and what to do."""
    r = jload(os.path.join(home, "ruleset-set-aside.json")) if home else None
    out = []
    for k, v in sorted((r or {}).items() if isinstance(r, dict) else []):
        v = v if isinstance(v, dict) else {}
        ids = v.get("rules") or []
        what = ("%d of your rules (%s%s)" % (len(ids), ", ".join(ids[:10]), " and %d more" % (len(ids) - 10) if len(ids) > 10 else "")
                if ids else "your rules")
        out.append("Wazuh 5.0.4 refused %s, of %s, so they are not on Wazuh 5.0.4. Its message: %s. Correct what it names (a CDB "
                   "list larger than Wazuh 5.0.4 accepts, for example, made smaller or split) on Wazuh 4.x and export again, or "
                   "write those rules on Wazuh 5.0.4 by hand; details in %s." % (
                       what, k, (v.get("message") or "none").rstrip("."), os.path.join(home, "reports", "ruleset-report-full.md")))
    return out


def rules_left_alone(home):
    """The rules Wazuh 5.0.4 refuses, left out alone (mig_helper ruleset-limits and ruleset-refused-rule): one line each,
    the rule, why in plain words, and that the rest of its integration is loaded."""
    r = jload(os.path.join(home, "ruleset-refused-rules.json")) if home else None
    out = []
    for x in (r if isinstance(r, list) else [])[:50]:
        if not isinstance(x, dict):
            continue
        out.append("Set up by hand on Wazuh 5.0.4 your rule %s%s, of %s: Wazuh 5.0.4 refuses it, because %s. It is not loaded; "
                   "the other rules that came with it are. Details in %s." % (
                       x.get("id") or "?", " (%s)" % x["title"] if x.get("title") else "", x.get("integration") or "?",
                       re.sub(r"^Wazuh 5\.0\.\d+ refused it: ", "Wazuh 5.0.4 said: ", str(x.get("why") or "it is refused")),
                       os.path.join(home, "reports", "ruleset-report.md")))
    return out


def not_running(path):
    """The rules switched on that no detector runs (mig_helper ruleset-held): (rules loaded or None, [entries])."""
    d = jload(path) if path else None
    if not isinstance(d, dict):
        return None, []
    return d.get("loaded"), [x for x in d.get("not_running") or [] if isinstance(x, dict)]


def rules_no_detector(home, cmd):
    """The rules loaded and switched on that no detector runs (the ruleset tool skipped their detector, or left them
    out of it, and still said "ok"): they give no findings. One line per integration: the rules, the ruleset tool's
    status, the command that tries again and, if that does not help, the detector to create by hand."""
    _, nr = not_running(os.path.join(home, "ruleset-no-detector.json")) if home else (None, [])
    by = {}
    for x in nr:
        by.setdefault((x.get("integration") or "", x.get("detector") or "", x.get("index") or "", x.get("status") or "",
                       x.get("table") or "Detector, Status, Rules, Index"), []).append(str(x.get("id") or "?"))
    out = []
    for (integ, det, index, st, table), ids in sorted(by.items()):
        one = len(ids) == 1
        named = "%s %s%s" % ("rule" if one else "rules", ", ".join(ids[:10]), " and %d more" % (len(ids) - 10) if len(ids) > 10 else "")
        out.append("Your %s%s %s loaded, but no detector runs %s, so %s no findings on Wazuh 5.0.4 (the ruleset tool said: %s). "
                   "Try again with: sudo %s import --rules-on. If it still says no detector runs %s, create a detector for %s in "
                   "the Wazuh 5.0.4 dashboard (Security Analytics > Detectors)%s, with %s %s. Details: %s, table \"%s\"." % (
                       named, " (of %s)" % integ if integ else "", "is" if one else "are", "it" if one else "them",
                       "it gives" if one else "they give", st or "no detector", cmd, "it" if one else "them",
                       "it" if one else "them", " on the index %s" % index if index else "",
                       "the rule tagged" if one else "the rules tagged", ", ".join("wazuh4.rule.%s" % i for i in ids[:10]),
                       os.path.join(home, "reports", "ruleset-report-full.md"), table))
    return out


def rules_off_todo(home, cmd):
    """The rules an import loaded and left off (migrate.sh writes import/ruleset.off, and removes it when they are switched
    on): one line, kept by every later import until then, with the one command that switches them on."""
    if not home or not os.path.exists(os.path.join(home, "ruleset.off")):
        return []
    return ["Switch your rules on: they are loaded but off, because some did not give the same alerts as on Wazuh 4.x. Until "
            "they are on, Wazuh 5.0.4 does not store the events that only your own decoders read. Read %s first, then run: "
            "sudo %s import --rules-on" % (os.path.join(home, "reports", "ruleset-report.md"), cmd)]


def roles_todo(home):
    """Indexer role permissions the import did not give on Wazuh 5.0.4 because it cannot carry them exactly
    (indexer_stage.py: a pattern naming only some days of the old alerts or archives, a document filter it cannot translate): the
    roles by name, why, and that they read less than on 4.x until set by hand. Never wider: such a permission is not
    granted at all."""
    r = jload(os.path.join(home, "indexer-roles-not-granted.json")) if home else None
    if not isinstance(r, dict) or not r:
        return []
    def why(ps):
        w = []
        for p in ps:
            m = re.match(r"pattern (\S+) names only some days of the 4\.x archives", p)
            if m:
                t = "its index pattern %s names only some days of the old archives" % m.group(1)
            elif "names only some days" in p:
                t = "its index pattern names only some days of the old alerts"
            elif p.startswith("DLS not translated"):
                t = "its document filter cannot be translated"
            else:
                t = "the state indices could not be given with its filters"
            if t not in w:
                w.append(t)
        return " and ".join(w)
    named = "; ".join("%s (%s)" % (k, why(v)) for k, v in sorted(r.items()))
    return ["Some permissions of your Wazuh 4.x indexer roles were not given on Wazuh 5.0.4, because the tool cannot carry "
            "them exactly: %s. Those roles read less than on Wazuh 4.x, never more: give them what they need on Wazuh 5.0.4 "
            "(the dashboard's Security > Roles)." % named]


def _value_carriers():
    """5.0 field -> the Wazuh 4.x fields whose value the history loader puts in it (loader_map.field_hiding_map, the
    loader's own rules, read backwards); None when the map cannot be read."""
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import loader_map
        back = {}
        for src, tgs in loader_map.field_hiding_map().items():
            for t in tgs:
                back.setdefault(t, set()).add(src)
        return back
    except Exception:        # noqa: BLE001 -- the line is then said without the field names, as before
        return None


def fls_unhidden(fls, back):
    """The fields under legacy.alert.* that a role's field-level security leaves visible on the old alerts: for each
    5.0 field it hides, the Wazuh 4.x fields that fill it, as legacy.alert.<4.x name>, unless the role already hides one
    of them there (the import writes legacy.alert.<4.x name> beside each field it translates, so such a role needs
    nothing). An include list shows only the fields it names: nothing to add."""
    fls = [f for f in fls if isinstance(f, str)]
    excl = [f[1:] for f in fls if f.startswith("~")]
    if not excl or len(excl) != len(fls):
        return []
    import fnmatch
    hid = [p for p in excl if p.startswith("legacy.")]
    out = []
    for f in excl:
        if f.startswith("legacy."):
            continue
        srcs = sorted(k for t, ks in back.items() if fnmatch.fnmatchcase(t, f) for k in ks)
        if not srcs or any(fnmatch.fnmatchcase("legacy.alert." + k, p) for k in srcs for p in hid):
            continue
        out += ["legacy.alert." + k for k in srcs if "legacy.alert." + k not in out]
    return out


def fls_todo(home):
    """Indexer roles with field-level security on the finding streams (history_load.py audit-roles, "fls_leak", in
    reports/role-audit.json): once the old alerts are on, they read them too, with every field under legacy.alert.* and
    its Wazuh 4.x name. One line per role that leaves such fields visible, naming them; none for a role whose
    field-level security already hides them there (as the import writes a translated role)."""
    r = jload(os.path.join(home, "reports", "role-audit.json")) if home else None
    fls = {}
    for x in ((r or {}).get("fls_leak") or [] if isinstance(r, dict) else []):
        if isinstance(x, dict) and x.get("role"):
            fls.setdefault(x["role"], []).append(x.get("fls") or [])
    back = _value_carriers() if fls else None
    out = []
    for n in sorted(fls):
        if back is None:
            out.append("The indexer role %s now also reads your old Wazuh 4.x alerts, whose fields are under legacy.alert.* with "
                       "their Wazuh 4.x names, so its field-level security does not hide them there: add those fields "
                       "(legacy.alert. and the Wazuh 4.x name) to its field-level security on Wazuh 5.0.4 (the dashboard's "
                       "Security > Roles)." % n)
            continue
        miss = []
        for f in fls[n]:
            miss += [m for m in fls_unhidden(f, back) if m not in miss]
        if miss:
            shown = ", ".join("~" + m for m in miss[:20]) + (" and %d more" % (len(miss) - 20) if len(miss) > 20 else "")
            out.append("The indexer role %s now also reads your old Wazuh 4.x alerts, whose fields are under legacy.alert.* "
                       "with their Wazuh 4.x names, and its field-level security does not hide these there: %s. Add them to "
                       "its field-level security on Wazuh 5.0.4 (the dashboard's Security > Roles)." % (n, shown))
    return out


def role_loss_todo(home):
    """Indexer roles that name finding streams exactly lose access to them once the old alerts are switched on; the
    import switches them on over such roles only when that was accepted (--ask answer, or ACCEPT_ROLE_LOSS=1). The
    roles by name ("lose_modules" in reports/role-audit.json), with how to give them access again."""
    r = jload(os.path.join(home, "reports", "role-audit.json")) if home else None
    roles = sorted({str(x) for x in ((r or {}).get("lose_modules") or [] if isinstance(r, dict) else []) if x})
    if not roles:
        return []
    return ["The indexer role%s %s lost access to the Wazuh 5.0.4 modules when your old alerts were switched on, as you "
            "accepted: %s the finding streams by their exact names. To give %s access again, add "
            "wazuh-findings-v5-legacy-4x and wazuh-findings-v5-cloud-services-legacy-4x to %s index patterns (%s "
            "your old alerts too) on Wazuh 5.0.4 (the dashboard's Security > Roles)." % (
                "s" if len(roles) > 1 else "", ", ".join(roles), "they name" if len(roles) > 1 else "it names",
                "them" if len(roles) > 1 else "it", "their" if len(roles) > 1 else "its", "they then read" if len(roles) > 1 else "it then reads")]


def password_todo(home):
    """The 4.x enrollment password was shorter than the 16 bytes Wazuh 5.0.4 accepts, so the agents were loaded without it
    (migrate.sh pw_short): what that means for an agent that still enrolls."""
    k = jload(os.path.join(home, "enrollment-short.json")) if home else None
    if not isinstance(k, dict):
        return []
    return ["Your Wazuh 4.x enrollment password was not carried: it is %s characters, and Wazuh 5.0.4 needs at least 16, so Wazuh "
            "5.0.4 kept its own, in /etc/wazuh-manager/authd.pass. Your agents already registered are not affected. An agent that "
            "still enrolls needs that password, or a one-time token: sudo /var/wazuh-manager/bin/wazuh-manager-authd "
            "--create-enrollment-token --address <the manager's address your agents use> --max-uses 1" % k.get("bytes", "fewer than 16")]


def others_todo(home):
    """Agents Wazuh 5.0.4 has and this (newer) file does not carry, left as they are by the agents step (identity_stage.py
    --keep-others): an agent removed on Wazuh 4.x since an earlier export keeps a valid key on Wazuh 5.0.4. Named, with
    how to remove them; never removed by the tool (an agent enrolled on Wazuh 5.0.4 since looks the same)."""
    st = jload(os.path.join(home, "identity-stage", "state.json")) if home else None
    runs = [r for r in ((st or {}).get("runs") or []) if isinstance(r, dict)]
    ids = (runs[-1].get("kept_others") or []) if runs else []      # the last agents run's
    if not ids:
        return []
    shown = ", ".join(str(i) for i in ids[:20]) + (" and %d more" % (len(ids) - 20) if len(ids) > 20 else "")
    return ["Wazuh 5.0.4 has %d agent(s) this file does not carry: %s. Each was removed from Wazuh 4.x after an earlier export, "
            "or enrolled on Wazuh 5.0.4 since. One removed on Wazuh 4.x can still connect to Wazuh 5.0.4 with its key: remove "
            "those in Wazuh 5.0.4 (Agents management > Summary)." % (len(ids), shown)]


def limit_todo(home):
    """The identity stage raised the Server API request limit for a big agents step and put api.yaml back with no restart
    after the agents (a restart then drops the connected agents' last seconds of events): it applies again from the
    manager's next restart."""
    st = jload(os.path.join(home, "identity-stage", "state.json")) if home else None
    if not ((st or {}).get("limit") or {}).get("at_next_restart"):
        return []
    return ["The Server API request limit was raised for the agents step and is back in api.yaml, but Wazuh 5.0.4 uses it "
            "again only from the manager's next restart (no restart was made after your agents, to keep their events). "
            "Restart it at a quiet time if you need it back now: sudo systemctl restart wazuh-manager"]


def cmd_import_end(summary_path, *kept):
    home, state, bundle = env("IMPORT_HOME"), env("STATE"), env("BUNDLE_DIR")
    cmd = env("WM_SELF_CMD", "./wazuh-migrate.sh")
    dec = jload(env("MIGRATION_DECISIONS"), {}) or {}
    fmt = jload(os.path.join(bundle, "FORMAT.json"), {}) or {}
    src = fmt.get("source") or {}
    sel = env("PARTS_SEL").split()
    cluster = env("CLUSTER") == "1"
    ip = env("WM_HOST_IP")
    todo = []
    groups = {}          # B12 (E23-aio-same A4): each line under the part it belongs to
    done = {p: import_status(p) for p in ORDER if p in sel}
    # a part loaded by this run or an earlier run of this file: its "To do later" lines are given even when this run did
    # not take it (an earlier run that stopped at a later part never wrote them)
    loaded = {p for p in ORDER if ((done.get(p) if p in sel else import_status(p)) or "").startswith(("done", "unchanged"))}
    agents_in_file = ((fmt.get("parts") or {}).get("agents") or {}).get("carried") is True
    infile = env("IN_FILE") or "FILE"
    if agents_in_file and "agents" not in loaded and not os.path.exists(os.path.join(bundle, "identity-noagents", "MANIFEST")):
        n_known = agents_known5(state)
        earlier = ((jload(os.path.join(home, "imported.json"), {}) or {}).get("agents") or {}).get("summary")
        if n_known:
            # a later file's run that did not take its agents (--only): Wazuh 5.0.4 has agents (an earlier import's), and
            # they work; only this file's copy (agents added or changed on Wazuh 4.x since) is not loaded
            groups["agents.notloaded"] = [
                "This file's agents were not loaded. Wazuh 5.0.4 already has %d agent(s)%s: they keep working. To load this "
                "file's agents too (agents added or changed on Wazuh 4.x since): sudo %s import %s --only agents" % (
                    n_known, ", from an earlier import" if earlier else "", cmd, infile)]
        else:
            groups["agents.notloaded"] = [
                "Your agents are not loaded yet: Wazuh 5.0.4 does not know them, so they cannot send it events. Load them with: "
                "sudo %s import %s --only agents" % (cmd, infile)]
    # a part of this file that no import loaded yet (no record of it from any file), and that this run was not asked for
    # (--only): named, with the command. A part an earlier file loaded is said in the summary ("this file's copy is not
    # loaded"), not here: a later file's --only run is a choice; a part this run took and could not load has its own line
    rec = jload(os.path.join(home, "imported.json"), {}) or {}
    carried = [p for p in ORDER if ((fmt.get("parts") or {}).get(p) or {}).get("carried") is True]
    rest = [p for p in carried if p not in loaded and p != "agents" and p not in sel and not (rec.get(p) or {}).get("summary")
            and not os.path.exists(os.path.join(state, p + ".failed"))]
    if rest:
        groups["parts.notloaded"] = [
            "Not loaded yet: %s (this run was not asked for %s). To load %s: sudo %s import %s --only %s" % (
                and_list([END_WORDS[p] for p in rest]), "it" if len(rest) == 1 else "them", "it" if len(rest) == 1 else "them",
                cmd, infile, ",".join(rest))]
    # the last line of the screen: every part of this file that is not in Wazuh 5.0.4: this file's copy failed, or no
    # import loaded it (agents Wazuh 5.0.4 already has are not "not loaded")
    agents_there = bool(groups.get("agents.notloaded")) and groups["agents.notloaded"][0].startswith("This file's agents")
    notl = [p for p in carried if p not in loaded and (os.path.exists(os.path.join(state, p + ".failed"))
                                                       or (p in sel and p != "agents")
                                                       or (p == "agents" and not agents_there)
                                                       or (p != "agents" and not (rec.get(p) or {}).get("summary")))]
    try:
        write(os.path.join(state, "end-line.txt"), ("Import finished, except %s: not loaded yet (see To do later).\n" % and_list(
            [END_WORDS[p] for p in notl])) if notl else "Import finished.\n")
    except OSError:
        pass
    # what could not be migrated, and what to do
    mon, mon_lines = (False, [])
    if "settings" in sel and os.path.isdir(os.path.join(bundle, "v4", "config")):
        mon, mon_lines = monitoring_section(bundle)
    if "settings" in loaded:
        named = []
        left = settings_left(dec, named)
        redo = settings_redo(home, bundle)
        redo += [n for n in named if n not in redo]
        if redo:
            todo.append(redo_line(redo))
        todo += modules_todo(bundle)
        todo += raw_events_todo(bundle, env("WM_IDX_HOST"))
        todo += left
        todo += listeners_left(dec)
        todo += port_todo(home)
        todo += enrollment_todo(bundle, home, cluster, env("NODES_FILE"), jload(os.path.join(state, "match.json"), {}) or {})
        groups["settings"], todo = todo, []
        # B11 (E23-cluster-deb D5): "New events are not archived" asks nothing of the person: the report's "What was
        # loaded" says it (the settings line), not the To do list
    if "ruleset" in loaded:
        hints = dec.get("ruleset-hints") if isinstance(dec.get("ruleset-hints"), dict) else {}
        rv = hints.get("review") if isinstance(hints.get("review"), dict) else {}
        todo += rules_left(dec, rv.get("recipe_items"), home)
        todo += rules_refused(home)
        todo += rules_left_alone(home)
        todo += rules_no_detector(home, cmd)
        own = own_rule_items(dec, home)
        todo += recipe_todo(rv, own, home)
        # a rule that is not on Wazuh 5.0.4 (left out, refused, written steps) gives no finding with another one
        todo += ruleset_notes_todo(home, cmd, env("IN_FILE") or "FILE", env("MIGRATION_DECISIONS"),
                                   not_loaded={str(x)[5:] for x in set(own) | set(rv.get("recipe_items") or []) if str(x).startswith("rule ")})
        todo += rules_off_todo(home, cmd)
        groups["ruleset"], todo = todo, []
    for p, opt, what in (("alerts", "--alerts-retention", "Your old alerts"), ("archives", "--archives-retention", "Your archives")):
        n, _ = note_of(p)
        m = re.search(r"the oldest month, (\S+), is deleted on (\d{4}-\d\d-\d\d)", (n or {}).get("summary") or "")
        if m and "That is within a week" in n["summary"]:      # E18-cluster-deb D5: said where the person reads it
            groups.setdefault(p + ".retention", []).append(
                "%s of %s are deleted on %s, within a week: to keep them longer, run the same command again with %s and a "
                "longer time, for example %s 400d." % (what, m.group(1), m.group(2), opt, opt))
    kept5 = [l.strip() for l in read(os.path.join(home, "dashboards-kept.txt")).splitlines() if l.strip()] if "dashboards" in sel else []
    if kept5:
        # never said as loaded: each named, with why it was kept and how to load the Wazuh 4.x copy
        groups.setdefault("dashboards.left", []).append(
            "%d of your dashboards, visualizations or saved searches were not loaded: they exist on Wazuh 5.0.4 and were left as "
            "they are there: %s. To load the Wazuh 4.x copy of one, delete it on Wazuh 5.0.4 (Dashboards Management > Saved "
            "objects), then run the same import again with --only dashboards." % (len(kept5), "; ".join(kept5[:10]) + (
                "; and %d more (the log names them)" % (len(kept5) - 10) if len(kept5) > 10 else "")))
    adv = ((jload(os.path.join(bundle, "dashboard", "advanced-settings-4x.json"), {}) or {}).get("settings") or []) \
        if "dashboards" in loaded else []
    if adv:     # never carried (saved-object type config): named, to be set again by hand
        groups.setdefault("dashboards.left", []).append(
            "Your Wazuh 4.x dashboard's Advanced settings are not carried: %s. Set them again on Wazuh 5.0.4 if you need them "
            "(Dashboards Management > Advanced settings)." % ", ".join(map(str, adv)))
    for p in ("dashboards", "users", "alerts", "archives"):
        n, _ = note_of(p)
        if n and n.get("carried") is False and "unchanged since" not in (n.get("summary") or "") and p in sel:
            s = re.sub(r"^the ", "The ", n.get("summary") or "")
            groups.setdefault(p + ".left", []).append("%s were not loaded: %s." % (NAMES[p], s.rstrip(".")))
    if mon:
        w = [n for n, c, _ in managers4(bundle) if watched(c)]
        if len(w) > 1:       # B11 (E23-cluster-deb D6): a cluster: the 4.x manager machines by name
            groups.setdefault("settings.agent000", []).append("Wazuh 5.0.4 does not watch its manager machines as 4.x did (agent 000 on %s). To keep watching them, install "
                        "a Wazuh agent on each (migration guide, \"Monitoring the Wazuh manager host\")." % (", ".join(w[:-1]) + " and " + w[-1]))
        else:
            groups.setdefault("settings.agent000", []).append(
                "Wazuh 5.0.4 does not watch its own machine as 4.x did (agent 000). To keep watching it, install a Wazuh agent on it "
                "(migration guide, \"Monitoring the Wazuh manager host\").")
    if "agents" in loaded and not os.path.exists(os.path.join(bundle, "identity-noagents", "MANIFEST")):
        groups["agents"] = agents_todo(cmd, cluster, env("NODES_FILE"), ip, state, os.path.join(home, "preflight", "fleet-facts.json"),
                                       env("WM_HOST_ADDRS").split(), env("WM_REMOTED_PEM"))
    if "agents" in loaded:
        groups["agents"] = (groups.get("agents") or []) + password_todo(home) + group_files_left(dec, home) + limit_todo(home) + others_todo(home)
    if "users" in loaded:
        groups["users"] = users_todo(home) + roles_todo(home)
    if "alerts" in loaded:
        groups["alerts.roles"] = role_loss_todo(home) + fls_todo(home)
    groups["oldhosts"] = old_machines_todo(fmt, env("WM_HOST_ADDRS").split())
    pairs = todo_pairs(home, groups, sel)
    todo = [l for _, l in pairs]
    try:     # the short screen's list (migrate.sh prints it; the long output and the report keep every line whole)
        write(os.path.join(state, "todo-short.txt"), "".join(t + "\n" for t in short_todo(pairs, cmd)))
    except OSError:
        pass
    point = point_section(cmd, fmt) if any(g == "agents" and re.match(r"^Point (your|the \d+) agents", l) for g, l in pairs) else []
    # the report: one file, the import's section (and the agent upgrade's, when one ran)
    when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    r = ["# Wazuh 4.x import: report", "",
         "Wazuh %s from %s, exported %s; imported %s. The whole output of this run: %s" % (
             src.get("version", "4.x"), src.get("host", "?"), (fmt.get("created") or "?").replace("T", " ").replace("Z", " UTC"),
             when, env("RUNLOG")), "", tools_line(), ""]
    r += ["## To do later", ""] + (["%d. %s" % (k, t) for k, t in enumerate(todo, 1)] or ["Nothing."]) + [""]
    r += point      # right after the list: how to point the agents, on each system, with the addresses filled in
    body = read(summary_path).splitlines()
    look = [i for i, l in enumerate(body) if l.startswith("Where to look")]
    part1, part2 = (body[:look[0]], body[look[0]:]) if look else (body, [])
    if part1:
        r += ["## What was loaded", ""] + bullets(part1) + [""]
    if part2:
        r += ["## Where to look in the Wazuh 5.0.4 dashboard", ""] + ["- " + l.strip() for l in part2[1:] if l.strip()] + [""]
    decided = log_lines(env("RUNLOG"), DECIDED)
    took = log_lines(env("RUNLOG"), TOOK)
    for l in read(env("AUTO_LOG")).splitlines():
        if l.strip() and l.strip() not in took:
            took.append(l.strip())
    took = [l for l in took if not left_out_since_built(l, dec, home)]
    if decided or took:
        r += ["## What the tool decided for you", "",
              "The import asks no question it can answer itself: it takes its recommended answer (to answer them "
              "yourself, run the first import of a file with --ask: a later run asks only for the steps not done yet). The "
              "answers are kept in %s. To bring back a rule left out, change its answer there, under \"ruleset\" > "
              "\"stock\", then run: sudo %s import %s --only ruleset." % (env("MIGRATION_DECISIONS"), cmd, env("IN_FILE") or "FILE"), ""]
        r += ["- " + l for l in decided] + ["- " + l for l in took] + [""]
    notes = log_lines(env("RUNLOG"), WARN)
    fin = [l for l in read(os.path.join(state, "finish-notes.txt")).splitlines() if l.strip()]
    if notes or fin:
        r += ["## Notes", ""] + ["- " + l for l in notes + fin] + [""]
    r += mon_lines
    if kept:
        r += ["## Copies kept to go back", "",
              "Root only. Delete them once Wazuh 5.0.4 works as you want: %s." % ", ".join(kept), ""]
    reps = sorted(x for x in os.listdir(os.path.join(home, "reports")) if x.endswith(".md")) if os.path.isdir(os.path.join(home, "reports")) else []
    r += ["## The other reports", ""]
    for x in reps:
        if x.startswith("settings-report"):
            r.append("- Your settings, what was done with each: %s" % os.path.join(home, "reports", x))
        elif x == "ruleset-report.md":
            r.append("- Your rules, in plain words: %s" % os.path.join(home, "reports", x))
        elif x == "ruleset-report-full.md":
            r.append("- The ruleset tool's full report, for someone who knows Wazuh 5.0.4: %s" % os.path.join(home, "reports", x))
    if os.path.isdir(os.path.join(home, "reports", "recipes")):
        r.append("- The written steps for the rules to set up by hand: %s" % os.path.join(home, "reports", "recipes"))
    r += ["- The questions and the answers taken: %s" % env("MIGRATION_DECISIONS"), "",
          "The passphrase is asked on every run: the file's content is never kept unencrypted between runs "
          "(--passphrase-file FILE reads it from a file).", ""]
    os.makedirs(os.path.join(home, "reports"), exist_ok=True)
    write(os.path.join(home, "reports", "import-section.md"), "\n".join(r) + "\n")
    assemble(home)
    for t in todo:
        print(t)
    return 0


def bullets(lines):
    """The summary's lines as the report shows them: a heading ("Loaded:") in bold, each part a bullet, a line indented
    deeper (a second sentence of the part's) kept with its bullet."""
    out = []
    for l in lines:
        if not l.strip():
            continue
        if l.startswith("      ") and out and out[-1].startswith("- "):
            out[-1] += " " + l.strip()
        elif l.startswith("   "):
            out.append("- " + l.strip())
        else:
            out += ["", "**%s**" % l.strip()] if out else ["**%s**" % l.strip()]
    return out


def write(p, text):
    old = os.umask(0o077)
    try:
        tmp = p + ".tmp"
        with open(tmp, "w") as f:
            f.write(text)
        os.replace(tmp, p)
    finally:
        os.umask(old)


def assemble(home):
    """import/report.md: the import's section, then the agent upgrade's (each run rewrites its own)."""
    parts = [read(os.path.join(home, "reports", x)) for x in ("import-section.md", "upgrade-section.md")]
    write(os.path.join(home, "report.md"), "\n".join(p.rstrip("\n") + "\n" for p in parts if p.strip()))


# ------------------------------------------------------------------------------------------------ the agent upgrade's end
NAME_LEFT = re.compile(r"^change its manager address to (\S+) and run again with --agents-moved (\S+) \((\S+) is not in the "
                       r"certificate\)(?:; it stays on 4\.x until then)?$")


def todo_agent(i, name, words, cmd):
    """B11 (E23-cluster-rpm F8): an agent's "To do later" line: what to do first, the command alone at the end of the line
    (a person copying it takes nothing else). An agent on a name, or one whose installer stopped, gets both ways, each with
    its command: its manager address changed, or the address added to the certificate (nothing changed on the agent, no
    restart; the guide names the procedure)."""
    who = "%s%s" % (i, " (%s)" % name if name else "")
    up = "sudo %s import --upgrade-agents" % cmd
    # a command on the line is built from the tool's own values only: this agent's ID, never a word of the text (which
    # can hold an address the agent reported)
    moved = "%s --agents-moved %s" % (up, i) if re.fullmatch(r"\d+", str(i)) else up
    m = NAME_LEFT.match(words)
    if m:
        return ("%s uses the name %s: change its manager address to %s, then run: %s; or, with nothing to "
                "change on the agent, add %s to the Wazuh 5.0.4 certificate "
                "(migration guide, \"Adding an address to the Wazuh manager certificate\"), then run: %s" % (
                    who, m.group(3), m.group(1), moved, m.group(3), up))
    w = re.sub(r"\(([^()]*?) is not in the certificate\)", r"(it uses the name \1)", words)
    w = w.replace("point it at an address in the Wazuh 5.0.4 certificate", "point it at the manager's IP address")
    w = re.sub(r";\s*it stays on 4\.x until then$", "", w)
    # the ";" that ends the tool's own words after the agent's ID stays (the next way follows it); anything else after
    # the option is dropped with it
    end = lambda m: m.group(2) if re.fullmatch(r"\d+", m.group(1)) else ""
    w = re.sub(r",?\s*\b(?:then|and) run again with --agents-moved (\S+?)(;?)(?=\s|$)", lambda m: ", then run: %s%s" % (moved, end(m)), w)
    w = re.sub(r"\brun again with --agents-moved (\S+?)(;?)(?=\s|$)", lambda m: "run: %s%s" % (moved, end(m)), w)
    w = re.sub(r"(certificate\"\)), then run again$", lambda m: "%s, then run: %s" % (m.group(1), up), w)
    # B12 (E25-aio-same G2): an agent still opening its session ("pending"): plain words and the command at the end
    w = re.sub(r"agent is pending after \d+s of waiting \(.*?\): run the agents? (?:phase|upgrade) again once it is active",
               "it was still connecting to Wazuh 5.0.4; in a few minutes, run: %s" % up, w)
    w = re.sub(r"\brun the upgrade again once it is connected", "once it is connected, run: %s" % up, w)
    w = re.sub(r"\s*\(run again once it is back\)", "; once it is back, run: %s" % up, w)
    return "%s: %s" % (who, w)


AGENT_TODO = re.compile(r"^\d+\. (Point your agents to |Point the \d+ agents? not connected yet to |Upgrade your agents to Wazuh 5\.0\.\d+: |"
                        r"Your agents already use the address of |The \d+ agents? not connected yet already uses? the address of |"
                        r"Your agents use |The \d+ agents? not connected yet uses? |"
                        r"Windows event logs from your Windows agents |"
                        r"Agents? \S.* on Wazuh 5\.0\.\d+ but (does|do) not connect)")


def import_todo_after_upgrade(home):
    """B11 (E23-cluster-deb D2): after --upgrade-agents, the import's "To do later" still said "Point your agents ..., then
    run --upgrade-agents": the agents' lines of the import are replaced by the agent upgrade's own list (its section)."""
    p = os.path.join(home, "reports", "import-section.md")
    t = read(p)
    m = re.search(r"(?ms)^## To do later\n\n(.*?)\n\n(?=## |\Z)", t)
    if not m:
        return
    items = [l for l in m.group(1).splitlines() if re.match(r"^\d+\. ", l)]
    keep = [re.sub(r"^\d+\. ", "", l) for l in items if not AGENT_TODO.match(l)]
    tp = os.path.join(home, "todo-open.json")      # B12: a later import of other parts does not bring them back
    saved = jload(tp, None)
    if isinstance(saved, dict) and saved.pop("agents", None) is not None:
        write(tp, json.dumps(saved, indent=1) + "\n")
    if len(keep) == len(items):
        return
    body = ["%d. %s" % (k, x) for k, x in enumerate(keep, 1)] or ["Nothing."]
    body.append("The agents: see \"Agent upgrade\" below.")
    t = t[:m.start(1)] + "\n".join(body) + t[m.end(1):]
    # the import's "Point your agents" section goes with its line: the agent upgrade's list says what each agent left needs
    t = re.sub(r"(?ms)^## Point your agents to Wazuh 5\.0\.\d+\n.*?(?=^## |\Z)", "", t)
    write(p, t)


def where_after_upgrade(home):
    """B12 (E25-cluster-rpm F-b): the import's "Where to look" said where the agents were at the import ("4 still report
    to Wazuh 4.x") after every agent had moved to Wazuh 5.0.4: after --upgrade-agents it points to the upgrade's section,
    which each run rewrites from its own state."""
    p = os.path.join(home, "reports", "import-section.md")
    t = read(p)
    line = ("- Agents: Agents management > Summary. Where each agent is now (after the agent upgrade of %s): see "
            "\"Agent upgrade\" below." % time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()))
    n = re.sub(r"(?m)^- Agents: Agents management > Summary\..*$", lambda _: line, t, count=1)
    if n != t:
        write(p, n)


def never_connected_todo(home):
    """Agents that never connected do not hold a group's post-upgrade pass back (settings_stage.py groups, which records in
    groups-post/never-connected.json the groups whose Wazuh 4.x-only files it removed while such agents are in them). One
    line naming each group with its count of those agents: one that later connects as a Wazuh 4.x agent gets the group
    without those files."""
    d = jload(os.path.join(home, "groups-post", "never-connected.json"), {}) if home else {}
    gs = sorted((g, e) for g, e in (d.items() if isinstance(d, dict) else []) if isinstance(e, dict) and e.get("never_connected"))
    if not gs:
        return []
    def n(x):
        try:
            return "{:,}".format(int(x))
        except (TypeError, ValueError):
            return str(x)
    named = "; ".join("%s: %s agent%s that never connected, %s file%s removed" % (
        g, n(e["never_connected"]), "" if str(e["never_connected"]) == "1" else "s", n(len(e.get("removed") or [])),
        "" if len(e.get("removed") or []) == 1 else "s") for g, e in gs)
    return ["The Wazuh 4.x-only files of %s %s were removed for the Wazuh 5.0.4 agents, although agents that never connected "
            "are in %s (%s). An agent that never connected and connects later as a Wazuh 4.x agent gets its group without "
            "those files: install it as a Wazuh 5.0.4 agent." % (
                "the group" if len(gs) == 1 else "the groups", and_list([g for g, _ in gs]), "it" if len(gs) == 1 else "them",
                named)]


def gate_lines(p):
    """The lines of the agent upgrade's gate output (or of its never-connected log), split at line feeds only and each as
    one visible line (vis): a carriage return in an agent's verdict never starts an entry of report.md."""
    try:
        with open(p, errors="replace", newline="") as f:
            return [vis(l) for l in f.read().split("\n")]
    except (OSError, TypeError):
        return []


def cmd_upgrade_end(gate_log, never_log=""):
    home = env("IMPORT_HOME")
    cmd = env("WM_SELF_CMD", "./wazuh-migrate.sh")
    lines = gate_lines(gate_log)
    agents = []
    # the verdicts of the agents that never connected are set aside (one line for them on the screen): report.md lists them
    for l in lines + (gate_lines(never_log) if never_log else []):
        m = re.match(r"^agent (\d+) +(\S*) +(.*)$", l)
        if m:
            agents.append(m.groups())
    todo, hand = [], []
    for i, name, words in agents:
        if words.startswith(("upgraded to Wazuh 5.0.4 and connected", "already on Wazuh 5.0.4 and connected", "never connected")):
            continue
        todo.append(todo_agent(i, name, words, cmd))
        if words.startswith("change its manager address"):
            hand.append(i)
    todo += never_connected_todo(home)
    todo += profile_todo(home, [(i, name) for i, name, words in agents
                                if words.startswith(("upgraded", "installed Wazuh 5.0.4"))])
    r = ["## Agent upgrade", "", "The last run of --upgrade-agents, %s. Its whole output: %s" % (
        time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()), env("RUNLOG")), ""]
    for i, name, words in agents:
        r.append("- %s%s: %s" % (i, " (%s)" % name if name else "", words))
    for l in lines:
        if l.startswith("not active, still on 4.x"):
            r.append("- " + l)
    r.append("")
    if hand:
        r += ["Agents that use a name may also be upgraded by hand, without this tool: migration guide, \"Upgrading a Wazuh agent manually\".", ""]
    if todo:
        r += ["### To do later (agents)", ""] + ["%d. %s" % (k, t) for k, t in enumerate(todo, 1)] + [""]
    os.makedirs(os.path.join(home, "reports"), exist_ok=True)
    write(os.path.join(home, "reports", "upgrade-section.md"), "\n".join(r) + "\n")
    import_todo_after_upgrade(home)
    where_after_upgrade(home)
    assemble(home)
    for t in todo:
        print("TODO\t" + t)
    # the short screen: one short line per item, its details in report.md (the agent upgrade's own To do list)
    for k, t in enumerate(todo, 1):
        m = re.match(r"^(\d+(?: \([^()]*\))?): (.*)$", t)
        print("SHORT\t%s (report.md, \"Agent upgrade\", item %d)" % (docs_words(
            ("%s: %s" % (m.group(1), first_clause(m.group(2), SHORT_MAX - len(m.group(1))))) if m else first_clause(t)), k))
    if hand:
        print("HAND\tYou can also upgrade %s by hand, without this tool (migration guide, \"Upgrading a Wazuh agent manually\")." % ", ".join(hand))
    return 0


PROFILE_BLOCK = re.compile(r"<agent_config\b[^>]*?\bprofile\s*=\s*[\"']([^\"']*)[\"']")
PROFILE_IDS_MAX = 20


def profile_todo(home, upgraded):
    """An upgraded agent keeps its Wazuh 4.x ossec.conf, and Wazuh 5.0.4 reads <config-profile> only under <agent>, not in
    <client>: the <agent_config profile="..."> blocks of its groups stop applying to it until the person moves it. One
    line for the agents this run upgraded whose profile (read on Wazuh 4.x before the export) one of those blocks names;
    none when no block names it. The group files are Wazuh 5.0.4's own (WM_SHARED5), else the export's copy."""
    facts = (jload(os.path.join(home, "preflight", "fleet-facts.json"), {}) or {}).get("agents") or {}
    shared = [d for d in (env("WM_SHARED5"), os.path.join(home, "groups4")) if d]
    blocks = {}

    def profiles_of(g):
        if g not in blocks:
            blocks[g] = set()
            if re.fullmatch(r"[A-Za-z0-9_.-]{1,255}", str(g)) and g not in (".", ".."):
                for d in shared:
                    t = read(os.path.join(d, g, "agent.conf"))
                    if t:
                        blocks[g] = {p.strip() for m in PROFILE_BLOCK.finditer(t) for p in re.split(r"[|,]", m.group(1)) if p.strip()}
                        break
        return blocks[g]
    hit = []
    for i, name in upgraded:
        f = facts.get(i) if isinstance(facts.get(i), dict) else {}
        cl = f.get("client") if isinstance(f.get("client"), dict) else {}
        mine = {p.strip() for p in str(cl.get("config-profile") or "").split(",") if p.strip()}
        if mine and any(mine & profiles_of(g) for g in f.get("groups") or [] if isinstance(g, str)):
            hit.append("%s%s" % (i, " %s" % name if name else ""))
    if not hit:
        return []
    who = ", ".join(hit[:PROFILE_IDS_MAX]) + (" and %d more" % (len(hit) - PROFILE_IDS_MAX) if len(hit) > PROFILE_IDS_MAX else "")
    return ["Move <config-profile> into <agent> on %d upgraded agent(s) (%s): in each one's ossec.conf, move it from <client> "
            "into an <agent> block, then restart the agent; until then the <agent_config profile=...> blocks of their groups "
            "do not apply to them." % (len(hit), who)]


# ------------------------------------------------------------------------------------------------ fleet/report.json
TRUST_LINE = re.compile(r"^(\d{3,})\s+(\S+)\s+v?(\d+)\.\S*\s+(\S+)\s+(.*)$")


def cmd_fleet_refresh(report_json, trust_txt):
    """B11 (E23-cluster-rpm F7): import/fleet/report.json is written while the agents upgrade; an agent this run upgraded
    kept its 4.x address under "dialed" (and an earlier run's state and reason later on). At the end of the run, what the
    trust audit of the same run read from each agent on Wazuh 5.0.4: "dialed" is what it dials now (the 4.x address kept
    apart as "dialed_4x"), and "now" says what it is now. Nothing else in the file changes."""
    rep = jload(report_json)
    if not isinstance(rep, dict) or not isinstance(rep.get("agents"), dict):
        return 0
    seen = {}
    for l in read(trust_txt).splitlines():
        m = TRUST_LINE.match(l.strip())
        if not m or int(m.group(3)) < 5:
            continue
        d = re.search(r"\bdials (\S+?)(?:\s|,\s|$)", m.group(5))
        dials = [x for x in (d.group(1).split(",") if d else []) if x and x != "?"]
        seen[m.group(1)] = (dials, "on Wazuh %s, %s%s (this run's trust audit)" % (
            l.split()[2].lstrip("v"), m.group(4), "; " + re.sub(r"\s+<--.*$", "", m.group(5)).strip() if m.group(5).strip() else ""))
    changed = False
    for i, (dials, now_) in seen.items():
        a = rep["agents"].get(i)
        if not isinstance(a, dict):
            continue
        old = list(a.get("dialed") or [])
        if dials and old != dials:
            if old and not a.get("dialed_4x"):
                a["dialed_4x"] = old
            a["dialed"] = dials
        a["now"] = now_
        changed = True
    if changed:
        rep["refreshed"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        write(report_json, json.dumps(rep, indent=1, sort_keys=True) + "\n")
    return 0


# ------------------------------------------------------------------------------------------------ the export's end
def cmd_export_end(summary_path, out_file, size, stopped):
    w = os.path.dirname(env("LOGS") or env("RUNLOG"))
    fmt = jload(os.path.join(env("BUNDLE_DIR"), "FORMAT.json"), {}) or {}
    todo = []
    for p in ORDER:
        n = (fmt.get("parts") or {}).get(p) or {}
        s = n.get("summary") or ""
        if n and not n.get("carried") and not s.startswith("not asked for") and "no archive indices" not in s:
            todo.append("%s were not copied: %s." % (NAMES[p], re.sub(r"^the ", "the ", s).rstrip(".")))
    # what a part could not take although it was carried (a closed index, an index outside the names the tool carries)
    todo += [l.strip() for l in read(os.path.join(env("STATE"), "export-todo.txt")).splitlines() if l.strip() and l.strip() not in todo]
    src = fmt.get("source") or {}
    r = ["# Wazuh 4.x export: report", "",
         "Wazuh %s on %s, exported %s. The file: %s (%s). The whole output of this run: %s" % (
             src.get("version", "4.x"), src.get("host", "?"), (fmt.get("created") or "?").replace("T", " ").replace("Z", " UTC"),
             out_file, size, env("RUNLOG")), "", tools_line(), ""]
    if todo:
        r += ["## To do", ""] + ["%d. %s" % (k, t) for k, t in enumerate(todo, 1)] + [""]
    if stopped:
        r += ["## Wazuh 4.x is stopped", "", stopped, "",
              "The export stopped the Wazuh 4.x manager and Filebeat before it copied, so nothing arrives after the copy, and "
              "left them stopped (the indexer and the dashboard keep running). The events your agents produce while the "
              "manager is stopped are lost. A Wazuh 4.x agent keeps some of them while it waits, but it reloads its settings "
              "when it first connects to Wazuh 5.0.4 and loses them then: all of them on a Linux agent, part of them on a "
              "Windows agent. So install Wazuh 5.0.4 and import soon after the export.", ""]
    body = read(summary_path).splitlines()
    r += ["## What the file carries", ""] + bullets(body) + [""]
    notes = log_lines(env("RUNLOG"), WARN)
    if notes:
        r += ["## Notes", ""] + ["- " + l for l in notes] + [""]
    r += ["## Keep the file safe", "",
          "Copy the file to the machine where Wazuh 5.0.4 runs, or to a safe place, before you remove Wazuh 4.x from this "
          "machine. Keep the passphrase: the file cannot be opened without it. The file holds your agents' keys and "
          "password hashes: store it like a password.", ""]
    write(os.path.join(w, "report.md"), "\n".join(r) + "\n")
    for t in todo:
        print(t)
    return 0


def main(argv):
    if len(argv) < 2:
        sys.exit(__doc__)
    fn = {"part-line": cmd_part_line, "point-now": cmd_point_now, "agent-address": cmd_agent_address, "import-end": cmd_import_end, "export-end": cmd_export_end, "upgrade-end": cmd_upgrade_end, "host-names": cmd_host_names, "agents-wait": cmd_agents_wait,
          "monitoring": cmd_monitoring, "fleet-refresh": cmd_fleet_refresh}.get(argv[1])
    if not fn:
        sys.exit(__doc__)
    return fn(*argv[2:]) or 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
