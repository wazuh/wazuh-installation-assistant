#!/usr/bin/env python3
"""console.py - the quiet console of wazuh-migrate export and import. Python 3.8+, standard library only.

    console.py LOG [--cluster] [--verbose]   every line of stdin goes to LOG; the console (stdout) shows only what a
                                    person follows, in plain words: what the migration is doing now (one line per part
                                    of it), the steps a person cares about when they end, notes and problems, what the
                                    tool decided by itself, the outage start and end, the progress of the long waits
                                    (the alert copy and load, the agent upgrade, and a line at most every 60 s while any
                                    other step runs long), and the final lines. --cluster: the words of a cluster run.
                                    --verbose: every line on the console as well, as before.
    console.py --say LOG [--cluster] [TEXT]   the same words for the one command's own lines (TEXT, or each line of
                                    stdin); the caller writes them into LOG itself.
    --short (B10, J-C, user test of 2026-11-30: "yet too much logs"): the screen of export, import and --upgrade-agents in a
                                    terminal: no time on the lines, one line per part when it ends ("  Agents        done
                                    (3)", from the run's PART lines), the progress of the long copies, loads and waits,
                                    and the stops; the phases, the steps, the notes and what the tool decided stay in LOG
                                    (and in the report the run writes).

The full detail of a run stays in LOG (logs/run-NN.log under the bundle), named at the start and at the end of the run;
the lines the console makes itself (progress, waits) are written into LOG too. A run of the one command goes through
several rounds (after each round of answers it runs again by itself): a line already shown in this run (the header,
a part's title, a note, the point of no return) is not shown again; LOG.shown keeps them.
"""
import calendar
import os
import queue
import re
import sys
import threading
import time

# ------------------------------------------------------------------------------------------------ the words
PHASES = {
    "export": "Copying from Wazuh 4.x (it keeps running; nothing on it changes)",
    "plan": "Comparing your settings and rules with this Wazuh 5.0.0",
    "import": "Loading into Wazuh 5.0.0",
    "agents": "Upgrading your agents to Wazuh 5.0.0",
}
PHASES_CLUSTER = dict(PHASES, export="Copying from your Wazuh 4.x cluster (it keeps running; nothing on any node changes)",
                      plan="Comparing your settings and rules with this Wazuh 5.0.0 cluster",
                      **{"import": "Loading into your Wazuh 5.0.0 cluster"})

# (description of the step, as the step lines name it) -> (shown when it ends, or None; what it does, for the waits)
STEPS = (
    # export
    (r"^space for the copy", None, "checking the free disk"),
    (r"^the indexer's admin certificate", None, "reading the indexer's admin certificate"),
    (r"^agents: their IDs", "Agents copied", "copying your agents"),
    (r"^users: Server API and indexer", "Users copied", "copying your users"),
    (r"^settings: the manager configuration", "Settings copied", "copying your settings"),
    (r"^ruleset: your own rules", "Your rules copied", "copying your rules"),
    (r"^dashboards: your dashboards", "Dashboards copied", "copying your dashboards"),
    (r"^alerts: the alert indices", "Old alerts copied", "copying your old alerts"),
    (r"^archives: the archive indices", "Archives copied", "copying your archives"),
    (r"^the file's description", None, "describing the file"),
    (r"^agents: what Wazuh 4\.x knows", None, "reading what Wazuh 4.x knows of your agents"),
    (r"^stop Wazuh 4\.x", None, "stopping Wazuh 4.x"),
    # import: the questions
    (r"^settings: which Wazuh 4.x settings go", None, "pairing the Wazuh 4.x managers with the Wazuh 5.0.0 ones"),
    (r"^settings: compare with", None, "comparing your settings with Wazuh 5.0.0"),
    (r"^ruleset: convert your rules", "Your rules converted for Wazuh 5.0.0", "converting your rules"),
    # import: the parts
    (r"^agents: register", "Agents registered with their IDs and keys", "registering your agents"),
    (r"^agents: groups of", None, "creating your agent groups"),
    (r"^agents: group files for the groups", None, "updating the group files of upgraded agents"),
    (r"^agents: group files", None, "carrying your agent group files"),
    (r"^agents: compare with the file", None, "checking your agents"),
    (r"^users: Server API users", "Server API users and roles created", "creating the Server API users"),
    (r"^users: indexer users", "Indexer users and roles created", "creating the indexer users"),
    (r"^settings: convert for every manager", "Settings converted for every manager and checked together", "converting the settings of every manager"),
    (r"^settings: convert and apply", "Settings converted and applied", "converting your settings"),
    (r"^settings: apply on the worker", "Settings applied", "applying the settings over SSH"),
    (r"^settings: what was loaded", None, "noting what was loaded"),
    (r"^ruleset: load and check", "Your rules loaded and checked against your old alerts", "checking your rules against your old alerts"),
    (r"^ruleset: activate", None, "activating your rules"),
    (r"^ruleset: wait until", None, "waiting until Wazuh 5.0.0 uses your rules"),
    (r"^alerts: load", "Old alerts loaded", "loading your old alerts"),
    (r"^alerts: count", None, "counting the loaded alerts"),
    (r"^alerts: check who can read", "Old alerts visible in the dashboard", "checking who can read your old alerts"),
    (r"^archives: load", "Archives loaded", "loading your archives"),
    (r"^dashboards: load", None, "loading your dashboards"),
    # --upgrade-agents
    (r"^agents: (the manager|every manager) uses", None, "setting where your agents get their upgrade"),
    (r"^agents: preflight", None, "checking your agents"),
    (r"^agents: upgrade", None, "upgrading your agents"),     # E14: the count comes from the verdicts, never from the step
    (r"^agents: trust audit", None, "checking your agents"),
    (r"^agents: (wait for )?the vulnerability feed", None, "checking the vulnerability feed"),
    (r"^agents: a verdict", None, "checking your agents"),
)
STEPS = [(re.compile(rx), done, doing) for rx, done, doing in STEPS]


def step_words(desc):
    """(shown when it ends, what it does) for a step's description; a worker's own step keeps its name in front."""
    node = ""
    m = re.match(r"^([A-Za-z0-9_.-]+): (.*)$", desc)
    if m and not re.match(r"^(history|agents|ruleset|settings|gate|identity|group files|users|alerts|archives|dashboards)$", m.group(1)):
        node, desc = m.group(1) + ": ", m.group(2)
    for rx, done, doing in STEPS:
        if rx.search(desc):
            return (node + done if done else None), node + doing
    return None, None


def took(s):
    s = int(s)
    return "%d s" % s if s < 60 else "%d min %d s" % (s // 60, s % 60) if s % 60 else "%d min" % (s // 60)


def agents_list(text):
    """'001:t1aio-never:never_connected, 004:x' -> ['001 (t1aio-never)', ...]"""
    out = []
    for a in re.split(r",\s*", text.strip()):
        p = a.split(":")
        if p and p[0]:
            out.append("%s (%s)" % (p[0], p[1]) if len(p) > 1 and p[1] else p[0])
    return out


def plural(items, one, many):
    return (one if len(items) == 1 else many) % ", ".join(items)


HIDDEN = ("hide", None)     # a line the console knows and keeps for the log only


class Words:
    """The plain words of one line, or None when the line is for the log only. kind: once (shown once per run), or
    line (shown each time it comes)."""

    def __init__(self, cluster=False):
        self.phases = PHASES_CLUSTER if cluster else PHASES
        self.cluster = cluster
        self.never = set()          # agents already named as never connected
        self.step = None            # the step running now (its description)
        self.phase = None

    def __call__(self, line):
        s = re.sub(r"^\[[^]]*\] ?", "", line.rstrip("\n"))          # the tool's own time stamp
        node = ""
        m = re.match(r"^\s*\[([A-Za-z0-9_.-]+)\] (.*)$", s)            # a node's line, carried by the cluster run
        if m:
            node, s = m.group(1), m.group(2)
        b = s.strip()
        if any(h.search(b) for h in HIDE):
            return HIDDEN
        m = re.match(r"^=== PHASE \d+ (\S+) BEGIN", b)
        if m:
            self.phase = m.group(1)
            return ("once", "== %s" % self.phases.get(m.group(1), m.group(1)))
        if re.match(r"^=== PHASE \d+ \S+ END|^=== PHASE \d+ \S+: (already complete|passed earlier)", b):
            return HIDDEN
        m = re.match(r"^step  (.*)$", b)
        if m:
            self.step = m.group(1)
            return HIDDEN
        if re.match(r"^done  .* \(\d+ s, unchanged\)$", b):    # E16: a part found as it was: no "applied" over it
            self.step = None
            return HIDDEN
        m = re.match(r"^done  (.*?) \((\d+) s\)$", b)
        if m:
            self.step = None
            done, _ = step_words(m.group(1))
            return ("line", "   %s (%s)" % (done, took(m.group(2)))) if done else HIDDEN
        m = re.match(r"^(your rules|Your rules): (.*)$", b)
        if m:
            return ("line", "   Your rules: %s" % m.group(2))
        m = re.match(r"^WARN\s+agents that never reported a version \(never connected\).*?: (\d{3,}(?::|,|$).*)$", b)
        if m:
            ids = agents_list(m.group(1))
            self.never |= {x.split(" ")[0] for x in ids}
            return ("once", "   Note: %s never connected to Wazuh, so nothing is known about %s. %s carried over as %s." % (
                plural(ids, "agent %s", "agents %s"), "it" if len(ids) == 1 else "them",
                "It is" if len(ids) == 1 else "They are", "it is" if len(ids) == 1 else "they are"))
        m = re.match(r"^WARN\s+agents not connected: the address they dial is unknown.*?: (\d{3,}(?::|,|$).*)$", b)
        if m:
            ids = [x for x in agents_list(m.group(1)) if x.split(" ")[0] not in self.never]
            if not ids:
                return HIDDEN
            return ("once", "   Note: %s not connected now, so the tool cannot check the address %s to reach the manager." % (
                plural(ids, "agent %s is", "agents %s are"), "it uses" if len(ids) == 1 else "they use"))
        m = re.match(r"^WARN\s+(.*)$", b)
        if m:
            return ("once", "   Note: %s%s" % (node + ": " if node else "", m.group(1)))
        m = re.match(r"^FAIL\s+(.*?)(?: \(exit (\d+)\); see (\S+))?$", b)
        if m and m.group(2):
            _, doing = step_words(m.group(1))
            return ("line", "   %s. Its log: %s" % ("Problem while " + doing if doing else "Problem in the step \"%s\"" % m.group(1), m.group(3)))
        if m:
            return ("line", "   Problem: %s%s" % (node + ": " if node else "", m.group(1)))
        m = re.match(r"^PACKAGES RESTARTED (\d+)$", b)
        if m:       # E18-cluster-deb D3: --upgrade-agents restarts the managers once to set the package location
            k = int(m.group(1))
            return ("once", "   %s to use this package location (connected agents reconnect within seconds)." % (
                "The manager restarted once" if k == 1 else "The %d managers restarted once each" % k))
        m = re.match(r"^decided by the tool: (.*)$", b)
        if m:
            return ("once", "   The tool decided%s: %s" % (" (on %s)" % node if node else "", m.group(1)))
        m = re.match(r"^left for after the migration: (.*?) \(it builds on the 4\.x stock (\S+) (\S+)\); it is not migrated", b)
        if m:
            return ("once", "   %s is left out (it builds on the 4.x %s %s, which Wazuh 5.0.0 does not have): set it up again "
                            "on Wazuh 5.0.0 after the import." % (m.group(1)[:1].upper() + m.group(1)[1:], m.group(2), m.group(3)))
        m = re.match(r"^=== FAILED: (.*?)\. Its (?:log|output): (\S+)$", b)
        if m:
            _, doing = step_words(m.group(1))
            return ("line", "Stopped: something went wrong %s. Its log: %s" % (
                "while " + doing if doing else "in the step \"%s\"" % m.group(1), m.group(2)))
        if any(r.search(b) for r in SHOW_AS_IS):
            b = no_json(b)
            if b.startswith("=== "):
                b = b[4:]
                return ("line", re.sub(r"^[A-Z][A-Z ]*[A-Z]\b", lambda x: x.group(0).capitalize(), b))
            return ("line", ("   " if line.startswith((" ", "[")) and not b.startswith("===") else "") + (node + ": " if node else "") + b)
        return None


RAW_JSON = re.compile(r"""[:\s]*(HTTP \d{3}\s*)?[\[{]\s*["\[{].*$""")


def no_json(text):
    """E17: no raw JSON on screen ever: an answer of the indexer or an API in a line is cut, the log keeps it."""
    return RAW_JSON.sub(" (the details are in the log)", text) if RAW_JSON.search(text) else text


HIDE = (re.compile(r"STEP STOPPED: "), re.compile(r"RUN STOPPED: "), re.compile(r"stopped at: the command "), re.compile(r"^(skip|stop)  "),
        re.compile(r"^screen: "))
# lines already in plain words, shown as they are
SHOW_AS_IS = (
    re.compile(r"^=== (FAILED|PAUSED|STOPPED|WAITING)"),
    re.compile(r"\b(FATAL|ERROR|REFUSED)\b"),
    # after a crash, a reboot or a stopped indexer: what the tool waits for or starts, said once (F10)
    re.compile(r"nothing is lost|: waiting for (it|yellow or green)\b|: starting it$|the earlier run ended|still waiting for the earlier run|the indexer answers \(cluster"),
    re.compile(r"^Your agents are registered: you can point them to Wazuh 5\.0\.0 now"),     # on the short and the long screen
)
TOTAL = re.compile(r"(?:run \d+: )?(\d+) (?:file\(s\)|files) to (write|load)")
ITEM = re.compile(r"\b(dump|load|history): (wrote|loaded) ")
WAVE = re.compile(r"\bwave \d+[^:]*: ([0-9, ]+)$")
ASKED = re.compile(r"\[(\d{3,})\] requested\b")
UPGRADED = re.compile(r"\[(\d{3,})\] upgraded: ")
WAITING = re.compile(r"waiting for \d+ agent\(s\): (.*?); the manager offers an upgrade to a 4\.x agent on its poll(?:, every (\d+)s)?")
LIMIT = re.compile(r"^wait limit: (?:(\d\d:\d\d)(?: at (\d+))?|until (\d{4}-\d\d-\d\d) (\d\d:\d\d) UTC)")
PLAN = re.compile(r"^upgrade plan: (\d+) agent\(s\)[^;]*(?:; (\d+) in all, (\d+) already on Wazuh 5\.0\.0, (\d+) never connected)?")
INSTALL_S = 120     # an agent's own download, install and reconnection after it gets its upgrade (about 1-2 min in the labs)
CLOSED = re.compile(r"\[(\d{3,})\] (failed|expired|refused|upgraded-not-connecting): (.*)$")


# B10 (J-C): what the short screen leaves to the log (and the report): the phase titles, each step's end, the notes, what
# the tool decided by itself, the rules' own lines
SHORT_HIDE = (re.compile(r"^=== PHASE "), re.compile(r"^done  "), re.compile(r"^(your rules|Your rules): "), re.compile(r"^WARN\s"),
              re.compile(r"^decided by the tool: "), re.compile(r"^left for after the migration: "),
              re.compile(r"^FAIL\s+.*\(exit \d+\); see \S+$"))     # the run's own "Stopped: ..." line says it, once
PART = re.compile(r"^PART ([^:]+): (.*)$")
SCREEN = re.compile(r"^screen: (.*)$")      # a step's line meant for the short screen (the long output has its own)
# B12 (E24-events): the wait before the agents come in, until the manager uses the person's rules: one line once it has
# lasted SYNC_AFTER seconds (nothing for a quick one), in place in a terminal and cleared at its end; no "Still ..." line
# meanwhile
SYNC = re.compile(r"^ruleset sync: waiting up to (\d+) s until the manager uses your rules")


def sync_words(secs):
    m = max(1, (int(secs) + 59) // 60)
    return "   Waiting until Wazuh 5.0.0 uses your rules, before your agents come in (at most %d min)" % m


def part_line(label, status):
    """ "  Agents        done (3)": one line per part, the part's name in a column (J-C mock-up)."""
    return "  %-13s %s" % (label, status)


def bare(line):
    """The line without the tool's time stamp and a node's [name] (as Words reads it)."""
    s = re.sub(r"^\[[^]]*\] ?", "", line.rstrip("\n"))
    m = re.match(r"^\s*\[([A-Za-z0-9_.-]+)\] (.*)$", s)
    return (m.group(2) if m else s).strip()


def at_words(hhmm, epoch):
    """E17 (C4, P6): a time on another day says the day; in UTC, as the screen's times."""
    if not epoch:
        return "at %s" % hhmm
    d = time.gmtime(int(epoch))
    days = (int(epoch) // 86400) - (int(time.time()) // 86400)
    if days == 0:
        return "at %s UTC" % hhmm
    if days == 1:
        return "tomorrow at %s UTC" % hhmm
    return "on %s at %s UTC" % (time.strftime("%Y-%m-%d", d), hhmm)


def failed_words(state, reason):
    """E17-cluster-rpm P4: an agent that did not upgrade, said when it happens, in plain words (the log keeps the rest)."""
    if state == "upgraded-not-connecting":
        return ("it installed Wazuh 5.0.0 but does not connect: its log on the agent (ossec.log) says why; most often the "
                "address it uses for the manager is not one the Wazuh 5.0.0 certificate carries")
    if state == "expired":
        return "it did not check in before the request ran out: run the upgrade again once it is connected"
    m = re.search(r"upgrade result error (\d+)", reason or "")
    if m and m.group(1) == "2":
        return ("its installer stopped and it stays on Wazuh 4.x: most often the address it uses for the manager is not "
                "one the Wazuh 5.0.0 certificate carries, or it cannot reach the manager on port 1517; its upgrade log on the "
                "agent says why (/var/ossec/logs/upgrade.log; on Windows, upgrade\\upgrade.log in the agent's folder; on "
                "macOS, /Library/Ossec/logs/upgrade.log)")      # E18-cluster-rpm R2: not ossec.log
    return "it stays on Wazuh 4.x: %s" % re.sub(r";\s*still on \S+$", "", reason or "no reason given")


def shown(line):
    """True when the console shows something for this line (its words or the line itself)."""
    return Words()(line) not in (None, HIDDEN)


# ------------------------------------------------------------------------------------------------ the screen
class Screen:
    """Writes a line to the console with the time, and into the run's log; a line of kind "once" already shown in this
    run (LOG.shown) is not shown again."""

    def __init__(self, out, log, log_path, stamp=True):
        self.out, self.log, self.last, self.stamp = out, log, time.time(), stamp
        self.open = False           # a line updated in place is on the screen (B11, F3)
        self.transient = False      # B12: that line goes when the next line comes ("Still ...")
        self.seen_path = (log_path + ".shown") if log_path and log_path != os.devnull else None
        self.seen = set()
        if self.seen_path:
            try:
                self.seen = set(open(self.seen_path, errors="replace").read().splitlines())
            except OSError:
                pass

    def inplace(self, text, transient=False):
        """B11 (F3): a line updated in place (a terminal only): erase() clears it (the copy's or load's end); the next say()
        keeps it and goes to the next line. B12 (E25-aio-same G1): a transient one (a "Still ..." line) is cleared by the
        next say() instead, and never overwrites a kept one."""
        if self.open and transient and not self.transient:
            self.out.write("\n")
        self.out.write("\r" + text + "\x1b[K")
        self.out.flush()
        self.open, self.transient = True, transient
        self.last = time.time()

    def erase(self):
        if self.open:
            self.out.write("\r\x1b[K")
            self.out.flush()
            self.open = False

    def note(self, text):
        """A console line for the log only (B11: the progress the short screen shows in place, or every 25 %)."""
        if self.log:
            self.log.write("[%s] (console) %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), text.strip()))
            self.log.flush()

    def say(self, text, kind="line", to_log=True):
        if self.open and self.transient:     # B12 (G1): a "Still ..." line in place gives way to the next line
            self.erase()
        elif self.open:     # a line in place stays (where a copy, a load or a wait was) when another line comes: Ctrl-C, a note
            self.out.write("\n")
            self.open = False
        if kind == "once":
            if text in self.seen:
                return
            self.seen.add(text)
            if self.seen_path:
                try:
                    old = os.umask(0o077)
                    with open(self.seen_path, "a") as f:
                        f.write(text + "\n")
                    os.umask(old)
                except OSError:
                    pass
        now = time.strftime("%H:%M:%S", time.gmtime())
        self.out.write(("%s %s\n" % (now, text)) if self.stamp else (text + "\n"))
        self.out.flush()
        if to_log and self.log:
            self.log.write("[%s] (console) %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), text.strip()))
            self.log.flush()
        self.last = time.time()


class Agents:
    """The agent upgrade, which can take half an hour with nothing else to show: a line when an agent is upgraded, and
    a line on what it waits for at most every EVERY seconds (the log has one a minute)."""
    EVERY = 60

    def __init__(self, screen):
        self.screen, self.planned, self.done, self.last, self.first, self.limit = screen, set(), set(), 0.0, True, None
        self.total, self.why, self.already, self.never, self.at, self.failed = None, False, 0, 0, None, set()
        self.wave = {}              # agent id -> its wave (E18 D4: the agents of a later wave are named in the wait)
        self.asked = {}             # agent id -> the order its upgrade was asked in (the Windows agents first)
        self.said, self.said_t = None, 0.0      # the last wait line said, and when (B11, D3)
        self.before = set()         # agents an earlier run left open, found upgraded before this run's plan: counted in it

    AGAIN = 600     # B11 (E23-cluster-deb D3): the same wait line again only after 10 minutes

    def say(self, text, wait=False):
        # E15-cluster-deb: one count rule throughout (those that never connected are left out of every line, said once
        # and only when there are some, E17 C4). E17-cluster-rpm P5: every agent is counted, those an earlier run
        # upgraded too, as the last line counts them ("1 of 1" then "1 of 4" before)
        # B10 (E22 item 6): with agents already on Wazuh 5.0.0 when the run began (an earlier run, or by hand), the line
        # counts agents on Wazuh 5.0.0, as the last line does, and says how many were so before ("Agents upgraded: 3 of 4"
        # counted them as upgraded by this run)
        note = ""
        if self.first:
            bits = (["%d of them before this run" % self.already] if self.already else []) + \
                   (["%d that never connected %s not counted" % (self.never, "is" if self.never == 1 else "are")] if self.never else [])
            note = " (%s)" % "; ".join(bits) if bits else ""
            self.first = False
        tot = self.total if self.total is not None else len(self.planned | self.done)
        # an agent the plan counts as already on Wazuh 5.0.0 (an earlier run upgraded it) is not counted again
        n = self.already + len(self.done - self.before)
        if self.total is not None:
            n = min(n, tot)
        line = "   %s: %d of %d%s%s" % ("Agents on Wazuh 5.0.0" if self.already else "Agents upgraded", n, max(tot, n), note, text)
        self.last = time.time()
        if wait:
            # B11 (E23-cluster-deb D3: the same wait line 14 times): a wait line is said again only when it changes, or
            # after AGAIN seconds; in a terminal it is updated in place (the next line goes below it)
            out = getattr(self.screen, "out", None)
            tty = bool(getattr(self.screen, "stamp", True) is False and out is not None and getattr(out, "isatty", lambda: False)())
            if line == self.said and (tty or time.time() - self.said_t < self.AGAIN):
                return
            self.said, self.said_t = line, time.time()
            if tty and hasattr(self.screen, "inplace"):
                self.screen.note(line)
                self.screen.inplace(line)
                return
        else:
            self.said = None
        self.screen.say(line)

    def line(self, line):
        r = ASKED.search(line)
        if r:
            self.asked.setdefault(r.group(1), len(self.asked))
        m = PLAN.search(line)
        if m:
            if m.group(2) is not None:
                self.total, self.already, self.never = int(m.group(2)), int(m.group(3)), int(m.group(4))
            else:
                self.total = int(m.group(1))
            return True
        m = LIMIT.search(line)
        if m:
            if m.group(3):      # "until YYYY-MM-DD HH:MM UTC": the moment, back as a Unix time for the words
                self.limit = m.group(4)
                self.at = str(calendar.timegm(time.strptime("%s %s" % (m.group(3), m.group(4)), "%Y-%m-%d %H:%M")))
            else:
                self.limit, self.at = m.group(1), m.group(2)
            return True
        m = CLOSED.search(line)
        if m:
            if m.group(1) not in self.failed:
                self.failed.add(m.group(1))
                self.say("; %s did not upgrade: %s" % (m.group(1), failed_words(m.group(2), m.group(3))))
            return True
        m = WAVE.search(line)
        if m:
            ids = {x for x in re.split(r"[ ,]+", m.group(1)) if x}
            self.planned |= ids
            n = re.search(r"\bwave (\d+)", line)
            for x in ids:
                self.wave[x] = int(n.group(1)) if n else 0
            return True
        m = UPGRADED.search(line)
        if m:
            if self.total is None and m.group(1) not in self.planned and m.group(1) not in self.asked:
                # before the plan, never asked in this run: an agent an earlier run asked, settled now; the plan counts it
                # among those already on Wazuh 5.0.0, so it gets no line of its own ("1 of 2", then "3 of 3" and "4 of 4")
                self.before.add(m.group(1))
                return True
            if m.group(1) not in self.done:
                self.done.add(m.group(1))
                self.say("")
            return True
        m = WAITING.search(line)
        if m:
            if time.time() - self.last >= self.EVERY:
                ids = re.findall(r"(?:^|; )(\d{3,}) \(", m.group(1))
                ids.sort(key=lambda x: (self.asked.get(x, len(self.asked)), x))    # in the order they were asked
                # E16-cluster-deb D4: why it waits (a 4.x agent gets its upgrade when it next checks in), and the run's
                # limit read as one (A7: "until 22:54 at most" read like an estimate)
                poll = int(m.group(2) or 0)
                why, every = "", ("%d min" % (poll // 60) if poll >= 60 else "%d s" % poll)
                # E17 (C4): the reason on every line, the short form after the first
                if poll and not self.why:
                    why = ": a Wazuh 4.x agent gets its upgrade when it next checks in, every %s" % every
                    self.why = True
                # E18-cluster-deb D4: the agents of a later wave are named too ("002, 004" while 003 waited its turn)
                last = max([self.wave.get(x, 0) for x in ids] or [0])
                nxt = sorted(x for x in self.planned - self.done - self.failed - set(ids) if self.wave.get(x, 0) > last)
                if poll and why == "":
                    # E19-cluster-rpm R3: "waiting for 003, 004, 005 (it checks in ...)": "they" for several agents
                    why = " (%s every %s)" % ("they check in" if len(ids) + len(nxt) > 1 or not ids else "it checks in", every)
                bound = self.bound(poll, ids, nxt)
                if ids and nxt:     # by design: the first agent of each system tries the package before the others
                    ids = ids + ["then " + ", ".join(nxt) + ", after the first agent of the same system"]
                self.say("; waiting for %s%s%s" % (", ".join(ids) or "the agents", why, bound), wait=True)
                self.last = time.time()
            return True
        return False


    def bound(self, poll, ids, nxt):
        """How long the wait should last at most, in plain words: each wave still waited for gets its upgrade within one
        check-in (poll) and a couple of minutes to install, so "it should end within about N min" (rounded up to 5 min).
        The run's own limit (six hours by default) is said only when it comes first, or when the check-in
        interval is not known."""
        late = at_words(self.limit, self.at) if self.limit else ""
        if not poll:
            return "; this run stops waiting %s at the latest" % late if late else ""
        waves = len({self.wave.get(x, 0) for x in list(ids) + list(nxt)}) or 1
        secs = waves * (poll + INSTALL_S)
        if self.at and int(self.at) < time.time() + secs:
            return "; this run stops waiting %s" % late
        return "; it should end within about %d min" % (5 * -(-secs // 300))


class Progress:
    """The alert copy and load: a percentage at every 10 % or every 60 s, whichever comes first.
    B11 (E23-cluster-rpm F3: 11 and 12 lines of "Copying/Loading your old alerts: N %" for a 5 s copy): on the short
    screen in a terminal, one line updated in place, shown only once the copy or load has taken AFTER seconds, and
    erased at its end (the part's own line gives the count); on the short screen without a terminal, a line at each
    25 % at most. The log keeps a line at each 10 %."""
    EVERY = 60
    SMALL = 20
    AFTER = float(os.environ.get("WM_CONSOLE_PROGRESS_AFTER") or 10)     # (a test sets it shorter)

    def __init__(self, screen, short=False):
        self.screen, self.total, self.done, self.what, self.shown_pct, self.shown_t = screen, 0, 0, "", -1, 0.0
        self.short = short
        self.tty = short and bool(getattr(screen.out, "isatty", lambda: False)())
        self.logged_pct = -1

    def start(self, total, verb, step=None):
        self.total, self.done, self.shown_pct, self.shown_t, self.t0 = total, 0, -1, time.time(), time.time()
        self.logged_pct = -1
        what = "archives" if step and step.startswith("archives") else "old alerts"
        self.what = ("Copying your %s" if verb == "write" else "Loading your %s") % what

    def item(self):
        if not self.total:
            return
        if self.total < self.SMALL:   # a few files (the last alerts after the stop): the step's own line says when it is done
            self.done += 1            # B11: counted, so that a finished small copy never shows as running ("0 %") later
            if self.done >= self.total:
                self.total = 0
            return
        self.done += 1
        pct = min(100, self.done * 100 // self.total)
        now = time.time()
        if self.short:
            self._short(pct, now)
        elif pct // 10 > self.shown_pct // 10 or now - self.shown_t >= self.EVERY or self.done == self.total:
            if pct != self.shown_pct or self.done == self.total:
                self.screen.say("   %s: %d %%%s" % (self.what, pct, self.left()))
            self.shown_pct, self.shown_t = pct, now
        if self.done >= self.total:
            self.total = 0

    def _short(self, pct, now):
        text = "   %s: %d %%%s" % (self.what, pct, self.left())
        if pct // 10 > self.logged_pct // 10 or self.done == self.total:     # the log: a line at each 10 %
            self.logged_pct = pct
            self.screen.note(text)
        if self.tty:
            if self.done == self.total:
                self.screen.erase()          # the part's line ("Old alerts    done (N)") says the count
            elif now - self.t0 >= self.AFTER and (pct != self.shown_pct or now - self.shown_t >= 1):
                self.screen.inplace(text)
                self.shown_pct, self.shown_t = pct, now
        elif pct // 25 > max(self.shown_pct, 0) // 25 and 25 <= pct < 100:     # the part's line says the end
            self.screen.say(text, to_log=False)
            self.shown_pct, self.shown_t = pct, now

    def left(self):
        """E14-new K: ", about N min left", from the pace so far (nothing until a few files are done)."""
        if not self.total or self.done < 2 or self.done >= self.total:
            return ""
        s = (time.time() - self.t0) / self.done * (self.total - self.done)
        return ", about %s left" % (took(s) if s < 3600 else "%d h %d min" % (s // 3600, (s % 3600) // 60))

    def now_line(self):
        """The line a long wait shows while a copy or load runs: where it is, and the time left."""
        if not self.total:
            return None
        return "   %s: %d %%%s" % (self.what, min(100, self.done * 100 // self.total), self.left())

    def tick(self):
        """B11 (F3): a long wait during a copy or load on the short screen: in a terminal, the line in place (after AFTER
        seconds); without one, a line at most every 5 minutes. True when the wait is the copy's or the load's."""
        line = self.now_line()
        if not line:
            return False
        if self.tty:
            if time.time() - self.t0 >= self.AFTER:
                self.screen.inplace(line)
        elif time.time() - self.shown_t >= 300:
            self.screen.say(line, to_log=False)
            self.shown_t = time.time()
        return True


class Waits:
    """While a step runs with nothing on the console for WAIT seconds: one line on what it waits for, with the time it
    has taken so far."""
    # E17 (C6, S8, P7): a line after about 20 s of silence (54 s at the start of --upgrade-agents, 45 s before "Agents
    # registered"); the agent wait and the loads keep their own lines (a minute apart, with what they wait for)
    WAIT = max(1, int(os.environ.get("WM_CONSOLE_WAIT_S") or 20))      # (a test sets it shorter); + the 2 s poll
    POLL = 2

    def __init__(self, screen, words, prog=None, agents=None):
        self.screen, self.words, self.since, self.step, self.prog, self.agents = screen, words, time.time(), None, prog, agents
        self.phase, self.phase_since = None, time.time()
        self.quiet = False          # B12: a wait that has its own one line (the rules' synchronization)
        self.sync = None            # B12: [its line, since, shown]

    SYNC_AFTER = float(os.environ.get("WM_CONSOLE_SYNC_AFTER") or 5)     # (a test sets it shorter)

    def sync_tick(self):
        """B12: the rules' wait line, once, when the wait has lasted SYNC_AFTER seconds. True while that wait runs."""
        if not self.sync:
            return False
        if not self.sync[2] and time.time() - self.sync[1] >= self.SYNC_AFTER:
            self.sync[2] = True
            if self.prog and self.prog.tty:
                self.screen.note(self.sync[0])
                self.screen.inplace(self.sync[0])
            else:
                self.screen.say(self.sync[0])
        return True

    def started(self, desc):
        self.step, self.since = desc, time.time()

    def tick(self):
        if self.sync_tick():
            return
        if self.words.phase != self.phase:
            self.phase, self.phase_since = self.words.phase, time.time()
        if not self.step or self.quiet or time.time() - self.screen.last < self.WAIT:
            return
        if self.prog and self.prog.short:    # B11 (F3): in place in a terminal, rarely without one
            if self.prog.tick():
                return
        line = self.prog.now_line() if self.prog else None
        if line:                         # a copy or load is running: where it is and the time left (E14-new L)
            self.screen.say(line)
            return
        if self.agents and self.agents.last and time.time() - self.agents.last < Agents.EVERY + 10:
            return                       # the agent wait says what it waits for, every minute
        _, doing = step_words(self.step)
        since = self.since
        if self.words.phase == "agents":     # E18-aio-same A5: "(10 s so far)" came 22 s after "Upgrading your agents"
            since = min(self.since, self.phase_since)
        if not doing:                    # the phase's words: the time since the phase began (E17 C6: "35 s so far" at 54 s)
            t = self.words.phases.get(self.words.phase or "", "the migration")
            doing = "working on: %s" % (t[:1].lower() + t[1:])
            since = min(self.since, self.phase_since)
        if time.time() - since < self.WAIT:     # a step that began a moment ago is not said as "Still ..." yet
            return
        line = "   Still %s (%s so far)" % (doing, took(time.time() - since))
        if self.prog and self.prog.tty:      # B12 (E25-aio-same G1): in a terminal, one line updated in place
            self.screen.note(line)
            self.screen.inplace(line, transient=True)
            self.screen.last = time.time()
            return
        self.screen.say(line)


def say_main(argv):
    """--say LOG [--cluster] [TEXT]: the one command's own lines in the same words (the caller logs them)."""
    log_path = argv[2] if len(argv) > 2 else os.devnull
    rest = [a for a in argv[3:] if a not in ("--cluster", "--short")]
    words = Words(cluster="--cluster" in argv[3:])
    screen = Screen(sys.stdout, None, log_path, stamp="--short" not in argv[3:])
    lines = [" ".join(rest)] if rest else sys.stdin.read().splitlines()
    for l in lines:
        w = words(l)
        if w is HIDDEN or not l.strip():
            continue
        if w:
            # only a part's title and the header are said once per run; the one command's own lines each time
            screen.say(w[1], w[0] if w[1].startswith("== ") else "line", to_log=False)
        else:
            screen.say(re.sub(r"^\[[^]]*\] ?", "", l.rstrip()), "line", to_log=False)
    return 0


def main(argv):
    if len(argv) > 1 and argv[1] == "--say":
        return say_main(argv)
    if len(argv) < 2:
        sys.exit(__doc__)
    verbose = "--verbose" in argv[2:]
    short = "--short" in argv[2:]
    out = sys.stdout
    words = Words(cluster="--cluster" in argv[2:])
    lines = queue.Queue()

    def reader():
        for raw in iter(sys.stdin.readline, ""):
            lines.put(raw)
        lines.put(None)
    threading.Thread(target=reader, daemon=True).start()
    import signal
    STOP = "\x00ctrl-c\n"

    def ctrl_c(signum, frame):     # E17-aio-same S2: said at once; the steps' last lines are still read and logged
        lines.put(STOP)
    signal.signal(signal.SIGINT, ctrl_c)
    stopping = False
    with open(argv[1], "a", errors="replace") as log:
        screen = Screen(out, log, argv[1], stamp=not short)
        prog, agents = Progress(screen, short), Agents(screen)
        waits = Waits(screen, words, prog, agents)
        while True:
            try:
                raw = lines.get(timeout=min(Waits.POLL, Waits.WAIT))
            except queue.Empty:
                if not verbose:
                    waits.tick()
                continue
            if raw is None:
                break
            if raw == STOP:
                if not stopping:
                    stopping = True
                    waits.step = None
                    screen.say("Stopping (Ctrl-C)…")
                continue
            if stopping and not verbose:     # what the steps say while they stop goes to the log only
                log.write(raw)
                log.flush()
                continue
            log.write(raw)
            log.flush()
            line = raw.rstrip("\n")
            if verbose:
                out.write(raw)
                out.flush()
                continue
            m = TOTAL.search(line)
            if m:
                prog.start(int(m.group(1)), m.group(2), words.step)
                continue
            if ITEM.search(line):
                prog.item()
                continue
            if agents.line(line):
                continue
            b = bare(line)
            m = SYNC.match(b)
            if m:
                waits.quiet = True
                waits.sync = [sync_words(m.group(1)), time.time(), False]
                continue
            m = SCREEN.match(b)
            if m:          # a line of the short screen only, as it is (the long output has the tool's own line for it)
                if short:
                    screen.say("   " + m.group(1), "once", to_log=False)
                continue
            m = PART.match(b)
            if m:          # B10 (J-C): a part ended; shown in the short screen only (the long one has its own lines)
                if short:
                    screen.say(part_line(m.group(1), m.group(2)), "once", to_log=False)
                continue
            w = words(line)
            if words.step and re.search(r"\bstep  ", line):
                waits.started(words.step)
            elif re.search(r"\bdone  |\bFAIL  ", line):
                waits.step = None
                if waits.quiet:               # B12: the wait's own line is cleared (in a terminal) when the wait ends
                    waits.quiet, waits.sync = False, None
                    screen.erase()
                if prog.total and short:      # B11: a step's end ends its copy or load (its line in place is cleared)
                    prog.total = 0
                    screen.erase()
            if short and any(r.search(b) for r in SHORT_HIDE):
                continue
            if w and w is not HIDDEN:
                screen.say(w[1], w[0], to_log=False)
        screen.erase()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except KeyboardInterrupt:
        sys.exit(130)
