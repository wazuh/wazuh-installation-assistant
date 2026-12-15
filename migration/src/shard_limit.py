#!/usr/bin/env python3
"""The Wazuh 5.0.0 indexer's shard limit, as the old alerts and the archives loaders check it, and the plain words the
import says when that limit, or the free disk, stops them. Standard library only; each script imports it from its own
folder.

The limit is cluster.max_shards_per_node (transient, else persistent, else the indexer's default) times the data nodes,
and it counts every copy of a shard: primaries and replicas, assigned or not. The settings are read with flat_settings
and no filter_path: with flat_settings the key is "cluster.max_shards_per_node" at the top of each section, which a
filter_path such as **.cluster.max_shards_per_node does not match (the answer was {}, and the check always took 1,000).

  shard_limit.py words FILE OPTION [PART] [--limits-only]
      the plain words for a load that stopped on the shard limit or the disk (or, without --limits-only, on another
      refusal of the indexer), read from the loader's output FILE: "SAY<tab>..." and "DO<tab>..." lines, nothing when
      FILE has no such stop. OPTION is the retention option that keeps fewer months (--alerts-retention), or "" when
      none does.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from oneline import vis  # noqa: E402  one visible line per message (oneline.py)

SETTINGS_PATH = "/_cluster/settings?include_defaults=true&flat_settings=true"
KEY = "cluster.max_shards_per_node"
DEFAULT = 1000

# the indexer's refusal of a new index or of more replicas: "this action would add [2] total shards, but this cluster
# currently has [999]/[1000] maximum shards open" (OpenSearch 3 says "LOCAL_ONLY shards")
REFUSAL = re.compile(r"would add \[(\d+)\] total (?:\w+ )?shards, but this cluster currently has \[(\d+)\]/\[(\d+)\] maximum "
                     r"(?:\w+ )?shards open")


def per_node(settings):
    """cluster.max_shards_per_node from a GET of SETTINGS_PATH: transient, else persistent, else defaults (the flat key;
    the nested form is read too). The indexer's own default when none says it."""
    for section in ("transient", "persistent", "defaults"):
        s = (settings or {}).get(section) if isinstance(settings, dict) else None
        if not isinstance(s, dict):
            continue
        v = s.get(KEY)
        if v is None:
            v = (s.get("cluster") or {}).get("max_shards_per_node") if isinstance(s.get("cluster"), dict) else None
        try:
            if v is not None:
                return int(v)
        except (TypeError, ValueError):
            continue
    return DEFAULT


def limit(settings, health):
    """(the cluster's shard limit, the limit per node, the data nodes)"""
    n = max(int((health or {}).get("number_of_data_nodes") or 1), 1)
    p = per_node(settings)
    return p * n, p, n


def open_shards(health):
    """The shards the limit counts now: every copy of every open index, assigned or not."""
    h = health or {}
    return int(h.get("active_shards", 0)) + int(h.get("unassigned_shards", 0)) + int(h.get("initializing_shards", 0))


def copies(index_settings, data_nodes):
    """How many copies of each shard an index with these settings ("index" settings, flat or nested keys with or without
    "index.") holds against the limit: the primary and its replicas. At creation the indexer counts number_of_replicas
    (1 when not set, auto_expand_replicas or not); auto_expand_replicas then sets the replicas to the data nodes less one,
    within its range: the larger of the two is counted."""
    s = {}
    for k, v in (index_settings or {}).items():
        s[k[6:] if k.startswith("index.") else k] = v
    try:
        declared = int(s.get("number_of_replicas", 1))
    except (TypeError, ValueError):
        declared = 1
    auto = str(s.get("auto_expand_replicas") or "false").strip().lower()
    expanded = 0
    m = re.fullmatch(r"(\d+)-(\d+|all)", auto)
    if m:
        lo, hi = int(m.group(1)), (data_nodes - 1 if m.group(2) == "all" else int(m.group(2)))
        expanded = max(lo, min(hi, data_nodes - 1))
    return 1 + max(declared, expanded)


def words(path, option, part="old alerts", generic=True):
    """[(SAY, DO)] for a load that stopped on the shard limit or the free disk, from the loader's output (its LIMIT-SHARDS
    or LIMIT-DISK line, or the indexer's own refusal of an index); with GENERIC, also for another refusal of the indexer
    (an ERROR line with HTTP 4xx and the indexer's reason). [] otherwise: the step's usual words."""
    try:
        text = open(path, errors="replace").read()
    except OSError:
        return []
    more = ("or load fewer months with a shorter %s (the months it leaves out are not loaded, and not counted), " % option
            if option else "")
    raise_it = "Raise cluster.max_shards_per_node on the Wazuh 5.0.0 indexer (PUT _cluster/settings), %sthen run the same command again." % more
    m = re.search(r"^LIMIT-SHARDS (\d+) (\d+) (\d+) (\d+) (\d+)$", text, re.M)
    if m:
        have, new, lim, per, nodes = (int(x) for x in m.groups())
        return [("The %s do not fit: the Wazuh 5.0.0 indexer can hold %d shards (cluster.max_shards_per_node, %d per data "
                 "node, %d data node%s). It holds %d, and the %s add %d." % (
                     part, lim, per, nodes, "" if nodes == 1 else "s", have, part, new), raise_it)]
    m = REFUSAL.search(text)
    if m:
        new, have, lim = (int(x) for x in m.groups())
        return [("The %s stopped: the Wazuh 5.0.0 indexer refused to add %d shard%s, which would take it over its limit of "
                 "%d open shards (cluster.max_shards_per_node times its data nodes). It holds %d." % (
                     part, new, "" if new == 1 else "s", lim, have), raise_it[:-1] + ": what is loaded is not loaded again.")]
    m = re.search(r"^LIMIT-DISK (\d+) (\d+)$", text, re.M)
    if m:
        free, need = (int(x) for x in m.groups())
        return [("The %s do not fit: the Wazuh 5.0.0 indexer has %d MB free on its data path, and loading them needs about "
                 "%d MB (three times their uncompressed size)." % (part, free, need),
                 "Add disk to the indexer nodes, %sthen run the same command again." % more)]
    if generic:
        for line in reversed(text.splitlines()):
            r = re.match(r"^ERROR (.+?): HTTP (4\d\d) (\{.*)$", line)
            if r:
                return [("The %s stopped: the Wazuh 5.0.0 indexer refused \"%s\" (HTTP %s): %s." % (
                    part, vis(r.group(1)), r.group(2), vis(reason(r.group(3))).rstrip(".;")),
                    "Its whole answer is in the step's log. Fix what the indexer says, then run the same command again: "
                    "what is loaded is not loaded again.")]
    return []


def reason(body):
    """The indexer's own reason in an error answer (its JSON may be cut): the first "reason" it gives, else the body."""
    try:
        e = json.loads(body).get("error")
        if isinstance(e, dict):
            rc = e.get("root_cause")
            return str((rc[0] if isinstance(rc, list) and rc and isinstance(rc[0], dict) else e).get("reason") or e.get("type") or body)
        if e:
            return str(e)
    except (ValueError, AttributeError):
        pass
    m = re.search(r'"reason"\s*:\s*"((?:[^"\\]|\\.)*)"', body)
    return m.group(1) if m else body[:300]


def main(argv):
    if len(argv) >= 3 and argv[0] == "words":
        generic = "--limits-only" not in argv
        argv = [x for x in argv if x != "--limits-only"]
        for say, do in words(argv[1], argv[2], argv[3] if len(argv) > 3 else "old alerts", generic):
            print("SAY\t" + say)
            print("DO\t" + do)
        return 0
    print("usage: shard_limit.py words FILE OPTION [PART] [--limits-only]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
