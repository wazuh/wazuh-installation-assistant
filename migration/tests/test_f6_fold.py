"""The F6 fold: the E6 runs (E6-aio, E6-cluster-deb, E6-cluster-rpm) and the follow-ups of
the one-command change, folded into the tool."""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

import helpers
from test_e2_cluster import NodeSteps, write
from test_cl1_cluster import Cluster

SRC = helpers.SRC
H = helpers.load(os.path.join(SRC, "mig_helper.py"), "mig_helper_f6")


def quiet(fn, *a):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fn(*a)
    return rc, buf.getvalue()


def bash(code, env=None, timeout=60):
    r = subprocess.run(["bash", "-c", code], env=dict(os.environ, **(env or {})), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    return r.returncode, r.stdout.decode(errors="replace")


def assistant(path, version):
    """A stand-in 4.x installation assistant: the lines the tool reads (as the real 4.14.x file writes them)."""
    write(path, '#!/bin/bash\nreadonly wazuh_major="4.14"\nreadonly wazuh_version="%s"\nreadonly filebeat_version="7.10.2-*"\n'
                'echo "assistant %s $*"\n' % (version, version), 0o755)
    return path


class _Node(unittest.TestCase):
    def node(self, tree=SRC, src=None):
        n = NodeSteps(tree, src)
        self.addCleanup(n.close)
        return n


class _C(unittest.TestCase):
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


# ================================================================================================ 1. 4.14.11










# ================================================================================================ 2. rmig follow-up questions
RMIG = helpers.env_dir("MIG_TEST_RMIG_DIR")                  # the real rmig (see helpers.needs)
STOCK = helpers.env_dir("MIG_TEST_STOCK_RULESET")           # the 4.14.10 stock ruleset (see helpers.needs)
NEEDS_RULESET = helpers.needs(rmig=RMIG, stock=STOCK)         # the real rmig on the stock ruleset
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




# ================================================================================================ 3. one decisions file
from test_cl1_cluster import FAKE_SSH  # noqa: E402

FAKE_SSH_PUSH = FAKE_SSH.replace('[ -t 0 ] || cat > /dev/null', 'if [[ "$*" == *decisions.json.part* ]]; then cat > "$PUSHED.$host"; else [ -t 0 ] || cat > /dev/null; fi')
assert FAKE_SSH_PUSH != FAKE_SSH




# ================================================================================================ 4. deb gaps 2 and 3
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






# ================================================================================================ 5. E6-aio gaps 3, 4, 6, 7, 8; GCP
from unittest import mock  # noqa: E402










class MapTagsAndGcpItem5(unittest.TestCase):
    """E6-aio gap 8: wazuh.rule.tags carried " WEF" with its leading blank from the 4.x group list. PR1: the GCP DNS
    conditions r094/r095 matched one lab project only."""

    def mapper(self, tree, name):
        lm = helpers.load(os.path.join(tree, "loader_map.py"), name, extra_path=tree)
        return lm.LoaderMapper(spec=json.load(open(os.path.join(tree, "history-loader-map.json"))))

    ALERT = {"timestamp": "2026-11-25T17:00:00.000+0000", "rule": {"id": "67027", "level": 3, "groups": ["windows", " WEF"], "description": "x"},
             "agent": {"id": "001", "name": "w"}, "manager": {"name": "m"}, "id": "1", "location": "EventChannel"}
    GCP = {"timestamp": "2026-11-25T17:00:00.000+0000", "rule": {"id": "65004", "level": 3, "groups": ["gcp"], "description": "x"},
           "agent": {"id": "000", "name": "m"}, "manager": {"name": "m"}, "id": "2", "location": "gcp",
           "data": {"gcp": {"logName": "projects/acme-prod-42/logs/dns.googleapis.com%2Fdns_queries", "jsonPayload": {"queryName": "example.com."}}}}

    def test_tags_are_trimmed(self):
        out = self.mapper(SRC, "lm_f6").convert(json.loads(json.dumps(self.ALERT)))
        self.assertEqual(out["wazuh"]["rule"]["tags"], ["windows", "WEF"])


    def test_any_gcp_project_gets_the_dns_action(self):
        out = self.mapper(SRC, "lm_f6b").convert(json.loads(json.dumps(self.GCP)))
        self.assertEqual(out["event"]["action"], "dns-query")
        self.assertEqual(out["event"]["category"], ["network"])


    def test_the_manifest_pins_the_new_map(self):
        import hashlib
        m = json.load(open(os.path.join(SRC, "manifest", "builds.json")))["field_map"]
        self.assertEqual(m["sha256"], hashlib.sha256(open(os.path.join(SRC, "history-loader-map.json"), "rb").read()).hexdigest())


# ================================================================================================ 6. one-command follow-ups
FAKE_SSH_LEGACY = FAKE_SSH.replace('  *"cat "*decisions.json*)', '  *"cat "*legacy.open*) echo "$LEGACY_OPEN";;\n  *"cat "*decisions.json*)')
assert FAKE_SSH_LEGACY != FAKE_SSH








# ================================================================================================ 7. cosmetic


# ================================================================================================ E6-cluster-rpm


ASSISTANT5 = r"""#!/usr/bin/env bash
echo "assistant5 $*" >> "$FAKE/assistant.calls"
over=0; for a in "$@"; do [ "$a" = -o ] && over=1; done
if [ -e "$FAKE/installed-wazuh-manager" ] && [ "$over" = 0 ]; then echo "ERROR: Wazuh manager components are already installed. Use option -o|--overwrite"; exit 1; fi
echo 5.0.0-latest > "$FAKE/installed-wazuh-manager"; echo "INFO: Wazuh manager installation finished"
"""




if __name__ == "__main__":
    unittest.main()
