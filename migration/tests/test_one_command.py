"""The one command: migrate.sh with no command (or `next`) runs to the next point that needs the person, stops there with
exit 3, one question and its decisions file, and continues on the next call. The advanced commands it runs are replaced
by a stub (nx_child) that records the call and does what the case says: write markers, write a question, fail."""
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import unittest.mock

import helpers

SRC = helpers.SRC
NF = helpers.load(os.path.join(SRC, "next_flow.py"), "next_flow_t")

STUB = r'''
nx_child() { echo "$*" >> "$BUNDLE_DIR/children.log"; mkdir -p "$STATE"
  local m; for m in $(eval echo "\${MARK_$(echo "$1${2:+_$3}" | tr -c 'A-Za-z0-9\n' '_')}"); do stamp "$m"; done
  local q; q=$(eval echo "\${ASK_$(echo "$1${2:+_$3}" | tr -c 'A-Za-z0-9\n' '_')}")
  [ -z "$q" ] || python3 -c 'import json,sys; p=sys.argv[1]; d=json.load(open(p)) if __import__("os").path.exists(p) else {}; d.update(json.loads(sys.argv[2])); json.dump(d, open(p,"w"))' "$MIGRATION_DECISIONS" "$q"
  return $(eval echo "\${RC_$(echo "$1${2:+_$3}" | tr -c 'A-Za-z0-9\n' '_'):-0}"); }
'''
ALL_RUN = "phase.assess phase.precopy freeze.stop_manager phase.freeze phase.verify_bundle phase.replace phase.import phase.open phase.verify phase.history"
SETTINGS_Q = {"settings": {"ossec.conf:/x[1]": {"action": None, "question": {"option": "remote.queue_size", "asks": "a value 5.0 refuses",
                                                                              "answers": {"keep": "k", "omit": "o"}}}}}






CONFIG_4X = """nodes:
  # Wazuh indexer nodes
  indexer:
    - name: node-1
      ip: "10.0.0.11"
    - name: node-2
      ip: 10.0.0.12
  server:
    - name: wazuh-1
      ip: "10.0.0.21"
      node_type: master
    - name: wazuh-2
      ip:
        - "10.0.0.22"
        - "10.0.0.122"
      node_type: worker
  dashboard:
    - name: dashboard
      ip: "10.0.0.31"
"""
PASSWORDS = """# Admin user for the web user interface and Wazuh indexer.
  indexer_username: 'admin'
  indexer_password: 'Aa1-not-a-real-one'

# Password for wazuh API user
  api_username: 'wazuh'
  api_password: 'Bb2-not-a-real-one'
"""










if __name__ == "__main__":
    unittest.main()
