"""Clusters: the export from the master over SSH, the import into a 5.x cluster, matching the nodes, and the checks and
steps on each node."""
from unittest import mock
import contextlib
import fakecluster
import fakehost
import helpers
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import types
import unittest
import unittest.mock

from cases import (_C, after_agents, answer_all_3 as answer_all, BS, EF_2 as EF, FU_10 as FU, H_13 as H, journal_order,
    KEY, NF, NF_2, NF_6, PASS, PRIVATE_KEY, quiet_2 as quiet, sequence, SRC, Tmp, tree_digest_2 as tree_digest, WPK,
    write_2 as write)


class Stop4xCluster(unittest.TestCase):
    """J-B on a cluster: every manager stopped over the same SSH; the line names them; a second export of the stopped
    cluster uses the node list the first one kept."""

    def setUp(self):
        if not os.path.isfile(fakehost.IDENTITY):
            self.skipTest("needs the identity tool wazuh-migrate-identity.py: set MIG_TEST_IDENTITY_TOOL")
        self.lab = fakecluster.ClusterLab()
        self.addCleanup(self.lab.close)
        self.pf = self.lab.passfile()

    def export(self):
        for _ in range(3):
            rc, out = self.lab.export("--passphrase-file", self.pf)
            if rc != 3:
                return rc, out
            self.lab.ssh_answer(self.lab.v4root)
        return rc, out

    def test_without_a_terminal_the_ssh_access_still_stops_the_default_run(self):   # guard (J-A: what the tool cannot guess)
        rc, out = self.lab.export("--passphrase-file", self.pf, NX_PROMPT="")
        self.assertEqual(rc, 3, out)
        self.assertIn("QUESTION:", out)
        self.assertIn("ssh-access", out)
        self.assertNotIn("systemctl stop", open(os.path.join(self.lab.v4root, "fake", "calls.log")).read())

    def test_every_manager_is_stopped_and_a_second_export_works(self):
        rc, out = self.export()
        self.assertEqual(rc, 0, out)
        w = self.lab.node_root("4", "worker-4")
        self.assertIn("systemctl stop wazuh-manager", open(os.path.join(w, "fake", "calls.log")).read())
        self.assertEqual(sorted(open(os.path.join(w, "fake", "stopped")).read().split()), ["filebeat", "wazuh-manager"])
        # Each manager with its address, the master as "this machine"
        self.assertRegex(out, r"Wazuh 4\.x is stopped on each manager \(master-4 \(this machine, [0-9.]+\), worker-4 "
                              r"\([0-9.]+\)\), so nothing arrives after the copy\.")
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 0, out)
        self.assertIn("Export finished.", out)


class TheWorkerSettingsReportSaysTheToolDecided(unittest.TestCase):
    """Settings-report-<worker>.md said "left out, as you chose" for remote > queue_size, an answer the
    tool took (its entry is under "nodes")."""

    def test_unit_report_applied(self):
        src = open(os.path.join(SRC, "migrate.sh")).read()
        py = re.search(r"report_applied\(\) \{.*?<<'PY'\n(.*?)\nPY\n", src, re.S).group(1)
        d = tempfile.mkdtemp(prefix="b11-3e-")
        self.addCleanup(shutil.rmtree, d, True)
        rep, out, dec = (os.path.join(d, x) for x in ("report.md", "copy.md", "decisions.json"))
        open(rep, "w").write("# Migration report\n\n| Option id | Classification | Value | Action |\n|---|---|---|---|\n"
                             "| ossec.conf:/ossec_config/remote[1]/queue_size | dropped_without_replacement | x | Decision applied: omit |\n")
        json.dump({"settings": {}, "nodes": {"worker": {"settings": {"ossec.conf:/ossec_config/remote[1]/queue_size":
                                                                   {"action": "omit", "decided_by": "tool"}}}}}, open(dec, "w"))
        r = subprocess.run([sys.executable, "-I", "-", rep, out, "cluster", dec], input=py, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        t = open(out).read()
        self.assertIn("remote > queue_size", t)
        self.assertNotIn("as you chose", t)


class ClusterExport(_C):
    def test_the_master_reads_every_node_into_one_file_and_nothing_on_any_node_changes(self):
        roots = {n: self.lab.node_root("4", n) for n in self.lab.n4}
        roots["master-4"] = os.path.join(self.lab.v4root, "var", "ossec")      # this host: the tool's own folder aside
        before = {n: tree_digest(r) for n, r in roots.items()}
        f, out = self.export()
        self.assertEqual({n: tree_digest(r) for n, r in roots.items()}, before)
        # The export stops wazuh-manager and filebeat on every manager before it copies, and nothing else
        self.assertNotRegex(open(os.path.join(self.lab.v4root, "fake", "calls.log")).read(), r"systemctl (restart|start|enable)")
        self.assertEqual(re.findall(r"systemctl stop (\S+)", open(os.path.join(self.lab.v4root, "fake", "calls.log")).read()), ["wazuh-manager", "filebeat"])
        for n in self.lab.n4:
            if n == "worker-4":
                self.assertEqual(open(os.path.join(roots[n], "fake", "calls.log")).read(), "systemctl stop wazuh-manager\nsystemctl stop filebeat\nsystemctl disable --quiet wazuh-manager filebeat\n", n)
            elif n != "master-4":
                self.assertEqual(open(os.path.join(roots[n], "fake", "calls.log")).read(), "", n)
        # over SSH only reads: the access check, then remote.sh facts (every node) and settings4 (the worker); stop4 (the worker)
        ops = re.findall(r"remote\.sh (\w[\w-]*)", self.lab.ssh_calls())
        self.assertEqual(sorted(set(ops)), ["facts", "settings4", "stop4"])
        self.assertEqual(re.findall(r"(\S+) \S+ .*remote\.sh stop4", self.lab.ssh_calls()), ["192.0.2.11"])
        self.assertIn("192.0.2.11 root  true", self.lab.ssh_calls())
        self.assertNotRegex(self.lab.ssh_calls(), r"192\.0\.2\.10 ")          # the master is this host: no SSH to itself
        self.assertIn("This is the master of a Wazuh 4.x cluster: every node is read from here; nothing on any node changes until the "
                      "copy, then every manager is stopped.", out)
        self.assertIn("The Wazuh 4.x cluster: master master-4 (192.0.2.10); worker(s) worker-4 (192.0.2.11); indexer node(s) "
                      "idx-4a (192.0.2.21), idx-4b (192.0.2.22); dashboard dash-4 (192.0.2.31).", out)
        self.assertIn("Settings: the manager configuration of the master and of the worker worker-4", out)
        into = self.opened(f)
        fmt = json.load(open(os.path.join(into, "FORMAT.json")))
        self.assertEqual((fmt["format_version"], fmt["source"]["deployment"]), (2, "cluster"))
        self.assertEqual({n["name"]: n["role"] for n in fmt["source"]["nodes"]},
                         {"master-4": "master", "worker-4": "worker", "idx-4a": "indexer", "idx-4b": "indexer", "dash-4": "dashboard"})
        w = open(os.path.join(into, "nodes", "worker-4", "v4", "config", "ossec.conf")).read()
        self.assertIn("<node_name>worker-4</node_name>", w)
        self.assertIn("rhel9", open(os.path.join(into, "nodes", "worker-4", "v4", "config", "stock", "SOURCE")).read().replace(" ", ""))
        self.assertEqual(EF.part_of("nodes/worker-4/v4/config/ossec.conf"), "settings")
        man = json.load(open(os.path.join(into, "identity", "manifest.json")))
        self.assertEqual(len(man["agents"]), 3)

    def test_no_secret_is_left_unencrypted_after_the_export(self):
        f, out = self.export()
        home = self.lab.home(self.lab.v4root)
        self.assertEqual(self.lab.find_secrets(home), [])
        blob = "".join(open(os.path.join(r, x), errors="replace").read() for r, _, fs in os.walk(home) for x in fs)
        for v in (fakecluster.CLUSTER_KEY4, "ZmFrZTR4YWRtaW5rZXk=", PASS):
            self.assertNotIn(v, blob)

    def test_a_worker_refuses_and_names_its_master(self):
        conf = os.path.join(self.lab.v4root, "var/ossec/etc/ossec.conf")
        t = open(conf).read()
        open(conf, "w").write(t.replace("<node_type>master</node_type>", "<node_type>worker</node_type>"))
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: this is a worker of a Wazuh 4.x cluster: run the export on its master (192.0.2.10)", out)
        self.assertEqual(self.lab.ssh_calls(), "")

    def test_the_ssh_question_is_asked_once_and_a_refused_key_is_asked_again_at_once(self):
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 3, out)
        self.assertIn('QUESTION: Which SSH user and private key does this host use to reach the other nodes of the cluster? '
                      'Nodes: worker-4 (192.0.2.11), idx-4a (192.0.2.21), idx-4b (192.0.2.22), dash-4 (192.0.2.31).', out)
        self.assertEqual(self.lab.ssh_calls(), "")
        self.lab.ssh_answer(self.lab.v4root, key=self.lab.wrong_key)
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 3, out)
        self.assertIn("The SSH key was refused by worker-4 (192.0.2.11), idx-4a (192.0.2.21), idx-4b (192.0.2.22), dash-4 (192.0.2.31): it is asked again.", out)
        self.assertIn("The last answer did not work: the key was refused by worker-4 (192.0.2.11)", out)
        self.assertEqual(len(re.findall(r" true$", self.lab.ssh_calls(), re.M)), 4)      # one try per node, nothing else
        self.lab.ssh_answer(self.lab.v4root)
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 0, out)
        rc, out = self.lab.export("--passphrase-file", self.pf)       # a later export: no question again
        self.assertEqual(rc, 0, out)
        self.assertNotIn("QUESTION", out)

    def test_a_public_key_or_a_file_that_is_no_key_is_refused_before_any_node_is_tried(self):
        self.lab.export("--passphrase-file", self.pf)
        pub = fakehost.write(self.lab.key + ".pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA fake\n", 0o644)
        for k, why in ((pub, "is a public key"), (self.lab.passfile(), "is not an SSH private key")):
            self.lab.ssh_answer(self.lab.v4root, key=k)
            rc, out = self.lab.export("--passphrase-file", self.pf)
            self.assertEqual(rc, 3, out)
            self.assertIn("The SSH access is asked again: the ", out)
            self.assertIn(why, out)
        self.assertEqual(self.lab.ssh_calls(), "")
        for k, ok in (("/nonexistent", False), (self.lab.key + ".pub", False), (self.lab.key, True)):
            at = helpers.load(os.path.join(SRC, "ask_terminal.py"), "b2_ask", extra_path=SRC)
            self.assertEqual(at.check_key(k)[0], ok, k)

    def test_a_node_that_cannot_be_reached_stops_the_export_naming_it(self):
        self.lab.write_map(down=("idx-4b",))
        self.lab.export("--passphrase-file", self.pf)
        self.lab.ssh_answer(self.lab.v4root)
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: the node idx-4b (indexer, 192.0.2.22) cannot be reached over SSH (ssh: connect to host 192.0.2.22 "
                      "port 22: Connection timed out). Nothing was copied.", out)
        self.assertEqual([x for x in os.listdir(os.path.join(self.lab.v4root, "root")) if x.endswith((".gpg", ".part"))], [])

    def test_the_ssh_error_ends_where_its_line_ends(self):
        """RC 3 user test: the quoted SSH error kept the remote's line end, so the closing ")" landed on its own line."""
        self.lab.write_map(down=("idx-4b",))
        self.lab.export("--passphrase-file", self.pf)
        self.lab.ssh_answer(self.lab.v4root)
        rc, out = self.lab.export("--passphrase-file", self.pf, FAKE_SSH_CRLF="1")
        self.assertEqual(rc, 2, out)
        self.assertIn("cannot be reached over SSH (ssh: connect to host 192.0.2.22 port 22: Connection timed out). Nothing "
                      "was copied.", out)
        self.assertNotIn("\r", out)

    def test_a_node_on_another_version_is_refused_by_name(self):
        json.dump({"wazuh-manager": "4.13.2-1"}, open(os.path.join(self.lab.node_root("4", "worker-4"), "fake", "packages.json"), "w"))
        self.lab.export("--passphrase-file", self.pf)
        self.lab.ssh_answer(self.lab.v4root)
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: the node worker-4 (worker, 192.0.2.11) runs Wazuh 4.13.2, and this tool exports Wazuh 4.14.x "
                      "only: upgrade Wazuh to 4.14.x first, then export. Nothing", out)

    def test_a_node_on_a_later_4_14_release_is_taken(self):
        json.dump({"wazuh-manager": "4.14.13-1"}, open(os.path.join(self.lab.node_root("4", "worker-4"), "fake", "packages.json"), "w"))
        self.lab.export("--passphrase-file", self.pf)
        self.lab.ssh_answer(self.lab.v4root)
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("Not started", out)

    def test_the_cluster_api_not_answering_stops_the_export(self):
        self.lab.world_set("v4", "cluster_nodes", [])
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: the Wazuh 4.x Server API on this master did not give the cluster's nodes", out)


class ClusterExportWithoutConfigYml(_C):
    """A cluster whose installation files do not name the Wazuh 4.x dashboard (Ansible, for example): its address is asked
    before Wazuh 4.x is stopped, never after, so the dashboard check before the stop runs as anywhere."""
    LAB = {"config_yml": False}

    def asked(self):
        rc, out = self.lab.export("--passphrase-file", self.pf)
        if rc == 3 and "ssh-access" in out:
            self.lab.ssh_answer(self.lab.v4root)
            rc, out = self.lab.export("--passphrase-file", self.pf)
        return rc, out

    def test_the_address_is_asked_before_anything_is_stopped(self):
        rc, out = self.asked()
        self.assertEqual(rc, 3, out)
        self.assertIn("Where is the Wazuh 4.x dashboard?", out)
        self.assertNotIn("systemctl stop", open(os.path.join(self.lab.v4root, "fake", "calls.log")).read())
        self.assertEqual(self.lab.ssh_calls().count("stop4"), 0)
        dashboard4_answer(self.lab, "192.0.2.31")
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 0, out)
        self.assertIn("Dashboards: 2 saved object(s) (dashboards, visualizations and saved searches)", out)
        self.assertIn("dash4-probe: https://192.0.2.31:443 answers", self.run_logs())        # the check before the stop ran

    def test_skip_exports_without_them_and_says_how(self):
        self.assertEqual(self.asked()[0], 3)
        dashboard4_answer(self.lab, "skip")
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 0, out)
        self.assertIn("indexer node(s) 192.0.2.21, 192.0.2.22; dashboard not known.", out)
        self.assertIn("Dashboards: not exported, as you answered: the dashboard's address is not known (no config.yml of the "
                      "installation assistant names it); to export them, run: sudo DASHBOARD4_URL=https://ADDRESS ", out)

    def test_an_address_given_is_not_asked(self):
        """guard"""
        f2, out = self.export(DASHBOARD4_URL="https://192.0.2.31:443")
        self.assertNotIn("Where is the Wazuh 4.x dashboard?", out)
        self.assertIn("Dashboards: 2 saved object(s) (dashboards, visualizations and saved searches)", out)

    def run_logs(self):
        home = self.lab.home(self.lab.v4root)
        return "".join(open(os.path.join(r, x), errors="replace").read() for r, _, fs in os.walk(home) for x in fs if x.endswith(".log"))


class OneManagerWithItsIndexerElsewhere(_C):
    LAB = {"workers4": ()}

    def test_a_single_manager_whose_indexer_is_on_other_nodes_is_exported_as_a_cluster(self):
        conf = os.path.join(self.lab.v4root, "var/ossec/etc/ossec.conf")
        t = open(conf).read()
        open(conf, "w").write(t.replace("<disabled>no</disabled>", "<disabled>yes</disabled>"))
        self.lab.world_set("v4", "cluster_nodes", [])          # its cluster is off: the Server API lists no node
        f, out = self.export()
        self.assertIn("The Wazuh 4.x cluster: master master-4", out)
        self.assertIn("worker(s) none; indexer node(s) idx-4a (192.0.2.21), idx-4b (192.0.2.22)", out)
        fmt = json.load(open(os.path.join(self.opened(f), "FORMAT.json")))
        self.assertEqual(fmt["source"]["deployment"], "cluster")


class ClusterImport(_C):
    def test_every_part_is_loaded_and_each_manager_gets_its_own_settings(self):
        f, _ = self.export()
        w5 = self.lab.node_root("5", "worker-5")
        conf_before = open(os.path.join(w5, "etc/wazuh-manager/wazuh-manager.conf")).read()
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 3, out)                               # the SSH access first, nothing loaded
        self.assertIn("Nodes: worker-5 (198.51.100.11), 198.51.100.21.", out)
        self.assertNotIn("agents", self.v5())
        out = self.import_ok(f)
        v5 = self.v5()
        self.assertEqual(sorted(v5["agents"]), ["001", "002", "003"])
        self.assertTrue(v5["alias"])
        self.assertEqual(sorted(v5["saved_objects"]), ["d-1", "v-1"])
        self.assertIn("analyst", v5["indexer_users"])
        # each manager: converted against its own installed files, its 5.x <cluster> section kept as installed
        for root, name in ((self.lab.v5root, "master-5"), (w5, "worker-5")):
            io_ = open(os.path.join(root, "etc/wazuh-manager/wazuh-manager-internal-options.conf")).read()
            self.assertIn("Carried from 4.x by the migration tool", io_, name)
            c = open(os.path.join(root, "etc/wazuh-manager/wazuh-manager.conf")).read()
            self.assertIn("<node_name>%s</node_name>" % name, c)
            self.assertIn("<key>%s</key>" % fakecluster.CLUSTER_KEY5, c)
            self.assertNotIn(fakecluster.CLUSTER_KEY4, c)
        self.assertNotEqual(open(os.path.join(w5, "etc/wazuh-manager/wazuh-manager.conf")).read(), "")
        self.assertIn("systemctl restart wazuh-manager", open(os.path.join(w5, "fake", "calls.log")).read())
        self.assertFalse(os.path.exists(os.path.join(w5, "root", "wazuh-migrate", "node")))     # the tool's folder removed
        logs = os.path.join(self.lab.home(self.lab.v5root), "import", "logs")
        log = "".join(open(os.path.join(logs, x)).read() for x in sorted(os.listdir(logs)) if x.startswith("run-"))
        self.assertIn("PASS one 32-character key on every node (not printed)", log)
        self.assertIn("decided by the tool: the workers are paired in order: worker-5 gets the settings of worker-4", log)
        for line in ("This Wazuh 5.0.4 cluster: master master-5 (198.51.100.10); worker(s) worker-5 (198.51.100.11); indexer node(s) 198.51.100.21, "
                     "198.51.100.22; dashboard 192.0.2.31.",
                     "Settings: the manager configuration of each manager, converted (master-5 from master-4; worker-5 from worker-4)",
                     "point the address they use to its managers (master-5 198.51.100.10, worker-5 198.51.100.11)", "Import finished."):
            self.assertIn(line, out)
        self.assertNotEqual(conf_before, "")
        # no SSH to the 4.x nodes, none to the dashboard; to the 5.x worker and the first indexer only
        self.assertEqual(sorted({l.split()[0] for l in self.lab.ssh_calls().splitlines() if l.startswith("198.51.100.")}), ["198.51.100.11", "198.51.100.21"])

    def test_the_workers_same_questions_are_asked_once(self):
        f, _ = self.export()
        self.lab.import_(f, "--passphrase-file", self.pf)
        answer_all(self.lab)                     # the SSH access
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 3, out)
        self.assertIn("monitord.day_wait", out)
        self.assertNotIn('"nodes", "worker-5"', out)               # the worker's questions wait for the master's answers
        out = self.import_ok(f)
        d = json.load(open(os.path.join(self.lab.home(self.lab.v5root), "import", "decisions.json")))
        seeded = [e for e in d["nodes"]["worker-5"]["settings"].values() if e.get("carried_from")]
        self.assertTrue(seeded)

    def test_no_secret_is_left_after_the_import(self):
        f, _ = self.export()
        self.import_ok(f)
        home = self.lab.home(self.lab.v5root)
        self.assertEqual(self.lab.find_secrets(home), [])
        blob = "".join(open(os.path.join(r, x), errors="replace").read() for r, _, fs in os.walk(home) for x in fs)
        for v in ("fake-v5-indexer-password", "ZmFrZTV4YWRtaW5rZXk=", fakecluster.CLUSTER_KEY4, PASS):
            self.assertNotIn(v, blob)
        self.assertFalse(os.path.exists(os.path.join(home, "import", "work", "idx5")))

    def test_a_worker_refuses_and_names_its_master(self):
        f, _ = self.export()
        conf = os.path.join(self.lab.v5root, "etc/wazuh-manager/wazuh-manager.conf")
        t = open(conf).read()
        open(conf, "w").write(t.replace("<node_type>master</node_type>", "<node_type>worker</node_type>"))
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: this is a worker of a Wazuh 5.0.4 cluster: run the import on its master (198.51.100.10)", out)

    def test_a_worker_on_another_5x_release_is_refused_before_anything_is_loaded(self):
        f, _ = self.export()
        for v in ("5.0.0-1", "5.1.0-1"):
            json.dump({"wazuh-manager": v}, open(os.path.join(self.lab.node_root("5", "worker-5"), "fake", "packages.json"), "w"))
            for _ in range(3):
                rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
                if rc != 3:
                    break
                answer_all(self.lab)                     # the SSH access
            self.assertEqual(rc, 2, out)
            self.assertIn("Not started: the worker worker-5 (198.51.100.11) runs Wazuh %s, and this tool migrates to Wazuh 5.0.4 "
                          "only: install Wazuh 5.0.4 on every node, import, then upgrade Wazuh as usual." % v.split("-")[0], out)
            self.assertNotIn("newer", out)
            self.assertNotIn("agents", self.v5())

    def test_a_failed_cross_node_check_applies_nothing_anywhere(self):
        f, _ = self.export()
        w5 = self.lab.node_root("5", "worker-5")
        p = os.path.join(w5, "etc/wazuh-manager/wazuh-manager.conf")
        t = open(p).read()
        open(p, "w").write(t.replace(fakecluster.CLUSTER_KEY5, "b" * 32))
        before = {r: tree_digest(os.path.join(r, "etc", "wazuh-manager")) for r in (self.lab.v5root, w5)}
        for _ in range(6):
            rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
            if rc != 3:
                break
            answer_all(self.lab)
        self.assertEqual(rc, 4, out)          # stopped part-way: agents and users are loaded
        self.assertIn("settings: convert for every manager and check them together", out)
        self.assertIn("the cross-node check failed: nothing was applied on any manager", out)
        self.assertEqual({r: tree_digest(os.path.join(r, "etc", "wazuh-manager")) for r in before}, before)

    def test_a_worker_that_does_not_come_up_gets_its_installed_files_back(self):
        f, _ = self.export()
        w5 = self.lab.node_root("5", "worker-5")
        conf = os.path.join(w5, "etc/wazuh-manager/wazuh-manager-internal-options.conf")
        before = open(conf).read()
        fakehost.write(os.path.join(w5, "var/wazuh-manager/bin/wazuh-manager-control"),
                       '#!/usr/bin/env bash\n[ "$1" = status ] && echo "wazuh-manager-remoted not running..."\nexit 0\n', 0o755)
        for _ in range(6):
            rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
            if rc != 3:
                break
            answer_all(self.lab)
        self.assertEqual(rc, 4, out)
        self.assertIn('worker-5: settings: apply on the worker', out)
        self.assertEqual(open(conf).read(), before)
        self.assertIn("Stopped: Wazuh 5.0.4 did not start on worker-5 with its converted settings, so they are refused there", out)
        self.assertEqual(open(os.path.join(w5, "fake", "calls.log")).read().count("systemctl restart wazuh-manager"), 2)

    def test_a_worker_whose_restart_fails_gets_its_installed_files_back(self):
        """A restart that itself fails (the unit's start fails or times out) ended the worker's run before the installed
        files went back: it takes the same way back now, and the screen says the converted settings were refused there."""
        f, _ = self.export()
        w5 = self.lab.node_root("5", "worker-5")
        conf = os.path.join(w5, "etc/wazuh-manager/wazuh-manager-internal-options.conf")
        before = open(conf).read()
        fakehost.write(os.path.join(w5, "fake", "restart-fail"), "1\n")     # the first restart fails, the next works
        for _ in range(6):
            rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
            if rc != 3:
                break
            answer_all(self.lab)
        self.assertEqual(rc, 4, out)
        self.assertEqual(open(conf).read(), before)       # restored
        self.assertEqual(open(os.path.join(w5, "fake", "calls.log")).read().count("systemctl restart wazuh-manager"), 2)
        self.assertIn("Stopped: Wazuh 5.0.4 did not start on worker-5 with its converted settings, so they are refused there: its "
                      "installed settings are back and its manager runs on them.", out)
        self.assertIn("Its manager log on worker-5 (/var/wazuh-manager/logs/wazuh-manager.log) says why.", out)
        self.assertNotIn("something went wrong", out)
        self.assertNotIn("RUN STOPPED", out)

    def test_a_rerun_applies_a_worker_left_stopped_that_the_cluster_api_no_longer_lists(self):
        """IDR#8197: the worker's manager did not come back on either restart; the rerun of the same file got the node
        list from /cluster/nodes, which lists running managers only, and ended "Import finished." without the worker."""
        f, _ = self.export()
        w5 = self.lab.node_root("5", "worker-5")
        conf = os.path.join(w5, "etc/wazuh-manager/wazuh-manager-internal-options.conf")
        fakehost.write(os.path.join(w5, "fake", "restart-fail"), "2\n")     # both restarts fail: the worker stays down
        for _ in range(6):
            rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
            if rc != 3:
                break
            answer_all(self.lab)
        self.assertEqual(rc, 4, out)
        self.assertIn("but its manager does not come up on them either", out)
        self.assertNotIn("Carried from 4.x by the migration tool", open(conf).read())
        self.lab.world_set("v5", "cluster_nodes", [n for n in self.lab.world_()["v5"]["cluster_nodes"] if n["role"] == "master"])
        out = self.import_ok(f)
        self.assertIn("worker-5 (198.51.100.11): not in the cluster's node list now", out)
        self.assertIn("Carried from 4.x by the migration tool", open(conf).read())     # the pending worker step ran
        self.assertIn("worker-5 from worker-4)", out)
        self.assertEqual(open(os.path.join(w5, "fake", "calls.log")).read().count("systemctl restart wazuh-manager"), 3)

    def test_a_rerun_after_a_finished_import_takes_the_cluster_as_it_is_then(self):
        """IDR#8197: only a worker whose step is pending is kept from an earlier run: after a finished import, a worker
        taken out of the cluster since is not brought back."""
        f, _ = self.export()
        self.import_ok(f)
        self.lab.world_set("v5", "cluster_nodes", [n for n in self.lab.world_()["v5"]["cluster_nodes"] if n["name"] != "worker-5"])
        out = self.import_ok(f)
        self.assertNotIn("not in the cluster's node list now", out)

    def test_the_upgrade_runs_from_the_master_for_the_agents_of_every_manager(self):
        f, _ = self.export()
        self.import_ok(f)
        open(self.lab.ssh_log, "w").close()
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.run(self.lab.v5root, "import", "--upgrade-agents")
        self.assertEqual(rc, 4, out)     # some agents stay on Wazuh 4.x: a partial upgrade exits 4
        self.assertIn("001 (web-01): upgraded", out)
        self.assertIn("003 (never-01): not connected, still on 4.x", out)
        # the indexer's credentials, and the worker reached (and its package repository when one is given)
        self.assertEqual(sorted({l.split()[0] for l in self.lab.ssh_calls().splitlines()}), ["198.51.100.11", "198.51.100.21"])
        self.assertFalse(os.path.exists(os.path.join(self.lab.home(self.lab.v5root), "import", "work", "idx5")))

    def test_the_dashboard_not_found_is_said_with_what_to_do(self):
        """Its address asked once (on its own host, no installation files name it); answered "later", the import goes
        on and says what to do; the run with --only dashboards asks again, and the address answered loads them."""
        f, _ = self.export()
        self.lab.world_set("v5", "dashboard_addr", "198.51.100.99")
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 3, out)
        self.assertIn("Where is the Wazuh 5.0.4 dashboard?", out)
        dashboard_answer(self.lab, "later")
        out = self.import_ok(f)
        self.assertIn("dashboard not known.", out)
        self.assertIn("Dashboards: the Wazuh 5.0.4 dashboard's address is not known: run the same import again with --only "
                      "dashboards and give its address when asked (or sudo DASHBOARD5_URL=https://ADDRESS ", out)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf, "--only", "dashboards")
        self.assertEqual(rc, 3, out)
        self.assertIn("Where is the Wazuh 5.0.4 dashboard?", out)
        dashboard_answer(self.lab, "198.51.100.99")
        out = self.import_ok(f, "--only", "dashboards")
        self.assertIn("Dashboards: 2 saved object(s) (dashboards, visualizations and saved searches)", out)


class MoreWorkersOn5(_C):
    LAB = {"workers5": ("worker-5", "worker-6")}

    def test_one_4x_worker_gives_its_settings_to_every_5x_worker_decided_by_the_tool(self):
        f, _ = self.export()
        out = self.import_ok(f)
        self.assertIn("decided by the tool: every Wazuh 4.x worker had the same settings: the Wazuh 5.0.4 workers worker-5, worker-6 get them", out)
        self.assertIn("(master-5 from master-4; worker-5 from worker-4; worker-6 from worker-4)", out)


class DifferentWorkersOn4(_C):
    LAB = {"workers4": ("worker-4", "worker-4b"), "workers5": ("worker-5",)}

    def test_counts_that_differ_ask_which_settings_go_to_each_worker(self):
        f, _ = self.export()
        self.lab.import_(f, "--passphrase-file", self.pf)
        answer_all(self.lab)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 3, out)
        self.assertIn('section "node-match", "worker-5"', out)
        self.assertIn("Wazuh 4.x had 2 worker(s) (worker-4, worker-4b) and this Wazuh 5.0.4 has 1 (worker-5)", out)
        dec = os.path.join(self.lab.home(self.lab.v5root), "import", "decisions.json")
        d = json.load(open(dec))
        e = [x for x in d["node-match"] if x["id"] == "worker-5"][0]
        self.assertEqual(e["recommended"], "worker-4")
        e["action"] = "worker-4b"
        json.dump(d, open(dec, "w"))
        out = self.import_ok(f)
        self.assertIn("worker-5 from worker-4b", out)
        self.assertIn("The settings of the Wazuh 4.x worker worker-4 are not loaded (as you chose)", out)
        rep = os.path.join(self.lab.home(self.lab.v5root), "import", "reports", "settings-report-worker-5.md")
        self.assertTrue(os.path.isfile(rep))


class AllInOneIntoACluster(_C):
    LAB = {"aio4": True}

    def test_the_all_in_one_settings_go_to_every_manager_and_say_so(self):
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 0, out)
        f = self.lab.export_file(out)
        self.assertEqual(self.lab.ssh_calls(), "")
        out = self.import_ok(f)
        self.assertIn("decided by the tool: the Wazuh 5.0.4 worker worker-5 gets the settings of the Wazuh 4.x manager", out)
        self.assertRegex(out, r"Settings: the manager configuration of each manager, converted \(master-5 from \S+; worker-5 from \S+\)")
        self.assertEqual(sorted(self.v5()["agents"]), ["001", "002", "003"])
        c = open(os.path.join(self.lab.node_root("5", "worker-5"), "etc/wazuh-manager/wazuh-manager.conf")).read()
        self.assertIn("<node_type>worker</node_type>", c)          # its 5.x <cluster> section kept: no topology question
        self.assertNotIn("$topology", open(os.path.join(self.lab.home(self.lab.v5root), "import", "decisions.json")).read())


class ClusterIntoAnAllInOne(_C):
    LAB = {"aio5": True}

    def test_the_masters_settings_are_loaded_and_the_workers_are_said_not_to_carry(self):
        f, _ = self.export()
        open(self.lab.ssh_log, "w").close()
        out = self.import_ok(f)
        self.assertEqual(self.lab.ssh_calls(), "")                      # an all-in-one: no SSH at import
        self.assertIn("decided by the tool: the settings of the Wazuh 4.x worker worker-4 are not loaded: this Wazuh 5.0.4 has no worker", out)
        self.assertIn("Settings: the manager configuration, converted", out)
        self.assertIn("The settings of the Wazuh 4.x worker worker-4 are not loaded: this Wazuh 5.0.4 has no worker", out)
        self.assertNotIn("$topology", open(os.path.join(self.lab.home(self.lab.v5root), "import", "decisions.json")).read())
        self.assertEqual(sorted(self.v5()["agents"]), ["001", "002", "003"])


class Matching(unittest.TestCase):
    def test_master_to_master_and_workers_in_order(self):
        p, said, ask = NF.match_plan("m4", ["a", "b"], "m5", ["x", "y"], False, {})
        self.assertEqual((p, ask), ({"m5": "m4", "x": "a", "y": "b"}, []))

    def test_no_4x_worker_gives_the_masters_settings_to_every_5x_worker(self):
        p, said, ask = NF.match_plan("m4", [], "m5", ["x", "y"], False, {})
        self.assertEqual(p, {"m5": "m4", "x": "m4", "y": "m4"})
        self.assertIn("decided by the tool", said[0])

    def test_no_5x_worker_says_which_4x_settings_do_not_carry(self):
        p, said, ask = NF.match_plan("m4", ["a"], "m5", [], False, {})
        self.assertEqual((p, ask), ({"m5": "m4"}, []))
        self.assertIn("worker a are not loaded: this Wazuh 5.0.4 has no worker", said[0])

    def test_counts_that_differ_ask_unless_the_4x_workers_are_the_same(self):
        p, said, ask = NF.match_plan("m4", ["a", "b"], "m5", ["x"], True, {})
        self.assertEqual((p, ask), ({"m5": "m4", "x": "a"}, []))
        p, said, ask = NF.match_plan("m4", ["a", "b"], "m5", ["x", "y", "z"], False, {})
        self.assertEqual([q["id"] for q in ask], ["x", "y", "z"])
        self.assertEqual([q["recommended"] for q in ask], ["a", "b", "m4"])
        p, said, ask = NF.match_plan("m4", ["a", "b"], "m5", ["x"], False, {"x": ""})
        self.assertEqual((p, ask), ({"m5": "m4", "x": ""}, []))
        self.assertIn("a, b are not loaded", said[0])

    def test_the_5x_role_needs_no_disabled_tag(self):
        base = os.path.join(helpers.ref_dir("base-5.0.0-aio"), "wazuh-manager.conf")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            NF.cmd_cluster_role(base, "5")
        self.assertEqual(out.getvalue().strip(), "single")
        t = os.path.join(tempfile.mkdtemp(prefix="b2-"), "c.conf")
        open(t, "w").write(fakecluster.cluster_block(open(base).read(), "wazuh", "w", "worker", "10.0.0.1", "k" * 32, "0.0.0.0"))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            NF.cmd_cluster_role(t, "5")
        self.assertEqual(out.getvalue().strip(), "worker 10.0.0.1")


class FileFormat(unittest.TestCase):
    def test_a_version_1_reader_refuses_a_clusters_file_in_plain_words(self):
        EF.check_format({"format": "wazuh-migrate-export", "format_version": 1, "source": {"version": "4.14.11"}})
        EF.check_format({"format": "wazuh-migrate-export", "format_version": 2, "source": {"version": "4.14.11", "deployment": "cluster"}})

    def test_per_node_paths_belong_to_their_part_and_unknown_ones_to_none(self):
        self.assertEqual(EF.part_of("nodes/w1/v4/config/stock/SOURCE"), "settings")
        self.assertEqual(EF.part_of("nodes/w1/history/x"), "alerts")
        self.assertIsNone(EF.part_of("nodes/w1/other"))


class ClusterExportAndImportInATerminal(_C):
    """A cluster export and import in a pseudo-terminal, as a person runs them: the SSH question at the prompt (a wrong
    key first, refused at once, then the right one), the passphrase. No other question (the tool
    takes its recommended answers), every 4.x manager stopped before the copy, the short screen."""

    def test_export_and_import_of_a_cluster_in_a_terminal(self):
        ans4 = [(r"SSH user \[root\]: ", ""), (r"Private key \[[^\]]*\]: ", self.lab.wrong_key), (r"Port \[22\]: ", ""),
                (r"SSH user \[root\]: ", ""), (r"Private key \[[^\]]*\]: ", self.lab.key), (r"Port \[22\]: ", ""),
                (r"Passphrase for the export file: ", PASS), (r"Type it again: ", PASS)]
        rc, ex = self.lab.tty(self.lab.v4root, ["export"], ans4)
        self.assertEqual(rc, 0, ex)
        self.assertIn("The SSH key was refused by worker-4 (192.0.2.11)", ex)
        f = re.search(r"The file: (\S+) \(", ex).group(1)
        ans5 = [(r"Passphrase of the export file: ", PASS), (r"SSH user \[root\]: ", ""), (r"Private key \[[^\]]*\]: ", self.lab.key),
                (r"Port \[22\]: ", "")]
        rc, im = self.lab.tty(self.lab.v5root, ["import", f], ans5)
        self.assertEqual(rc, 0, im)
        self.assertNotIn(PASS, ex + im)
        for t in (ex, im):
            self.assertNotRegex(t, r"STEP STOPPED|Traceback|\bstep  |identity_stage|FORMAT\.json|remote\.sh|== |Your choice")
        self.assertIn("Import finished.", im)
        self.assertIn("  Settings      done", im)
        # which 5.x manager took which 4.x manager's place (the fake 4.x API gives no agent's node)
        rep = re.search(r"Details: (\S+)", im).group(1)
        self.assertRegex(open(rep).read(), r"## To do later\n\n(\d\. .*\n)*\d\. Point your agents to the Wazuh 5\.0\.\d+ manager that took the place of the "
                             r"Wazuh 4\.x manager each one used \(master-4's agents to master-5 198\.51\.100\.10; worker-4's agents to "
                             r"worker-5 198\.51\.100\.11\), then run: sudo \S+ import --upgrade-agents\n"
                             r"\d\. Wazuh 4\.x on master-4, worker-4, .* \(the machines the file was exported from\) stays as the "
                             r"export left it: .*\n\n")     # a migration to new machines: the 4.x ones are said last
        # J1: the short screen: pointing the agents first, the 4.x machines last, each line short
        todo = im[im.index("To do later:"):im.index("Details: ")].splitlines()[1:]
        self.assertEqual(todo[0], "  1. Point your Wazuh agents to Wazuh 5.0, then upgrade them (guide \"Pointing the Wazuh agents to Wazuh 5.0\")")
        self.assertRegex(todo[-1], r"^  \d\. Remove Wazuh 4\.14 from master-4, worker-4\S* .*when Wazuh 5\.0 works as you expect \(report\.md, item \d+\)$")
        self.assertTrue(all(len(l) <= 115 for l in todo[:-1]), todo)     # the last one names the 4.x machines
        self.assertRegex(ex, r"Wazuh 4\.x is stopped on each manager \(master-4 \(this machine, [0-9.]+\), worker-4 "
                             r"\([0-9.]+\)\), so nothing arrives after the copy\.")
        self.assertNotIn("To start it again meanwhile", ex)
        d = os.environ.get("MIG_TEST_TRANSCRIPT_DIR")
        if d:
            for name, text in (("TRANSCRIPT-export-cluster.txt", ex), ("TRANSCRIPT-import-cluster.txt", im)):
                open(os.path.join(d, name), "w").write(
                    text.replace(self.lab.tmp + "/v4", "").replace(self.lab.tmp + "/v5", "").replace(self.lab.tmp + "/keys", "/root/.ssh")
                    .replace(os.path.join(SRC, "migrate.sh"), "./wazuh-migrate.sh").replace("msizojmgn", "wazuh-master-4"))


class TheQuestionsAreAskedWhenTheOutputIsPiped(_C):
    """Testers ran `./wazuh-migrate.sh export | tee LOG` on a cluster: the tool asked only when standard input and output
    were both a terminal, so it stopped with QUESTION and exit 3 on the SSH access and named a JSON file to edit. The
    questions are now asked at the controlling terminal, as the passphrase is; --no-prompt and no terminal at all are
    unchanged."""
    SSH = [(r"SSH user \[root\]: ", ""), (r"Private key \[[^\]]*\]: ", None), (r"Port \[22\]: ", "")]

    def answers(self):
        return [(p, self.lab.key if t is None else t) for p, t in self.SSH] + \
            [(r"Passphrase for the export file: ", PASS), (r"Type it again: ", PASS)]

    def test_an_export_into_a_pipe_asks_at_the_terminal(self):
        rc, term, piped = self.lab.tty_piped(self.lab.v4root, ["export"], self.answers())
        self.assertEqual(rc, 0, term + piped)
        self.assertIn("SSH user [root]: ", term)             # the question on the terminal, not in the pipe
        self.assertNotIn("SSH user [root]: ", piped)
        self.assertNotIn("QUESTION:", term + piped)
        self.assertNotIn("Answer it in", term + piped)
        self.assertIn("Export finished.", piped)              # the rest of the screen goes to the pipe, as before
        self.assertNotIn(PASS, term + piped)

    def test_no_prompt_still_stops_with_a_terminal(self):
        rc, term, piped = self.lab.tty_piped(self.lab.v4root, ["export", "--no-prompt", "--passphrase-file", self.pf], [])
        self.assertEqual(rc, 3, term + piped)
        self.assertIn("QUESTION:", piped)
        self.assertIn("ssh-access", piped)
        self.assertNotIn("SSH user [root]: ", term + piped)

    def test_a_run_in_the_background_still_stops(self):
        """nohup ... &: the terminal is there, but the run is not its foreground job, so a read would stop it: it stops
        with exit 3 on the question, as without a terminal, and never waits."""
        rc, term, piped = self.lab.tty_piped(self.lab.v4root, ["export", "--passphrase-file", self.pf], [], timeout=120,
                                             background=True)
        self.assertEqual(rc, 3, term + piped)
        self.assertIn("ssh-access", piped)
        self.assertNotIn("SSH user [root]: ", term + piped)

    def test_without_any_terminal_it_still_stops(self):     # guard: cron, a CI job, ssh without -t
        rc, out = self.lab.export("--passphrase-file", self.pf, NX_PROMPT="")
        self.assertEqual(rc, 3, out)
        self.assertIn("QUESTION:", out)
        self.assertIn("ssh-access", out)
        self.assertNotIn("SSH user [root]: ", out)


class TheAgentsComeLastCluster(_C):
    """The same order on a cluster: no master or worker restart once the agents are registered on the master."""

    def test_no_master_or_worker_restart_after_the_agents(self):
        fakehost.write(os.path.join(self.lab.v5root, "root", "artifact_urls.yaml"), WPK)
        seq = sequence(self.lab)
        f, _ = self.export()
        out = self.import_ok(f)
        lines, after = after_agents(seq)
        self.assertIsNotNone(after, lines)
        self.assertEqual(after, [], lines)
        self.assertIn("restart n5-worker-5", lines)                 # the worker restarted for its settings, before
        order = journal_order(os.path.join(self.lab.home(self.lab.v5root), "import"))
        self.assertLess(order.index("settings.apply.worker-5"), order.index("agents.register"), order)
        self.assertLess(order.index("ruleset.sync"), order.index("agents.register"), order)
        log = open(os.path.join(self.lab.home(self.lab.v5root), "import", "results", "ruleset.sync.log")).read()
        self.assertIn("worker-5: the worker synchronized your rules", log)
        wconf = os.path.join(self.lab.roots[("5", "worker-5")], "etc", "wazuh-manager", "wazuh-manager.conf")
        self.assertIn("<wpk_repository>packages-dev.example/x/wpk/</wpk_repository>", open(wconf).read())


class TheIndexerIsNamed(unittest.TestCase):
    """The import's node list and SSH question named a 5.x indexer by its bare address; the 5.x
    install files' config.yml on the master names it."""

    def test_unit_the_config_yml_names_it(self):
        import tarfile, shutil
        d = tempfile.mkdtemp(prefix="b12-nodes-")
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "wazuh-install-files"))
        open(os.path.join(d, "wazuh-install-files", "config.yml"), "w").write(
            "nodes:\n  indexer:\n    - name: idx-5a\n      ip: \"198.51.100.21\"\n  server:\n    - name: master-5\n      ip: \"198.51.100.10\"\n")
        tar = os.path.join(d, "wazuh-install-files.tar")
        with tarfile.open(tar, "w") as t:
            t.add(os.path.join(d, "wazuh-install-files"), "wazuh-install-files")
        conf = os.path.join(d, "wazuh-manager.conf")
        open(conf, "w").write("<wazuh_config><indexer><hosts><host>https://198.51.100.21:9200</host><host>https://198.51.100.22:9200</host>"
                              "</hosts></indexer></wazuh_config>\n")
        man = os.path.join(d, "managers.json")
        json.dump([{"name": "master-5", "role": "master", "address": "198.51.100.10"}], open(man, "w"))
        out = os.path.join(d, "nodes5.json")
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(NF_2.cmd_nodes5(out, man, conf, "", tar), 0)
        idx = [(n["name"], n["address"]) for n in json.load(open(out))["nodes"] if n["role"] == "indexer"]
        self.assertEqual(idx, [("idx-5a", "198.51.100.21"), ("198.51.100.22", "198.51.100.22")])


class LoosePrivateKeyIsNamed(unittest.TestCase):
    """-g on indexer node-1 leaves the 5.0 CA key in the work directory; the sweep failed every cluster finish there."""
    PEM = b"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----\n"

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t, True)
        self.b = os.path.join(self.t, "bundle")
        write(os.path.join(self.b, "v4", "etc", "client.keys"), "001 ag1 any %s\n" % KEY)
        os.makedirs(os.path.join(self.b, "state"))
        self.work = os.path.join(self.t, "work")
        write(os.path.join(self.work, "v5", "wazuh-ca", "root-ca.key"), self.PEM)

    def test_a_loose_key_is_named_not_a_failure(self):
        rc, out = quiet(BS.sweep, self.b, [self.work], (), False, [self.t])
        self.assertEqual(rc, 0, out)
        self.assertIn("wazuh-ca/root-ca.key (a private key, not a value this file carried", out)     # the plain words

    def test_a_carried_value_beside_the_key_still_fails(self):
        write(os.path.join(self.work, "v5", "wazuh-ca", "root-ca.key"), self.PEM + ("agent %s\n" % KEY).encode())
        rc, out = quiet(BS.sweep, self.b, [self.work], (), False, [self.t])
        self.assertEqual(rc, 1, out)
        self.assertIn("key of agent 001 in", out)

    def test_a_key_inside_the_bundle_still_fails(self):
        write(os.path.join(self.b, "logs", "leak.pem"), self.PEM)
        rc, out = quiet(BS.sweep, self.b, [self.work], (), False, [self.t])
        self.assertEqual(rc, 1, out)



class EveryManagerGetsThePackageRepository(_C):
    def test_the_worker_gets_it_too_and_keeps_no_folder(self):
        f, _ = self.export()
        self.import_ok(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.run(self.lab.v5root, "import", "--upgrade-agents", "--packages", "https://packages.example/wpk/")
        self.assertEqual(rc, 4, out)     # some agents stay on Wazuh 4.x: a partial upgrade exits 4
        w5 = self.lab.roots[("5", "worker-5")]
        for root in (self.lab.v5root, w5):
            conf = open(os.path.join(root, "etc", "wazuh-manager", "wazuh-manager.conf")).read()
            self.assertIn("packages.example/wpk/", conf, root)
            self.assertFalse(os.path.exists(os.path.join(root, "etc", "wazuh-manager", "wazuh-manager.conf.pre-wpk")))
        self.assertFalse(os.path.exists(os.path.join(w5, "root", "wazuh-migrate")))     # item 35


    def test_a_worker_whose_restart_fails_gets_the_earlier_file_back(self):
        """The restart after <wpk_repository> was set failed on a worker: its run ended there with the new file in place
        and its copy left behind. The earlier file goes back, the manager restarts on it, and the line says so."""
        f, _ = self.export()
        self.import_ok(f)
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        w5 = self.lab.roots[("5", "worker-5")]
        conf = os.path.join(w5, "etc", "wazuh-manager", "wazuh-manager.conf")
        before = open(conf).read()
        fakehost.write(os.path.join(w5, "fake", "restart-fail"), "1\n")
        open(os.path.join(w5, "fake", "calls.log"), "w").close()
        rc, out = self.lab.run(self.lab.v5root, "import", "--upgrade-agents", "--packages", "https://packages.example/wpk/")
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(open(conf).read(), before)
        self.assertFalse(os.path.exists(conf + ".pre-wpk"))
        self.assertEqual(open(os.path.join(w5, "fake", "calls.log")).read().count("systemctl restart wazuh-manager"), 2)
        self.assertIn("the manager did not come back after the agent package repository was set: the earlier file is back and the "
                      "manager runs on it", out)
        self.assertIn("worker-5: the agent package repository could not be set", out)


class IndexPatternsOnACluster(_C):
    """"the dashboard did not answer the saved objects list (HTTP 401)" for both patterns in both
    imports: the calls did not pass the indexer password, which a 5.x master with no indexer has no file of."""

    def test_both_patterns_are_made_on_a_cluster(self):
        f, _ = self.export()
        out = self.import_ok(f)
        pats = self.v5().get("index_patterns") or {}
        self.assertIn("wazuh-legacy-4x-archives-*", pats)
        self.assertIn("wazuh-findings-v5*-legacy-4x", pats)
        self.assertNotIn("the dashboard did not take it", out)


class NoKeptCopyHoldsTheClusterKey(_C):
    """Import/settings-installed/<manager>/wazuh-manager.conf kept the 5.x
    cluster key (root only, named nowhere; the README says no unencrypted secret stays). D8: "Settings converted and
    applied (0 s)" for a master whose settings were not applied again."""

    def kept(self):
        d = os.path.join(self.lab.home(self.lab.v5root), "import", "settings-installed")
        return [os.path.join(r, f) for r, _, fs in os.walk(d) for f in fs]

    def test_the_kept_copies_hold_no_key_and_later_conversions_keep_the_real_one(self):
        f, _ = self.export()
        self.import_ok(f)
        self.assertTrue(self.kept())
        for p in self.kept():
            self.assertNotIn(fakecluster.CLUSTER_KEY5, open(p).read(), p)
        w4 = self.lab.roots[("4", "worker-4")]
        c = os.path.join(w4, "var", "ossec", "etc", "ossec.conf")
        t = open(c).read()
        open(c, "w").write(re.sub(r"<agents_disconnection_time>[^<]*<", "<agents_disconnection_time>25m<", t, count=1))
        f2, _ = self.export()
        out = self.import_ok(f2, "--quiet")
        w5 = self.lab.roots[("5", "worker-5")]
        conf = open(os.path.join(w5, "etc", "wazuh-manager", "wazuh-manager.conf")).read()
        self.assertIn("25m", conf)
        self.assertIn("<key>%s</key>" % fakecluster.CLUSTER_KEY5, conf)          # the conversion took the real key back
        for p in self.kept():
            self.assertNotIn(fakecluster.CLUSTER_KEY5, open(p).read(), p)
        self.assertNotIn("Settings converted and applied", out)                   # The master was not applied again


class CertificatePreflightPerNode(unittest.TestCase):
    NODES = {"wazuh-1": {"ip": "198.51.100.22"}, "wazuh-2": {"ip": "198.51.100.21"}}
    SANS = {"wazuh-1": ["198.51.100.22", "wazuh-1"], "wazuh-2": ["198.51.100.21", "wazuh-2"]}

    def test_a_node_address_reaches_only_that_node(self):
        self.assertEqual(FU.nodes_reached("198.51.100.22", self.NODES, resolve=False), ["wazuh-1"])
        self.assertEqual(FU.cert_missing("198.51.100.22", self.SANS, self.NODES, resolve=False), [])

    def test_a_balancer_name_reaches_every_node(self):
        self.assertEqual(FU.nodes_reached("lb.example", self.NODES, resolve=False), ["wazuh-1", "wazuh-2"])
        self.assertEqual(FU.cert_missing("lb.example", self.SANS, self.NODES, resolve=False), ["wazuh-1", "wazuh-2"])

    def test_a_per_node_name_given_by_the_user(self):
        na = FU.parse_node_addresses(["wazuh-2=mgr2.example"])
        self.assertEqual(FU.nodes_reached("mgr2.example", self.NODES, na, resolve=False), ["wazuh-2"])

    def _preflight(self, mod):
        node = lambda name: {"type": "master", "ip": self.NODES[name]["ip"], "poll_interval": 900, "task_manager": {},
                             "remote": {"legacy": {"enabled": True}, "https": {"bind_addr": "0.0.0.0", "port": 1517, "verification_mode": "none"}},
                             "tls": {"available": True, "listener": {"sans": self.SANS[name], "seconds_until_expiry": 10 ** 9},
                                     "ca_bundle": {"chain_valid": True, "matches_active_leaf": True}}}
        mf = {"version": "v5.0.4", "nodes": {n: node(n) for n in self.NODES}}
        ka = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        agents = [{"id": "002", "name": "ag1", "version": "Wazuh v4.14.10", "status": "active", "lastKeepAlive": ka,
                   "os": {"platform": "ubuntu", "arch": "x86_64", "major": "24", "name": "Ubuntu", "version": "24.04"}}]
        facts = {"002": {"dialed": ["198.51.100.22"], "openssl": "3.0.13", "curl": "8.5"}}
        a = types.SimpleNamespace(target="v5.0.4", poll_interval=None, wpk_repo="repo", step_wpk_repo=None, agents=None, groups=None,
                                  package_type=None, step_version=None, include_stale=False, include_disconnected=False,
                                  allow_cert_mismatch=False, listener_host="h", api="https://localhost:55000", canary_key="platform",
                                  batch_size=50, macos_anchor_placed=False, node_address=None)
        with mock.patch.object(mod, "manager_facts", lambda api: mf), mock.patch.object(mod, "fleet", lambda api, *x: agents), \
                mock.patch.object(mod, "repo_has", lambda *x, **k: (True, "")), mock.patch.object(mod, "probe_listener", lambda *x: (True, "ok", "TLSv1.3")), \
                mock.patch.object(mod, "socket", types.SimpleNamespace(getaddrinfo=lambda *x: [], create_connection=None)):
            return mod.preflight(None, a, facts)["plan"]["002"]["skip"]

    def test_an_agent_dialling_its_own_node_is_not_skipped(self):
        self.assertIsNone(self._preflight(FU))



class SshAnswerCorrected(Tmp):
    def setUp(self):
        super().setUp()
        self.inv = os.path.join(self.t, "inventory.json")
        self.dec = os.path.join(self.t, "decisions.json")
        json.dump({"ssh": {"user": None, "key": None}, "nodes": [{"name": "wazuh-1", "role": "master", "address": "10.0.0.21"}]}, open(self.inv, "w"))
        self.key = os.path.join(self.t, "k")
        open(self.key, "w").write(PRIVATE_KEY)

    def answer(self, **kw):
        d = json.load(open(self.dec))
        d["ssh-access"][0].update(kw)
        json.dump(d, open(self.dec, "w"))

    def test_a_corrected_answer_replaces_the_one_in_the_inventory(self):
        self.assertEqual(NF_6.cmd_ssh(self.inv, self.dec), 3)
        self.answer(user="ec2-user", key="/nonexistent/key", port=2200)
        self.assertEqual(NF_6.cmd_ssh(self.inv, self.dec), 3)                # the key does not exist: asked again
        e = json.load(open(self.dec))["ssh-access"][0]
        self.assertIn("does not exist", e["refused"]["why"])
        self.assertIsNone(e["key"])
        self.answer(key=self.key)
        self.assertEqual(NF_6.cmd_ssh(self.inv, self.dec), 0)
        self.assertEqual(json.load(open(self.inv))["ssh"], {"user": "ec2-user", "key": self.key, "port": 2200})
        other = os.path.join(self.t, "k2")
        open(other, "w").write(PRIVATE_KEY)
        self.answer(key=other)                                              # corrected later: the new answer wins
        self.assertEqual(NF_6.cmd_ssh(self.inv, self.dec), 0)
        self.assertEqual(json.load(open(self.inv))["ssh"]["key"], other)

    def test_a_key_the_nodes_refuse_reopens_the_question(self):
        """The cluster's own check (migrate.sh cl_reach) tries the answer on every node at once; a refused key is
        asked again with why (next_flow.py ssh-refused, which replaced ssh-assess)."""
        self.assertEqual(NF_6.cmd_ssh(self.inv, self.dec), 3)
        self.answer(user="ec2-user", key=self.key)
        self.assertEqual(NF_6.cmd_ssh(self.inv, self.dec), 0)
        self.assertEqual(NF_6.cmd_ssh_refused(self.dec, "the key was refused by wazuh-1 (10.0.0.21)"), 0)
        self.assertEqual(NF_6.cmd_open(self.dec), 0)
        self.assertEqual(NF_6.cmd_ssh(self.inv, self.dec), 3)                 # asked again, with why
        self.assertIn("the key was refused by wazuh-1", json.load(open(self.dec))["ssh-access"][0]["question"])
        self.answer(key=self.key)
        self.assertEqual(NF_6.cmd_ssh(self.inv, self.dec), 0)

    def test_a_public_key_or_another_file_is_refused(self):
        NF_6.cmd_ssh(self.inv, self.dec)
        pub = os.path.join(self.t, "k.pub")
        open(pub, "w").write("ssh-ed25519 AAAA fake\n")
        for k, why in ((pub, "is a public key"), (os.path.join(self.t, "inventory.json"), "is not an SSH private key")):
            self.answer(user="root", key=k)
            self.assertEqual(NF_6.cmd_ssh(self.inv, self.dec), 3)
            self.assertIn(why, json.load(open(self.dec))["ssh-access"][0]["refused"]["why"])

    def test_a_user_that_is_no_login_name_is_refused(self):
        NF_6.cmd_ssh(self.inv, self.dec)
        self.answer(user="root -oProxyCommand=x", key=self.key)
        self.assertEqual(NF_6.cmd_ssh(self.inv, self.dec), 3)


class IndexerAddressFromItsConfiguration(unittest.TestCase):
    def test_indexer_address_from_its_configuration(self):
        for text, want in (("network.host: 10.0.0.5\n", "10.0.0.5"), ('network.host: "0.0.0.0"\n', "127.0.0.1"),
                           ("network.host: _local_\n", "127.0.0.1"), ("cluster.name: x\n", "127.0.0.1")):
            with mock.patch("builtins.open", mock.mock_open(read_data=text)):
                self.assertEqual(H.idx_host(), want, text)



class EachAgentGoesToItsOwn5xManager(unittest.TestCase):
    """On a cluster the To-do named the master's address for the agents that reported to the Wazuh 4.x worker, and its
    "Point your agents" line named both managers without saying which agent goes where. Each agent's Wazuh 4.x manager
    is read at the export (node4), the import records the Wazuh 5.0.4 manager that took that manager's place (node5), and
    the To-do and the agent upgrade name that manager."""

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t, True)
        self.state = os.path.join(self.t, "state")
        os.makedirs(self.state)
        json.dump({"pairs": {"manager5-master": "wazuh-1", "manager5-worker": "wazuh-2"}},
                  open(os.path.join(self.state, "match.json"), "w"))
        self.nodes = os.path.join(self.t, "nodes.json")
        json.dump({"nodes": [{"name": "manager5-master", "role": "master", "address": "198.51.100.18"},
                             {"name": "manager5-worker", "role": "worker", "address": "198.51.100.23"}]}, open(self.nodes, "w"))

    def todo(self, mod, facts):
        p = os.path.join(self.t, "facts.json")
        json.dump({"agents": facts}, open(p, "w"))
        return " ".join(mod.agents_todo("./wazuh-migrate.sh", True, self.nodes, "", self.state, p))

    def test_each_agent_is_named_with_its_manager(self):
        rp = helpers.load(os.path.join(helpers.SRC, "report.py"), "report_b15", extra_path=helpers.SRC)
        out = self.todo(rp, {"002": {"name": "acme-m-01", "node4": "wazuh-1"}, "003": {"name": "acme-w-01", "node4": "wazuh-2"},
                             "004": {"name": "acme-win-01", "node4": "wazuh-2"}})
        self.assertIn("002 to manager5-master 198.51.100.18; 003, 004 to manager5-worker 198.51.100.23", out)

    def test_the_count_and_the_list_agree(self):
        """The To-do said "Point the 3 agents not connected yet" and listed 4: one was already connected."""
        rp = helpers.load(os.path.join(helpers.SRC, "report.py"), "report_b16", extra_path=helpers.SRC)
        json.dump({"on5": [], "on4": ["005"], "disconnected": [], "never": ["002", "003", "004"], "off5": [], "back": []},
                  open(os.path.join(self.state, "agents.now"), "w"))
        out = self.todo(rp, {"002": {"name": "acme-m-01", "node4": "wazuh-1", "status": "active"},
                             "003": {"name": "acme-w-01", "node4": "wazuh-2", "status": "active"},
                             "004": {"name": "acme-win-01", "node4": "wazuh-2", "status": "active"},
                             "005": {"name": "acme-p-01", "node4": "wazuh-2", "status": "active"}})
        self.assertIn("Point the 3 agents not connected yet to their Wazuh 5.0.4 manager: 002 to manager5-master 198.51.100.18; "
                      "003, 004 to manager5-worker 198.51.100.23, then run:", out)
        self.assertNotIn("005", out)

    def test_an_older_file_says_which_manager_took_which_place(self):
        rp = helpers.load(os.path.join(helpers.SRC, "report.py"), "report_b15b", extra_path=helpers.SRC)
        out = self.todo(rp, {"002": {"name": "acme-m-01"}, "003": {"name": "acme-w-01"}})
        self.assertIn("wazuh-1's agents to manager5-master 198.51.100.18; wazuh-2's agents to manager5-worker 198.51.100.23", out)

    def test_the_export_reads_each_agents_4x_manager(self):
        t = open(os.path.join(helpers.SRC, "fleet-facts-4x.py")).read()
        self.assertIn("node_name", t)
        self.assertIn('"node4": ag.get("node_name")', t)

    def test_the_upgrade_names_the_agents_own_manager(self):
        t = open(os.path.join(helpers.SRC, "fleet-upgrade.py")).read()
        self.assertIn('fx.get("node5")', t)


class TheClusterToDoNamesTheMovedAgents(EachAgentGoesToItsOwn5xManager):
    """The import's agent line on a cluster said "Point your agents to ..., then run: ... --upgrade-agents", and that
    command upgraded none of them: an agent re-pointed by IP is upgraded only when named (--agents-moved), as the
    all-in-one line already says. The command names the agents whose 4.x address is not a Wazuh 5.0.4 manager's."""

    test_each_agent_is_named_with_its_manager = test_the_count_and_the_list_agree = None
    test_an_older_file_says_which_manager_took_which_place = test_the_export_reads_each_agents_4x_manager = None
    test_the_upgrade_names_the_agents_own_manager = None

    def test_the_command_names_the_re_pointed_agents(self):
        rp = helpers.load(os.path.join(helpers.SRC, "report.py"), "report_b37_moved", extra_path=helpers.SRC)
        out = self.todo(rp, {"002": {"name": "acme-m-01", "node4": "wazuh-1", "dialed": ["198.51.100.25"]},
                             "003": {"name": "acme-w-01", "node4": "wazuh-2", "dialed": ["198.51.100.20"]},
                             "004": {"name": "acme-x-01", "node4": "wazuh-2", "dialed": ["198.51.100.23"]},
                             "005": {"name": "acme-y-01", "node4": "wazuh-2"}})
        self.assertIn("run: sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 002,003", out)
        self.assertEqual(out.count("--agents-moved"), 1, out)

    def test_agents_already_on_a_5x_address_need_no_name(self):
        rp = helpers.load(os.path.join(helpers.SRC, "report.py"), "report_b37_moved2", extra_path=helpers.SRC)
        out = self.todo(rp, {"004": {"name": "acme-x-01", "node4": "wazuh-2", "dialed": ["198.51.100.23"]}})
        self.assertTrue(out.endswith("run: sudo ./wazuh-migrate.sh import --upgrade-agents"), out)
        self.assertNotIn("--agents-moved", out)

if __name__ == "__main__":
    unittest.main()


# The /etc/filebeat/filebeat.yml the wazuh-ansible 4.14.11 Filebeat role writes on a manager node (the address and the
# password changed): the indexer list, then other lists (certificate authorities, seccomp names) after it
ANSIBLE_FILEBEAT_4X = """# Wazuh - Filebeat configuration file
filebeat.modules:
  - module: wazuh
    alerts:
      enabled: true
    archives:
      enabled: false

setup.template.json.enabled: true
setup.template.json.path: '/etc/filebeat/wazuh-template.json'
setup.template.json.name: 'wazuh'
setup.template.overwrite: true
setup.ilm.enabled: false

# Send events directly to Wazuh indexer
output.elasticsearch:
  hosts:
  - 192.0.2.21

  username: admin
  password: "fake-v4-admin-password"
  protocol: https
  ssl.certificate_authorities:
    - /etc/pki/filebeat/root-ca.pem
  ssl.certificate: "/etc/pki/filebeat/node-4.pem"
  ssl.key: "/etc/pki/filebeat/node-4-key.pem"

# Optional. Send events to Logstash instead of Wazuh indexer
#output.logstash.hosts: ["YOUR_LOGSTASH_SERVER_IP:5000"]

logging.metrics.enabled: false

seccomp:
  default_action: allow
  syscalls:
  - action: allow
    names:
    - rseq
"""


# /etc/filebeat/filebeat.yml as the 4.x installation assistant (4.14) writes it on a manager of a distributed deployment:
# its filebeat_distributed.yml template, then the indexers it was given, added at the end
ASSISTANT_DISTRIBUTED_FILEBEAT_4X = """# Wazuh - Filebeat configuration file
output.elasticsearch:
  protocol: https
  username: ${username}
  password: ${password}
  ssl.certificate_authorities:
    - /etc/filebeat/certs/root-ca.pem
  ssl.certificate: "/etc/filebeat/certs/wazuh-1.pem"
  ssl.key: "/etc/filebeat/certs/wazuh-1-key.pem"
setup.template.json.enabled: true
setup.template.json.path: '/etc/filebeat/wazuh-template.json'
setup.template.json.name: 'wazuh'
setup.ilm.overwrite: true
setup.ilm.enabled: false

filebeat.modules:
  - module: wazuh
    alerts:
      enabled: true
    archives:
      enabled: false

logging.level: info
logging.to_files: true
logging.files:
  path: /var/log/filebeat
  name: filebeat
  keepfiles: 7
  permissions: 0644

logging.metrics.enabled: false

seccomp:
  default_action: allow
  syscalls:
  - action: allow
    names:
    - rseq

output.elasticsearch.hosts:
  - 192.0.2.18:9200
"""


class FilebeatHostsAreTheIndexerListOnly(unittest.TestCase):
    """The export took every "- item" line after `hosts:` to the end of the file: on the Filebeat settings Ansible writes,
    the indexers became "192.0.2.21, /etc/pki/filebeat/root-ca.pem, action:, rseq" and the export stopped on a node
    named after a certificate path. Only output.elasticsearch's hosts are read, in each form YAML allows."""

    def hosts(self, text):
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, "filebeat.yml")
            open(p, "w").write(text)
            return NF.filebeat_hosts(p)

    def test_the_ansible_file_names_its_one_indexer(self):
        self.assertEqual(self.hosts(ANSIBLE_FILEBEAT_4X), ["192.0.2.21"])

    def test_the_forms_yaml_allows(self):
        for text, want in (
                ('output.elasticsearch:\n  hosts: ["192.0.2.21:9200", "https://192.0.2.22:9200"]\n  protocol: https\n', ["192.0.2.21", "192.0.2.22"]),
                ('output.elasticsearch.hosts: [a.example, b.example]\nseccomp:\n  names:\n  - rseq\n', ["a.example", "b.example"]),
                ('output.elasticsearch:\n  protocol: https\n  hosts:\n    - 192.0.2.21:9200   # the first\n    # the second\n    - "192.0.2.22"\n'
                 '  ssl.certificate_authorities:\n    - /etc/filebeat/certs/root-ca.pem\n', ["192.0.2.21", "192.0.2.22"]),
                ('output.elasticsearch:\n  hosts: [\n    "192.0.2.21:9200",\n    "192.0.2.22"]\n', ["192.0.2.21", "192.0.2.22"]),
                ('output.elasticsearch:\n  hosts: 192.0.2.21:9200\n', ["192.0.2.21"]),
                ('filebeat.modules:\n  - module: wazuh\noutput.logstash:\n  hosts:\n    - 192.0.2.99\n', [])):
            self.assertEqual(self.hosts(text), want, text)

    def test_the_assistant_file_names_its_indexers_after_a_block_without_hosts(self):
        """A 4.x cluster made with the installation assistant: its filebeat.yml has an `output.elasticsearch:` block
        without hosts on line 2 and `output.elasticsearch.hosts:` added at the end (line 40). The export read the block,
        found no hosts and stopped there: "filebeat.yml names no indexer"."""
        self.assertEqual(ASSISTANT_DISTRIBUTED_FILEBEAT_4X.splitlines()[1], "output.elasticsearch:")
        self.assertEqual(ASSISTANT_DISTRIBUTED_FILEBEAT_4X.splitlines()[39], "output.elasticsearch.hosts:")
        self.assertEqual(self.hosts(ASSISTANT_DISTRIBUTED_FILEBEAT_4X), ["192.0.2.18"])
        self.assertEqual(self.hosts(ASSISTANT_DISTRIBUTED_FILEBEAT_4X + "  - 192.0.2.19:9200\n  - 192.0.2.20:9200\n"),
                         ["192.0.2.18", "192.0.2.19", "192.0.2.20"])

    def test_the_other_shapes_of_the_assistant_and_the_step_by_step_guide(self):
        # the all-in-one (dotted key first, then the block) and the guide's step-by-step template (hosts in the block)
        aio = ("# Wazuh - Filebeat configuration file\noutput.elasticsearch.hosts:\n        - 127.0.0.1:9200\n"
               "#        - <elasticsearch_ip_node_2>:9200\n\noutput.elasticsearch:\n  protocol: https\n  username: ${username}\n")
        self.assertEqual(self.hosts(aio), ["127.0.0.1"])
        step = ASSISTANT_DISTRIBUTED_FILEBEAT_4X.split("output.elasticsearch.hosts:")[0].replace(
            "output.elasticsearch:\n", 'output.elasticsearch:\n  hosts: ["192.0.2.21:9200"]\n', 1)
        self.assertEqual(self.hosts(step), ["192.0.2.21"])
        # the dotted key wins over a block's hosts, wherever it is
        self.assertEqual(self.hosts(step + "output.elasticsearch.hosts:\n  - 192.0.2.22:9200\n"), ["192.0.2.22"])

    def test_the_admin_password_is_read_only_when_filebeat_sends_as_admin(self):
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, "filebeat.yml")
            for text, rc, want in ((ANSIBLE_FILEBEAT_4X, 0, "fake-v4-admin-password\n"),
                                   (ANSIBLE_FILEBEAT_4X.replace("username: admin", "username: filebeat"), 1, ""),
                                   ('output.elasticsearch:\n  hosts: ["a"]\n  username: ${username}\n  password: ${password}\n', 1, ""),
                                   ("output.elasticsearch.username: 'admin'\noutput.elasticsearch.password: 'p w#1'\n", 0, "p w#1\n")):
                open(p, "w").write(text)
                r = subprocess.run([sys.executable, os.path.join(SRC, "next_flow.py"), "filebeat-admin", p], capture_output=True, text=True)
                self.assertEqual((r.returncode, r.stdout), (rc, want), text)


class ClusterExportWithoutInstallFiles(_C):
    """A 4.x cluster made with wazuh-ansible has no wazuh-install-files.tar: the export asked where it was and could not go
    on. Without it, the nodes come from the cluster's Server API and Filebeat's indexer list, the indexer's admin
    password from Filebeat's settings, the Server API password is the 4.x package's own when it still works, and the
    indexer's admin certificate is read on the indexer node: no question but the SSH access."""
    LAB = {"config_yml": False}

    def setUp(self):
        super().setUp()
        os.remove(os.path.join(self.lab.v4root, "root", "wazuh-install-files.tar"))
        write(os.path.join(self.lab.v4root, "etc", "filebeat", "filebeat.yml"), ANSIBLE_FILEBEAT_4X)
        self.lab.world_set("v4", "api_password", "wazuh")
        c = os.path.join(self.lab.node_root("4", "idx-4a"), "etc", "wazuh-indexer", "certs")
        for f in ("root-ca.pem", "admin.pem", "admin-key.pem"):
            write(os.path.join(c, f), "-----BEGIN CERTIFICATE-----\nfake-4x-node-%s\n-----END CERTIFICATE-----\n" % f)

    NO_TAR = {"V4_INSTALL_FILES_TAR": ""}     # the lab names the file's place, as a person who sets it does: not here

    def export(self, *args, **env):
        env = dict(self.NO_TAR, **env)
        rc, out = self.lab.export("--passphrase-file", self.pf, *args, **env)
        if rc == 3 and "ssh-access" in out:
            self.lab.ssh_answer(self.lab.v4root)
            rc, out = self.lab.export("--passphrase-file", self.pf, *args, **env)
        if rc == 3 and "Where is the Wazuh 4.x dashboard?" in out:      # no config.yml names it: asked before the stop
            dashboard4_answer(self.lab, "192.0.2.31")
            return super().export(*args, **env)
        self.assertEqual(rc, 0, out)
        return self.lab.export_file(out), out

    def test_the_export_needs_no_install_files(self):
        f, out = self.export()
        self.assertNotIn("wazuh-install-files.tar", out)
        self.assertNotIn("/etc/pki", out)
        self.assertIn("indexer node(s) 192.0.2.21; dashboard not known.", out)
        self.assertIn("Users: Server API users and roles; indexer users, roles and mappings", out)
        home = self.lab.home(self.lab.v4root)
        logs = "".join(open(os.path.join(r, x), errors="replace").read() for r, _, fs in os.walk(home) for x in fs if x.endswith(".log"))
        self.assertIn("the indexer's admin certificate: from the indexer node 192.0.2.21", logs)
        found = [os.path.join(r, x) for r, _, fs in os.walk(home) for x in fs
                 if b"fake-v4-admin-password" in open(os.path.join(r, x), "rb").read()]
        self.assertEqual(found, [])

    def test_a_question_left_open_about_the_file_is_not_asked_again(self):
        dec = os.path.join(self.lab.home(self.lab.v4root), "export-decisions.json")
        os.makedirs(os.path.dirname(dec), exist_ok=True)
        json.dump({"inputs": [{"id": "V4_INSTALL_FILES_TAR", "fill": ["path"], "path": None, "question": "Where is wazuh-install-files.tar?"}]}, open(dec, "w"))
        rc, out = self.lab.export("--passphrase-file", self.pf, **self.NO_TAR)
        self.assertEqual(rc, 3, out)
        self.assertIn("ssh-access", out)
        self.assertNotIn("wazuh-install-files.tar", out)
        self.assertEqual(json.load(open(dec)).get("inputs") or [], [])


def dashboard4_answer(lab, address):
    """The Wazuh 4.x dashboard's address answered in the export's decisions file."""
    dec = os.path.join(lab.home(lab.v4root), "export-decisions.json")
    d = json.load(open(dec))
    for e in d.get("dashboard-address") or []:
        if e.get("id") == "dashboard4":
            e["address"] = address
    json.dump(d, open(dec, "w"))


def dashboard_answer(lab, address):
    """The Wazuh 5.0.4 dashboard's address answered in the decisions file, as a person without a terminal writes it."""
    dec = os.path.join(lab.home(lab.v5root), "import", "decisions.json")
    d = json.load(open(dec))
    for e in d.get("dashboard-address") or []:
        if e.get("id") == "dashboard5":
            e["address"] = address
    json.dump(d, open(dec, "w"))


class TheDashboardOnItsOwnHost(_C):
    """A Wazuh 5.0.4 cluster made with Ansible, its dashboard on its own host: no installation files on the master name
    it, and the dashboards were not loaded until a second run with DASHBOARD5_URL and --only dashboards. The tool now
    tries the cluster's own nodes, then asks for the address once, during the import, and loads them in that run."""

    def test_on_a_node_of_the_cluster_it_is_found_without_a_question(self):
        f, _ = self.export()
        self.lab.world_set("v5", "dashboard_addr", "198.51.100.11")         # beside the worker
        out = self.import_ok(f)
        self.assertNotIn("Where is the Wazuh 5.0.4 dashboard?", out)
        self.assertIn("Dashboards: 2 saved object(s) (dashboards, visualizations and saved searches)", out)

    def test_on_its_own_host_it_is_asked_once_and_the_dashboards_load_in_that_run(self):
        f, _ = self.export()
        self.lab.world_set("v5", "dashboard_addr", "198.51.100.99")
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 3, out)
        self.assertEqual(out.count("Where is the Wazuh 5.0.4 dashboard?"), 1)
        dashboard_answer(self.lab, "198.51.100.98")                            # a typing mistake: asked again, said why
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 3, out)
        self.assertIn("https://198.51.100.98:443 does not answer as a Wazuh dashboard", out)
        dashboard_answer(self.lab, "198.51.100.99")
        out = self.import_ok(f)
        self.assertIn("Dashboards: 2 saved object(s) (dashboards, visualizations and saved searches)", out)
        self.assertNotIn("not known", out)
        self.assertEqual(open(os.path.join(self.lab.home(self.lab.v5root), "import", "dashboard5-url")).read().strip(), "https://198.51.100.99:443")


class TheDashboardTheNodeListNamesIsUsed(_C):
    """Experience Quality: on a cluster the Wazuh 5.0.4 dashboard's address was asked although the import's own node list
    (the installation files' config.yml on this master) names it. When DASHBOARD5_URL is not set, that dashboard is used
    before any question, even when it does not answer yet."""

    def v5_install_files(self, dash):
        wif = os.path.join(self.lab.tmp, "wif5", "wazuh-install-files")
        os.makedirs(wif, exist_ok=True)
        open(os.path.join(wif, "config.yml"), "w").write(
            "nodes:\n  indexer:\n    - name: idx-5a\n      ip: \"198.51.100.21\"\n  dashboard:\n    - name: dash-5\n      ip: \"%s\"\n" % dash)
        tar = os.path.join(self.lab.v5root, "root", "wazuh-install-files.tar")
        subprocess.run(["tar", "-cf", tar, "-C", os.path.dirname(wif), "wazuh-install-files"], check=True)

    def test_the_named_dashboard_is_used_without_a_question(self):
        f, _ = self.export()
        self.lab.world_set("v5", "dashboard_addr", "198.51.100.99")       # answers only there: the named one does not yet
        self.v5_install_files("198.51.100.77")
        out = self.import_ok(f)
        self.assertNotIn("Where is the Wazuh 5.0.4 dashboard?", out)
        kept = os.path.join(self.lab.home(self.lab.v5root), "import", "dashboard5-url")
        self.assertEqual(open(kept).read().strip(), "https://198.51.100.77:443")
        home = self.lab.home(self.lab.v5root)
        logs = "".join(open(os.path.join(r, x), errors="replace").read() for r, _, fs in os.walk(home) for x in fs if x.endswith(".log"))
        self.assertIn("the Wazuh 5.0.4 dashboard: https://198.51.100.77:443, named by this import's node list", logs)

    def test_a_named_dashboard_that_answers_is_used(self):
        """guard"""
        f, _ = self.export()
        self.lab.world_set("v5", "dashboard_addr", "198.51.100.77")
        self.v5_install_files("198.51.100.77")
        out = self.import_ok(f)
        self.assertNotIn("Where is the Wazuh 5.0.4 dashboard?", out)
        self.assertIn("Dashboards: 2 saved object(s) (dashboards, visualizations and saved searches)", out)


class TheNameIsCheckedOnTheAgentsOwnNode(unittest.TestCase):
    """Ansible, one name per manager host (agent_san): 001 dials wazuh-manager.acme.lab (the master), 002
    wazuh-worker.acme.lab (the worker), each name in its own node's certificate, and only the agents resolve them (their
    hosts files). The master could not resolve them, so each name had to be in EVERY node's certificate: 0 of 2 upgraded,
    and the To do sent 001 to the worker's address and 002 to the master's, the opposite of the import's own To do. The
    node an agent uses is the one the import paired with its 4.x manager (fleet facts "node5"); when the tool cannot
    tell, it says the master must resolve the name and gives no node's address."""
    NODES = {"master-5": {"ip": "198.51.100.15"}, "worker-5": {"ip": "198.51.100.14"}}
    SANS = {"master-5": ["wazuh-manager.acme.lab"], "worker-5": ["wazuh-worker.acme.lab"]}

    def preflight(self, mod, facts, moved=None):
        node = lambda name: {"type": "master", "ip": self.NODES[name]["ip"], "poll_interval": 900, "task_manager": {},
                             "remote": {"legacy": {"enabled": True}, "https": {"bind_addr": "0.0.0.0", "port": 1517, "verification_mode": "none"}},
                             "tls": {"available": True, "listener": {"sans": self.SANS[name], "seconds_until_expiry": 10 ** 9},
                                     "ca_bundle": {"chain_valid": True, "matches_active_leaf": True}}}
        mf = {"version": "v5.0.4", "nodes": {n: node(n) for n in self.NODES}}
        ka = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        osd = {"platform": "ubuntu", "arch": "x86_64", "major": "24", "name": "Ubuntu", "version": "24.04"}
        agents = [{"id": i, "name": n, "version": "Wazuh v4.14.11", "status": "active", "lastKeepAlive": ka, "os": osd}
                  for i, n in (("001", "acme-m-01"), ("002", "acme-win-01"))]
        a = types.SimpleNamespace(target="v5.0.4", poll_interval=None, wpk_repo="repo", step_wpk_repo=None, agents=None, groups=None,
                                  package_type=None, step_version=None, include_stale=False, include_disconnected=False,
                                  allow_cert_mismatch=False, listener_host="h", api="https://localhost:55000", canary_key="platform",
                                  batch_size=50, macos_anchor_placed=False, node_address=None, moved=moved)
        mod._RESOLVED.clear()
        with mock.patch.object(mod, "manager_facts", lambda api: mf), mock.patch.object(mod, "fleet", lambda api, *x: agents), \
                mock.patch.object(mod, "repo_has", lambda *x, **k: (True, "")), mock.patch.object(mod, "probe_listener", lambda *x: (True, "ok", "TLSv1.3")), \
                mock.patch.object(mod, "dials_now", lambda *x: None), \
                mock.patch.object(mod, "socket", types.SimpleNamespace(getaddrinfo=lambda *x: [], create_connection=None, gethostname=lambda: "m")):
            plan = mod.preflight(None, a, facts)["plan"]
        mod._RESOLVED.clear()
        return plan["001"]["skip"], plan["002"]["skip"]

    FACTS = {"001": {"dialed": ["wazuh-manager.acme.lab"], "node4": "master-4", "node5": "master-5", "openssl": "3", "curl": "8"},
             "002": {"dialed": ["wazuh-worker.acme.lab"], "node4": "worker-4", "node5": "worker-5", "openssl": "3", "curl": "8"}}

    def test_each_name_is_in_its_own_nodes_certificate_so_both_are_upgraded(self):
        self.assertEqual(self.preflight(FU, self.FACTS), (None, None))

    def test_a_name_missing_from_its_own_node_points_to_that_node_never_the_other(self):
        facts = json.loads(json.dumps(self.FACTS))
        facts["001"]["dialed"] = ["wazuh.acme.lab"]          # in no certificate
        s1, s2 = self.preflight(FU, facts)
        self.assertIsNone(s2)
        self.assertNotIn(self.NODES["worker-5"]["ip"], s1)
        self.assertNotIn("wazuh-worker.acme.lab", s1)

    def test_without_the_agents_node_it_says_the_master_must_resolve_the_name(self):
        facts = {i: {k: v for k, v in f.items() if k != "node5"} for i, f in self.FACTS.items()}
        s1, s2 = self.preflight(FU, facts)
        for s, name in ((s1, "wazuh-manager.acme.lab"), (s2, "wazuh-worker.acme.lab")):
            self.assertEqual(s, FU.UNRESOLVED_WORDS % (name, name))
            for ip in (n["ip"] for n in self.NODES.values()):
                self.assertNotIn(ip, s)
        self.assertIn("which this Wazuh 5.0.4 master cannot resolve, so the tool cannot tell which manager it reaches: make "
                      "the Wazuh 5.0.4 master resolve wazuh-manager.acme.lab (DNS, or its hosts file) to the node the agent "
                      "uses, then run again", s1)

    def test_a_name_the_master_resolves_to_its_node_needs_nothing_more(self):
        facts = {i: {k: v for k, v in f.items() if k != "node5"} for i, f in self.FACTS.items()}
        res = {"wazuh-manager.acme.lab": [(0, 0, 0, "", ("198.51.100.15", 0))], "wazuh-worker.acme.lab": [(0, 0, 0, "", ("198.51.100.14", 0))]}
        FU._RESOLVED.clear()
        with mock.patch.object(FU, "_resolve", lambda n: frozenset(x[4][0] for x in res.get(n, []))):
            self.assertEqual(FU.nodes_reached("wazuh-worker.acme.lab", self.NODES), ["worker-5"])
            self.assertEqual(FU.cert_missing("wazuh-manager.acme.lab", self.SANS, self.NODES), [])


class TheCheckAfterTheUpgradeUsesTheAgentsOwnNodeToo(unittest.TestCase):
    """E31-ansible: the check before the upgrade used each agent's own node, the check after it (trust-audit) did not:
    001 and 002 upgraded and connected with verification full, then were reported "upgraded, but it was not seen checking
    the manager's identity ... not in the listener certificate", "No agent was upgraded", exit 1. Both checks now read the
    agent's node from the kept fleet facts and agree."""
    NODES, SANS, FACTS = TheNameIsCheckedOnTheAgentsOwnNode.NODES, TheNameIsCheckedOnTheAgentsOwnNode.SANS, TheNameIsCheckedOnTheAgentsOwnNode.FACTS
    preflight = TheNameIsCheckedOnTheAgentsOwnNode.preflight

    def audit(self, facts):
        nodes = {n: {"ip": self.NODES[n]["ip"], "tls": {"listener": {"sans": self.SANS[n]}}} for n in self.NODES}
        agents = [{"id": i, "name": n, "version": "Wazuh v5.0.4", "status": "active"} for i, n in (("001", "acme-m-01"), ("002", "acme-win-01"))]
        modes = {"001": {"mode": "full", "ca": "/etc/ca.pem", "dials": ["wazuh-manager.acme.lab"]},
                 "002": {"mode": "full", "ca": "/etc/ca.pem", "dials": ["wazuh-worker.acme.lab"]}}
        FU._RESOLVED.clear()
        buf = io.StringIO()
        with mock.patch.object(FU, "INDEXER", types.SimpleNamespace(tls_modes=lambda: modes)), \
                mock.patch.object(FU, "manager_facts", lambda api: {"nodes": nodes}), mock.patch.object(FU, "fleet", lambda api, *x: agents), \
                mock.patch.object(FU, "_resolve", lambda n: frozenset()), contextlib.redirect_stdout(buf):
            FU.trust_audit(None, None, facts)
        FU._RESOLVED.clear()
        return buf.getvalue()

    def test_the_two_checks_agree_and_the_upgraded_agents_count_as_upgraded(self):
        self.assertEqual(self.preflight(FU, self.FACTS), (None, None))
        out = self.audit(self.FACTS)
        self.assertNotIn("not in the listener certificate", out, out)
        self.assertIn("verification_mode=full", out)

    def test_a_name_missing_from_its_own_node_is_still_named(self):
        """guard: the after-check still names a name that is not in its own node's certificate"""
        facts = json.loads(json.dumps(self.FACTS))
        facts["002"]["node5"] = "master-5"        # 002's name is in the worker's certificate only
        out = self.audit(facts)
        self.assertIn("dials wazuh-worker.acme.lab, not in the listener certificate", out)
        self.assertNotIn("dials wazuh-manager.acme.lab, not in", out)

    def test_the_command_passes_the_fleet_facts_to_the_audit(self):
        src = open(os.path.join(SRC, "fleet-upgrade.py")).read()
        self.assertIn("return trust_audit(api, parse_node_addresses(a.node_address), facts)", src)


class TheQuestionsOfOneRunAreCountedTogether(unittest.TestCase):
    """The import asked the Wazuh 5.0.4 dashboard's address, then the SSH access, each titled "Question 1 of 1". One run's
    questions are counted together: "Question 1 of 2" (the SSH access is known to come), then "Question 2 of 2"."""

    def setUp(self):
        self.AT = helpers.load(os.path.join(SRC, "ask_terminal.py"), "b19_ask_terminal", extra_path=SRC)
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t, True)
        self.dec = os.path.join(self.t, "decisions.json")
        self.inv = os.path.join(self.t, "nodes5.json")
        json.dump({"nodes": [{"name": "worker-5", "role": "worker", "address": "10.0.0.22"}]}, open(self.inv, "w"))
        self.key = os.path.join(self.t, "key")
        open(self.key, "w").write(PRIVATE_KEY)
        self.asked = os.path.join(self.t, "run-01.log.asked")

    def round(self, answers, more=0):
        feed = iter(answers)
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"WM_Q_ASKED_FILE": self.asked, "WM_Q_MORE": str(more)}):
            rc = self.AT.run("sudo ./wazuh-migrate.sh import F", [self.dec], inp=lambda: next(feed), out=out, auto=True, can_ask=True)
        self.assertEqual(rc, 0, out.getvalue())
        return out.getvalue()

    def test_two_rounds_count_as_one(self):
        self.assertEqual(NF_6.cmd_dashboard5(self.dec), 3)
        self.assertEqual(NF_6.cmd_ssh_open(self.inv, self.dec), 0)          # the SSH access is still to be asked
        first = self.round(["\n", "198.51.100.9\n"], more=1)
        self.assertIn("2 questions before the import can go on.", first)
        self.assertIn("Question 1 of 2: where the Wazuh 5.0.4 dashboard is", first)
        self.assertEqual(NF_6.cmd_ssh(self.inv, self.dec), 3)
        second = self.round(["ubuntu\n", self.key + "\n", "\n"])
        self.assertIn("1 more question before the import can go on.", second)
        self.assertIn("Question 2 of 2: how this host reaches the other nodes over SSH", second)
        self.assertNotIn("of 1", first + second)
        self.assertEqual(NF_6.cmd_ssh_open(self.inv, self.dec), 1)          # answered: nothing more to count


class SameHostsClusterHasNothingToPoint(_C):
    """A cluster migrated on the same hosts: the agents dial the managers' own addresses and come back by themselves, but
    the import said "Your agents are registered: you can point them to Wazuh 5.0.4 now" (the same-address test ran on an
    all-in-one only). On a cluster it now takes the Wazuh 5.0.4 managers' names and addresses too."""

    def run_with_dials(self, dials):
        self.lab.world_set("v4", "dials", dials)
        f, _ = self.export()
        return self.import_ok(f)

    def test_agents_on_the_managers_addresses_are_not_told_to_point(self):
        out = self.run_with_dials({"001": ["198.51.100.10"], "002": ["worker-5"], "003": ["198.51.100.11"]})
        self.assertNotIn("you can point them to Wazuh 5.0.4 now", out)
        self.assertNotIn("point the address they use to its managers", out)

    def test_an_agent_on_another_address_still_is(self):   # guard: the old hosts, not carried by the certificate
        """... an address that is no manager's, that the Wazuh 5.0.4 certificate does not carry, and that no agent came
        back through: that agent is still named with --agents-moved."""
        out = self.run_with_dials({"001": ["198.51.100.10"], "002": ["192.0.2.77"], "003": ["198.51.100.11"]})
        self.assertIn("you can point them to Wazuh 5.0.4 now", out)
        self.assertRegex(" ".join(out.split()), r"--upgrade-agents --agents-moved 002\b")


class _AddressInTheCertificate(_C):
    """Every agent dials one address (a load balancer's name unless said otherwise)."""

    LB = "lb.example.com"

    def cert_with(self, *sans):
        d = os.path.join(self.lab.v5root, "etc", "wazuh-manager", "certs")
        os.makedirs(d, exist_ok=True)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=wazuh-5",
                        "-keyout", os.path.join(self.lab.tmp, "lb-test.key"), "-out", os.path.join(d, "remoted.pem"),
                        "-addext", "subjectAltName=" + ",".join(("IP:" if re.fullmatch(r"[0-9.]+", x) else "DNS:") + x for x in sans)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def run_lb(self, connected=(), dials=None):
        self.lab.world_set("v4", "dials", dials or {"001": [self.LB], "002": [self.LB], "003": [self.LB]})
        f, _ = self.export()
        self.lab.installed_5x()
        self.lab.world_set("v5", "connected", list(connected))
        out = self.import_ok(f)
        rep = " ".join(open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read().split())
        return " ".join(out.split()), rep


class ALoadBalancerAgentHasNothingToPoint(_AddressInTheCertificate):
    """RC 3 testing: a cluster on the same hosts, every agent on an nginx load balancer address that the Wazuh 5.0.4
    certificate carries; three agents were back through it, three still in their reconnect back-off when the import
    ended. Those three were told to be pointed to wazuh-1 with --agents-moved, and said to "still report to Wazuh 4.x".
    An agent not connected yet has nothing to change when every address it dials is a manager's, one the certificate
    carries, or one another agent already came back through: it is told to wait, then to run --upgrade-agents alone."""

    LAB = {"same_hosts": True}

    def says_wait(self, out, rep, ids):
        for t in (out, rep):
            self.assertNotIn("--agents-moved", t)
            self.assertNotIn("still report to Wazuh 4.x", t)
            self.assertNotIn("Point the", t)
            self.assertNotIn("Point your agents", t)
        self.assertRegex(rep, r"(Your agents|The %d agents? not connected yet) already uses? the address of this cluster "
                              r"\(lb\.example\.com\): nothing to change on (them|it)\. Once (they show|it shows) as connected, run: "
                              r"sudo \S+ import --upgrade-agents" % len(ids))

    def test_b_an_address_the_certificate_carries(self):
        self.cert_with("master-5", self.LB)
        out, rep = self.run_lb()
        self.says_wait(out, rep, ["001", "002", "003"])
        self.assertNotIn("you can point them to Wazuh 5.0.4 now", out)

    def test_c_an_address_other_agents_came_back_through(self):
        out, rep = self.run_lb(connected=["001"])
        self.says_wait(out, rep, ["002", "003"])
        self.assertIn("The 2 agents not connected yet already use the address of this cluster (lb.example.com)", rep)
        self.assertIn("(it upgrades the connected ones too)", rep)

    def test_the_guide(self):
        import cases
        g = " ".join(open(os.path.join(cases.DOCS, "guide", "migration", "clusterized.md")).read().split())
        self.assertIn("So do agents behind a load balancer that other agents already came back through", g)
        self.assertIn("On new hosts, the certificate can carry an address that still leads to Wazuh 4.x", g)

    def test_unit_the_three_ways_and_the_rest(self):
        R = helpers.load(os.path.join(SRC, "report.py"), "report_b42_wait", extra_path=SRC)
        facts = {"001": {"dialed": ["198.51.100.10"]}, "002": {"dialed": ["lb.example.com"]}, "003": {"dialed": ["203.0.113.9"]},
                 "004": {"dialed": ["192.0.2.77"]}, "005": {"dialed": ["mgr.acme.lab"]}, "006": {}}
        now = {"on5": [], "on4": ["003"], "disconnected": [], "never": [], "off5": [], "back": []}
        with mock.patch.object(R, "cert_names", lambda p: ["master-5", "*.acme.lab", "LB.example.com"]):
            self.assertEqual(R.agents_wait(["001", "002", "004", "005", "006", "009"], facts, now, ["master-5", "198.51.100.10"],
                                           ["192.0.2.5"], "remoted.pem"), ["001", "002", "005"])
        facts["007"] = {"dialed": ["192.0.2.77"]}                     # (c): 007 came back through 192.0.2.77
        self.assertEqual(R.agents_wait(["002", "004"], facts, {"on5": ["007"]}, [], [], None), ["004"])


class AnAddressInTheCertificateOnNewHosts(_AddressInTheCertificate):
    """#1356: on new hosts, the import said that the agents "already use the address of this cluster, nothing to change on
    them" because the Wazuh 5.0.4 certificate carries their address, as the guide asks, while that address still led to
    the stopped Wazuh 4.x managers. It now says to point the address to this cluster if it still leads to Wazuh 4.x."""

    def says_move(self, out, rep, address, who="Your agents use"):
        for t in (out, rep):
            self.assertNotIn("nothing to change on", t)
        self.assertIn("you can point them to Wazuh 5.0.4 now", out)
        self.assertIn("not connected yet: point %s to this cluster if it still leads to Wazuh 4.x" % address, out)
        self.assertRegex(rep, re.escape("%s %s, which the Wazuh 5.0.4 certificate carries. If it still leads to Wazuh 4.x, "
                                        "point it to this cluster now. Once they show as connected, run: sudo " % (who, address))
                         + r"\S+ import --upgrade-agents")

    def test_a_dns_name(self):
        self.cert_with("master-5", self.LB)
        out, rep = self.run_lb()
        self.says_move(out, rep, self.LB)
        for t in (out, rep):
            self.assertNotIn("--agents-moved", t)

    def test_the_4x_managers_ip_address(self):
        self.cert_with("master-5", "192.0.2.10")
        out, rep = self.run_lb(dials={i: ["192.0.2.10"] for i in ("001", "002", "003")})
        self.says_move(out, rep, "192.0.2.10")

    def test_other_agents_already_came_back_through_it(self):
        self.cert_with("master-5", self.LB)
        out, rep = self.run_lb(connected=["001"])
        self.assertIn("The 2 agents not connected yet already use the address of this cluster (lb.example.com): nothing to "
                      "change on them", rep)
        self.assertNotIn("still leads to Wazuh 4.x", rep)

    def test_with_an_agent_on_an_address_the_certificate_does_not_carry(self):
        self.cert_with("master-5", self.LB)
        out, rep = self.run_lb(dials={"001": [self.LB], "002": ["192.0.2.77"], "003": [self.LB]})
        self.says_move(out, rep, self.LB, "The 2 agents not connected yet use")
        self.assertRegex(rep, r"Point the 1 agent not connected yet to .*?--upgrade-agents --agents-moved 002\b")


class SameHostsOrNewHosts(unittest.TestCase):
    """#1356: what tells a cluster on the same hosts, and what each answer gives (report.py)."""

    def setUp(self):
        self.R = helpers.load(os.path.join(SRC, "report.py"), "report_1356", extra_path=SRC)
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t, True)

    def test_same_hosts(self):
        now5 = ["wazuh-1", "10.0.0.11", "wazuh-2", "10.0.0.12"]
        for nodes4, same in ((["10.0.0.11", "10.0.0.12"], True), (["10.0.0.11"], True), (["10.0.0.11", "10.0.0.13"], False),
                             (["10.0.1.11", "10.0.1.12"], False), ([], False), (None, False)):
            with self.subTest(nodes4=nodes4):
                self.assertIs(self.R.same_hosts({"nodes4": nodes4}, now5), same)
        self.assertFalse(self.R.same_hosts({"managers4": ["10.0.0.11"]}, now5))      # a facts file without the nodes
        self.assertFalse(self.R.same_hosts(None, now5))

    def ids(self, nodes4, kind, now=None):
        def put(name, doc):
            p = os.path.join(self.t, name)
            json.dump(doc, open(p, "w"))
            return p
        facts = put("facts.json", {"nodes4": nodes4, "agents": {
            "001": {"dialed": ["lb.example.com"], "status": "active"}, "002": {"dialed": ["10.0.0.11"], "status": "active"},
            "003": {"dialed": ["192.0.2.77"], "status": "active"}}})
        state = put("now.json", now or {"on5": [], "on4": [], "back": [], "off5": [], "disconnected": ["001"], "never": ["002", "003"]})
        nodes = put("nodes.json", {"nodes": [{"name": "wazuh-1", "role": "master", "address": "10.0.0.11"}]})
        out = io.StringIO()
        with mock.patch.object(self.R, "cert_names", lambda p: ["lb.example.com"]), \
                mock.patch.dict(os.environ, {"WM_HOST_ADDRS": "10.0.0.11"}), contextlib.redirect_stdout(out):
            self.R.cmd_agents_wait(facts, state, nodes, "remoted.pem", kind)
        return out.getvalue().split()

    def test_the_agents_of_each_answer(self):
        self.assertEqual(self.ids(["10.0.0.11"], "wait"), ["001", "002"])
        self.assertEqual(self.ids(["10.0.0.11"], "move"), [])
        self.assertEqual(self.ids(["192.0.2.10"], "wait"), ["002"])
        self.assertEqual(self.ids(["192.0.2.10"], "move"), ["001"])

    def test_a_later_agent_upgrade_replaces_the_line(self):
        for l in ("1. Your agents use lb.example.com, which the Wazuh 5.0.4 certificate carries. If", "2. The 1 agent not connected "
                  "yet uses 192.0.2.10, which the Wazuh 5.0.4 certificate carries. If"):
            self.assertRegex(l, self.R.AGENT_TODO)
            self.assertRegex(l.split(". ", 1)[1] + " ", self.R.MOVE_LINE)

    def test_the_short_line_of_the_screen(self):
        for l in ("Your agents use lb.example.com, which the Wazuh 5.0.4 certificate carries. If it still leads to Wazuh 4.x, point "
                  "it to this cluster now.", "The 2 agents not connected yet use lb.example.com, which the Wazuh 5.0.4 certificate "
                  "carries. If it still leads to Wazuh 4.x, point it to this cluster now."):
            self.assertEqual(self.R.short_todo([("agents", l)], "./wazuh-migrate.sh"), [
                "Point the address your Wazuh agents use to Wazuh 5.0 if you have not, then upgrade them (report.md, item 1)"])




class TheEnrollmentLineNamesItsManagers(_C):
    """On a cluster each manager keeps its own 4.x enrollment setting. When only the 4.x worker let agents enroll without
    a password, the To do line said "Wazuh 4.x let new agents enroll without a password" while the same run said the
    master's password was carried: the line names the managers it applies to."""

    def test_only_the_worker_without_a_password_names_the_worker(self):
        conf = os.path.join(self.lab.node_root("4", "worker-4"), "var", "ossec", "etc", "ossec.conf")
        t = open(conf).read()
        open(conf, "w").write(re.sub(r"<use_password>[^<]*</use_password>", "<use_password>no</use_password>", t))
        m = open(os.path.join(self.lab.v4root, "var", "ossec", "etc", "ossec.conf")).read()
        self.assertIn("<use_password>yes</use_password>", m)            # the master has a password
        f, _ = self.export()
        out = re.sub(r"\s+", " ", self.import_ok(f))
        report = re.sub(r"\s+", " ", open(os.path.join(self.lab.home(self.lab.v5root), "import", "report.md")).read())
        line = "Your Wazuh 4.x worker worker-4 let new agents enroll without a password; Wazuh 5.0.4 keeps asking for one."
        for text in (out, report):
            self.assertIn(line, text)
            self.assertNotIn("master-4 let new agents", text)
            self.assertNotIn("Wazuh 4.x let new agents enroll", text)
        self.assertEqual(report.count(line), 1)


class AWorkersLowerLevelEndsClean(_C):
    """E38, as the lab ran it: the worker alerts from level 1, the master from 3, and the master's ossec.conf holds the
    cluster key and an integration's hook_url. The import ended with exit 1 ("a copy of a secret was found"): the
    ruleset tool's copy of the 4.x etc folder kept them. It now ends with exit 0 and no secret left."""
    HOOK = "https://hooks.example.com/services/e38hooksecretvalue"

    def test_exit_0_and_no_secret_left(self):
        add = "\n<ossec_config>\n  <alerts>\n    <log_alert_level>%d</log_alert_level>\n  </alerts>\n%s</ossec_config>\n"
        m = os.path.join(self.lab.v4root, "var/ossec/etc/ossec.conf")
        open(m, "a").write(add % (3, "  <integration>\n    <name>slack</name>\n    <hook_url>%s</hook_url>\n    <alert_format>json</alert_format>\n"
                                     "  </integration>\n" % self.HOOK))
        w = os.path.join(self.lab.node_root("4", "worker-4"), "var/ossec/etc/ossec.conf")
        open(w, "a").write(add % (1, ""))
        f, _ = self.export()
        out = self.import_ok(f)
        self.assertNotIn("a copy of a secret was found", out)
        home = self.lab.home(self.lab.v5root)
        self.assertEqual(self.lab.find_secrets(home), [])
        blob = "".join(open(os.path.join(r, x), errors="replace").read() for r, _, fs in os.walk(home) for x in fs)
        for v in (self.HOOK, fakecluster.CLUSTER_KEY4):
            self.assertNotIn(v, blob)


class ANodesAnswerIsData(unittest.TestCase):
    """On a cluster export the master sourced the worker's os-release (a line in it ran as root on the master), copied
    link members of the worker's answer (a file of the master landed in the export) and ran chmod 600 through a link
    member of the indexer node's answer. Now only ID and VERSION_ID are read; the node sends files, not links; the
    master writes only the members it names, each a regular file, and refuses an answer with any other member."""

    def answer(self, members):
        """a tar as a node sends it: (name, text) for a file, (name, "->target") for a link"""
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            for n, c in members:
                ti = tarfile.TarInfo(n)
                if c.startswith("->"):
                    ti.type, ti.linkname = tarfile.SYMTYPE, c[2:]
                    t.addfile(ti)
                else:
                    ti.size = len(c.encode())
                    t.addfile(ti, io.BytesIO(c.encode()))
        p = os.path.join(self.sh.tmp, "answer-%d.tar" % len(os.listdir(self.sh.tmp)))
        open(p, "wb").write(buf.getvalue())
        return p

    def setUp(self):
        self.sh = helpers.Shell(os.path.join(SRC, "migrate.sh"), stop_marker="###### main\n")
        self.addCleanup(self.sh.close)
        lib = open(self.sh.lib).read()
        open(self.sh.lib, "w").write("set -- __step\n" + lib)
        self.outside = os.path.join(self.sh.tmp, "master-only")
        open(self.outside, "w").write("only root can read this file on the master\n")
        os.chmod(self.outside, 0o644)
        self.ran = os.path.join(self.sh.tmp, "ran-on-master")

    def run_(self, code, tar):
        env = {k: os.path.join(self.sh.tmp, k.lower()) for k in ("STATE", "LOGS", "RESULTS")}
        env["IDXETC"] = os.path.join(self.sh.tmp, "idxetc")
        return self.sh.run('mkdir -p "$STATE"; echo 4.14.11 > "$STATE/source.version"; remote() { cat %s; }; %s' % (tar, code), env=env)

    def settings(self, osr, conf="<ossec_config/>\n"):
        return [("etc/os-release", osr), ("var/ossec/etc/ossec.conf", conf), ("var/ossec/etc/internal_options.conf", "x=1\n"),
                ("var/ossec/etc/stray.conf", "not asked for\n")]

    def bundle(self, *p):
        return os.path.join(self.sh.bundle, "nodes", "w1", "v4", "config", *p)

    def test_the_worker_os_release_is_never_run(self):
        osr = 'ID=ubuntu\nVERSION_ID="24.04"\nid > %s\nHERE=/nonexistent\no=/nonexistent\n' % self.ran
        rc, out = self.run_("ex_node_settings w1 192.0.2.2; echo rc=$?", self.answer(self.settings(osr)))
        self.assertIn("rc=0", out)
        self.assertFalse(os.path.exists(self.ran), out)
        self.assertIn("stock-4.14.11-ubuntu24", out)          # the same reference as a plain os-release gives
        self.assertTrue(os.path.isfile(self.bundle("ossec.conf")), out)
        self.assertFalse(os.path.exists(self.bundle("stray.conf")))
        rc, plain = self.run_("ex_node_settings w1 192.0.2.2", self.answer(self.settings('ID=ubuntu\nVERSION_ID="24.04"\n')))
        self.assertEqual(re.findall(r"stock reference: [^\n]*", out), re.findall(r"stock reference: [^\n]*", plain))

    def test_a_link_in_the_worker_answer_is_refused(self):
        m = self.settings('ID=ubuntu\nVERSION_ID="24.04"\n', conf="->" + self.outside)
        rc, out = self.run_("ex_node_settings w1 192.0.2.2; echo rc=$?", self.answer(m))
        self.assertIn("rc=1", out)
        self.assertIn("w1: its settings could not be read over SSH", out)
        self.assertIn("var/ossec/etc/ossec.conf is not a regular file (a link)", out)
        self.assertFalse(os.path.exists(self.bundle("ossec.conf")))
        for r, _, fs in os.walk(self.sh.tmp):
            for f in fs:
                if f != "master-only" and not f.endswith(".tar") and os.path.isfile(os.path.join(r, f)):
                    self.assertNotIn("only root can read", open(os.path.join(r, f), errors="replace").read(), os.path.join(r, f))

    def test_a_link_in_the_indexer_answer_changes_no_mode(self):
        m = [("certs/root-ca.pem", "ca\n"), ("certs/admin.pem", "->" + self.outside), ("certs/admin-key.pem", "key\n")]
        rc, out = self.run_('V4_INSTALL_FILES_TAR=/nonexistent IDX_HOST=192.0.2.3; ex_idx_certs; echo rc=$?', self.answer(m))
        self.assertIn("rc=1", out)
        self.assertEqual(os.stat(self.outside).st_mode & 0o777, 0o644)
        m = [("certs/root-ca.pem", "ca\n"), ("certs/admin.pem", "cert\n"), ("certs/admin-key.pem", "key\n")]
        rc, out = self.run_('V4_INSTALL_FILES_TAR=/nonexistent IDX_HOST=192.0.2.3; ex_idx_certs; echo rc=$?', self.answer(m))
        self.assertIn("rc=0", out)
        c = os.path.join(self.sh.tmp, "idxetc", "certs")
        self.assertEqual(sorted(os.listdir(c)), ["admin-key.pem", "admin.pem", "root-ca.pem"])
        self.assertEqual({os.stat(os.path.join(c, f)).st_mode & 0o777 for f in os.listdir(c)}, {0o600})

    def test_the_import_takes_only_the_named_files(self):
        body = open(os.path.join(SRC, "migrate.sh")).read()
        self.assertNotRegex(body, r"remote [^\n]*\| *tar -x")
        self.assertNotIn('. "${MIG_OS_RELEASE', body)
        r = open(os.path.join(SRC, "cluster", "remote.sh")).read()
        self.assertEqual(r.count("-hcf -"), 2)

    def test_the_master_own_os_release_link(self):
        """guard: /etc/os-release is usually a link to ../usr/lib/os-release; read as data, through the link"""
        os.makedirs(os.path.join(self.sh.root, "usr", "lib"))
        os.makedirs(os.path.join(self.sh.root, "etc"), exist_ok=True)
        open(os.path.join(self.sh.root, "usr", "lib", "os-release"), "w").write('NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="24.04"\n')
        os.symlink("../usr/lib/os-release", os.path.join(self.sh.root, "etc", "os-release"))
        rc, out = self.run_('R=%s; settings_stock "$STATE/stock"' % self.sh.root, "/dev/null")
        self.assertIn("stock-4.14.11-ubuntu24", out)


class ANodeNameIsAWordOfTheTool(unittest.TestCase):
    """A 4.14.0-4.14.5 master takes any worker name, and the export built folder paths from it (nodes/<name>/...): a
    name such as ".." or "a/../../x" pointed them elsewhere. A name of anything but letters, digits, "_" and "-" is
    refused before any path is built, the node named."""

    def nodes(self, names):
        M = helpers.load(os.path.join(SRC, "mig_helper.py"), "b37_helper_nodes", extra_path=SRC)
        rows = [{"name": n, "type": "master" if i == 0 else "worker", "ip": "192.0.2.%d" % (i + 1), "version": "4.14.5"}
                for i, n in enumerate(names)]
        api = types.SimpleNamespace(get=lambda path: rows)
        d = tempfile.mkdtemp(prefix="b37-nodes-")
        self.addCleanup(shutil.rmtree, d, True)
        out, buf = os.path.join(d, "managers.json"), io.StringIO()
        with unittest.mock.patch.dict(os.environ, {"V4_API_PASSWORD": "x"}), unittest.mock.patch.object(M, "Api", lambda *a, **k: api), \
                contextlib.redirect_stdout(buf):
            rc = M.cluster_nodes("4", out)
        return rc, buf.getvalue(), out

    def test_a_name_with_other_characters_is_refused(self):
        for bad in ("..", ".", "w1/../../tmp/x", "w 1", "w1\nREFUSED", ""):
            rc, out, f = self.nodes(["master-1", bad])
            self.assertEqual(rc, 2, (bad, out))
            self.assertRegex(out, r"^REFUSED: the worker node .* \(192\.0\.2\.2\) has a name with characters other than", bad)
            self.assertEqual(out.count("\n"), 1, out)
            self.assertFalse(os.path.exists(f))

    def test_ordinary_names_pass(self):
        rc, out, f = self.nodes(["master-1", "worker_01", "W2"])
        self.assertEqual(rc, 0, out)
        self.assertEqual([n["name"] for n in json.load(open(f))], ["master-1", "W2", "worker_01"])

    def test_the_refusal_reaches_the_screen(self):
        body = open(os.path.join(SRC, "migrate.sh")).read()
        self.assertIn("""grep -q '^REFUSED: ' "$WORK_DIR/cluster-nodes.txt" || { say "Not started: """, body)
        self.assertIn("""grep -q '^REFUSED: ' "$IMPORT_HOME/cluster-nodes.txt" || { say "Not started: """, body)


class TheIndexerNodeGetsNoPasswordUnchecked(unittest.TestCase):
    """On a cluster export with no CA file in place yet, idx4 sent the indexer's admin password with curl -k to the
    indexer node. With IDX_HOST set, every request goes through the helper, which picks the CA or refuses first."""

    def run_idx4(self, code, ca=""):
        sh = helpers.Shell(os.path.join(SRC, "migrate.sh"), stop_marker="###### main\n")
        self.addCleanup(sh.close)
        lib = open(sh.lib).read()
        open(sh.lib, "w").write("set -- __step\n" + lib)
        sh.stub("curl", 'echo CURL-RAN')
        helper = os.path.join(sh.bin, "helper")
        open(helper, "w").write("import os, sys\nprint('helper', ' '.join(sys.argv[1:]), os.environ.get('MIG_IDX_URL'))\n")
        rc, out = sh.run('HELPER=%s; %s' % (helper, code),
                         env={"IDX_HOST": "192.0.2.21", "MIG_REMOTE_CA": ca, "V4_INDEXER_ADMIN_PASSWORD": "fake-v4-admin-password",
                              "STATE": os.path.join(sh.tmp, "s"), "LOGS": os.path.join(sh.tmp, "l"), "RESULTS": os.path.join(sh.tmp, "r")})
        return rc, out, sh.called()

    def test_every_get_goes_through_the_checked_helper(self):
        for ca in ("", "/nonexistent/root-ca.pem"):
            rc, out, calls = self.run_idx4('idx4 GET "/_cluster/health"; idx_status idx4 "wazuh-alerts-4.x-*"', ca)
            self.assertNotIn("CURL-RAN", out)
            self.assertEqual([c for c in calls if c.startswith("curl")], [])
            self.assertIn("helper idx4-get /_cluster/health https://192.0.2.21:9200", out)

    def test_anything_else_is_refused_not_sent(self):
        rc, out, calls = self.run_idx4('idx4 POST "/_search" -d "{}"; echo "rc=$?"')
        self.assertIn("rc=1", out)
        self.assertEqual([c for c in calls if c.startswith("curl")], [])

    def test_this_hosts_indexer_still_uses_curl(self):
        """guard: an all-in-one (no IDX_HOST) keeps its local call"""
        rc, out, calls = self.run_idx4('IDX_HOST=""; idx4 GET "/_cluster/health"')
        self.assertIn("CURL-RAN", out)


class ThisHostIsDecidedFromTheTextAlone(unittest.TestCase):
    """is_local took any name starting with "127." as this host (127.attacker.invalid), and looked other names up in DNS:
    such a host got the unchecked TLS context and the admin password. Now: "localhost", a loopback IP literal, or an IP
    literal this host binds to; a name is another host, and nothing is looked up."""

    def test_no_name_is_looked_up_and_a_127_name_is_another_host(self):
        M = helpers.load(os.path.join(SRC, "mig_helper.py"), "b37_helper_local", extra_path=SRC)

        def no_lookup(*a, **k):
            raise AssertionError("a name lookup: %r" % (a,))
        with unittest.mock.patch.object(M.socket, "getaddrinfo", no_lookup):
            for h in ("", "localhost", "127.0.0.1", "127.9.9.9", "::1", "[::1]"):
                self.assertTrue(M.is_local(h), h)
            for h in ("127.attacker.invalid", "127.0.0.1.nip.io", "localhost.example", "manager", "192.0.2.77", "[192.0.2.77]"):
                self.assertFalse(M.is_local(h), h)
            M.REMOTE_CAS = ()
            with unittest.mock.patch.dict(os.environ, {"MIG_REMOTE_CA": "", "MIG_IDX_CAFILE": "", "IDX5_CA": ""}):
                with self.assertRaises(SystemExit):
                    M.ctx_for("https://127.attacker.invalid:9200")


class OneHostKeyCommandPerHost(_C):
    """RC 3 user test: a cluster export with the Wazuh indexer and dashboard on one host, its key not recorded, printed the
    same `ssh ... true` command twice (once per component). One command per host; the nodes are all named."""

    def setUp(self):
        n4 = dict(fakecluster.ClusterLab.N4, **{"dash-4": ("dashboard", "192.0.2.21")})     # beside idx-4a
        p = unittest.mock.patch.object(fakecluster.ClusterLab, "N4", n4)
        p.start()
        self.addCleanup(p.stop)
        super().setUp()

    def test_one_command_per_host(self):
        self.lab.known_hosts(self.lab.v4root, skip=("idx-4a", "dash-4"))
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 3, out)
        self.lab.ssh_answer(self.lab.v4root)
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("idx-4a (192.0.2.21)", out)
        self.assertIn("dash-4 (192.0.2.21)", out)
        self.assertEqual(out.count("root@192.0.2.21 true"), 1, out)


class TheDashboardOnTheMasterIsSaidByItsAddress(_C):
    """RC 3 user test: with the dashboard on the Wazuh 5.0.4 master, the import's node line said "dashboard 127.0.0.1"
    (the address the tool reaches it at), while people open it at the master's address. The line says that address; the
    tool still reaches the dashboard where it did."""

    def test_the_node_line(self):
        f, _ = self.export()
        out = self.import_ok(f, DASHBOARD5_URL="https://127.0.0.1:443")
        self.assertIn("This Wazuh 5.0.4 cluster: master master-5 (198.51.100.10); worker(s) worker-5 (198.51.100.11); indexer "
                      "node(s) 198.51.100.21, 198.51.100.22; dashboard 198.51.100.10.", out)
        self.assertNotIn("dashboard 127.0.0.1", out)
        self.assertEqual(open(os.path.join(self.lab.home(self.lab.v5root), "import", "dashboard5-url")).read().strip(),
                         "https://127.0.0.1:443")      # where the tool reaches it: unchanged


class HostKeysAreCheckedNeverAccepted(_C):
    """The tool reached every node with StrictHostKeyChecking=accept-new: a machine answering for a node's address at the
    first contact was trusted, and its key recorded. Now only a key root has recorded for that address and port is
    taken: an unknown key stops the run before anything is stopped or copied, naming each node with the one command that
    records its key after the person checks it; a changed key is refused, and no key is ever added or replaced."""

    def kh(self, root):
        return open(os.path.join(root, "root", ".ssh", "known_hosts")).read()

    def asked(self):
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 3, out)
        self.lab.ssh_answer(self.lab.v4root)

    def test_an_unknown_key_is_refused_with_the_command_to_record_it(self):
        self.lab.known_hosts(self.lab.v4root, skip=("worker-4", "idx-4b"))
        before = self.kh(self.lab.v4root)
        self.asked()
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: root on this machine has no SSH host key recorded for worker-4 (192.0.2.11), "
                      "idx-4b (192.0.2.22), so the tool does not connect to them. Nothing was copied.", out)
        for a in ("192.0.2.11", "192.0.2.22"):
            self.assertIn("sudo ssh -p 22 -i %s root@%s true" % (self.lab.key, a), out)
        self.assertNotIn("root@192.0.2.21 true", out)
        self.assertIn("check the fingerprint it shows against `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on that "
                      "node and answer yes. Then run the export again: sudo ", out)
        again = [l for l in out.splitlines() if "Then run the export again: " in l][0]
        self.assertIn(" export --passphrase-file %s" % self.pf, again)      # the tool's own command, not the ssh one
        self.assertNotIn("same command", again)
        self.assertEqual(self.kh(self.lab.v4root), before)            # nothing recorded by the tool
        self.assertNotIn("systemctl stop", open(os.path.join(self.lab.v4root, "fake", "calls.log")).read())
        self.assertNotIn("<remote.sh>", self.lab.ssh_calls())        # only the "true" tries reached any node
        self.assertEqual([x for x in os.listdir(os.path.join(self.lab.v4root, "root")) if x.endswith((".gpg", ".part"))], [])
        # recorded (as the one-time command does after the check), the same command goes on
        self.lab.known_hosts(self.lab.v4root)
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 0, out)

    def test_a_known_key_works_and_every_call_checks_it(self):
        f, _ = self.export()
        self.assertTrue(f)
        t = open(os.path.join(SRC, "migrate.sh")).read()
        self.assertIn("-o StrictHostKeyChecking=yes -o UpdateHostKeys=no", t)
        self.assertNotIn("accept-new", t)
        self.assertEqual(len(re.findall(r'"\$MIG_SSH"', t)), 1)       # every SSH call goes through rsh()

    def test_a_changed_key_is_refused_and_left_as_recorded(self):
        self.lab.known_hosts(self.lab.v4root, keys={"idx-4a": "AAAAC3other-key"})
        before = self.kh(self.lab.v4root)
        self.asked()
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: the SSH host key of idx-4a (192.0.2.21) changed: it is not the key root recorded for that "
                      "address. Nothing was copied. The tool never replaces a recorded key", out)
        self.assertIn("remove the old one yourself (sudo ssh-keygen -R 192.0.2.21), record the new one", out)
        self.assertIn("then run the export again: sudo ", out)
        self.assertNotIn("ADDRESS", out)
        self.assertNotIn("asked again", out)
        self.assertEqual(self.kh(self.lab.v4root), before)
        self.assertNotIn("systemctl stop", open(os.path.join(self.lab.v4root, "fake", "calls.log")).read())

    def test_a_changed_key_on_another_port_gets_its_own_address_filled_in(self):
        """E39: the refusal named the node's address and port but printed sudo ssh-keygen -R '[ADDRESS]:2200'"""
        self.lab.known_hosts(self.lab.v4root, keys={"idx-4a": "AAAAC3other-key"})
        kh = os.path.join(self.lab.v4root, "root", ".ssh", "known_hosts")
        lines = ["[%s]:2200 %s" % tuple(l.split(" ", 1)) for l in open(kh).read().splitlines()]
        open(kh, "w").write("\n".join(lines) + "\n")
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 3, out)
        self.lab.ssh_answer(self.lab.v4root, port=2200)
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("remove the old one yourself (sudo ssh-keygen -R '[192.0.2.21]:2200'), record the new one", out)
        self.assertNotIn("ADDRESS", out)

    def test_the_import_checks_the_5x_nodes_keys_too(self):
        f, _ = self.export()
        self.lab.known_hosts(self.lab.v5root, skip=("worker-5",))
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 3, out)
        answer_all(self.lab)
        rc, out = self.lab.import_(f, "--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: root on this machine has no SSH host key recorded for worker-5 (198.51.100.11), so the tool "
                      "does not connect to it. Nothing was loaded.", out)
        self.assertIn("sudo ssh -p 22 -i %s root@198.51.100.11 true" % self.lab.key, out)
        self.assertIn("and answer yes. Then run the import again: sudo ", out)
        self.assertNotIn("agents", self.v5())

    def test_the_guide_says_how_to_record_and_check_a_key(self):
        from cases import guide
        g = guide("clusterized")
        self.assertIn("sudo ssh -p PORT -i KEY USER@ADDRESS true", g)
        self.assertIn("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub", g)
        self.assertIn("record each node's host key on that master (when the dashboard runs on the master, record the master's own key "
                      "too)", g)
        self.assertIn("Before the import, do the same on the Wazuh 5.0.4 master", g)
        self.assertIn("It never records, removes or replaces a key itself.", g)


class TheGuideSaysWhichIndexerNodeTheImportUses(unittest.TestCase):
    """The security review: the cluster page said the import asks for "one indexer node", not that it is the first one the
    master's <indexer><hosts> lists, that it must be up, nor what to do when it is down."""

    def test_the_cluster_page(self):
        from cases import guide
        t = guide("clusterized")
        self.assertIn("That indexer node is the first `<host>` of `<indexer><hosts>` in `/etc/wazuh-manager/wazuh-manager.conf` "
                      "on the Wazuh 5.0.4 master.", t)
        self.assertIn("so it must be up for the whole import. It does not use another node in its place.", t)
        self.assertIn("start it (`sudo systemctl start wazuh-indexer` on that node), wait until it answers, and run the same "
                      "command again.", t)

    def test_the_tool_does_what_the_page_says(self):
        """guard: the import takes the first indexer of the node list, which lists them as <indexer><hosts> does"""
        src = lambda f: open(os.path.join(SRC, f)).read()
        self.assertIn("local a; a=$(first_of indexer)", src("migrate.sh"))
        self.assertIn('idx = [{"name": nm.get(h, h), "address": h} for h in indexer_hosts5(conf)]', src("next_flow.py"))
        self.assertIn('"$V5ETC/wazuh-manager.conf"', src("migrate.sh"))

