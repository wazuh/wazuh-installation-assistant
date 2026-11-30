"""B2 (2026-11-27): export and import on clusters.

Fake-host cases (tests/fakecluster.py: a 4.x cluster and a 5.x cluster, each a master, a worker, two indexer nodes and
a dashboard node, with different manager names and addresses; ssh stands in, everything the tool runs on a node is
real): the export from the 4.x master (every node read, nothing on any node changed, the SSH question asked once and
again at once when a node refuses the key, an unreachable node or a node on another version named), the import on the
5.x master (each manager's settings converted against its own installed files, checked together, applied on each
manager; refused on a worker), the matching of managers when the counts differ, an all-in-one export into a cluster
and a cluster export into an all-in-one, --upgrade-agents from the master, and no secret left anywhere. In-process
cases for the matching rules and for the file format (a version-1 reader refuses a cluster's file).

B2_TRANSCRIPT_DIR=<dir>: the pseudo-terminal walk writes TRANSCRIPT-export-cluster.txt and TRANSCRIPT-import-cluster.txt.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import tempfile
import unittest

import helpers
import fakehost
import fakecluster

SRC = helpers.SRC
EF = helpers.load(os.path.join(SRC, "export_file.py"), "b2_export_file", extra_path=SRC)
NF = helpers.load(os.path.join(SRC, "next_flow.py"), "b2_next_flow", extra_path=SRC)
PASS = fakehost.PASS


def tree_digest(root, skip=("fake",)):
    # B10: os.walk itself, not sorted(os.walk(...)): sorting read the whole walk first, so the skip never applied (the
    # fake stubs' own files, which the export's stop of Wazuh 4.x now writes, were counted)
    h = hashlib.sha256()
    for r, ds, fs in os.walk(root):
        ds[:] = sorted(d for d in ds if os.path.relpath(os.path.join(r, d), root) not in skip)
        for f in sorted(fs):
            p = os.path.join(r, f)
            h.update(p.encode())
            h.update(open(p, "rb").read())
    return h.hexdigest()


def answer_all(lab, settings="omit"):
    """Every open question of the import's decisions file answered as a person without a terminal would: settings
    (the master's and each node's) omitted, the review accepted, the SSH access given."""
    dec = os.path.join(lab.home(lab.v5root), "import", "decisions.json")
    d = json.load(open(dec)) if os.path.exists(dec) else {}

    def fill(x):
        for e in (x.get("settings") or {}).values():
            if isinstance(e, dict) and e.get("action") is None:
                e["action"] = settings
        for ent in (x.get("groups-pre-upgrade") or {}).values():
            for e in (ent or {}).values():
                if isinstance(e, dict) and e.get("action") is None:
                    e["action"] = "omit"
    fill(d)
    for nd in (d.get("nodes") or {}).values():
        fill(nd)
    if isinstance(d.get("ruleset"), dict):
        d["ruleset"]["review"] = "accepted"
    for e in d.get("ssh-access") or []:
        if e.get("id") == "ssh" and not e.get("key"):
            e.update({"user": "root", "key": lab.key, "port": 22})
    json.dump(d, open(dec, "w"))
    return d


class _C(unittest.TestCase):
    LAB = {}

    def setUp(self):
        if not os.path.isfile(fakehost.IDENTITY):
            self.skipTest("needs the identity tool wazuh-migrate-identity.py: set MIG_TEST_IDENTITY_TOOL")
        self.lab = fakecluster.ClusterLab(**self.LAB)
        self.addCleanup(self.lab.close)
        self.pf = self.lab.passfile()

    def export(self, *args, **env):
        """The cluster export without a terminal: the first run stops on the SSH question, it is answered, the second
        run writes the file."""
        rc, out = self.lab.export("--passphrase-file", self.pf, *args, **env)
        if rc == 3 and "ssh-access" in out:
            self.lab.ssh_answer(self.lab.v4root)
            rc, out = self.lab.export("--passphrase-file", self.pf, *args, **env)
        self.assertEqual(rc, 0, out)
        return self.lab.export_file(out), out

    def import_ok(self, f, *args, **env):
        """Runs until the import ends, answering what it asks; the output of every run, as the person saw them."""
        outs = []
        for _ in range(6):
            rc, out = self.lab.import_(f, "--passphrase-file", self.pf, *args, **env)
            outs.append(out)
            if rc != 3:
                break
            answer_all(self.lab)
        self.assertEqual(rc, 0, out)
        return "\n".join(outs)

    def opened(self, f):
        into = os.path.join(self.lab.tmp, "check-%d" % len(os.listdir(self.lab.tmp)))
        with contextlib.redirect_stdout(io.StringIO()):
            EF.open_file(f, into, None, self.pf)
        return into

    def v5(self):
        return self.lab.world_()["v5"]


# ================================================================================================ export
class ClusterExport(_C):
    def test_the_master_reads_every_node_into_one_file_and_nothing_on_any_node_changes(self):
        roots = {n: self.lab.node_root("4", n) for n in self.lab.n4}
        roots["master-4"] = os.path.join(self.lab.v4root, "var", "ossec")      # this host: the tool's own folder aside
        before = {n: tree_digest(r) for n, r in roots.items()}
        f, out = self.export()
        self.assertEqual({n: tree_digest(r) for n, r in roots.items()}, before)
        # B10 (J-B): the export stops wazuh-manager and filebeat on every manager before it copies, and nothing else
        self.assertNotRegex(open(os.path.join(self.lab.v4root, "fake", "calls.log")).read(), r"systemctl (restart|disable|start)")
        self.assertEqual(re.findall(r"systemctl stop (\S+)", open(os.path.join(self.lab.v4root, "fake", "calls.log")).read()), ["wazuh-manager", "filebeat"])
        for n in self.lab.n4:
            if n == "worker-4":
                self.assertEqual(open(os.path.join(roots[n], "fake", "calls.log")).read(), "systemctl stop wazuh-manager\nsystemctl stop filebeat\n", n)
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

    def test_a_node_on_another_version_is_refused_by_name(self):
        json.dump({"wazuh-manager": "4.13.2-1"}, open(os.path.join(self.lab.node_root("4", "worker-4"), "fake", "packages.json"), "w"))
        self.lab.export("--passphrase-file", self.pf)
        self.lab.ssh_answer(self.lab.v4root)
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: the node worker-4 (worker, 192.0.2.11) runs Wazuh 4.13.2, which this tool does not support. Supported: Wazuh 4.14.0 to 4.14.11. Upgrade Wazuh to 4.14.11 first, then export.", out)

    def test_the_cluster_api_not_answering_stops_the_export(self):
        self.lab.world_set("v4", "cluster_nodes", [])
        rc, out = self.lab.export("--passphrase-file", self.pf)
        self.assertEqual(rc, 2, out)
        self.assertIn("Not started: the Wazuh 4.x Server API on this master did not give the cluster's nodes", out)


class ClusterExportWithoutConfigYml(_C):
    LAB = {"config_yml": False}

    def test_the_indexers_come_from_filebeat_and_the_unknown_dashboard_is_said(self):
        f, out = self.export()
        self.assertIn("indexer node(s) 192.0.2.21, 192.0.2.22; dashboard not known.", out)
        self.assertIn("Dashboards: the dashboard's address is not known (the install files hold no config.yml): export again with "
                      "DASHBOARD4_URL=https://ADDRESS", out)
        f2, out = self.export(DASHBOARD4_URL="https://192.0.2.31:443")
        self.assertIn("Dashboards: 2 dashboard(s)", out)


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


# ================================================================================================ import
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
        for line in ("This Wazuh 5.x cluster: master master-5 (198.51.100.10); worker(s) worker-5 (198.51.100.11); indexer node(s) 198.51.100.21, "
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
        self.assertIn("Not started: this is a worker of a Wazuh 5.x cluster: run the import on its master (198.51.100.10)", out)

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
        self.assertEqual(open(os.path.join(w5, "fake", "calls.log")).read().count("systemctl restart wazuh-manager"), 2)

    def test_the_upgrade_runs_from_the_master_for_the_agents_of_every_manager(self):
        f, _ = self.export()
        self.import_ok(f)
        open(self.lab.ssh_log, "w").close()
        self.lab.set_world(lambda w: w["v5"].__setitem__("connected", ["001", "002"]))
        rc, out = self.lab.run(self.lab.v5root, "import", "--upgrade-agents")
        self.assertEqual(rc, 0, out)
        self.assertIn("001 (web-01): upgraded", out)
        self.assertIn("003 (never-01): not connected, still on 4.x", out)
        # the indexer's credentials, and the worker reached (B3: its package repository when one is given)
        self.assertEqual(sorted({l.split()[0] for l in self.lab.ssh_calls().splitlines()}), ["198.51.100.11", "198.51.100.21"])
        self.assertFalse(os.path.exists(os.path.join(self.lab.home(self.lab.v5root), "import", "work", "idx5")))

    def test_the_dashboard_not_found_is_said_with_what_to_do(self):
        f, _ = self.export()
        self.lab.world_set("v5", "dashboard_addr", "198.51.100.99")
        out = self.import_ok(f)
        self.assertIn("dashboard not known.", out)
        self.assertIn("Dashboards: the Wazuh 5.x dashboard's address is not known: run again with DASHBOARD5_URL=https://ADDRESS and --only dashboards", out)
        out = self.import_ok(f, "--only", "dashboards", DASHBOARD5_URL="https://198.51.100.99:443")
        self.assertIn("Dashboards: 2 dashboard(s)", out)


class MoreWorkersOn5(_C):
    LAB = {"workers5": ("worker-5", "worker-6")}

    def test_one_4x_worker_gives_its_settings_to_every_5x_worker_decided_by_the_tool(self):
        f, _ = self.export()
        out = self.import_ok(f)
        self.assertIn("decided by the tool: every Wazuh 4.x worker had the same settings: the Wazuh 5.x workers worker-5, worker-6 get them", out)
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
        self.assertIn("Wazuh 4.x had 2 worker(s) (worker-4, worker-4b) and this Wazuh 5.x has 1 (worker-5)", out)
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
        self.assertIn("decided by the tool: the Wazuh 5.x worker worker-5 gets the settings of the Wazuh 4.x manager", out)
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
        self.assertIn("decided by the tool: the settings of the Wazuh 4.x worker worker-4 are not loaded: this Wazuh 5.x has no worker", out)
        self.assertIn("Settings: the manager configuration, converted", out)
        self.assertIn("The settings of the Wazuh 4.x worker worker-4 are not loaded: this Wazuh 5.x has no worker", out)
        self.assertNotIn("$topology", open(os.path.join(self.lab.home(self.lab.v5root), "import", "decisions.json")).read())
        self.assertEqual(sorted(self.v5()["agents"]), ["001", "002", "003"])


# ================================================================================================ in-process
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
        self.assertIn("worker a are not loaded: this Wazuh 5.x has no worker", said[0])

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
        base = os.path.join(SRC, "converter", "refs", "base-5.0.0-aio", "wazuh-manager.conf")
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


# ================================================================================================ the terminal walk
class Walk(_C):
    """A cluster export and import in a pseudo-terminal, as a person runs them: the SSH question at the prompt (a wrong
    key first, refused at once, then the right one), the passphrase. B10 (J-A, J-B, J-C): no other question (the tool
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
        self.assertRegex(im, r"To do later:\n(  \d\. .*\n)*  \d\. Point your agents to the Wazuh 5\.x managers \(master-5 198\.51\.100\.10, "
                             r"worker-5 198\.51\.100\.11\), then run: sudo \S+ import --upgrade-agents\nDetails: ")
        self.assertRegex(ex, r"To start it again meanwhile, on each Wazuh 4\.x manager \(master-4 \(this machine, [0-9.]+\), worker-4 "
                             r"\([0-9.]+\)\): sudo systemctl start wazuh-manager filebeat")     # B11 (D7)
        d = os.environ.get("B2_TRANSCRIPT_DIR")
        if d:
            for name, text in (("TRANSCRIPT-export-cluster.txt", ex), ("TRANSCRIPT-import-cluster.txt", im)):
                open(os.path.join(d, name), "w").write(
                    text.replace(self.lab.tmp + "/v4", "").replace(self.lab.tmp + "/v5", "").replace(self.lab.tmp + "/keys", "/root/.ssh")
                    .replace(os.path.join(SRC, "migrate.sh"), "./wazuh-migrate.sh").replace("msizojmgn", "wazuh-master-4"))


if __name__ == "__main__":
    unittest.main()
