"""B2: a fake 4.x cluster and a fake 5.x cluster for the cluster export and import tests (standard library only).

Built on fakehost.Lab (its stand-ins for the programs that talk to a server, its world file, its stubs). The 4.x cluster:
a master (fakehost's 4.x host, its <cluster> on, no indexer package), a worker, two indexer nodes and a dashboard node.
The 5.x cluster: a master (fakehost's 5.x host, a cluster master, no indexer package, its indexer named in
<indexer><hosts>), a worker, two indexer nodes (their admin certificate and published passwords) and a dashboard node.
The managers' names and addresses differ between the two clusters, as the design allows.

What is real: migrate.sh on the masters, cluster/remote.sh and migrate.sh __node on the nodes (sent through the fake
ssh), the settings stage on every manager, the cross-node check, the questions. What stands in: ssh itself, a program
on PATH that maps an address to a node's root, checks the key and runs the command with WM_ROOT set to that root
(the node's own files, packages and service stubs), and the Server API's /cluster/nodes (the world's cluster_nodes).
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import io

import fakehost
import helpers
from fakehost import write, V5BIN, V5PY, SRC, FX

KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nZmFrZW1pZ3JhdGlvbmtleQ==\n-----END OPENSSH PRIVATE KEY-----\n"
WRONG_KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nYW5vdGhlcmtleQ==\n-----END OPENSSH PRIVATE KEY-----\n"
CLUSTER_KEY4 = "c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4"
CLUSTER_KEY5 = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"

SSH = r'''#!/usr/bin/env python3
# the fake ssh of the cluster tests: -i KEY -p PORT -o ... USER@ADDRESS COMMAND...
import hashlib, json, os, sys
a = sys.argv[1:]; key = port = None; opts = {}
while a and a[0].startswith("-"):
    o = a.pop(0)
    if o in ("-i", "-p", "-o"):
        v = a.pop(0)
        key = v if o == "-i" else key
        port = v if o == "-p" else port
        if o == "-o":
            opts[v.partition("=")[0].lower()] = v.partition("=")[2]
dest = a.pop(0); cmd = " ".join(a)
user, _, addr = dest.rpartition("@")
m = json.load(open(os.environ["FAKE_SSH_MAP"]))
import re
with open(m["log"], "a") as f:   # the command as the node gets it, the script sent on the command line named, not copied
    f.write("%s %s %s\n" % (addr, user, re.sub(r"'[A-Za-z0-9+/=]{200,}'", "'<remote.sh>'", cmd).replace("\n", " ")))
n = m["nodes"].get(addr)
if n is None or n.get("down"):
    # FAKE_SSH_CRLF=1: the message ends with a carriage return and blank space, as some remotes and terminals give it
    end = " \r\n" if os.environ.get("FAKE_SSH_CRLF") else "\n"
    sys.stderr.write("ssh: connect to host %s port %s: Connection timed out%s" % (addr, port or 22, end)); sys.exit(255)
# the node's host key against the caller's known_hosts ($HOME/.ssh/known_hosts), as ssh checks it: "ADDRESS" on port 22,
# "[ADDRESS]:PORT" on another port; accept-new (or no option) records a key it does not know, "yes" refuses it
host = addr if str(port or 22) == "22" else "[%s]:%s" % (addr, port)
hk = n.get("hostkey") or "AAAAC3fake-" + n["name"]
kh = os.path.join(os.environ.get("HOME", "/nonexistent"), ".ssh", "known_hosts")
try:
    rec = [l.split() for l in open(kh) if l.strip() and not l.startswith("#")]
except OSError:
    rec = []
have = [r[2] for r in rec if len(r) >= 3 and host in r[0].split(",")]
if have and hk not in have:
    sys.stderr.write("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
                     "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\nHost key for %s has changed and you have requested "
                     "strict checking.\nHost key verification failed.\n" % host); sys.exit(255)
if not have:
    if opts.get("stricthostkeychecking", "ask").lower() in ("yes", "ask", "true"):
        sys.stderr.write("No ED25519 host key is known for %s and you have requested strict checking.\nHost key verification failed.\n" % host)
        sys.exit(255)
    os.makedirs(os.path.dirname(kh), exist_ok=True)
    with open(kh, "a") as f:
        f.write("%s ssh-ed25519 %s\n" % (host, hk))
try:
    k = hashlib.sha256(open(key, "rb").read()).hexdigest()
except (OSError, TypeError):
    k = None
if k != m["key_sha"]:
    sys.stderr.write("%s@%s: Permission denied (publickey).\n" % (user, addr)); sys.exit(255)
env = dict(m["env"], WM_ROOT=n["root"], HOME=os.path.join(n["root"], "root"), WAZUH_MIGRATE_HOME=os.path.join(n["root"], "root", "wazuh-migrate"))
os.execve("/bin/bash", ["bash", "-c", cmd], env)
'''


def cluster_block(text, tag, name, ntype, master, key, bind, disabled=None):
    """The <tag> file's <cluster> section rewritten for one node."""
    block = ("<cluster>\n    <name>wazuh</name>\n    <node_name>%s</node_name>\n    <node_type>%s</node_type>\n    <key>%s</key>\n"
             "    <port>1516</port>\n    <bind_addr>%s</bind_addr>\n    <nodes>\n        <node>%s</node>\n    </nodes>\n"
             "    <hidden>no</hidden>\n%s  </cluster>" % (name, ntype, key, bind, master, "    <disabled>%s</disabled>\n" % disabled if disabled else ""))
    return re.sub(r"<cluster>.*?</cluster>", block, text, count=1, flags=re.S)


class ClusterLab(fakehost.Lab):
    """fakehost.Lab with both sides as clusters. Addresses: 4.x 192.0.2.x, 5.x 198.51.100.x (the 5.x dashboard runs on the
    4.x dashboard's machine, 192.0.2.31, as when a machine is reused). same_hosts=True: the 4.x managers have the 5.x
    managers' addresses, and answer at them until installed_5x()."""

    N4 = {"master-4": ("master", "192.0.2.10"), "worker-4": ("worker", "192.0.2.11"), "idx-4a": ("indexer", "192.0.2.21"),
          "idx-4b": ("indexer", "192.0.2.22"), "dash-4": ("dashboard", "192.0.2.31")}
    N5 = {"master-5": ("master", "198.51.100.10"), "worker-5": ("worker", "198.51.100.11"), "idx-5a": ("indexer", "198.51.100.21"),
          "idx-5b": ("indexer", "198.51.100.22"), "dash-5": ("dashboard", "192.0.2.31")}

    def __init__(self, workers4=("worker-4",), workers5=("worker-5",), config_yml=True, aio4=False, aio5=False, same_hosts=False, **kw):
        self.workers4, self.workers5, self.config_yml = list(workers4), list(workers5), config_yml
        self.n4 = {k: v for k, v in self.N4.items() if v[0] != "worker"}
        self.n5 = {k: v for k, v in self.N5.items() if v[0] != "worker"}
        for i, w in enumerate(self.workers4):
            self.n4[w] = ("worker", "%s.%d" % ("198.51.100" if same_hosts else "192.0.2", 11 + i))
        if same_hosts:
            self.n4["master-4"] = ("master", self.N5["master-5"][1])
        self.last = "4" if same_hosts else "5"      # the side that answers at an address both have
        for i, w in enumerate(self.workers5):
            self.n5[w] = ("worker", "198.51.100.%d" % (11 + i))
        super().__init__(**kw)
        self.roots = {}
        for name, (role, addr) in self.n4.items():
            self.roots[("4", name)] = self.v4root if role == "master" else os.path.join(self.tmp, "n4-" + name)
        for name, (role, addr) in self.n5.items():
            self.roots[("5", name)] = self.v5root if role == "master" else os.path.join(self.tmp, "n5-" + name)
        if aio4:          # the 4.x side stays fakehost's all-in-one
            self.n4 = {}
        else:
            self.build_cluster4()
        if aio5:          # the 5.x side stays fakehost's all-in-one
            self.n5 = {}
        else:
            self.build_cluster5()
        self.key = write(os.path.join(self.tmp, "keys", "wazuh-migration"), KEY, 0o600)
        self.wrong_key = write(os.path.join(self.tmp, "keys", "other-key"), WRONG_KEY, 0o600)
        for side in (self.v4root, self.v5root):
            write(os.path.join(side, "root", ".ssh", "wazuh-migration"), KEY, 0o600)
        write(os.path.join(self.bin, "ssh"), SSH, 0o755)
        self.ssh_log = os.path.join(self.tmp, "ssh.log")
        open(self.ssh_log, "w").close()
        self.write_map()
        for side in (self.v4root, self.v5root):     # root on each master has every node's host key recorded (the guide's step)
            self.known_hosts(side)

    def known_hosts(self, root, skip=(), keys=None):
        """root's known_hosts on a master: every node's host key, but the nodes named in skip; keys: other keys by node."""
        lines = []
        for side, ns in (("4", self.n4), ("5", self.n5)):
            for name, (role, addr) in ns.items():
                if name not in skip and not (side == "5" and role == "dashboard"):
                    lines.append("%s ssh-ed25519 %s\n" % (addr, (keys or {}).get(name) or "AAAAC3fake-" + name))
        return write(os.path.join(root, "root", ".ssh", "known_hosts"), "".join(lines), 0o644)

    # -------------------------------------------------------------------------------------------- the 4.x cluster
    def build_cluster4(self):
        r = self.v4root
        json.dump({"wazuh-manager": "4.14.11-1"}, open(os.path.join(r, "fake", "packages.json"), "w"))
        conf = os.path.join(r, "var", "ossec", "etc", "ossec.conf")
        text = open(conf).read()
        open(conf, "w").write(cluster_block(text, "ossec", "master-4", "master", self.n4["master-4"][1], CLUSTER_KEY4, "0.0.0.0", "no"))
        write(os.path.join(r, "etc", "filebeat", "filebeat.yml"), 'output.elasticsearch:\n  hosts: ["192.0.2.21:9200", "192.0.2.22:9200"]\n')
        for name, (role, addr) in self.n4.items():
            if role == "master":
                continue
            nr = self.roots[("4", name)]
            os.makedirs(os.path.join(nr, "fake"), exist_ok=True)
            open(os.path.join(nr, "fake", "calls.log"), "w").close()
            pkg = {"worker": "wazuh-manager", "indexer": "wazuh-indexer", "dashboard": "wazuh-dashboard"}[role]
            json.dump({pkg: "4.14.11-1"}, open(os.path.join(nr, "fake", "packages.json"), "w"))
            write(os.path.join(nr, "etc", "os-release"), 'ID=rhel\nVERSION_ID="9.4"\n')
            if role == "worker":
                o = os.path.join(nr, "var", "ossec")
                text = open(os.path.join(FX, "e1x-aio", "ossec.conf")).read()
                if name != self.workers4[0]:     # a second worker whose settings differ from the first one's
                    text = text.replace("</ossec_config>", "  <remote>\n    <connection>syslog</connection>\n    <port>514</port>\n"
                                        "    <protocol>udp</protocol>\n    <allowed-ips>203.0.113.0/24</allowed-ips>\n  </remote>\n</ossec_config>", 1)
                write(os.path.join(o, "etc", "ossec.conf"), cluster_block(text, "ossec", name, "worker", self.n4["master-4"][1], CLUSTER_KEY4, "0.0.0.0", "no"))
                for f in ("local_internal_options.conf", "internal_options.conf"):
                    shutil.copy(os.path.join(FX, "e1x-aio", f), os.path.join(o, "etc", f))
                write(os.path.join(o, "api", "configuration", "api.yaml"), open(os.path.join(FX, "e1x-aio", "api.yaml")).read())
        self.world_set("v4", "cluster_nodes", [{"name": n, "role": r, "address": a, "version": "4.14.11"}
                                               for n, (r, a) in sorted(self.n4.items(), key=lambda x: (x[1][0] != "master", x[0])) if r in ("master", "worker")])
        # the 4.x install files: the passwords, the certificates, and config.yml naming every node
        wif = os.path.join(self.tmp, "wif", "wazuh-install-files")
        for f in ("root-ca.pem", "admin.pem"):
            write(os.path.join(wif, f), "-----BEGIN CERTIFICATE-----\nfake-4x-%s\n-----END CERTIFICATE-----\n" % f)
        write(os.path.join(wif, "admin-key.pem"), "-----BEGIN PRIVATE KEY-----\nZmFrZTR4YWRtaW5rZXk=\n-----END PRIVATE KEY-----\n")
        if self.config_yml:
            y = ["nodes:", "  indexer:"]
            y += ["    - name: %s\n      ip: \"%s\"" % (n, a) for n, (r, a) in sorted(self.n4.items()) if r == "indexer"]
            y += ["  server:"]
            y += ["    - name: %s\n      ip: \"%s\"\n      node_type: %s" % (n, a, r) for n, (r, a) in sorted(self.n4.items()) if r in ("master", "worker")]
            y += ["  dashboard:"]
            y += ["    - name: %s\n      ip: \"%s\"" % (n, a) for n, (r, a) in sorted(self.n4.items()) if r == "dashboard"]
            write(os.path.join(wif, "config.yml"), "\n".join(y) + "\n")
        tar = os.path.join(r, "root", "wazuh-install-files.tar")
        os.unlink(tar)
        subprocess.run(["tar", "-cf", tar, "-C", os.path.join(self.tmp, "wif"), "wazuh-install-files"], check=True)
        os.chmod(tar, 0o600)

    # -------------------------------------------------------------------------------------------- the 5.x cluster
    def build_cluster5(self):
        r = self.v5root
        json.dump({"wazuh-manager": "5.0.4-1"}, open(os.path.join(r, "fake", "packages.json"), "w"))
        shutil.rmtree(os.path.join(r, "etc", "wazuh-indexer"))
        base = helpers.ref_dir("base-5.0.0-aio")

        def conf5(name, role):
            t = cluster_block(open(os.path.join(base, "wazuh-manager.conf")).read(), "wazuh", name, role, "198.51.100.10", CLUSTER_KEY5,
                              "0.0.0.0" if role == "master" else "127.0.0.1")
            return t.replace("<host>https://127.0.0.1:9200</host>", "<host>https://198.51.100.21:9200</host>\n      <host>https://198.51.100.22:9200</host>")
        write(os.path.join(r, "etc", "wazuh-manager", "wazuh-manager.conf"), conf5("master-5", "master"))
        for name, (role, addr) in self.n5.items():
            if role == "master":
                continue
            nr = self.roots[("5", name)]
            os.makedirs(os.path.join(nr, "fake"), exist_ok=True)
            open(os.path.join(nr, "fake", "calls.log"), "w").close()
            pkg = {"worker": "wazuh-manager", "indexer": "wazuh-indexer", "dashboard": "wazuh-dashboard"}[role]
            json.dump({pkg: "5.0.4-1"}, open(os.path.join(nr, "fake", "packages.json"), "w"))
            write(os.path.join(nr, "etc", "os-release"), 'ID=ubuntu\nVERSION_ID="24.04"\n')
            if role == "worker":
                e = os.path.join(nr, "etc", "wazuh-manager")
                write(os.path.join(e, "wazuh-manager.conf"), conf5(name, "worker"))
                for f in ("wazuh-manager-internal-options.conf", "wazuh-manager.schema.json"):
                    if os.path.exists(os.path.join(base, f)):
                        shutil.copy(os.path.join(base, f), os.path.join(e, f))
                if not os.path.exists(os.path.join(e, "wazuh-manager-internal-options.conf")):
                    write(os.path.join(e, "wazuh-manager-internal-options.conf"), "# 5.x internal options\n")
                h = os.path.join(nr, "var", "wazuh-manager")
                write(os.path.join(h, "api", "configuration", "api.yaml"), open(os.path.join(base, "api.yaml")).read())
                for b, body in V5BIN.items():
                    write(os.path.join(h, "bin", b), body, 0o755)
                write(os.path.join(h, "framework", "python", "bin", "python3"), V5PY, 0o755)
                os.makedirs(os.path.join(nr, "root"), exist_ok=True)
            if role == "indexer":
                d = os.path.join(nr, "etc", "wazuh-indexer")
                for f in ("root-ca.pem", "admin.pem"):
                    write(os.path.join(d, "certs", f), "-----BEGIN CERTIFICATE-----\nfake-5x-%s\n-----END CERTIFICATE-----\n" % f)
                write(os.path.join(d, "certs", "admin-key.pem"), "-----BEGIN PRIVATE KEY-----\nZmFrZTV4YWRtaW5rZXk=\n-----END PRIVATE KEY-----\n", 0o600)
                write(os.path.join(d, "export", "credentials.env"), "WAZUH_INDEXER_ADMIN_PASSWORD='fake-v5-indexer-password'\n", 0o600)
        self.world_set("v5", "cluster_nodes", [{"name": n, "role": r, "address": a, "version": "5.0.4"}
                                               for n, (r, a) in sorted(self.n5.items(), key=lambda x: (x[1][0] != "master", x[0])) if r in ("master", "worker")])
        self.world_set("v5", "dashboard_addr", self.n5["dash-5"][1])

    # -------------------------------------------------------------------------------------------- ssh and running
    def world_set(self, side, k, v):
        w = self.world_()
        w[side][k] = v
        json.dump(w, open(self.world, "w"), indent=1)

    def installed_5x(self):
        """same_hosts: Wazuh 5.x is now on the 4.x managers' hosts and answers at their addresses."""
        self.last = "5"
        self.write_map()

    def write_map(self, down=()):
        nodes = {}
        for side, ns in sorted((("4", self.n4), ("5", self.n5)), key=lambda x: x[0] == self.last):
            for name, (role, addr) in ns.items():
                if side == "5" and role == "dashboard":
                    continue             # the reused dashboard machine answers as the 4.x one over SSH (never used at import)
                nodes[addr] = {"root": self.roots[(side, name)], "name": name, "down": name in down}
        env = {"PATH": self.bin + ":" + os.environ["PATH"], "WM_SCHEMA": os.path.join(helpers.ref_dir("base-5.0.0-aio"), "api.schema.json"),
               "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", "WM_WORLD": self.world, "API5_WAIT_STEP": "0"}
        ksha = hashlib.sha256(KEY.encode()).hexdigest()
        json.dump({"nodes": nodes, "key_sha": ksha, "log": os.path.join(self.tmp, "ssh.log"), "env": env},
                  open(os.path.join(self.tmp, "ssh-map.json"), "w"), indent=1)

    def env(self, root, **extra):
        e = super().env(root, **extra)
        e["FAKE_SSH_MAP"] = os.path.join(self.tmp, "ssh-map.json")
        return e

    def ssh_answer(self, root, key=None, user="root", port=22):
        """The SSH access answered in the decisions file, as a person without a terminal writes it."""
        home = self.home(root)
        dec = os.path.join(home, "export-decisions.json") if root == self.v4root else os.path.join(home, "import", "decisions.json")
        d = json.load(open(dec)) if os.path.exists(dec) else {}
        for e in d.get("ssh-access") or []:
            if e.get("id") == "ssh":
                e.update({"user": user, "key": key or self.key, "port": port})
        json.dump(d, open(dec, "w"))
        return dec

    def node_root(self, side, name):
        return self.roots[(side, name)]

    def ssh_calls(self):
        return open(self.ssh_log).read()
