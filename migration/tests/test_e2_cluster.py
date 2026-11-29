"""The E2-cluster fold: fixes 01 to 06, and the cluster gaps 4 to 6 built without a lab (the indexer stage and saved
objects in the cluster bundle, the certificate preflight per node is in test_e2_fold, the cluster finish), plus the
controller stopping a stage on a failed node step (E2-cluster product gap 1).

Node steps hard-code product paths; NodeSteps copies src/cluster/node/ into a sandbox with those paths re-pointed under
a temporary root, as helpers.Shell does for migrate.sh, and runs them with stub commands on PATH."""
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest

import helpers

SRC = helpers.SRC
PATHS = ["/var/lib/wazuh-indexer", "/usr/share/wazuh-indexer", "/etc/wazuh-indexer", "/var/lib/filebeat", "/usr/share/filebeat",
         "/etc/filebeat", "/var/wazuh-manager", "/etc/wazuh-manager", "/etc/wazuh-dashboard", "/var/ossec", "/home/ec2-user", "/root/mig-work"]


def write(p, content, mode=None):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb" if isinstance(content, bytes) else "w") as f:
        f.write(content)
    if mode:
        os.chmod(p, mode)
    return p


def tgz(path, members, gz=True):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with tarfile.open(path, "w:gz" if gz else "w") as t:
        for name, data in members.items():
            i = tarfile.TarInfo(name)
            i.size = len(data)
            t.addfile(i, io.BytesIO(data))


class NodeSteps:
    def __init__(self, tree, src=None):
        self.t = tempfile.mkdtemp(prefix="node-")
        self.root, self.bin, self.node = (os.path.join(self.t, x) for x in ("root", "bin", "node"))
        self.bundle = os.path.join(self.t, "bundle")
        for d in (self.root, self.bin, self.node):
            os.makedirs(d)
        nd = os.path.join(tree, "cluster", "node")
        for f in os.listdir(nd):
            if f.endswith(".sh"):
                txt = open(os.path.join(nd, f)).read()
                for p in PATHS:
                    txt = txt.replace(p, self.root + p)
                for a, b in ((" -C / ", " -C %s/ " % self.root), (" -C /\n", " -C %s/\n" % self.root), (" -C /;", " -C %s/;" % self.root)):
                    txt = txt.replace(a, b)
                write(os.path.join(self.node, f), txt, 0o755)
        self.calls = os.path.join(self.t, "calls.log")
        open(self.calls, "w").close()
        self.env = dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"], BUNDLE_DIR=self.bundle, F3=os.path.join(self.t, "f3"), MIG_BUNDLE_ROOTS=self.t,
                        SRC=src or tree, V4_TAR=os.path.join(self.root, "home/ec2-user/v4/wazuh-install-files.tar"),
                        V5_TAR=os.path.join(self.root, "home/ec2-user/v5/wazuh-install-files.tar"), PYTHONDONTWRITEBYTECODE="1",
                        # CL1: the node steps' paths come from the work directory (MIG_HOME) and the scratch (WORK_DIR);
                        # pointed where the earlier lab paths were re-pointed, so the earlier cases read the same files
                        MIG_HOME=os.path.join(self.root, "home/ec2-user"), WORK_DIR=os.path.join(self.root, "root/mig-work"),
                        IDENTITY_TOOL=os.path.join(self.t, "f3", "tools", "wazuh-migrate-identity.py"), MIG_TEST_ROOT=self.root, PKGFAM="rpm")   # the earlier cases stub rpm
        for c in ("systemctl", "sleep", "chown", "restorecon", "sync"):
            self.stub(c)

    def stub(self, name, body="exit 0"):
        write(os.path.join(self.bin, name), '#!/usr/bin/env bash\necho "%s $*" >> %s\n%s\n' % (name, self.calls, body), 0o755)

    def p(self, rel):
        return os.path.join(self.root, rel.lstrip("/"))

    def run(self, step, *args, env=None):
        e = dict(self.env)
        e.update(env or {})
        r = subprocess.run(["bash", os.path.join(self.node, step)] + list(args), env=e, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        return r.returncode, r.stdout.decode(errors="replace")

    def called(self):
        return open(self.calls).read()

    def close(self):
        shutil.rmtree(self.t, ignore_errors=True)


class _Case(unittest.TestCase):
    def node(self, tree=SRC, src=None):
        n = NodeSteps(tree, src)
        self.addCleanup(n.close)
        return n


# ------------------------------------------------------------------------------------------------ fixes 03, 04, 05






# ------------------------------------------------------------------------------------------------ fix 06


# ------------------------------------------------------------------------------------------------ fixes 01, 02


# ------------------------------------------------------------------------------------------------ gap 4


# ------------------------------------------------------------------------------------------------ gap 6


# ------------------------------------------------------------------------------------------------ product gap 1 (controller)


if __name__ == "__main__":
    unittest.main()
