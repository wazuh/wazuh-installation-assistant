"""F4: the two retention gaps the E3 fold left.

1. The cluster pre-copy reads the 4.x retention (retention-4x.sh read, before the first dump) and the whole-cluster way
   back puts the 4.x ISM policies back (retention-4x.sh restore4 in k5.sh goback-security), as the all-in-one's
   precopy.retention and back.retention do. history5-master.sh says which retention it loads and why.
2. Restored 4.x alert indices keep their ISM age: dump.py records each index's creation date and load_unchanged.py (the
   reload when going back, all-in-one and cluster) creates the index with it; ism-restore4 names the indices already past
   their delete age and those whose age still counts from a later date.

The 4.x indexer is a fake over plain HTTP in this process (no TLS, no Docker); dump.py and load_unchanged.py run as
their own processes against it."""
import contextlib
import fnmatch
import gzip
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import helpers
from test_e2_cluster import NodeSteps, tgz, write
from test_e3_fold import DAYS, DELETE_90, HOLD_60, FakeISM

SRC = helpers.SRC
H = helpers.load(os.path.join(SRC, "mig_helper.py"), "f4_mig_helper")
LU = helpers.load(os.path.join(SRC, "load_unchanged.py"), "f4_load_unchanged")
DUMP = helpers.load(os.path.join(SRC, "dump.py"), "f4_dump")
DAY = 86400000
PASSWORDS = b"  indexer_username: 'admin'\n  indexer_password: 'adminpw'\n"


def quiet(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        r = fn(*a, **k)
    return r, buf.getvalue()


def ms(y, m, d, hh=0, mm=0):
    import calendar
    return calendar.timegm((y, m, d, hh, mm, 0)) * 1000


class Served:
    """A handler function (method, path, body) -> (code, object or None) served over plain HTTP on 127.0.0.1."""

    def __init__(self, fn):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _do(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                code, obj = outer.fn(self.command, self.path, raw)
                data = b"" if obj is None or self.command == "HEAD" else json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if data:
                    self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = _do

        self.fn = fn
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def ism_over_http(fake):
    """FakeISM (test_e3_fold) as the 4.x indexer's REST API, for the node script and the real mig_helper.py."""
    def fn(method, path, raw):
        body = json.loads(raw) if raw else None
        p = urllib.parse.unquote(path.split("?")[0])
        if p.endswith("/_settings/index.creation_date"):
            return 200, {i: {"settings": {"index": {"creation_date": str(c)}}} for i, c in getattr(fake, "created", {}).items()}
        return fake(method, path, "x", body)
    return fn


# =============================================================================================== item 1: the cluster




# =============================================================================================== item 2: ISM age
class FakeOpenSearch:
    """Just enough of an OpenSearch REST API for dump.py (source) and load_unchanged.py (target)."""

    def __init__(self, indices=None, refuse_creation_date=False):
        self.idx = {}           # name -> {"settings": {...}, "docs": [(id, source)]}
        self.created = {}       # name -> the body of the PUT that created it
        self.refuse = refuse_creation_date
        self.lock = threading.Lock()
        for n, (cd, docs) in (indices or {}).items():
            st = {"number_of_shards": "1", "number_of_replicas": "0", "uuid": "u-" + n, "provided_name": n,
                  "version": {"created": "136387927"}}
            if cd is not None:
                st["creation_date"] = str(cd)
            self.idx[n] = {"settings": st, "docs": [("d%d" % k, {"n": k, "index": n}) for k in range(docs)]}

    def match(self, pats):
        return sorted(n for n in self.idx if any(fnmatch.fnmatchcase(n, p) for p in pats.split(",")))

    def __call__(self, method, path, raw):
        u = urllib.parse.urlparse(path)
        parts = [urllib.parse.unquote(x) for x in u.path.strip("/").split("/")] if u.path.strip("/") else []
        with self.lock:
            return self.route(method, parts, raw)

    def route(self, method, parts, raw):
        if not parts:
            return 200, {"version": {"number": "7.10.2", "distribution": "opensearch"}, "cluster_name": "c", "cluster_uuid": "cu"}
        if parts[0] == "_cat":
            return 200, [{"index": n, "pri": "1", "docs.count": str(len(self.idx[n]["docs"])), "store.size": "1"} for n in self.match(parts[2])]
        if parts[0] == "_template":
            return 404, {}
        if parts[0] == "_cluster":
            if parts[1] == "health":
                return 200, {"number_of_data_nodes": 1, "active_shards": 0, "unassigned_shards": 0, "initializing_shards": 0}
            return 200, {"defaults": {"cluster.max_shards_per_node": "1000"}}
        if parts[0] == "_search":
            if method == "DELETE":
                return 200, {}
            return 200, {"_scroll_id": "s", "hits": {"hits": []}}
        name = parts[0]
        if len(parts) == 1:
            if method == "HEAD":
                return (200 if name in self.idx else 404), None
            if method == "GET":
                x = self.idx[name]
                return 200, {name: {"settings": {"index": x["settings"]}, "mappings": {"properties": {}}, "aliases": {}}}
            if method == "PUT":
                body = json.loads(raw)
                st = body["settings"]["index"]
                if self.refuse and "creation_date" in st:
                    return 400, {"error": {"type": "illegal_argument_exception",
                                           "reason": "private index setting [index.creation_date] can not be set explicitly"}}
                self.created[name] = body
                self.idx[name] = {"settings": dict(st), "docs": []}
                return 200, {"acknowledged": True}
        op = parts[1]
        if op == "_refresh" or op == "_settings":
            return 200, {}
        if op == "_stats":
            return 200, {"indices": {n: {"shards": {"0": [{"routing": {"primary": True},
                                                            "seq_no": {"local_checkpoint": len(self.idx[n]["docs"]) - 1,
                                                                       "max_seq_no": len(self.idx[n]["docs"]) - 1}}]}} for n in self.match(name)}}
        if op == "_search":
            return 200, {"_scroll_id": "s", "hits": {"hits": [{"_id": i, "_source": s} for i, s in self.idx[name]["docs"]]}}
        if op == "_bulk":
            lines = raw.decode().splitlines()
            for a, s in zip(lines[0::2], lines[1::2]):
                self.idx[name]["docs"].append((json.loads(a)["create"]["_id"], json.loads(s)))
            return 200, {"errors": False}
        if op == "_count":
            return 200, {"count": len(self.idx[name]["docs"])}
        return 404, {"error": "no route %s %s" % (method, "/".join(parts))}






if __name__ == "__main__":
    unittest.main()
